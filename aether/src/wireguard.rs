use parking_lot::Mutex as StdMutex;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use crate::aethernoize::{self, AetherNoizeConfig};
use crate::error::{AetherError, Result};
use crate::relay::TaskGuard;

#[derive(Debug, thiserror::Error)]
pub enum WireGuardError {
    #[error("wireguard tunnel stale: no valid data from peer")]
    Stale,
    #[error("health task panicked: {0}")]
    HealthTask(String),
    #[error("dataplane encap: {0}")]
    Encapsulation(String),
    #[error("dataplane timeout")]
    DataPlaneTimeout,
    #[error("handshake init failed")]
    HandshakeInit,
    #[error("verify timeout")]
    VerifyTimeout,
    #[error("wireguard timer failed: {0}")]
    Timer(String),
}
use rand::{Rng, RngExt};

const TIMER_TICK: Duration = Duration::from_millis(250);
const MAX_PACKET: usize = 65536;
const VERIFY_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(750), Duration::from_millis(2_000)];

const WG_MSG_TYPE_MIN: u8 = 1;
const WG_MSG_TYPE_MAX: u8 = 4;

fn inject_client_id(pkt: &mut [u8], client_id: &[u8; 3]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(client_id);
}

fn strip_client_id(pkt: &mut [u8]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(&[0u8; 3]);
}

#[derive(Clone)]
pub struct WgConfig {
    pub local_private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub peer_endpoint: SocketAddr,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Ipv6Addr,
    pub client_id: [u8; 3],
    pub preshared_key: Option<[u8; 32]>,
    pub persistent_keepalive: Option<u16>,
    pub aethernoize: Arc<AetherNoizeConfig>,
}

/// Optional AmneziaWG header remapping and handshake junk padding.
/// Configured via `AETHER_AWG_H1..H4` (distinct 32-bit message types) and `AETHER_AWG_S1..S2` (padding bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwgFraming {
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
    pub s1: usize,
    pub s2: usize,
}

impl AwgFraming {
    fn from_raw(
        h1: Option<u32>,
        h2: Option<u32>,
        h3: Option<u32>,
        h4: Option<u32>,
        s1: usize,
        s2: usize,
    ) -> Option<Self> {
        let s1 = s1.min(1132);
        let s2 = s2.min(1132);
        if h1.is_none() && h2.is_none() && h3.is_none() && h4.is_none() && s1 == 0 && s2 == 0 {
            return None;
        }
        let h1 = h1.unwrap_or(1);
        let h2 = h2.unwrap_or(2);
        let h3 = h3.unwrap_or(3);
        let h4 = h4.unwrap_or(4);
        if h1 == h2 || h1 == h3 || h1 == h4 || h2 == h3 || h2 == h4 || h3 == h4 {
            log::warn!(
                "[wg] ignoring AWG framing: H1..H4 must be distinct (got {h1}, {h2}, {h3}, {h4})"
            );
            return None;
        }
        Some(Self {
            h1,
            h2,
            h3,
            h4,
            s1,
            s2,
        })
    }

    pub fn from_env() -> Option<Self> {
        let parse_u32 = |k: &str| {
            crate::settings::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
        };
        let parse_usize = |k: &str| {
            crate::settings::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0)
        };
        Self::from_raw(
            parse_u32("AETHER_AWG_H1"),
            parse_u32("AETHER_AWG_H2"),
            parse_u32("AETHER_AWG_H3"),
            parse_u32("AETHER_AWG_H4"),
            parse_usize("AETHER_AWG_S1"),
            parse_usize("AETHER_AWG_S2"),
        )
    }

    pub fn encode_outbound(&self, pkt: &[u8]) -> Vec<u8> {
        if pkt.len() < 4 {
            return pkt.to_vec();
        }
        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        let (mapped, pad) = match msg_type {
            1 => (self.h1, self.s1),
            2 => (self.h2, self.s2),
            3 => (self.h3, 0),
            4 => (self.h4, 0),
            other => (other, 0),
        };
        let mut out = vec![0u8; pad + pkt.len()];
        if pad > 0 {
            rand::rng().fill_bytes(&mut out[..pad]);
        }
        out[pad..].copy_from_slice(pkt);
        out[pad..pad + 4].copy_from_slice(&mapped.to_le_bytes());
        out
    }

    pub fn decode_inbound<'a>(&self, pkt: &'a mut [u8]) -> Option<&'a [u8]> {
        let matches = |pad: usize, expected_h: u32, exact: Option<usize>, min: usize| -> bool {
            let Some(payload_len) = pkt.len().checked_sub(pad) else {
                return false;
            };
            let size_ok = match exact {
                Some(n) => payload_len == n,
                None => payload_len >= min,
            };
            size_ok && pkt[pad..pad + 4] == expected_h.to_le_bytes()
        };
        let (pad, wg_type) = if matches(self.s1, self.h1, Some(148), 148) {
            (self.s1, 1u32)
        } else if matches(self.s2, self.h2, Some(92), 92) {
            (self.s2, 2u32)
        } else if matches(0, self.h3, Some(64), 64) {
            (0, 3u32)
        } else if matches(0, self.h4, None, 32) {
            (0, 4u32)
        } else {
            return None;
        };
        let out = &mut pkt[pad..];
        out[..4].copy_from_slice(&wg_type.to_le_bytes());
        Some(out)
    }
}

fn encode_wire(pkt: &[u8], client_id: &[u8; 3], awg: Option<AwgFraming>) -> Vec<u8> {
    if let Some(f) = awg {
        f.encode_outbound(pkt)
    } else {
        let mut v = pkt.to_vec();
        inject_client_id(&mut v, client_id);
        v
    }
}

fn decode_wire(buf: &mut [u8], awg: Option<AwgFraming>) -> Option<&[u8]> {
    if let Some(f) = awg {
        f.decode_inbound(buf)
    } else {
        strip_client_id(buf);
        Some(buf)
    }
}

pub struct WgTunnel {
    tunn: Arc<StdMutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    _detour: crate::upstream::DetourGuard,
    peer: SocketAddr,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    pub obf_sent: Arc<AtomicBool>,
    pub aethernoize: Arc<AetherNoizeConfig>,
    pub client_id: [u8; 3],
    pub local_ipv4: Ipv4Addr,
}

pub struct EstablishedSession {
    tunn: Arc<StdMutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    detour: crate::upstream::DetourGuard,
    peer: SocketAddr,
    client_id: [u8; 3],
}

impl WgTunnel {
    pub async fn new(cfg: WgConfig, inbound_tx: mpsc::Sender<Vec<u8>>) -> Result<Self> {
        let (sock, _, detour) = crate::upstream::bind_via_upstream(cfg.peer_endpoint).await?;

        let local_secret = StaticSecret::from(cfg.local_private_key);
        let peer_public = PublicKey::from(cfg.peer_public_key);
        let preshared = cfg.preshared_key;

        let tunn = Tunn::new(
            local_secret,
            peer_public,
            preshared,
            cfg.persistent_keepalive,
            0,
            None,
        );

        Ok(Self {
            tunn: Arc::new(StdMutex::new(Box::new(tunn))),
            sock: Arc::new(sock),
            _detour: detour,
            peer: cfg.peer_endpoint,
            inbound_tx,
            obf_sent: Arc::new(AtomicBool::new(false)),
            aethernoize: cfg.aethernoize.clone(),
            client_id: cfg.client_id,
            local_ipv4: cfg.local_ipv4,
        })
    }

    pub fn from_established(
        session: EstablishedSession,
        aethernoize: Arc<AetherNoizeConfig>,
        inbound_tx: mpsc::Sender<Vec<u8>>,
        local_ipv4: Ipv4Addr,
    ) -> Self {
        Self {
            tunn: session.tunn,
            sock: session.sock,
            _detour: session.detour,
            peer: session.peer,
            inbound_tx,
            obf_sent: Arc::new(AtomicBool::new(true)),
            aethernoize,
            client_id: session.client_id,
            local_ipv4,
        }
    }

    pub async fn run(self, mut outbound_rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
        let sock_r = self.sock.clone();
        let sock_w = self.sock.clone();
        let sock_t = self.sock.clone();
        let sock_h = self.sock.clone();
        let tunn_r = self.tunn.clone();
        let tunn_w = self.tunn.clone();
        let tunn_t = self.tunn.clone();
        let tunn_h = self.tunn.clone();
        let inbound_tx = self.inbound_tx.clone();
        let obf_sent = self.obf_sent.clone();
        let aethernoize = self.aethernoize.clone();
        let aethernoize_t = self.aethernoize.clone();
        let client_id = self.client_id;
        let client_id_h = self.client_id;
        let peer = self.peer;
        let local_ipv4 = self.local_ipv4;
        let awg = AwgFraming::from_env();

        let last_inner_rx: Arc<StdMutex<Instant>> = Arc::new(StdMutex::new(Instant::now()));
        let last_inner_rx_r = last_inner_rx.clone();
        let last_inner_rx_h = last_inner_rx.clone();

        let recv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_PACKET];
            let mut tmp = vec![0u8; MAX_PACKET];
            let mut transient_errors = 0u32;
            loop {
                match sock_r.recv(&mut buf).await {
                    Ok(0) => {}
                    Ok(n) => {
                        transient_errors = 0;
                        let Some(wire) = decode_wire(&mut buf[..n], awg) else {
                            continue;
                        };
                        enum RxAction {
                            None,
                            Net(Vec<u8>),
                            Tun(Vec<u8>),
                        }
                        let action = {
                            let mut tunn = tunn_r.lock();
                            match tunn.decapsulate(None, wire, &mut tmp) {
                                TunnResult::Done => RxAction::None,
                                TunnResult::Err(e) => {
                                    log::trace!("decapsulate error: {e:?}");
                                    RxAction::None
                                }
                                TunnResult::WriteToNetwork(pkt) => {
                                    RxAction::Net(encode_wire(pkt, &client_id, awg))
                                }
                                TunnResult::WriteToTunnelV4(pkt, _)
                                | TunnResult::WriteToTunnelV6(pkt, _) => {
                                    *last_inner_rx_r.lock() = Instant::now();
                                    RxAction::Tun(pkt.to_vec())
                                }
                            }
                        };
                        match action {
                            RxAction::None => {}
                            RxAction::Net(v) => {
                                let _ = sock_r.send(&v).await;
                            }
                            RxAction::Tun(v) => {
                                let _ = inbound_tx.send(v).await;
                            }
                        }
                    }
                    Err(e) => {
                        if crate::egress::is_transient_socket_error(&e) {
                            transient_errors += 1;
                            if transient_errors > crate::egress::MAX_TRANSIENT_RECV_ERRORS {
                                log::error!(
                                    "recv error: {e}; giving up after {transient_errors} consecutive transient failures"
                                );
                                break;
                            }
                            log::debug!(
                                "transient recv error: {e}; keeping the tunnel and retrying"
                            );
                            tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                            continue;
                        }
                        log::error!("recv error: {e}");
                        break;
                    }
                }
            }
        });

        let send_task = tokio::spawn(async move {
            let mut out_buf = vec![0u8; MAX_PACKET];
            let mut post_hs_junk_sent = false;
            while let Some(ip_packet) = outbound_rx.recv().await {
                let maybe_wire = {
                    let mut tunn = tunn_w.lock();
                    match tunn.encapsulate(&ip_packet, &mut out_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            Some(encode_wire(pkt, &client_id, awg))
                        }
                        TunnResult::Err(e) => {
                            log::trace!("encapsulate error: {e:?}");
                            None
                        }
                        _ => None,
                    }
                };

                if let Some(pkt_vec) = maybe_wire {
                    if !obf_sent.load(Ordering::Relaxed)
                        && aethernoize.is_enabled()
                        && !obf_sent.swap(true, Ordering::AcqRel)
                    {
                        aethernoize::apply_obfuscation(&sock_w, peer, &aethernoize).await;
                    }

                    let _ = sock_w.send(&pkt_vec).await;

                    // Post-handshake junk once only, not on every data packet.
                    if aethernoize.jc_after_hs > 0 && !post_hs_junk_sent {
                        post_hs_junk_sent = true;
                        aethernoize::send_post_handshake_junk(&sock_w, peer, &aethernoize).await;
                    }
                }
            }
        });

        let timer_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(TIMER_TICK);
            let mut tmp = vec![0u8; MAX_PACKET];
            loop {
                interval.tick().await;
                let maybe_wire = {
                    let mut tunn = tunn_t.lock();
                    if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut tmp) {
                        Some(encode_wire(pkt, &client_id, awg))
                    } else {
                        None
                    }
                };
                if let Some(pkt_vec) = maybe_wire {
                    if aethernoize_t.is_enabled() {
                        aethernoize::send_keepalive_junk(&sock_t, &aethernoize_t).await;
                    }
                    let _ = sock_t.send(&pkt_vec).await;
                }
            }
        });

        let stale_timeout = wg_stale_timeout();
        let health_task = tokio::spawn(async move {
            let mut out_buf = vec![0u8; MAX_PACKET];
            loop {
                let pause = health_check_pause();
                tokio::time::sleep(pause).await;

                let idle = last_inner_rx_h.lock().elapsed();
                if idle >= stale_timeout {
                    log::warn!(
                        "[wg] no valid inner data from peer {} in {:?}; tunnel considered dead",
                        peer,
                        idle
                    );
                    return Err::<(), AetherError>(AetherError::from(WireGuardError::Stale));
                }

                if should_skip_health_probe(idle, pause, stale_timeout) {
                    continue;
                }

                let probe = build_dataplane_probe(local_ipv4);
                let maybe_wire = {
                    let mut tunn = tunn_h.lock();
                    match tunn.encapsulate(&probe, &mut out_buf) {
                        TunnResult::WriteToNetwork(pkt) => {
                            Ok(Some(encode_wire(pkt, &client_id_h, awg)))
                        }
                        TunnResult::Err(e) => Err(AetherError::from(
                            WireGuardError::Encapsulation(format!("{e:?}")),
                        )),
                        _ => Ok(None),
                    }
                };
                match maybe_wire {
                    Ok(Some(v)) => {
                        if let Err(e) = sock_h.send(&v).await {
                            log::trace!("[wg] health probe send failed: {e}");
                        }
                    }
                    Ok(None) => {}
                    Err(e) => log::trace!("[wg] health probe encap failed: {e}"),
                }
            }
        });

        let _guard = TaskGuard(vec![
            recv_task.abort_handle(),
            send_task.abort_handle(),
            timer_task.abort_handle(),
            health_task.abort_handle(),
        ]);

        let result = tokio::select! {
            _ = recv_task => {
                log::info!("wireguard recv task ended");
                Ok(())
            }
            _ = send_task => {
                log::info!("wireguard send task ended");
                Ok(())
            }
            _ = timer_task => {
                log::info!("wireguard timer task ended");
                Ok(())
            }
            r = health_task => {
                match r {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Ok(()),
                    Err(e) => Err(AetherError::from(WireGuardError::HealthTask(e.to_string()))),
                }
            }
        };

        result
    }
}

const WG_HEALTHCHECK_INTERVAL: Duration = Duration::from_secs(3);
const WG_HEALTHCHECK_JITTER: Duration = Duration::from_millis(500);

fn health_check_pause() -> Duration {
    let jitter = WG_HEALTHCHECK_JITTER.as_millis() as u64;
    let offset = rand::rng().random_range(0..=jitter * 2);
    WG_HEALTHCHECK_INTERVAL - WG_HEALTHCHECK_JITTER + Duration::from_millis(offset)
}

fn should_skip_health_probe(idle: Duration, pause: Duration, stale_timeout: Duration) -> bool {
    let max_pause = WG_HEALTHCHECK_INTERVAL + WG_HEALTHCHECK_JITTER;
    // Leave room for at least two worst-case probes before stale_timeout so one lost UDP packet cannot false-stale.
    idle < pause && idle.saturating_add(max_pause * 2) < stale_timeout
}

fn wg_stale_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_WG_STALE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(10);
    Duration::from_secs(secs)
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 17u32;
    sum += udp_segment.len() as u32;
    let mut i = 0;
    while i + 1 < udp_segment.len() {
        sum += u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_segment.len() {
        sum += (udp_segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xffff
    } else {
        res
    }
}

fn build_dataplane_probe(src: Ipv4Addr) -> Vec<u8> {
    let dns = crate::dns::probe_query();
    let dst = Ipv4Addr::new(1, 1, 1, 1);
    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let sport: u16 = rand::rng().random_range(20000..60000);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&dns);
    let udp_csum = udp_ipv4_checksum(src, dst, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

async fn send_dataplane_probe(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    client_id: &[u8; 3],
    awg: Option<AwgFraming>,
    probe: &[u8],
    out_buf: &mut [u8],
) -> Result<()> {
    match tunn.encapsulate(probe, out_buf) {
        TunnResult::WriteToNetwork(pkt) => {
            let v = encode_wire(pkt, client_id, awg);
            sock.send(&v).await?;
        }
        TunnResult::Err(e) => {
            return Err(AetherError::from(WireGuardError::Encapsulation(format!(
                "{e:?}"
            ))));
        }
        _ => {}
    }
    Ok(())
}

const DATAPLANE_REQUIRED_SUCCESSES: u32 = 2;
const DATAPLANE_PROBE_GAP: Duration = Duration::from_millis(600);

async fn verify_dataplane(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    client_id: &[u8; 3],
    awg: Option<AwgFraming>,
    local_ipv4: Ipv4Addr,
    start: Instant,
    deadline: Instant,
) -> Result<Duration> {
    let probe = build_dataplane_probe(local_ipv4);
    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];

    let mut successes: u32 = 0;
    let mut last_probe_at = Instant::now();
    send_dataplane_probe(sock, tunn, client_id, awg, &probe, &mut out_buf).await?;
    let mut resend_at = last_probe_at + Duration::from_millis(700);

    loop {
        let now = Instant::now();
        if now >= deadline {
            log::debug!(
                "[wg] dataplane verify timed out ({}/{} confirmations)",
                successes,
                DATAPLANE_REQUIRED_SUCCESSES
            );
            return Err(AetherError::from(WireGuardError::DataPlaneTimeout));
        }
        if now >= resend_at {
            let _ = send_dataplane_probe(sock, tunn, client_id, awg, &probe, &mut out_buf).await;
            last_probe_at = now;
            resend_at = now + Duration::from_millis(700);
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(resend_at.saturating_duration_since(now));

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                let n = r?;
                let Some(wire) = decode_wire(&mut recv_buf[..n], awg) else {
                    continue;
                };
                match tunn.decapsulate(None, wire, &mut tmp_buf) {
                    TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                        successes += 1;
                        log::debug!(
                            "[wg] dataplane round-trip {}/{} confirmed in {:?}",
                            successes, DATAPLANE_REQUIRED_SUCCESSES, start.elapsed()
                        );
                        if successes >= DATAPLANE_REQUIRED_SUCCESSES {
                            let elapsed = start.elapsed();
                            log::debug!("[wg] dataplane ok in {:?}", elapsed);
                            return Ok(elapsed);
                        }
                        let now_hit = Instant::now();
                        let next_at = now_hit.max(last_probe_at + DATAPLANE_PROBE_GAP).min(deadline);
                        if next_at > now_hit {
                            tokio::time::sleep(next_at - now_hit).await;
                        }
                        if Instant::now() >= deadline {
                            continue;
                        }
                        let _ = send_dataplane_probe(sock, tunn, client_id, awg, &probe, &mut out_buf).await;
                        last_probe_at = Instant::now();
                        resend_at = last_probe_at + Duration::from_millis(700);
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        let v = encode_wire(pkt, client_id, awg);
                        let _ = sock.send(&v).await;
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

#[derive(Clone, Copy)]
pub struct Probe<'a> {
    pub peer: SocketAddr,
    pub private_key: [u8; 32],
    pub peer_public: [u8; 32],
    pub client_id: [u8; 3],
    pub local_ipv4: Ipv4Addr,
    pub aethernoize: &'a AetherNoizeConfig,
    pub keepalive: Option<u16>,
}

pub async fn verify_endpoint(probe: &Probe<'_>, timeout: Duration) -> Result<Duration> {
    let (elapsed, _session) = verify_endpoint_keep_session(probe, timeout).await?;
    Ok(elapsed)
}

fn data_check_enabled() -> bool {
    crate::settings::var("AETHER_WG_NO_DATA_CHECK").is_err()
}

pub async fn verify_endpoint_keep_session(
    probe: &Probe<'_>,
    timeout: Duration,
) -> Result<(Duration, EstablishedSession)> {
    let Probe {
        peer,
        private_key,
        peer_public,
        client_id,
        local_ipv4,
        aethernoize,
        keepalive,
    } = *probe;
    let data_check = data_check_enabled();
    let awg = AwgFraming::from_env();
    log::trace!(
        "[wg] verify {} obf={} data_check={}",
        peer,
        aethernoize.is_enabled(),
        data_check
    );

    let (sock, _, detour) = crate::upstream::bind_via_upstream(peer).await?;

    let start = Instant::now();
    let deadline = start + timeout;

    if aethernoize.is_enabled() {
        aethernoize::apply_obfuscation(&sock, peer, aethernoize).await;
    }

    let local_secret = StaticSecret::from(private_key);
    let peer_pk = PublicKey::from(peer_public);

    let mut tunn = Tunn::new(
        local_secret,
        peer_pk,
        None,
        Some(keepalive.unwrap_or(25)),
        0,
        None,
    );

    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];

    let init_packet = match tunn.encapsulate(&[], &mut out_buf) {
        TunnResult::WriteToNetwork(pkt) => encode_wire(pkt, &client_id, awg),
        other => {
            log::warn!("[wg] unexpected encap result: {:?}", other);
            return Err(AetherError::from(WireGuardError::HandshakeInit));
        }
    };

    log::trace!("[wg] sending init {} bytes to {}", init_packet.len(), peer);
    sock.send(&init_packet).await?;

    let mut retry_index = 0usize;
    let mut timer = tokio::time::interval(TIMER_TICK);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer.tick().await;

    let mut attempts = 0;
    loop {
        if Instant::now() >= deadline {
            log::trace!("[wg] timeout after {} recv attempts", attempts);
            return Err(AetherError::from(WireGuardError::VerifyTimeout));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                attempts += 1;
                let n = r?;
                if n == 0 {
                    continue;
                }
                log::trace!("[wg] recv {} bytes (attempt {})", n, attempts);
                let Some(wire) = decode_wire(&mut recv_buf[..n], awg) else {
                    continue;
                };

                match tunn.decapsulate(None, wire, &mut tmp_buf) {
                    TunnResult::Done => {
                        let elapsed = start.elapsed();
                        log::trace!("[wg] handshake done in {:?}", elapsed);
                        if data_check {
                            let dp_elapsed = verify_dataplane(&sock, &mut tunn, &client_id, awg, local_ipv4, start, deadline).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                tunn: Arc::new(StdMutex::new(Box::new(tunn))),
                                sock: Arc::new(sock),
                                detour,
                                peer,
                                client_id,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            tunn: Arc::new(StdMutex::new(Box::new(tunn))),
                            sock: Arc::new(sock),
                            detour,
                            peer,
                            client_id,
                        }));
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt_vec = encode_wire(pkt, &client_id, awg);
                        log::trace!("[wg] sending response {} bytes", pkt_vec.len());
                        sock.send(&pkt_vec).await?;
                        let elapsed = start.elapsed();
                        log::trace!("[wg] handshake success in {:?}", elapsed);
                        if data_check {
                            let dp_elapsed = verify_dataplane(&sock, &mut tunn, &client_id, awg, local_ipv4, start, deadline).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                tunn: Arc::new(StdMutex::new(Box::new(tunn))),
                                sock: Arc::new(sock),
                                detour,
                                peer,
                                client_id,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            tunn: Arc::new(StdMutex::new(Box::new(tunn))),
                            sock: Arc::new(sock),
                            detour,
                            peer,
                            client_id,
                        }));
                    }
                    TunnResult::Err(e) => {
                        log::trace!("[wg] decap error: {:?}", e);
                    }
                    other => {
                        log::trace!("[wg] unexpected decap: {:?}", other);
                    }
                }
            }
            _ = timer.tick() => {
                if let Some(delay) = VERIFY_RETRY_DELAYS.get(retry_index) {
                    if start.elapsed() >= *delay {
                        retry_index += 1;
                        log::trace!(
                            "[wg] retransmitting init to {} after {:?} ({}/{})",
                            peer,
                            delay,
                            retry_index,
                            VERIFY_RETRY_DELAYS.len()
                        );
                        sock.send(&init_packet).await?;
                    }
                }

                match tunn.update_timers(&mut out_buf) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt_vec = encode_wire(pkt, &client_id, awg);
                        log::trace!("[wg] timer generated {} byte handshake packet", pkt_vec.len());
                        sock.send(&pkt_vec).await?;
                    }
                    TunnResult::Err(e) => {
                        return Err(AetherError::from(WireGuardError::Timer(format!("{e:?}"))));
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(remaining) => {
                log::trace!("[wg] sleep timeout");
                return Err(AetherError::from(WireGuardError::VerifyTimeout));
            }
        }
    }
}

pub const WG_PREFIXES_V4: &[&str] = &[
    "162.159.192.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "162.159.193.0/24",
];

pub const WG_PREFIXES_V6: &[&str] = &[
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
    "2606:4700:100::/48",
];

pub const WG_ZT_PREFIXES_V4: &[&str] = &["162.159.193.0/24"];

pub const WG_ZT_PREFIXES_V6: &[&str] = &["2606:4700:100::/48"];

pub const WG_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

pub const WG_SEEDS_V4: &[&str] = &[
    "162.159.192.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
    "162.159.193.1",
];

pub const WG_SEEDS_V6: &[&str] = &[
    "2606:4700:d0::a29f:c001",
    "2606:4700:d1::a29f:c001",
    "2606:4700:d0::a29f:c301",
    "2606:4700:d0::bc72:6001",
];

pub fn wg_prefixes_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4)
}

pub fn wg_prefixes_v6() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V6, WG_ZT_PREFIXES_V6)
}

pub fn wg_seeds_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_SEEDS_V4, &["162.159.193.1"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn the_documented_zero_trust_wireguard_ingress_range_is_scanned() {
        assert!(WG_PREFIXES_V4.contains(&"162.159.193.0/24"));
        assert!(WG_PREFIXES_V6.contains(&"2606:4700:100::/48"));
    }

    #[test]
    fn the_documented_wireguard_ports_are_all_covered() {
        for port in [2408u16, 500, 1701, 4500] {
            assert!(WG_PORTS.contains(&port), "port {port} should be scanned");
        }
    }

    #[test]
    fn the_documented_default_wireguard_port_leads_the_sweep() {
        assert_eq!(
            WG_PORTS.first(),
            Some(&2408),
            "the primary sweep port is taken from the head of this list"
        );
    }

    #[test]
    fn the_documented_wireguard_fallback_ports_follow_the_default() {
        assert_eq!(&WG_PORTS[..4], &[2408, 500, 1701, 4500]);
    }

    #[test]
    fn the_consumer_range_leads_when_no_team_is_configured() {
        crate::settings::remove("AETHER_TEAM");
        assert_eq!(wg_prefixes_v4().first(), Some(&"162.159.192.0/24"));
        assert_eq!(wg_prefixes_v6().first(), Some(&"2606:4700:d0::/64"));
    }

    #[test]
    fn no_prefix_is_lost_when_the_zero_trust_range_is_promoted() {
        let promoted = crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4);
        assert_eq!(promoted.len(), WG_PREFIXES_V4.len());
        for entry in WG_PREFIXES_V4 {
            assert!(promoted.contains(entry), "{entry} went missing");
        }
    }

    #[test]
    fn every_wireguard_prefix_parses() {
        for entry in WG_PREFIXES_V4 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv4Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
        for entry in WG_PREFIXES_V6 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv6Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
    }

    #[test]
    fn health_probes_are_jittered_around_the_interval() {
        for _ in 0..200 {
            let pause = health_check_pause();
            assert!(pause >= WG_HEALTHCHECK_INTERVAL - WG_HEALTHCHECK_JITTER);
            assert!(pause <= WG_HEALTHCHECK_INTERVAL + WG_HEALTHCHECK_JITTER);
        }
    }

    #[test]
    fn every_health_probe_is_a_fresh_packet() {
        let local = Ipv4Addr::new(172, 16, 0, 2);
        let distinct: std::collections::HashSet<Vec<u8>> =
            (0..16).map(|_| build_dataplane_probe(local)).collect();
        assert!(
            distinct.len() > 1,
            "the probe must not repeat byte for byte"
        );
    }

    #[test]
    fn a_broken_socket_is_still_fatal() {
        for kind in [
            ErrorKind::NotConnected,
            ErrorKind::AddrNotAvailable,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
        ] {
            assert!(
                !crate::egress::is_transient_socket_error(&Error::from(kind)),
                "{kind:?} should be fatal"
            );
        }
    }

    #[tokio::test]
    async fn endpoint_verification_retransmits_a_lost_initial_handshake() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = server.local_addr().unwrap();
        let profile = aethernoize::from_profile("off");
        let verifier = tokio::spawn(async move {
            verify_endpoint(
                &Probe {
                    peer,
                    private_key: [7u8; 32],
                    peer_public: [9u8; 32],
                    client_id: [1u8, 2, 3],
                    local_ipv4: "172.16.0.2".parse().unwrap(),
                    aethernoize: &profile,
                    keepalive: None,
                },
                Duration::from_secs(4),
            )
            .await
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(3), server.recv(&mut buf))
                .await
                .expect("handshake packet deadline")
                .expect("handshake packet");
            received.push(buf[..n].to_vec());
        }

        verifier.abort();
        let _ = verifier.await;

        assert_eq!(received.len(), 3);
        assert_eq!(received[0], received[1]);
        assert_eq!(received[1], received[2]);
    }

    #[test]
    fn dataplane_probe_targets_cloudflare_with_valid_rfc768_udp_checksum() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let pkt = build_dataplane_probe(src);
        assert!(pkt.len() > 28);
        assert_eq!(&pkt[12..16], &src.octets());
        assert_eq!(&pkt[16..20], &[1, 1, 1, 1]);
        assert_eq!(ipv4_checksum(&pkt[0..20]), 0);
        let udp_csum = u16::from_be_bytes([pkt[26], pkt[27]]);
        assert_ne!(udp_csum, 0);
        // Recomputing with checksum included folds to 0xffff (complement 0x0000 -> mapped 0xffff).
        assert_eq!(
            udp_ipv4_checksum(src, Ipv4Addr::new(1, 1, 1, 1), &pkt[20..]),
            0xffff
        );
    }

    #[test]
    fn awg_framing_round_trips_in_place_and_validates_lengths() {
        let awg = AwgFraming {
            h1: 0x1111_2222,
            h2: 0x3333_4444,
            h3: 0x5555_6666,
            h4: 0x7777_8888,
            s1: 24,
            s2: 16,
        };

        let mut init = vec![0u8; 148];
        init[0] = 1;
        init[10] = 0xab;
        let mut enc_init = awg.encode_outbound(&init);
        assert_eq!(enc_init.len(), 148 + 24);
        let base_ptr = enc_init.as_ptr();
        let dec_init = awg.decode_inbound(&mut enc_init).expect("valid init");
        assert_eq!(dec_init, init.as_slice());
        assert_eq!(dec_init.as_ptr(), base_ptr.wrapping_add(24));

        let mut resp = vec![0u8; 92];
        resp[0] = 2;
        resp[12] = 0xef;
        let mut enc_resp = awg.encode_outbound(&resp);
        assert_eq!(enc_resp.len(), 92 + 16);
        assert_eq!(awg.decode_inbound(&mut enc_resp), Some(resp.as_slice()));

        let mut cookie = vec![0u8; 64];
        cookie[0] = 3;
        cookie[8] = 0x42;
        let mut enc_cookie = awg.encode_outbound(&cookie);
        assert_eq!(enc_cookie.len(), 64);
        assert_eq!(awg.decode_inbound(&mut enc_cookie), Some(cookie.as_slice()));

        let mut data = vec![0u8; 32];
        data[0] = 4;
        data[20] = 0xcd;
        let mut enc_data = awg.encode_outbound(&data);
        assert_eq!(enc_data.len(), 32);
        assert_eq!(awg.decode_inbound(&mut enc_data), Some(data.as_slice()));

        let mut short_init = vec![0u8; 147 + 24];
        short_init[24..28].copy_from_slice(&awg.h1.to_le_bytes());
        assert_eq!(awg.decode_inbound(&mut short_init), None);

        let mut long_resp = vec![0u8; 93 + 16];
        long_resp[16..20].copy_from_slice(&awg.h2.to_le_bytes());
        assert_eq!(awg.decode_inbound(&mut long_resp), None);

        let mut wrong_cookie = vec![0u8; 63];
        wrong_cookie[..4].copy_from_slice(&awg.h3.to_le_bytes());
        assert_eq!(awg.decode_inbound(&mut wrong_cookie), None);

        let mut short_data = vec![0u8; 31];
        short_data[..4].copy_from_slice(&awg.h4.to_le_bytes());
        assert_eq!(awg.decode_inbound(&mut short_data), None);

        let mut tiny = vec![0u8; 3];
        assert_eq!(awg.decode_inbound(&mut tiny), None);
    }

    #[test]
    fn awg_framing_validates_distinct_headers_and_clamps_padding() {
        assert_eq!(AwgFraming::from_raw(None, None, None, None, 0, 0), None);
        assert_eq!(
            AwgFraming::from_raw(Some(100), Some(200), None, None, 20, 2000),
            Some(AwgFraming {
                h1: 100,
                h2: 200,
                h3: 3,
                h4: 4,
                s1: 20,
                s2: 1132,
            })
        );
        assert_eq!(
            AwgFraming::from_raw(Some(100), Some(100), None, None, 0, 0),
            None
        );
        assert_eq!(
            AwgFraming::from_raw(Some(3), Some(200), None, None, 0, 0),
            None
        );
    }

    #[test]
    fn health_probe_skip_keeps_budget_for_two_probes_before_stale() {
        let stale = Duration::from_secs(10);
        let pause = Duration::from_millis(3_500);
        assert!(should_skip_health_probe(Duration::from_secs(1), pause, stale));
        assert!(!should_skip_health_probe(Duration::from_millis(3_100), pause, stale));
        assert!(!should_skip_health_probe(
            Duration::from_secs(1),
            pause,
            Duration::from_secs(6)
        ));
    }
}
