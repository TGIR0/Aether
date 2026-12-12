use std::net::SocketAddr;
use std::time::Duration;

use rand::{Rng, RngExt};
use tokio::net::UdpSocket;

use crate::aethernoize::{self, DecoyProtocol};

/// RFC-authentic UDP opener selected for MASQUE HTTP/3 (QUIC) pre-handshake obfuscation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3DecoyOpener {
    Off,
    /// Polymorphic fast RFC opener (STUN Binding Request or variable-length QUIC 0-RTT).
    PolymorphicFast,
    /// Polymorphic balanced RFC opener (STUN, variable QUIC 0-RTT, or rotated DNS+EDNS0).
    PolymorphicBalanced,
    /// Multi-protocol aggressive opener (STUN, DNS, or NTPv4) paired with coherent follow-ups.
    PolymorphicAggressive,
    Stun,
    ZeroRtt,
    Dtls12,
    Dns,
    Ntp,
    IkeV2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoizeConfig {
    pub opener: H3DecoyOpener,
    pub followup_count: usize,
    pub pad_min: usize,
    pub pad_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub custom_cps: Option<String>,
}

impl NoizeConfig {
    pub fn off() -> Self {
        Self {
            opener: H3DecoyOpener::Off,
            followup_count: 0,
            pad_min: 0,
            pad_max: 0,
            delay_min_ms: 0,
            delay_max_ms: 0,
            custom_cps: None,
        }
    }

    /// Single RFC opener (STUN or variable QUIC 0-RTT) + short random jitter, zero raw junk.
    pub fn stealth() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicFast,
            followup_count: 0,
            pad_min: 40,
            pad_max: 112,
            delay_min_ms: 2,
            delay_max_ms: 8,
            custom_cps: None,
        }
    }

    pub fn light() -> Self {
        Self::stealth()
    }

    /// Default balanced H3 profile: RFC opener + 1 protocol-coherent/entropy-safe follow-up.
    pub fn firewall() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicBalanced,
            followup_count: 1,
            pad_min: 48,
            pad_max: 168,
            delay_min_ms: 3,
            delay_max_ms: 12,
            custom_cps: None,
        }
    }

    pub fn balanced() -> Self {
        Self::firewall()
    }

    /// Strict-DPI profile: RFC opener + 3 coherent/entropy-safe follow-ups to clear multi-packet
    /// stateful inspection windows without emitting high-entropy random bursts.
    pub fn gfw() -> Self {
        Self {
            opener: H3DecoyOpener::PolymorphicAggressive,
            followup_count: 3,
            pad_min: 56,
            pad_max: 240,
            delay_min_ms: 4,
            delay_max_ms: 16,
            custom_cps: None,
        }
    }

    pub fn for_opener(opener: H3DecoyOpener, followup_count: usize) -> Self {
        Self {
            opener,
            followup_count,
            pad_min: 48,
            pad_max: 168,
            delay_min_ms: 3,
            delay_max_ms: 12,
            custom_cps: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.opener != H3DecoyOpener::Off || self.followup_count > 0 || self.custom_cps.is_some()
    }
}

pub fn from_profile(name: &str) -> NoizeConfig {
    let mut cfg = match name.trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "0" | "false" => NoizeConfig::off(),
        "light" | "stealth" | "clean" => NoizeConfig::stealth(),
        "gfw" | "aggressive" | "heavy" => NoizeConfig::gfw(),
        "stun" => NoizeConfig::for_opener(H3DecoyOpener::Stun, 1),
        "0rtt" | "zerortt" | "zero-rtt" => NoizeConfig::for_opener(H3DecoyOpener::ZeroRtt, 0),
        "dtls" | "webrtc" => NoizeConfig::for_opener(H3DecoyOpener::Dtls12, 1),
        "dns" => NoizeConfig::for_opener(H3DecoyOpener::Dns, 1),
        "ntp" => NoizeConfig::for_opener(H3DecoyOpener::Ntp, 1),
        "ikev2" => NoizeConfig::for_opener(H3DecoyOpener::IkeV2, 1),
        _ => NoizeConfig::firewall(),
    };
    if cfg.is_enabled() {
        if let Ok(raw) = crate::settings::var("AETHER_NOIZE_CPS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.custom_cps = Some(trimmed.to_string());
            }
        }
    }
    cfg
}

/// Returns `true` if `pkt` looks like a QUIC v1 Initial Long Header (`0xc0..0xcf` + v1).
fn is_quic_v1_initial(pkt: &[u8]) -> bool {
    pkt.len() >= 5 && (pkt[0] & 0xf0) == 0xc0 && pkt[1..5] == [0x00, 0x00, 0x00, 0x01]
}

fn build_opener(opener: H3DecoyOpener) -> Option<(DecoyProtocol, Vec<u8>)> {
    let mut rng = rand::rng();
    match opener {
        H3DecoyOpener::Off => None,
        H3DecoyOpener::PolymorphicFast => {
            if rng.random::<bool>() {
                Some((DecoyProtocol::Stun, aethernoize::build_stun_binding_request()))
            } else {
                Some((DecoyProtocol::QuicInitial, aethernoize::build_quic_zero_rtt()))
            }
        }
        H3DecoyOpener::PolymorphicBalanced => match rng.random_range(0..3u8) {
            0 => Some((DecoyProtocol::Stun, aethernoize::build_stun_binding_request())),
            1 => Some((DecoyProtocol::QuicInitial, aethernoize::build_quic_zero_rtt())),
            _ => Some((DecoyProtocol::Ntp, aethernoize::build_ntp_v4_request())),
        },
        H3DecoyOpener::PolymorphicAggressive => match rng.random_range(0..3u8) {
            0 => Some((DecoyProtocol::Stun, aethernoize::build_stun_binding_request())),
            1 => Some((DecoyProtocol::QuicInitial, aethernoize::build_quic_zero_rtt())),
            _ => Some((DecoyProtocol::Ntp, aethernoize::build_ntp_v4_request())),
        },
        H3DecoyOpener::Stun => Some((DecoyProtocol::Stun, aethernoize::build_stun_binding_request())),
        H3DecoyOpener::ZeroRtt => {
            Some((DecoyProtocol::QuicInitial, aethernoize::build_quic_zero_rtt()))
        }
        H3DecoyOpener::Dtls12 => {
            Some((DecoyProtocol::Dtls12, aethernoize::build_dtls12_client_hello()))
        }
        H3DecoyOpener::Dns => Some((DecoyProtocol::Dns, aethernoize::build_dns_query())),
        H3DecoyOpener::Ntp => Some((DecoyProtocol::Ntp, aethernoize::build_ntp_v4_request())),
        H3DecoyOpener::IkeV2 => {
            Some((DecoyProtocol::IkeV2X25519, aethernoize::build_ikev2_init(31, 32)))
        }
    }
}

/// Optional custom CPS parser, invoked only when `AETHER_NOIZE_CPS` is explicitly set.
fn parse_cps(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let end = match spec[i..].find('>') {
            Some(e) => i + e,
            None => break,
        };
        let inner = spec[i + 1..end].trim();
        let mut parts = inner.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let data = parts.next().unwrap_or("").trim();

        match tag {
            "b" => {
                let hexstr: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(decoded) = hex::decode(&hexstr) {
                    out.extend_from_slice(&decoded);
                }
            }
            "t" => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "n" => {
                let nonce: u64 = rand::random();
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            "r" => {
                let len: usize = data.parse().unwrap_or(0).min(1024);
                if len > 0 {
                    let mut r = vec![0u8; len];
                    rand::rng().fill_bytes(&mut r);
                    out.extend_from_slice(&r);
                }
            }
            _ => {}
        }

        i = end + 1;
    }
    out
}

pub(crate) fn build_pre_handshake_packets(cfg: &NoizeConfig) -> Vec<Vec<u8>> {
    if !cfg.is_enabled() {
        return Vec::new();
    }
    let mut packets = Vec::with_capacity(1 + cfg.followup_count + usize::from(cfg.custom_cps.is_some()));
    let mut proto = DecoyProtocol::Stun;
    if let Some((p, opener_pkt)) = build_opener(cfg.opener) {
        proto = p;
        debug_assert!(!is_quic_v1_initial(&opener_pkt));
        packets.push(opener_pkt);
    }
    if let Some(cps) = &cfg.custom_cps {
        let pkt = parse_cps(cps);
        if !pkt.is_empty() && !is_quic_v1_initial(&pkt) {
            packets.push(pkt);
        }
    }
    for _ in 0..cfg.followup_count {
        let mut pkt = aethernoize::build_followup_packet(proto, cfg.pad_min, cfg.pad_max);
        if is_quic_v1_initial(&pkt) {
            pkt[0] = 0x40 | (pkt[0] & 0x3f);
        }
        packets.push(pkt);
    }
    packets
}

async fn sleep_jitter(min_ms: u64, max_ms: u64) {
    let hi = max_ms.max(min_ms);
    if hi == 0 {
        return;
    }
    let ms = if hi == min_ms {
        min_ms
    } else {
        rand::rng().random_range(min_ms..=hi)
    };
    if ms > 0 {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

async fn send_datagram(sock: &UdpSocket, peer: SocketAddr, pkt: &[u8]) -> std::io::Result<usize> {
    if sock.peer_addr().is_ok() {
        return sock.send(pkt).await;
    }
    let target = match sock.local_addr() {
        Ok(local) => crate::upstream::relay_target(local, peer),
        Err(_) => peer,
    };
    sock.send_to(pkt, target).await
}

pub async fn pre_handshake(sock: &UdpSocket, peer: SocketAddr, cfg: &NoizeConfig) {
    let packets = build_pre_handshake_packets(cfg);
    if packets.is_empty() {
        return;
    }
    log::trace!("sending {} RFC pre-handshake decoy packet(s)", packets.len());
    for (idx, pkt) in packets.iter().enumerate() {
        match send_datagram(sock, peer, pkt).await {
            Ok(n) => log::trace!("h3_decoy[{idx}] sent {n} bytes"),
            Err(e) => log::debug!("h3_decoy[{idx}] send failed: {e}"),
        }
        sleep_jitter(cfg.delay_min_ms, cfg.delay_max_ms).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_the_app_offers_maps_to_a_distinct_config() {
        let off = from_profile("off");
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(!off.is_enabled());
        assert!(light.is_enabled());
        assert!(balanced.is_enabled());
        assert!(aggressive.is_enabled());

        assert_ne!(light.opener, balanced.opener);
        assert_ne!(balanced.followup_count, aggressive.followup_count);
    }

    #[test]
    fn noise_grows_with_the_profile_level() {
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(light.followup_count < balanced.followup_count);
        assert!(balanced.followup_count < aggressive.followup_count);
        assert!(light.pad_max < balanced.pad_max);
        assert!(balanced.pad_max < aggressive.pad_max);
    }

    #[test]
    fn the_legacy_profile_names_still_work() {
        assert_eq!(from_profile("firewall"), from_profile("balanced"));
        assert_eq!(from_profile("gfw"), from_profile("aggressive"));
        assert_eq!(from_profile("stealth"), from_profile("light"));
        assert!(!from_profile("none").is_enabled());
    }

    #[test]
    fn an_unknown_profile_falls_back_to_the_balanced_default() {
        assert_eq!(from_profile("something-else"), from_profile("balanced"));
    }

    #[test]
    fn builtin_profiles_never_emit_legacy_crlf_signature_or_quic_v1_initial() {
        for name in [
            "light",
            "stealth",
            "firewall",
            "balanced",
            "gfw",
            "aggressive",
            "stun",
            "0rtt",
            "dtls",
            "dns",
            "ntp",
            "ikev2",
        ] {
            let cfg = from_profile(name);
            for _ in 0..32 {
                let pkts = build_pre_handshake_packets(&cfg);
                assert!(!pkts.is_empty(), "profile {name} must emit >=1 decoy");
                for p in pkts {
                    assert!(
                        !is_quic_v1_initial(&p),
                        "profile {name} collided with QUIC v1 Initial"
                    );
                    assert!(
                        !p.windows(4).any(|w| w == [0x0d, 0x0a, 0x0d, 0x0a]),
                        "profile {name} emitted legacy 0d0a0d0a signature"
                    );
                }
            }
        }
    }
}
