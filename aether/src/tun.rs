use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::sync::{mpsc, watch};

use crate::error::{AetherError, Result};

const DEFAULT_TUN_NAME: &str = "aether0";
const DEFAULT_TUN_MTU: u16 = 1280;
const DEFAULT_TUN_IPV4: &str = "172.16.0.2/30";
const MAX_IP_PACKET: usize = 65535;
const MAX_IPV6_EXT_HEADERS: usize = 8;
const MAX_FLOW_ENTRIES: usize = 8192;
const FLOW_IDLE_TTL: Duration = Duration::from_secs(120);
const TUN_CHANNEL_CAPACITY: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    pub enabled: bool,
    pub name: String,
    pub mtu: u16,
    pub ipv4: String,
    pub ipv6: Option<String>,
    pub no_route: bool,
    pub bypass_private: bool,
    pub wintun_dll: Option<String>,
    pub tun_fd: Option<i32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: DEFAULT_TUN_NAME.to_string(),
            mtu: DEFAULT_TUN_MTU,
            ipv4: DEFAULT_TUN_IPV4.to_string(),
            ipv6: None,
            no_route: false,
            bypass_private: false,
            wintun_dll: None,
            tun_fd: None,
        }
    }
}

impl TunConfig {
    pub fn from_env() -> Self {
        let mtu = crate::settings::var("AETHER_TUN_MTU")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|&m| (576..=9000).contains(&m))
            .unwrap_or(DEFAULT_TUN_MTU);
        Self::from_env_with_mtu(mtu)
    }

    pub fn from_env_checked() -> Result<Self> {
        let mtu = match crate::settings::var("AETHER_TUN_MTU") {
            Ok(raw) if !raw.trim().is_empty() => raw.trim().parse::<u16>().map_err(|_| {
                AetherError::Other(format!(
                    "invalid --tun-mtu '{}': expected an integer in 576..=9000",
                    raw.trim()
                ))
            })?,
            _ => DEFAULT_TUN_MTU,
        };
        let cfg = Self::from_env_with_mtu(mtu);
        if cfg.enabled {
            cfg.validate()?;
        }
        Ok(cfg)
    }

    fn from_env_with_mtu(mtu: u16) -> Self {
        let tun_fd = crate::settings::var("AETHER_TUN_FD")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .filter(|&fd| fd >= 0);
        let enabled = crate::settings::flag("AETHER_TUN") || tun_fd.is_some();
        let name = crate::settings::var("AETHER_TUN_NAME")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_NAME.to_string());
        let ipv4 = crate::settings::var("AETHER_TUN_IPV4")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_IPV4.to_string());
        let ipv6 = crate::settings::var("AETHER_TUN_IPV6")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let no_route = crate::settings::flag("AETHER_TUN_NO_ROUTE") || tun_fd.is_some();
        let bypass_private = crate::settings::flag("AETHER_TUN_BYPASS_PRIVATE");
        let wintun_dll = crate::settings::var("AETHER_WINTUN_DLL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());

        Self {
            enabled,
            name,
            mtu,
            ipv4,
            ipv6,
            no_route,
            bypass_private,
            wintun_dll,
            tun_fd,
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_tun_name(&self.name)?;
        if !(576..=9000).contains(&self.mtu) {
            return Err(AetherError::Other(format!(
                "invalid --tun-mtu {}: expected 576..=9000",
                self.mtu
            )));
        }
        let v4: Ipv4Net = self.ipv4.parse().map_err(|_| {
            AetherError::Other(format!(
                "invalid --tun-ipv4 '{}': expected IPv4 CIDR such as 172.16.0.2/30",
                self.ipv4
            ))
        })?;
        if v4.prefix_len() == 0 {
            return Err(AetherError::Other(format!(
                "invalid --tun-ipv4 '{}': prefix length must be 1..=32",
                self.ipv4
            )));
        }
        if let Some(ref raw_v6) = self.ipv6 {
            let v6: Ipv6Net = raw_v6.parse().map_err(|_| {
                AetherError::Other(format!(
                    "invalid --tun-ipv6 '{raw_v6}': expected IPv6 CIDR such as fd00::2/128"
                ))
            })?;
            if v6.prefix_len() == 0 {
                return Err(AetherError::Other(format!(
                    "invalid --tun-ipv6 '{raw_v6}': prefix length must be 1..=128"
                )));
            }
        }
        #[cfg(windows)]
        if let Some(ref dll) = self.wintun_dll {
            if !is_local_drive_abs_path(dll) {
                return Err(AetherError::Other(format!(
                    "refusing non-local or relative --wintun-dll path '{dll}'; pass a local absolute drive path to prevent DLL/UNC hijacking"
                )));
            }
        }
        Ok(())
    }

    fn local_v4(&self) -> Option<Ipv4Addr> {
        self.ipv4.parse::<Ipv4Net>().ok().map(|net| net.addr())
    }

    fn local_v6(&self) -> Option<Ipv6Addr> {
        self.ipv6
            .as_deref()
            .and_then(|raw| raw.parse::<Ipv6Net>().ok())
            .map(|net| net.addr())
    }
}

#[cfg(windows)]
pub(crate) fn is_local_drive_abs_path(raw: &str) -> bool {
    use std::path::{Component, Path, Prefix};

    if raw.is_empty() || raw.contains('\0') {
        return false;
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return false;
    }
    matches!(
        path.components().next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    )
}

pub fn validate_tun_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return Err(AetherError::Other(format!(
            "invalid --tun-name '{name}': must be 1..=15 ASCII characters"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AetherError::Other(format!(
            "invalid --tun-name '{name}': only ASCII letters, digits, '-', '_', and '.' are allowed"
        )));
    }
    Ok(())
}

pub fn validate_startup(tor_only: bool, psiphon_only: bool, reverse_carrier: bool) -> Result<()> {
    let cfg = TunConfig::from_env_checked()?;
    if !cfg.enabled {
        return Ok(());
    }
    if tor_only || psiphon_only {
        return Err(AetherError::Other(
            "--tun requires an L3 tunnel mode (masque, wg, gool, or mim), not --tor-only or --psiphon-only"
                .to_string(),
        ));
    }
    if !cfg.no_route && !egress_loop_guard_active() {
        if reverse_carrier {
            return Err(AetherError::Other(
                "--tun with --tor-reverse/--psiphon-reverse requires --tun-no-route or --mark so the local carrier does not loop into TUN"
                    .to_string(),
            ));
        }
        if let Some(up) = crate::upstream::configured() {
            let valid_remote_ip = up.host.parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback());
            if !valid_remote_ip {
                return Err(AetherError::Other(format!(
                    "--tun with --upstream '{}' requires a non-loopback IP upstream, --tun-no-route, or --mark to avoid routing loops",
                    up.host
                )));
            }
        }
    }
    Ok(())
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPacketInfo {
    pub version: u8,
    pub protocol: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub total_len: usize,
}

fn l4_offset(packet: &[u8]) -> Option<(u8, u8, usize, usize, bool)> {
    let first = *packet.first()?;
    let version = first >> 4;
    match version {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < ihl || total_len > packet.len() {
                return None;
            }
            let frag_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            Some((4, packet[9], ihl, total_len, frag_offset != 0))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > packet.len() {
                return None;
            }
            let mut next_hdr = packet[6];
            let mut offset = 40usize;
            let mut non_first_fragment = false;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                match next_hdr {
                    0 | 43 | 60 => {
                        if offset + 2 > total_len {
                            return None;
                        }
                        let hdr_len = (packet[offset + 1] as usize + 1) * 8;
                        if offset + hdr_len > total_len {
                            return None;
                        }
                        next_hdr = packet[offset];
                        offset += hdr_len;
                    }
                    44 => {
                        if offset + 8 > total_len {
                            return None;
                        }
                        let frag_offset =
                            u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) >> 3;
                        next_hdr = packet[offset];
                        offset += 8;
                        if frag_offset != 0 {
                            non_first_fragment = true;
                            break;
                        }
                    }
                    51 => {
                        if offset + 2 > total_len {
                            return None;
                        }
                        let hdr_len = (packet[offset + 1] as usize + 2) * 4;
                        if offset + hdr_len > total_len {
                            return None;
                        }
                        next_hdr = packet[offset];
                        offset += hdr_len;
                    }
                    _ => break,
                }
            }
            Some((6, next_hdr, offset, total_len, non_first_fragment))
        }
        _ => None,
    }
}

pub fn inspect_ip_packet(packet: &[u8]) -> Option<IpPacketInfo> {
    let (version, protocol, offset, total_len, non_first_fragment) = l4_offset(packet)?;
    let (src, dst) = match version {
        4 => (
            IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            )),
            IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            )),
        ),
        6 => {
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&packet[8..24]);
            dst_octets.copy_from_slice(&packet[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(src_octets)),
                IpAddr::V6(Ipv6Addr::from(dst_octets)),
            )
        }
        _ => return None,
    };
    let (src_port, dst_port) =
        if !non_first_fragment && matches!(protocol, 6 | 17) && offset + 4 <= total_len {
            (
                Some(u16::from_be_bytes([packet[offset], packet[offset + 1]])),
                Some(u16::from_be_bytes([packet[offset + 2], packet[offset + 3]])),
            )
        } else {
            (None, None)
        };
    Some(IpPacketInfo {
        version,
        protocol,
        src,
        dst,
        src_port,
        dst_port,
        total_len,
    })
}

fn csum_update_bytes(old_csum: u16, old_bytes: &[u8], new_bytes: &[u8]) -> u16 {
    // RFC 1624 incremental 16-bit one's complement checksum update.
    let mut sum = (!old_csum) as u32;
    let pairs = old_bytes.len().min(new_bytes.len()) / 2;
    for i in 0..pairs {
        let ow = u16::from_be_bytes([old_bytes[i * 2], old_bytes[i * 2 + 1]]);
        let nw = u16::from_be_bytes([new_bytes[i * 2], new_bytes[i * 2 + 1]]);
        sum += (!ow) as u32 + nw as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn rewrite_packet_ip(packet: &mut [u8], is_src: bool, from: IpAddr, to: IpAddr) {
    if from == to {
        return;
    }
    let Some((version, protocol, l4_off, total_len, non_first_fragment)) = l4_offset(packet) else {
        return;
    };
    match (version, from, to) {
        (4, IpAddr::V4(old_v4), IpAddr::V4(new_v4)) => {
            let ip_off = if is_src { 12 } else { 16 };
            if packet[ip_off..ip_off + 4] != old_v4.octets() {
                return;
            }
            let old_b = old_v4.octets();
            let new_b = new_v4.octets();
            packet[ip_off..ip_off + 4].copy_from_slice(&new_b);
            let old_hdr_csum = u16::from_be_bytes([packet[10], packet[11]]);
            let new_hdr_csum = csum_update_bytes(old_hdr_csum, &old_b, &new_b);
            packet[10..12].copy_from_slice(&new_hdr_csum.to_be_bytes());
            if !non_first_fragment {
                update_l4_csum(packet, protocol, l4_off, total_len, &old_b, &new_b, false);
            }
        }
        (6, IpAddr::V6(old_v6), IpAddr::V6(new_v6)) => {
            let ip_off = if is_src { 8 } else { 24 };
            if packet[ip_off..ip_off + 16] != old_v6.octets() {
                return;
            }
            let old_b = old_v6.octets();
            let new_b = new_v6.octets();
            packet[ip_off..ip_off + 16].copy_from_slice(&new_b);
            if !non_first_fragment {
                update_l4_csum(packet, protocol, l4_off, total_len, &old_b, &new_b, true);
            }
        }
        _ => {}
    }
}

fn update_l4_csum(
    packet: &mut [u8],
    protocol: u8,
    l4_off: usize,
    total_len: usize,
    old_b: &[u8],
    new_b: &[u8],
    is_v6: bool,
) {
    match protocol {
        6 if l4_off + 18 <= total_len => {
            let old_csum = u16::from_be_bytes([packet[l4_off + 16], packet[l4_off + 17]]);
            let new_csum = csum_update_bytes(old_csum, old_b, new_b);
            packet[l4_off + 16..l4_off + 18].copy_from_slice(&new_csum.to_be_bytes());
        }
        17 if l4_off + 8 <= total_len => {
            let old_csum = u16::from_be_bytes([packet[l4_off + 6], packet[l4_off + 7]]);
            if old_csum != 0 || is_v6 {
                let mut new_csum = csum_update_bytes(old_csum, old_b, new_b);
                if new_csum == 0 {
                    new_csum = 0xffff;
                }
                packet[l4_off + 6..l4_off + 8].copy_from_slice(&new_csum.to_be_bytes());
            }
        }
        58 if is_v6 && l4_off + 4 <= total_len => {
            let old_csum = u16::from_be_bytes([packet[l4_off + 2], packet[l4_off + 3]]);
            let new_csum = csum_update_bytes(old_csum, old_b, new_b);
            packet[l4_off + 2..l4_off + 4].copy_from_slice(&new_csum.to_be_bytes());
        }
        _ => {}
    }
}

pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn is_tunnel_virtual_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 172 && o[1] == 16 && o[2] == 0 && (o[3] & !0x03) == 0
}

pub fn should_bypass_tun(info: &IpPacketInfo) -> bool {
    match info.dst {
        IpAddr::V4(v4) => {
            if is_fake_ip_v4(v4) || is_tunnel_virtual_v4(v4) {
                return false;
            }
            v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_private()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[derive(Default)]
pub struct TunStats {
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub bypassed_packets: AtomicU64,
    pub malformed_packets: AtomicU64,
}

impl TunStats {
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64, u64) {
        (
            self.tx_packets.load(Ordering::Relaxed),
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_packets.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.bypassed_packets.load(Ordering::Relaxed),
            self.malformed_packets.load(Ordering::Relaxed),
        )
    }
}

pub async fn pump_tun_channels(
    mut from_os: mpsc::Receiver<Vec<u8>>,
    to_os: mpsc::Sender<Vec<u8>>,
    to_tunnel: mpsc::Sender<Vec<u8>>,
    mut from_tunnel: mpsc::Receiver<Vec<u8>>,
    bypass_private: bool,
    stats: Arc<TunStats>,
) {
    let tx_stats = Arc::clone(&stats);
    let tx = async move {
        while let Some(pkt) = from_os.recv().await {
            if pkt.is_empty() || pkt.len() > MAX_IP_PACKET {
                tx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Some(info) = inspect_ip_packet(&pkt) else {
                tx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if bypass_private && should_bypass_tun(&info) {
                tx_stats.bypassed_packets.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let len = pkt.len() as u64;
            if to_tunnel.send(pkt).await.is_err() {
                break;
            }
            tx_stats.tx_packets.fetch_add(1, Ordering::Relaxed);
            tx_stats.tx_bytes.fetch_add(len, Ordering::Relaxed);
        }
    };

    let rx = async move {
        while let Some(pkt) = from_tunnel.recv().await {
            if pkt.is_empty() || pkt.len() > MAX_IP_PACKET || inspect_ip_packet(&pkt).is_none() {
                stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let len = pkt.len() as u64;
            if to_os.send(pkt).await.is_err() {
                break;
            }
            stats.rx_packets.fetch_add(1, Ordering::Relaxed);
            stats.rx_bytes.fetch_add(len, Ordering::Relaxed);
        }
    };

    tokio::join!(tx, rx);
}

pub struct TunIo {
    pub from_os: mpsc::Receiver<Vec<u8>>,
    pub to_os: mpsc::Sender<Vec<u8>>,
    pub name: String,
    pub mtu: u16,
    _driver: Box<dyn Send + Sync>,
}

pub struct MockTunEndpoint {
    pub to_tun: mpsc::Sender<Vec<u8>>,
    pub from_tun: mpsc::Receiver<Vec<u8>>,
}

pub struct MockTunDevice;

impl MockTunDevice {
    pub fn pair(name: &str, mtu: u16) -> (TunIo, MockTunEndpoint) {
        let (os_tx, from_os) = mpsc::channel(TUN_CHANNEL_CAPACITY);
        let (to_os, os_rx) = mpsc::channel(TUN_CHANNEL_CAPACITY);
        (
            TunIo {
                from_os,
                to_os,
                name: name.to_string(),
                mtu,
                _driver: Box::new(()),
            },
            MockTunEndpoint {
                to_tun: os_tx,
                from_tun: os_rx,
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerBypassEntry {
    pub peer: IpAddr,
    pub gateway: Option<String>,
    pub dev_or_index: Option<String>,
}

pub trait RouteBackend: Send + Sync {
    fn configure_interface(
        &self,
        name: &str,
        mtu: u16,
        ipv4: &str,
        ipv6: Option<&str>,
    ) -> Result<()>;
    fn install_default_split_routes(&self, name: &str, has_v6: bool) -> Result<()>;
    fn remove_default_split_routes(&self, name: &str, has_v6: bool);
    fn install_peer_bypass(&self, peer: IpAddr) -> Result<Option<PeerBypassEntry>>;
    fn remove_peer_bypass(&self, entry: &PeerBypassEntry);
}

fn rfc1624_update_u16(csum: u16, old: u16, new: u16) -> u16 {
    let mut sum = (!csum as u32) + ((!old) as u32) + (new as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Clamps the TCP MSS option on IPv4/IPv6 SYN packets to `mtu - 40` (v4) or `mtu - 60` (v6)
/// in place with an O(1) RFC 1624 incremental checksum update, eliminating PMTU blackholes when
/// middleboxes drop ICMP Fragmentation Needed / Packet Too Big messages.
pub(crate) fn clamp_tcp_syn_mss(pkt: &mut [u8], mtu: u16) -> bool {
    if pkt.is_empty() {
        return false;
    }
    let version = pkt[0] >> 4;
    let (tcp_off, max_mss) = match version {
        4 => {
            if pkt.len() < 20 {
                return false;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
                return false;
            }
            // Skip non-initial IPv4 fragments.
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff) != 0 {
                return false;
            }
            (ihl, mtu.saturating_sub(40).max(536))
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return false;
            }
            (40usize, mtu.saturating_sub(60).max(536))
        }
        _ => return false,
    };

    let data_off = ((pkt[tcp_off + 12] >> 4) as usize) * 4;
    if data_off < 20 || pkt.len() < tcp_off + data_off {
        return false;
    }
    // Only clamp SYN packets (SYN=0x02).
    if (pkt[tcp_off + 13] & 0x02) == 0 {
        return false;
    }

    let opt_end = tcp_off + data_off;
    let mut i = tcp_off + 20;
    while i < opt_end {
        match pkt[i] {
            0 => break,      // End of Option List
            1 => i += 1,     // NOP
            2 => {
                if i + 4 > opt_end || pkt[i + 1] != 4 {
                    return false;
                }
                let old_mss = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]);
                if old_mss <= max_mss {
                    return false;
                }
                pkt[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                let old_csum = u16::from_be_bytes([pkt[tcp_off + 16], pkt[tcp_off + 17]]);
                let new_csum = rfc1624_update_u16(old_csum, old_mss, max_mss);
                pkt[tcp_off + 16..tcp_off + 18].copy_from_slice(&new_csum.to_be_bytes());
                return true;
            }
            _ => {
                if i + 1 >= opt_end {
                    return false;
                }
                let len = pkt[i + 1] as usize;
                if len < 2 || i + len > opt_end {
                    return false;
                }
                i += len;
            }
        }
    }
    false
}

fn egress_loop_guard_active() -> bool {
    crate::egress::mark() != 0
        || crate::settings::var("AETHER_EGRESS_IFACE")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
}

pub struct RouteGuard {
    name: String,
    has_v6: bool,
    no_route: bool,
    split_installed: bool,
    active_owner: Option<u64>,
    peer_bypass: Option<PeerBypassEntry>,
    backend: Box<dyn RouteBackend>,
}

impl RouteGuard {
    pub fn setup(
        cfg: &TunConfig,
        actual_name: &str,
        backend: Box<dyn RouteBackend>,
    ) -> Result<Self> {
        // Configure IP and MTU now, but defer split /1 default routes until a tunnel validates.
        backend.configure_interface(actual_name, cfg.mtu, &cfg.ipv4, cfg.ipv6.as_deref())?;
        Ok(Self {
            name: actual_name.to_string(),
            has_v6: cfg.ipv6.is_some(),
            no_route: cfg.no_route,
            split_installed: false,
            active_owner: None,
            peer_bypass: None,
            backend,
        })
    }

    pub fn activate(&mut self, owner_id: u64, peer: IpAddr) -> Result<()> {
        if self.no_route {
            self.active_owner = Some(owner_id);
            return Ok(());
        }
        // Remove any prior split routes first so peer lookup sees the real physical default route.
        self.deactivate_all();

        let needs_bypass = !peer.is_loopback()
            && !egress_loop_guard_active()
            && (peer.is_ipv4() || self.has_v6);
        if needs_bypass {
            if let Some(entry) = self.backend.install_peer_bypass(peer)? {
                log::info!("[+] tun: installed host bypass route for tunnel peer {peer}");
                self.peer_bypass = Some(entry);
            }
        }
        if let Err(e) = self
            .backend
            .install_default_split_routes(&self.name, self.has_v6)
        {
            if let Some(entry) = self.peer_bypass.take() {
                self.backend.remove_peer_bypass(&entry);
            }
            return Err(e);
        }
        self.split_installed = true;
        self.active_owner = Some(owner_id);
        Ok(())
    }

    pub fn deactivate_if_owner(&mut self, owner_id: u64) {
        if self.active_owner == Some(owner_id) {
            self.deactivate_all();
        }
    }

    fn deactivate_all(&mut self) {
        if self.split_installed {
            self.backend
                .remove_default_split_routes(&self.name, self.has_v6);
            self.split_installed = false;
        }
        if let Some(entry) = self.peer_bypass.take() {
            self.backend.remove_peer_bypass(&entry);
        }
        self.active_owner = None;
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.deactivate_all();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
}

// shortcut: assumes OS and netstack do not collide on the exact same 4-tuple simultaneously; upgrade to port-range NAT if needed.
#[derive(Default)]
struct FlowTable {
    entries: HashMap<FlowKey, Instant>,
}

impl FlowTable {
    fn record_outbound(&mut self, info: &IpPacketInfo) {
        let (Some(sport), Some(dport)) = (info.src_port, info.dst_port) else {
            return;
        };
        let key = FlowKey {
            proto: info.protocol,
            local_port: sport,
            remote_ip: info.dst,
            remote_port: dport,
        };
        let now = Instant::now();
        if self.entries.len() >= MAX_FLOW_ENTRIES && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, ts| now.duration_since(*ts) < FLOW_IDLE_TTL);
            if self.entries.len() >= MAX_FLOW_ENTRIES {
                if let Some(&oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(key, now);
    }

    fn matches_inbound(&mut self, info: &IpPacketInfo) -> bool {
        let (Some(sport), Some(dport)) = (info.src_port, info.dst_port) else {
            return false;
        };
        let key = FlowKey {
            proto: info.protocol,
            local_port: dport,
            remote_ip: info.src,
            remote_port: sport,
        };
        let now = Instant::now();
        match self.entries.get_mut(&key) {
            Some(ts) if now.duration_since(*ts) < FLOW_IDLE_TTL => {
                *ts = now;
                true
            }
            Some(_) => {
                self.entries.remove(&key);
                false
            }
            None => false,
        }
    }
}

struct ActiveOsSlot {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct TunnelAddrs {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

#[derive(Clone)]
pub struct TunAddrUpdater {
    addrs: Arc<RwLock<TunnelAddrs>>,
}

impl TunAddrUpdater {
    pub fn set(&self, ip: IpAddr) {
        let mut guard = self.addrs.write();
        match ip {
            IpAddr::V4(v4) => guard.v4 = Some(v4),
            IpAddr::V6(v6) => guard.v6 = Some(v6),
        }
    }
}

struct TunHub {
    to_os: mpsc::Sender<Vec<u8>>,
    active_os_tx: Arc<RwLock<Option<ActiveOsSlot>>>,
    next_attach_id: AtomicU64,
    tun_v4: Option<Ipv4Addr>,
    tun_v6: Option<Ipv6Addr>,
    stats: Arc<TunStats>,
    route_guard: Mutex<RouteGuard>,
    reader_task: tokio::task::AbortHandle,
    _driver: Box<dyn Send + Sync>,
}

impl Drop for TunHub {
    fn drop(&mut self) {
        self.reader_task.abort();
        *self.active_os_tx.write() = None;
    }
}

pub struct TunAttachGuard {
    hub: Arc<TunHub>,
    id: u64,
    bridge_task: tokio::task::AbortHandle,
    tunnel_addrs: Arc<RwLock<TunnelAddrs>>,
}

impl TunAttachGuard {
    pub fn addr_updater(&self) -> TunAddrUpdater {
        TunAddrUpdater {
            addrs: Arc::clone(&self.tunnel_addrs),
        }
    }

    pub fn activate_routes(&self, peer: IpAddr) -> Result<()> {
        let bypass_ip = crate::upstream::configured()
            .and_then(|up| up.host.parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_loopback())
            .unwrap_or(peer);
        self.hub.route_guard.lock().activate(self.id, bypass_ip)
    }
}

impl Drop for TunAttachGuard {
    fn drop(&mut self) {
        self.bridge_task.abort();
        {
            let mut slot = self.hub.active_os_tx.write();
            if slot.as_ref().is_some_and(|s| s.id == self.id) {
                *slot = None;
            }
        }
        self.hub.route_guard.lock().deactivate_if_owner(self.id);
    }
}

pub struct TunRuntime {
    hub: Arc<TunHub>,
    pub name: String,
    pub mtu: u16,
}

impl TunRuntime {
    pub fn open_from_env() -> Result<Option<Self>> {
        let cfg = TunConfig::from_env_checked()?;
        if !cfg.enabled {
            return Ok(None);
        }
        let ipv4_label = cfg.ipv4.clone();
        #[cfg(unix)]
        let (io, backend) = if let Some(raw_fd) = cfg.tun_fd {
            open_tun_from_fd(raw_fd, &cfg)?
        } else {
            open_os_tun(&cfg)?
        };
        #[cfg(not(unix))]
        let (io, backend) = open_os_tun(&cfg)?;
        let runtime = Self::from_io(io, cfg, backend)?;
        log::info!(
            "[+] native L3 TUN ready: {} (mtu {}, ipv4={ipv4_label})",
            runtime.name,
            runtime.mtu
        );
        Ok(Some(runtime))
    }

    pub fn from_io(io: TunIo, cfg: TunConfig, backend: Box<dyn RouteBackend>) -> Result<Self> {
        let TunIo {
            mut from_os,
            to_os,
            name,
            mtu,
            _driver,
        } = io;
        let tun_v4 = cfg.local_v4();
        let tun_v6 = cfg.local_v6();
        let bypass_private = cfg.bypass_private;
        let block_dot_on_fakeip = match crate::settings::var("AETHER_TUN_BLOCK_DOT_ON_FAKEIP") {
            Ok(v) if !v.trim().is_empty() => crate::settings::is_truthy(&v),
            _ => cfg.tun_fd.is_some() && crate::settings::flag("AETHER_DNS_FAKEIP"),
        };
        let route_guard = RouteGuard::setup(&cfg, &name, backend)?;
        let active_os_tx: Arc<RwLock<Option<ActiveOsSlot>>> = Arc::new(RwLock::new(None));
        let active_clone = Arc::clone(&active_os_tx);
        let stats = Arc::new(TunStats::default());
        let tx_stats = Arc::clone(&stats);
        let tun_mtu = mtu;

        let reader_task = crate::context::spawn(async move {
            while let Some(mut pkt) = from_os.recv().await {
                if pkt.is_empty() || pkt.len() > MAX_IP_PACKET {
                    tx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let Some(info) = inspect_ip_packet(&pkt) else {
                    tx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                if bypass_private && should_bypass_tun(&info) {
                    tx_stats.bypassed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if block_dot_on_fakeip && info.protocol == 6 && info.dst_port == Some(853) {
                    // Drop DoT (TCP/853) inside TUN when Fake-IP is active so Android Private DNS
                    // cleanly falls back to the tunnel's Fake-IP DNS resolver.
                    tx_stats.bypassed_packets.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                clamp_tcp_syn_mss(&mut pkt, tun_mtu);
                let tx = { active_clone.read().as_ref().map(|s| s.tx.clone()) };
                let Some(tx) = tx else {
                    continue;
                };
                let len = pkt.len() as u64;
                if tx.try_send(pkt).is_ok() {
                    tx_stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    tx_stats.tx_bytes.fetch_add(len, Ordering::Relaxed);
                }
            }
        })
        .abort_handle();

        let hub = Arc::new(TunHub {
            to_os,
            active_os_tx,
            next_attach_id: AtomicU64::new(1),
            tun_v4,
            tun_v6,
            stats,
            route_guard: Mutex::new(route_guard),
            reader_task,
            _driver,
        });

        Ok(Self { hub, name, mtu })
    }

    pub fn stats(&self) -> Arc<TunStats> {
        Arc::clone(&self.hub.stats)
    }

    pub fn attach(
        &self,
        tunnel_outbound_tx: mpsc::Sender<Vec<u8>>,
        mut tunnel_inbound_rx: mpsc::Receiver<Vec<u8>>,
        tunnel_v4: Option<Ipv4Addr>,
        tunnel_v6: Option<Ipv6Addr>,
    ) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>, TunAttachGuard) {
        let id = self.hub.next_attach_id.fetch_add(1, Ordering::Relaxed);
        let (os_tx, mut os_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);
        let (ns_out_tx, mut ns_out_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);
        let (ns_in_tx, ns_in_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);

        *self.hub.active_os_tx.write() = Some(ActiveOsSlot { id, tx: os_tx });

        let flow_table = Arc::new(Mutex::new(FlowTable::default()));
        let tunnel_addrs = Arc::new(RwLock::new(TunnelAddrs {
            v4: tunnel_v4,
            v6: tunnel_v6,
        }));
        let tun_v4 = self.hub.tun_v4;
        let tun_v6 = self.hub.tun_v6;

        let out_flows = Arc::clone(&flow_table);
        let out_addrs = Arc::clone(&tunnel_addrs);
        let in_flows = Arc::clone(&flow_table);
        let in_addrs = Arc::clone(&tunnel_addrs);
        let to_os = self.hub.to_os.clone();
        let rx_stats = Arc::clone(&self.hub.stats);
        let rx_mtu = self.mtu;

        let bridge_task = crate::context::spawn(async move {
            let outbound = async move {
                let mut os_open = true;
                let mut ns_open = true;
                while os_open || ns_open {
                    tokio::select! {
                        pkt = os_rx.recv(), if os_open => {
                            match pkt {
                                Some(mut pkt) => {
                                    let addrs = *out_addrs.read();
                                    if let (Some(from_v4), Some(to_v4)) = (tun_v4, addrs.v4) {
                                        rewrite_packet_ip(&mut pkt, true, IpAddr::V4(from_v4), IpAddr::V4(to_v4));
                                    }
                                    if let (Some(from_v6), Some(to_v6)) = (tun_v6, addrs.v6) {
                                        rewrite_packet_ip(&mut pkt, true, IpAddr::V6(from_v6), IpAddr::V6(to_v6));
                                    }
                                    if tunnel_outbound_tx.send(pkt).await.is_err() {
                                        break;
                                    }
                                }
                                None => os_open = false,
                            }
                        }
                        pkt = ns_out_rx.recv(), if ns_open => {
                            match pkt {
                                Some(pkt) => {
                                    if let Some(info) = inspect_ip_packet(&pkt) {
                                        out_flows.lock().record_outbound(&info);
                                    }
                                    if tunnel_outbound_tx.send(pkt).await.is_err() {
                                        break;
                                    }
                                }
                                None => ns_open = false,
                            }
                        }
                    }
                }
            };

            let inbound = async move {
                while let Some(mut pkt) = tunnel_inbound_rx.recv().await {
                    if pkt.is_empty() || pkt.len() > MAX_IP_PACKET {
                        rx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some(info) = inspect_ip_packet(&pkt) else {
                        rx_stats.malformed_packets.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if in_flows.lock().matches_inbound(&info) {
                        let _ = ns_in_tx.try_send(pkt);
                        continue;
                    }
                    let addrs = *in_addrs.read();
                    if let (Some(from_v4), Some(to_v4)) = (addrs.v4, tun_v4) {
                        rewrite_packet_ip(&mut pkt, false, IpAddr::V4(from_v4), IpAddr::V4(to_v4));
                    }
                    if let (Some(from_v6), Some(to_v6)) = (addrs.v6, tun_v6) {
                        rewrite_packet_ip(&mut pkt, false, IpAddr::V6(from_v6), IpAddr::V6(to_v6));
                    }
                    clamp_tcp_syn_mss(&mut pkt, rx_mtu);
                    let len = pkt.len() as u64;
                    if to_os.try_send(pkt).is_ok() {
                        rx_stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                        rx_stats.rx_bytes.fetch_add(len, Ordering::Relaxed);
                    }
                }
            };

            tokio::join!(outbound, inbound);
        })
        .abort_handle();

        (
            ns_out_tx,
            ns_in_rx,
            TunAttachGuard {
                hub: Arc::clone(&self.hub),
                id,
                bridge_task,
                tunnel_addrs,
            },
        )
    }
}

#[cfg(target_os = "linux")]
pub fn open_linux_tun(name: &str) -> Result<std::os::unix::io::OwnedFd> {
    use std::ffi::CString;
    use std::os::unix::io::FromRawFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
        return Err(AetherError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid linux tun interface name '{name}'"),
        )));
    }

    #[repr(C)]
    union IfReqData {
        flags: libc::c_short,
        _align: usize,
        _pad: [u8; 24],
    }

    #[repr(C)]
    struct IfReq {
        ifr_name: [u8; libc::IFNAMSIZ],
        ifr_ifru: IfReqData,
    }

    let dev = CString::new("/dev/net/tun").expect("static path");
    let fd = unsafe {
        libc::open(
            dev.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }

    let mut req = IfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_ifru: IfReqData { _pad: [0u8; 24] },
    };
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    req.ifr_ifru.flags = IFF_TUN | IFF_NO_PI;

    let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(AetherError::Io(err));
    }

    Ok(unsafe { std::os::unix::io::OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
struct UnixDriver {
    reader: tokio::task::AbortHandle,
    writer: tokio::task::AbortHandle,
}

#[cfg(unix)]
impl Drop for UnixDriver {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

/// No-op route backend used when the OS host (e.g. Android `VpnService` or iOS `NEPacketTunnelProvider`)
/// owns the TUN interface lifecycle and routing table and hands Aether a pre-opened `tun_fd`.
#[cfg(unix)]
struct NoopRouteBackend;

#[cfg(unix)]
impl RouteBackend for NoopRouteBackend {
    fn configure_interface(
        &self,
        _name: &str,
        _mtu: u16,
        _ipv4: &str,
        _ipv6: Option<&str>,
    ) -> Result<()> {
        Ok(())
    }

    fn install_default_split_routes(&self, _name: &str, _has_v6: bool) -> Result<()> {
        Ok(())
    }

    fn remove_default_split_routes(&self, _name: &str, _has_v6: bool) {}

    fn install_peer_bypass(&self, _peer: IpAddr) -> Result<Option<PeerBypassEntry>> {
        Ok(None)
    }

    fn remove_peer_bypass(&self, _entry: &PeerBypassEntry) {}
}

/// Wraps an externally opened Unix TUN file descriptor (for example Android
/// `VpnService.Builder.establish().detachFd()`) into Aether's async L3 packet pipeline.
/// Ownership of `raw_fd` transfers to Aether, which closes it on drop.
#[cfg(unix)]
pub fn open_tun_from_fd(raw_fd: i32, cfg: &TunConfig) -> Result<(TunIo, Box<dyn RouteBackend>)> {
    use std::os::unix::io::FromRawFd;

    if raw_fd < 0 {
        return Err(AetherError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid tun_fd {raw_fd}: expected non-negative file descriptor"),
        )));
    }
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }
    let fd_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if fd_flags >= 0 {
        let _ = unsafe { libc::fcntl(raw_fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
    }
    // SAFETY: Caller transferred exclusive ownership of a valid open descriptor (verified by fcntl).
    let owned = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(raw_fd) };
    let io = wrap_unix_tun_fd(owned, cfg.name.clone(), cfg.mtu)?;
    Ok((io, Box::new(NoopRouteBackend)))
}

#[cfg(unix)]
fn wrap_unix_tun_fd(fd: std::os::unix::io::OwnedFd, name: String, mtu: u16) -> Result<TunIo> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::unix::AsyncFd;

    // SAFETY: `fd` is an `OwnedFd` exclusively owned by `AsyncFd` and never closed externally.
    let async_fd = Arc::new(
        unsafe { AsyncFd::register(fd) }.map_err(|e| AetherError::Io(e.into()))?,
    );
    let (from_os_tx, from_os) = mpsc::channel(TUN_CHANNEL_CAPACITY);
    let (to_os, mut to_os_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);

    let r_fd = Arc::clone(&async_fd);
    let reader = crate::context::spawn(async move {
        let mut buf = vec![0u8; MAX_IP_PACKET];
        loop {
            let Ok(mut guard) = r_fd.readable().await else {
                break;
            };
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    let _ = from_os_tx.try_send(buf[..n].to_vec());
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => {
                    log::debug!("tun read ended: {e}");
                    break;
                }
                Err(_would_block) => continue,
            }
        }
    })
    .abort_handle();

    let w_fd = Arc::clone(&async_fd);
    let writer = crate::context::spawn(async move {
        while let Some(pkt) = to_os_rx.recv().await {
            loop {
                let Ok(mut guard) = w_fd.writable().await else {
                    return;
                };
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::write(
                            inner.get_ref().as_raw_fd(),
                            pkt.as_ptr().cast::<libc::c_void>(),
                            pkt.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(_)) => break,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => {
                        log::debug!("tun write error: {e}");
                        break;
                    }
                    Err(_would_block) => continue,
                }
            }
        }
    })
    .abort_handle();

    Ok(TunIo {
        from_os,
        to_os,
        name,
        mtu,
        _driver: Box::new(UnixDriver { reader, writer }),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_unix_system_bin(prog: &str) -> std::path::PathBuf {
    use std::path::Path;

    if !prog.contains('/') {
        for dir in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
            let candidate = Path::new(dir).join(prog);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    std::path::PathBuf::from(prog)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_cmd(prog: &str, args: &[&str]) -> Result<String> {
    let bin = resolve_unix_system_bin(prog);
    let out = std::process::Command::new(&bin)
        .args(args)
        .output()
        .map_err(AetherError::Io)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(AetherError::Other(format!(
            "{prog} {} failed: {stderr}",
            args.join(" ")
        )))
    }
}

#[cfg(target_os = "linux")]
struct LinuxRouteBackend {
    tun_name: String,
}

#[cfg(target_os = "linux")]
impl RouteBackend for LinuxRouteBackend {
    fn configure_interface(
        &self,
        name: &str,
        mtu: u16,
        ipv4: &str,
        ipv6: Option<&str>,
    ) -> Result<()> {
        let mtu_s = mtu.to_string();
        run_cmd("ip", &["addr", "replace", ipv4, "dev", name])?;
        if let Some(v6) = ipv6 {
            run_cmd("ip", &["-6", "addr", "replace", v6, "dev", name])?;
        }
        run_cmd("ip", &["link", "set", "dev", name, "mtu", &mtu_s, "up"])?;
        Ok(())
    }

    fn install_default_split_routes(&self, name: &str, has_v6: bool) -> Result<()> {
        run_cmd("ip", &["route", "replace", "0.0.0.0/1", "dev", name])?;
        if let Err(e) = run_cmd("ip", &["route", "replace", "128.0.0.0/1", "dev", name]) {
            let _ = run_cmd("ip", &["route", "del", "0.0.0.0/1", "dev", name]);
            return Err(e);
        }
        if has_v6 {
            if let Err(e) = run_cmd("ip", &["-6", "route", "replace", "::/1", "dev", name]) {
                self.remove_default_split_routes(name, false);
                return Err(e);
            }
            if let Err(e) = run_cmd("ip", &["-6", "route", "replace", "8000::/1", "dev", name]) {
                let _ = run_cmd("ip", &["-6", "route", "del", "::/1", "dev", name]);
                self.remove_default_split_routes(name, false);
                return Err(e);
            }
        }
        Ok(())
    }

    fn remove_default_split_routes(&self, name: &str, has_v6: bool) {
        let _ = run_cmd("ip", &["route", "del", "0.0.0.0/1", "dev", name]);
        let _ = run_cmd("ip", &["route", "del", "128.0.0.0/1", "dev", name]);
        if has_v6 {
            let _ = run_cmd("ip", &["-6", "route", "del", "::/1", "dev", name]);
            let _ = run_cmd("ip", &["-6", "route", "del", "8000::/1", "dev", name]);
        }
    }

    fn install_peer_bypass(&self, peer: IpAddr) -> Result<Option<PeerBypassEntry>> {
        let peer_s = peer.to_string();
        let fam = if peer.is_ipv6() { "-6" } else { "-4" };
        let out = run_cmd("ip", &[fam, "route", "get", &peer_s])?;
        let tokens: Vec<&str> = out.split_whitespace().collect();
        let gw = tokens
            .windows(2)
            .find(|w| w[0] == "via")
            .map(|w| w[1].to_string());
        let dev = tokens
            .windows(2)
            .find(|w| w[0] == "dev")
            .map(|w| w[1].to_string());
        let Some(dev) = dev else {
            return Err(AetherError::Other(format!(
                "could not resolve egress device for {peer}"
            )));
        };
        if dev == self.tun_name {
            return Err(AetherError::Other(format!(
                "route lookup for {peer} points into TUN '{}'; refusing routing loop",
                self.tun_name
            )));
        }
        let host_cidr = if peer.is_ipv6() {
            format!("{peer}/128")
        } else {
            format!("{peer}/32")
        };
        let mut args = vec![fam, "route", "replace", &host_cidr];
        if let Some(ref g) = gw {
            args.push("via");
            args.push(g);
        }
        args.push("dev");
        args.push(&dev);
        run_cmd("ip", &args)?;
        Ok(Some(PeerBypassEntry {
            peer,
            gateway: gw,
            dev_or_index: Some(dev),
        }))
    }

    fn remove_peer_bypass(&self, entry: &PeerBypassEntry) {
        let fam = if entry.peer.is_ipv6() { "-6" } else { "-4" };
        let host_cidr = if entry.peer.is_ipv6() {
            format!("{}/128", entry.peer)
        } else {
            format!("{}/32", entry.peer)
        };
        let mut args = vec![fam, "route", "del", &host_cidr];
        if let Some(ref g) = entry.gateway {
            args.push("via");
            args.push(g);
        }
        if let Some(ref d) = entry.dev_or_index {
            args.push("dev");
            args.push(d);
        }
        let _ = run_cmd("ip", &args);
    }
}

#[cfg(target_os = "linux")]
fn open_os_tun(cfg: &TunConfig) -> Result<(TunIo, Box<dyn RouteBackend>)> {
    let fd = open_linux_tun(&cfg.name)?;
    let io = wrap_unix_tun_fd(fd, cfg.name.clone(), cfg.mtu)?;
    Ok((
        io,
        Box::new(LinuxRouteBackend {
            tun_name: cfg.name.clone(),
        }),
    ))
}

#[cfg(target_os = "macos")]
struct MacosRouteBackend {
    tun_name: String,
}

#[cfg(target_os = "macos")]
impl RouteBackend for MacosRouteBackend {
    fn configure_interface(
        &self,
        name: &str,
        mtu: u16,
        ipv4: &str,
        ipv6: Option<&str>,
    ) -> Result<()> {
        let net: Ipv4Net = ipv4.parse().map_err(|_| {
            AetherError::Other(format!("invalid --tun-ipv4 '{ipv4}'"))
        })?;
        let ip = net.addr().to_string();
        let mask = net.netmask().to_string();
        let mtu_s = mtu.to_string();
        run_cmd(
            "ifconfig",
            &[name, "inet", &ip, &ip, "netmask", &mask, "mtu", &mtu_s, "up"],
        )?;
        if let Some(v6) = ipv6 {
            run_cmd("ifconfig", &[name, "inet6", v6, "alias"])?;
        }
        Ok(())
    }

    fn install_default_split_routes(&self, name: &str, has_v6: bool) -> Result<()> {
        run_cmd("route", &["-n", "add", "-net", "0.0.0.0/1", "-interface", name])?;
        if let Err(e) = run_cmd(
            "route",
            &["-n", "add", "-net", "128.0.0.0/1", "-interface", name],
        ) {
            let _ = run_cmd("route", &["-n", "delete", "-net", "0.0.0.0/1", "-interface", name]);
            return Err(e);
        }
        if has_v6 {
            if let Err(e) = run_cmd(
                "route",
                &["-n", "add", "-inet6", "-net", "::/1", "-interface", name],
            ) {
                self.remove_default_split_routes(name, false);
                return Err(e);
            }
            if let Err(e) = run_cmd(
                "route",
                &["-n", "add", "-inet6", "-net", "8000::/1", "-interface", name],
            ) {
                let _ = run_cmd("route", &["-n", "delete", "-inet6", "-net", "::/1", "-interface", name]);
                self.remove_default_split_routes(name, false);
                return Err(e);
            }
        }
        Ok(())
    }

    fn remove_default_split_routes(&self, name: &str, has_v6: bool) {
        let _ = run_cmd("route", &["-n", "delete", "-net", "0.0.0.0/1", "-interface", name]);
        let _ = run_cmd("route", &["-n", "delete", "-net", "128.0.0.0/1", "-interface", name]);
        if has_v6 {
            let _ = run_cmd("route", &["-n", "delete", "-inet6", "-net", "::/1", "-interface", name]);
            let _ = run_cmd("route", &["-n", "delete", "-inet6", "-net", "8000::/1", "-interface", name]);
        }
    }

    fn install_peer_bypass(&self, peer: IpAddr) -> Result<Option<PeerBypassEntry>> {
        let peer_s = peer.to_string();
        let out = if peer.is_ipv6() {
            run_cmd("route", &["-n", "get", "-inet6", &peer_s])?
        } else {
            run_cmd("route", &["-n", "get", &peer_s])?
        };
        let mut gw = None;
        let mut iface = None;
        for line in out.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("gateway:") {
                gw = Some(v.trim().to_string());
            } else if let Some(v) = trimmed.strip_prefix("interface:") {
                iface = Some(v.trim().to_string());
            }
        }
        if iface.as_deref() == Some(self.tun_name.as_str()) {
            return Err(AetherError::Other(format!(
                "route lookup for {peer} points into TUN '{}'; refusing routing loop",
                self.tun_name
            )));
        }
        let mut args = vec!["-n", "add"];
        if peer.is_ipv6() {
            args.push("-inet6");
        }
        args.push("-host");
        args.push(&peer_s);
        if let Some(ref g) = gw {
            args.push(g);
        } else if let Some(ref i) = iface {
            args.push("-interface");
            args.push(i);
        } else {
            return Err(AetherError::Other(format!(
                "could not resolve gateway or interface for {peer}"
            )));
        }
        run_cmd("route", &args)?;
        Ok(Some(PeerBypassEntry {
            peer,
            gateway: gw,
            dev_or_index: iface,
        }))
    }

    fn remove_peer_bypass(&self, entry: &PeerBypassEntry) {
        let peer_s = entry.peer.to_string();
        let mut args = vec!["-n", "delete"];
        if entry.peer.is_ipv6() {
            args.push("-inet6");
        }
        args.push("-host");
        args.push(&peer_s);
        let _ = run_cmd("route", &args);
    }
}

#[cfg(target_os = "macos")]
fn open_os_tun(cfg: &TunConfig) -> Result<(TunIo, Box<dyn RouteBackend>)> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    const PF_SYSTEM: libc::c_int = 32;
    const AF_SYSTEM: u8 = 32;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    let raw_fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0u8; 96],
    };
    info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    if unsafe { libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, &mut info) } < 0 {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }

    let addr = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: AF_SYSTEM,
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit: 0,
        sc_reserved: [0; 5],
    };
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&addr as *const SockaddrCtl).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }

    let mut name_buf = [0u8; 64];
    let mut name_len = name_buf.len() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut name_len,
        )
    } < 0
    {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }
    let nul = name_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_len as usize);
    let actual_name = String::from_utf8_lossy(&name_buf[..nul]).into_owned();

    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(AetherError::Io(io::Error::last_os_error()));
    }
    let _ = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

    // SAFETY: `fd` is an `OwnedFd` exclusively owned by `AsyncFd` and never closed externally.
    let async_fd = Arc::new(
        unsafe { AsyncFd::register(fd) }.map_err(|e| AetherError::Io(e.into()))?,
    );
    let (from_os_tx, from_os) = mpsc::channel(TUN_CHANNEL_CAPACITY);
    let (to_os, mut to_os_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAPACITY);

    let r_fd = Arc::clone(&async_fd);
    let reader = crate::context::spawn(async move {
        let mut buf = vec![0u8; MAX_IP_PACKET + 4];
        loop {
            let Ok(mut guard) = r_fd.readable().await else {
                break;
            };
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) if n > 4 => {
                    let _ = from_os_tx.try_send(buf[4..n].to_vec());
                }
                Ok(Ok(_)) => continue,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => {
                    log::debug!("utun read ended: {e}");
                    break;
                }
                Err(_would_block) => continue,
            }
        }
    })
    .abort_handle();

    let w_fd = Arc::clone(&async_fd);
    let writer = crate::context::spawn(async move {
        let mut frame = Vec::with_capacity(2048);
        while let Some(pkt) = to_os_rx.recv().await {
            let af: u32 = match pkt.first().map(|b| b >> 4) {
                Some(4) => libc::AF_INET as u32,
                Some(6) => libc::AF_INET6 as u32,
                _ => continue,
            };
            frame.clear();
            frame.extend_from_slice(&af.to_be_bytes());
            frame.extend_from_slice(&pkt);
            loop {
                let Ok(mut guard) = w_fd.writable().await else {
                    return;
                };
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::write(
                            inner.get_ref().as_raw_fd(),
                            frame.as_ptr().cast::<libc::c_void>(),
                            frame.len(),
                        )
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(_)) => break,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => {
                        log::debug!("utun write error: {e}");
                        break;
                    }
                    Err(_would_block) => continue,
                }
            }
        }
    })
    .abort_handle();

    Ok((
        TunIo {
            from_os,
            to_os,
            name: actual_name.clone(),
            mtu: cfg.mtu,
            _driver: Box::new(UnixDriver { reader, writer }),
        },
        Box::new(MacosRouteBackend {
            tun_name: actual_name,
        }),
    ))
}

#[cfg(windows)]
pub mod wintun {
    use std::ffi::c_void;
    use std::net::Ipv4Addr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const WINTUN_RING_CAPACITY: u32 = 0x40_0000;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    pub type CreateAdapterFn =
        unsafe extern "system" fn(*const u16, *const u16, *const [u8; 16]) -> *mut c_void;
    pub type CloseAdapterFn = unsafe extern "system" fn(*mut c_void);
    pub type GetAdapterLuidFn = unsafe extern "system" fn(*mut c_void, *mut u64);
    pub type StartSessionFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
    pub type EndSessionFn = unsafe extern "system" fn(*mut c_void);
    pub type GetReadWaitEventFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    pub type ReceivePacketFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> *const u8;
    pub type ReleaseReceivePacketFn = unsafe extern "system" fn(*mut c_void, *const u8);
    pub type AllocateSendPacketFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
    pub type SendPacketFn = unsafe extern "system" fn(*mut c_void, *const u8);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpforwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *const c_void;
        fn GetLastError() -> u32;
        fn CreateEventW(
            attrs: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> *mut c_void;
        fn SetEvent(handle: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const *mut c_void,
            wait_all: i32,
            timeout_ms: u32,
        ) -> u32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceLuidToIndex(interface_luid: *const u64, interface_index: *mut u32)
            -> u32;
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpforwardRow,
        ) -> u32;
    }

    pub(crate) fn best_v4_route(dest: Ipv4Addr) -> std::io::Result<(Ipv4Addr, u32)> {
        let mut row = MibIpforwardRow {
            dw_forward_dest: 0,
            dw_forward_mask: 0,
            dw_forward_policy: 0,
            dw_forward_next_hop: 0,
            dw_forward_if_index: 0,
            dw_forward_type: 0,
            dw_forward_proto: 0,
            dw_forward_age: 0,
            dw_forward_next_hop_as: 0,
            dw_forward_metric1: 0,
            dw_forward_metric2: 0,
            dw_forward_metric3: 0,
            dw_forward_metric4: 0,
            dw_forward_metric5: 0,
        };
        let dest_nbo = u32::from_ne_bytes(dest.octets());
        let rc = unsafe { GetBestRoute(dest_nbo, 0, &mut row) };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        Ok((
            Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes()),
            row.dw_forward_if_index,
        ))
    }

    pub struct WintunLib {
        module: *mut c_void,
        pub(crate) create_adapter: CreateAdapterFn,
        pub(crate) close_adapter: CloseAdapterFn,
        pub(crate) get_adapter_luid: GetAdapterLuidFn,
        pub(crate) start_session: StartSessionFn,
        pub(crate) end_session: EndSessionFn,
        pub(crate) get_read_wait_event: GetReadWaitEventFn,
        pub(crate) receive_packet: ReceivePacketFn,
        pub(crate) release_receive_packet: ReleaseReceivePacketFn,
        pub(crate) allocate_send_packet: AllocateSendPacketFn,
        pub(crate) send_packet: SendPacketFn,
    }

    unsafe impl Send for WintunLib {}
    unsafe impl Sync for WintunLib {}

    unsafe fn sym<T: Copy>(module: *mut c_void, name: &[u8]) -> std::io::Result<T> {
        let ptr = GetProcAddress(module, name.as_ptr());
        if ptr.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "wintun.dll is missing required WinTun API exports",
            ));
        }
        Ok(std::mem::transmute_copy(&ptr))
    }

    impl WintunLib {
        pub fn load(path: Option<&str>) -> std::io::Result<Self> {
            let (dll_path, flags): (PathBuf, u32) = match path {
                Some(raw) => {
                    let candidate = Path::new(raw);
                    if !super::is_local_drive_abs_path(raw) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "refusing non-local or relative WinTun path '{raw}'; pass a local absolute drive path to prevent DLL/UNC hijacking"
                            ),
                        ));
                    }
                    (
                        candidate.to_path_buf(),
                        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                    )
                }
                None => {
                    let exe = std::env::current_exe()?;
                    let dir = exe.parent().ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "cannot resolve executable directory for wintun.dll",
                        )
                    })?;
                    (dir.join("wintun.dll"), LOAD_LIBRARY_SEARCH_APPLICATION_DIR)
                }
            };

            let wide: Vec<u16> = dll_path
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
            if module.is_null() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!(
                        "could not load '{}'; place wintun.dll next to aether.exe or pass --wintun-dll <abs-path>",
                        dll_path.display()
                    ),
                ));
            }

            let resolved = unsafe {
                || -> std::io::Result<Self> {
                    Ok(Self {
                        module,
                        create_adapter: sym(module, b"WintunCreateAdapter\0")?,
                        close_adapter: sym(module, b"WintunCloseAdapter\0")?,
                        get_adapter_luid: sym(module, b"WintunGetAdapterLUID\0")?,
                        start_session: sym(module, b"WintunStartSession\0")?,
                        end_session: sym(module, b"WintunEndSession\0")?,
                        get_read_wait_event: sym(module, b"WintunGetReadWaitEvent\0")?,
                        receive_packet: sym(module, b"WintunReceivePacket\0")?,
                        release_receive_packet: sym(module, b"WintunReleaseReceivePacket\0")?,
                        allocate_send_packet: sym(module, b"WintunAllocateSendPacket\0")?,
                        send_packet: sym(module, b"WintunSendPacket\0")?,
                    })
                }()
            };
            match resolved {
                Ok(lib) => Ok(lib),
                Err(e) => {
                    unsafe { FreeLibrary(module) };
                    Err(e)
                }
            }
        }
    }

    impl Drop for WintunLib {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe { FreeLibrary(self.module) };
                self.module = std::ptr::null_mut();
            }
        }
    }

    pub(crate) struct WintunDriver {
        stop: Arc<AtomicBool>,
        shutdown_event: *mut c_void,
        writer_bridge: tokio::task::AbortHandle,
        writer_tx: std::sync::mpsc::SyncSender<Option<Vec<u8>>>,
        reader_thread: Option<std::thread::JoinHandle<()>>,
        writer_thread: Option<std::thread::JoinHandle<()>>,
        session: *mut c_void,
        adapter: *mut c_void,
        lib: Arc<WintunLib>,
    }

    unsafe impl Send for WintunDriver {}
    unsafe impl Sync for WintunDriver {}

    impl Drop for WintunDriver {
        fn drop(&mut self) {
            // Stop and join I/O threads before ending the session or freeing wintun.dll.
            self.stop.store(true, Ordering::Release);
            unsafe {
                SetEvent(self.shutdown_event);
            }
            self.writer_bridge.abort();
            let _ = self.writer_tx.try_send(None);
            if let Some(h) = self.reader_thread.take() {
                let _ = h.join();
            }
            if let Some(h) = self.writer_thread.take() {
                let _ = h.join();
            }
            unsafe {
                (self.lib.end_session)(self.session);
                (self.lib.close_adapter)(self.adapter);
                CloseHandle(self.shutdown_event);
            }
        }
    }

    fn encode_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub(crate) struct OpenedWintun {
        pub(crate) from_os: tokio::sync::mpsc::Receiver<Vec<u8>>,
        pub(crate) to_os: tokio::sync::mpsc::Sender<Vec<u8>>,
        pub(crate) if_index: u32,
        pub(crate) driver: WintunDriver,
    }

    pub(crate) fn open_session(
        name: &str,
        dll_path: Option<&str>,
    ) -> std::io::Result<OpenedWintun> {
        let lib = Arc::new(WintunLib::load(dll_path)?);
        let wide_name = encode_wide(name);
        let wide_type = encode_wide("Aether");
        let adapter = unsafe {
            (lib.create_adapter)(wide_name.as_ptr(), wide_type.as_ptr(), std::ptr::null())
        };
        if adapter.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        let mut luid: u64 = 0;
        unsafe { (lib.get_adapter_luid)(adapter, &mut luid) };
        let mut if_index: u32 = 0;
        let rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
        if rc != 0 {
            unsafe { (lib.close_adapter)(adapter) };
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }

        let session = unsafe { (lib.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { (lib.close_adapter)(adapter) };
            return Err(err);
        }

        let read_event = unsafe { (lib.get_read_wait_event)(session) };
        let shutdown_event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if read_event.is_null() || shutdown_event.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                if !shutdown_event.is_null() {
                    CloseHandle(shutdown_event);
                }
                (lib.end_session)(session);
                (lib.close_adapter)(adapter);
            }
            return Err(err);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (from_os_tx, from_os_rx) = tokio::sync::mpsc::channel(super::TUN_CHANNEL_CAPACITY);
        let (to_os_tx, mut to_os_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(super::TUN_CHANNEL_CAPACITY);
        let (writer_tx, writer_rx) = std::sync::mpsc::sync_channel::<Option<Vec<u8>>>(256);

        let wtx_clone = writer_tx.clone();
        let writer_bridge = tokio::spawn(async move {
            while let Some(pkt) = to_os_rx.recv().await {
                let _ = wtx_clone.try_send(Some(pkt));
            }
        })
        .abort_handle();

        let mut driver = WintunDriver {
            stop: Arc::clone(&stop),
            shutdown_event,
            writer_bridge,
            writer_tx,
            reader_thread: None,
            writer_thread: None,
            session,
            adapter,
            lib: Arc::clone(&lib),
        };

        let r_lib = Arc::clone(&lib);
        let r_stop = Arc::clone(&stop);
        let r_session = session as usize;
        let r_read_ev = read_event as usize;
        let r_shut_ev = shutdown_event as usize;
        driver.reader_thread = Some(
            std::thread::Builder::new()
                .name("aether-wintun-rx".to_string())
                .spawn(move || {
                    let session = r_session as *mut c_void;
                    let handles = [r_read_ev as *mut c_void, r_shut_ev as *mut c_void];
                    while !r_stop.load(Ordering::Acquire) {
                        let mut size: u32 = 0;
                        let ptr = unsafe { (r_lib.receive_packet)(session, &mut size) };
                        if !ptr.is_null() {
                            let pkt = if size > 0 && (size as usize) <= super::MAX_IP_PACKET {
                                let slice = unsafe { std::slice::from_raw_parts(ptr, size as usize) };
                                Some(slice.to_vec())
                            } else {
                                None
                            };
                            unsafe { (r_lib.release_receive_packet)(session, ptr) };
                            if let Some(pkt) = pkt {
                                let _ = from_os_tx.try_send(pkt);
                            }
                            continue;
                        }
                        let err = unsafe { GetLastError() };
                        if err == ERROR_NO_MORE_ITEMS {
                            unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 250) };
                        } else {
                            break;
                        }
                    }
                })?,
        );

        let w_lib = Arc::clone(&lib);
        let w_stop = Arc::clone(&stop);
        let w_session = session as usize;
        driver.writer_thread = Some(
            std::thread::Builder::new()
                .name("aether-wintun-tx".to_string())
                .spawn(move || {
                    let session = w_session as *mut c_void;
                    while !w_stop.load(Ordering::Acquire) {
                        match writer_rx.recv_timeout(Duration::from_millis(25)) {
                            Ok(Some(pkt)) => {
                                if pkt.is_empty() || pkt.len() > super::MAX_IP_PACKET {
                                    continue;
                                }
                                let ptr = unsafe {
                                    (w_lib.allocate_send_packet)(session, pkt.len() as u32)
                                };
                                if !ptr.is_null() {
                                    unsafe {
                                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
                                        (w_lib.send_packet)(session, ptr);
                                    }
                                }
                            }
                            Ok(None) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                break
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        }
                    }
                })?,
        );

        Ok(OpenedWintun {
            from_os: from_os_rx,
            to_os: to_os_tx,
            if_index,
            driver,
        })
    }
}

#[cfg(windows)]
struct WindowsRouteBackend {
    if_index: u32,
}

#[cfg(windows)]
fn windows_netsh_path() -> std::io::Result<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }

    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let len = if (len as usize) > buf.len() {
        buf.resize(len as usize, 0);
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 || (n as usize) > buf.len() {
            return Err(std::io::Error::last_os_error());
        }
        n as usize
    } else {
        len as usize
    };
    let sys_dir = OsString::from_wide(&buf[..len]);
    let netsh_exe = std::path::PathBuf::from(sys_dir).join("netsh.exe");
    if !netsh_exe.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("system netsh not found at {}", netsh_exe.display()),
        ));
    }
    Ok(netsh_exe)
}

#[cfg(windows)]
fn netsh(args: &[&str]) -> Result<String> {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // Resolve System32\netsh.exe directly so elevated --tun cannot be CWD-hijacked.
    let exe = windows_netsh_path().map_err(AetherError::Io)?;
    let out = std::process::Command::new(&exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(AetherError::Io)?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        Err(AetherError::Other(format!(
            "netsh {} failed: {detail}",
            args.join(" ")
        )))
    }
}

#[cfg(windows)]
impl RouteBackend for WindowsRouteBackend {
    fn configure_interface(
        &self,
        _name: &str,
        mtu: u16,
        ipv4: &str,
        ipv6: Option<&str>,
    ) -> Result<()> {
        let net: Ipv4Net = ipv4
            .parse()
            .map_err(|_| AetherError::Other(format!("invalid --tun-ipv4 '{ipv4}'")))?;
        let idx = format!("name={}", self.if_index);
        let iface = format!("interface={}", self.if_index);
        let addr = format!("address={}", net.addr());
        let mask = format!("mask={}", net.netmask());
        let mtu_arg = format!("mtu={mtu}");

        // Newly created WinTun adapters can take a brief moment to bind to TCP/IP.
        let mut last_err = None;
        for attempt in 0..5 {
            match netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &idx,
                "source=static",
                &addr,
                &mask,
                "store=active",
            ]) {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e);
        }

        netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &iface,
            &mtu_arg,
            "store=active",
        ])?;

        if let Some(v6) = ipv6 {
            let v6_addr = format!("address={v6}");
            netsh(&[
                "interface",
                "ipv6",
                "add",
                "address",
                &iface,
                &v6_addr,
                "store=active",
            ])?;
            netsh(&[
                "interface",
                "ipv6",
                "set",
                "subinterface",
                &iface,
                &mtu_arg,
                "store=active",
            ])?;
        }
        Ok(())
    }

    fn install_default_split_routes(&self, _name: &str, has_v6: bool) -> Result<()> {
        let iface = format!("interface={}", self.if_index);
        let add = |fam: &str, pfx: &str, nh: &str| {
            netsh(&[
                "interface",
                fam,
                "add",
                "route",
                pfx,
                &iface,
                nh,
                "metric=5",
                "store=active",
            ])
        };
        add("ipv4", "0.0.0.0/1", "nexthop=0.0.0.0")?;
        if let Err(e) = add("ipv4", "128.0.0.0/1", "nexthop=0.0.0.0") {
            let _ = netsh(&[
                "interface",
                "ipv4",
                "delete",
                "route",
                "0.0.0.0/1",
                &iface,
                "nexthop=0.0.0.0",
                "store=active",
            ]);
            return Err(e);
        }
        if has_v6 {
            if let Err(e) = add("ipv6", "::/1", "nexthop=::") {
                self.remove_default_split_routes("", false);
                return Err(e);
            }
            if let Err(e) = add("ipv6", "8000::/1", "nexthop=::") {
                let _ = netsh(&[
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    "::/1",
                    &iface,
                    "nexthop=::",
                    "store=active",
                ]);
                self.remove_default_split_routes("", false);
                return Err(e);
            }
        }
        Ok(())
    }

    fn remove_default_split_routes(&self, _name: &str, has_v6: bool) {
        let iface = format!("interface={}", self.if_index);
        for pfx in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = netsh(&[
                "interface",
                "ipv4",
                "delete",
                "route",
                pfx,
                &iface,
                "nexthop=0.0.0.0",
                "store=active",
            ]);
        }
        if has_v6 {
            for pfx in ["::/1", "8000::/1"] {
                let _ = netsh(&[
                    "interface",
                    "ipv6",
                    "delete",
                    "route",
                    pfx,
                    &iface,
                    "nexthop=::",
                    "store=active",
                ]);
            }
        }
    }

    fn install_peer_bypass(&self, peer: IpAddr) -> Result<Option<PeerBypassEntry>> {
        let IpAddr::V4(v4) = peer else {
            return Err(AetherError::Other(
                "Windows IPv6 host bypass route is not automated yet; pass --tun-no-route or use an IPv4 outer peer with --tun-ipv6"
                    .to_string(),
            ));
        };
        let (gw, orig_if) = wintun::best_v4_route(v4).map_err(AetherError::Io)?;
        if orig_if == self.if_index {
            return Err(AetherError::Other(format!(
                "best route for {v4} already points into TUN ifIndex {}; refusing routing loop",
                self.if_index
            )));
        }
        let prefix = format!("{v4}/32");
        let iface = format!("interface={orig_if}");
        let nh = format!("nexthop={gw}");
        netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            &prefix,
            &iface,
            &nh,
            "metric=5",
            "store=active",
        ])?;
        Ok(Some(PeerBypassEntry {
            peer,
            gateway: Some(gw.to_string()),
            dev_or_index: Some(orig_if.to_string()),
        }))
    }

    fn remove_peer_bypass(&self, entry: &PeerBypassEntry) {
        let IpAddr::V4(v4) = entry.peer else {
            return;
        };
        let Some(ref idx) = entry.dev_or_index else {
            return;
        };
        let prefix = format!("{v4}/32");
        let iface = format!("interface={idx}");
        let nh = entry.gateway.as_ref().map(|g| format!("nexthop={g}"));
        let mut args = vec!["interface", "ipv4", "delete", "route", &prefix, &iface];
        if let Some(ref nh) = nh {
            args.push(nh);
        }
        args.push("store=active");
        let _ = netsh(&args);
    }
}

#[cfg(windows)]
fn open_os_tun(cfg: &TunConfig) -> Result<(TunIo, Box<dyn RouteBackend>)> {
    let opened =
        wintun::open_session(&cfg.name, cfg.wintun_dll.as_deref()).map_err(AetherError::Io)?;
    Ok((
        TunIo {
            from_os: opened.from_os,
            to_os: opened.to_os,
            name: cfg.name.clone(),
            mtu: cfg.mtu,
            _driver: Box::new(opened.driver),
        },
        Box::new(WindowsRouteBackend {
            if_index: opened.if_index,
        }),
    ))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn open_os_tun(_cfg: &TunConfig) -> Result<(TunIo, Box<dyn RouteBackend>)> {
    Err(AetherError::Io(io::Error::new(
        io::ErrorKind::Unsupported,
        "native L3 TUN without an injected tun_fd is supported on Windows (WinTun), Linux (/dev/net/tun), and macOS (utun); on Android pass a VpnService tun_fd via FFI/AETHER_TUN_FD",
    )))
}

#[cfg(target_os = "linux")]
pub fn tproxy_tcp_listener(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    use std::os::unix::io::AsRawFd;

    let domain = socket2::Domain::for_address(addr);
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    let one: libc::c_int = 1;
    let (level, opt) = if addr.is_ipv6() {
        (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
    } else {
        (libc::IPPROTO_IP, libc::IP_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&one as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    tokio::net::TcpListener::from_std(sock.into())
}

#[cfg(not(target_os = "linux"))]
pub fn tproxy_tcp_listener(_addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY is only supported on Linux",
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetSnapshot {
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
}

impl NetSnapshot {
    pub fn is_offline(&self) -> bool {
        self.local_v4.is_none() && self.local_v6.is_none()
    }
}

fn probe_local_addr(bind: SocketAddr, target: SocketAddr) -> Option<IpAddr> {
    let sock = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP)).ok()?;
    crate::egress::apply(SockRef::from(&sock)).ok()?;
    sock.bind(&bind.into()).ok()?;
    sock.connect(&target.into()).ok()?;
    let local = sock.local_addr().ok()?.as_socket()?;
    let ip = local.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

pub fn local_egress_snapshot() -> NetSnapshot {
    local_egress_snapshot_for(None)
}

pub fn local_egress_snapshot_for(peer: Option<IpAddr>) -> NetSnapshot {
    // Probe the bypassed tunnel peer when available so TUN split routes do not mask physical changes.
    let v4_target = match peer {
        Some(IpAddr::V4(v4)) if !v4.is_loopback() => SocketAddr::new(IpAddr::V4(v4), 443),
        _ => "1.1.1.1:443".parse().unwrap(),
    };
    let v6_target = match peer {
        Some(IpAddr::V6(v6)) if !v6.is_loopback() => SocketAddr::new(IpAddr::V6(v6), 443),
        _ => "[2606:4700:4700::1111]:443".parse().unwrap(),
    };

    let local_v4 = probe_local_addr("0.0.0.0:0".parse().unwrap(), v4_target).and_then(|ip| {
        match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    });

    let local_v6 = probe_local_addr("[::]:0".parse().unwrap(), v6_target).and_then(|ip| {
        match ip {
            IpAddr::V6(v6) => Some(v6),
            IpAddr::V4(_) => None,
        }
    });

    NetSnapshot { local_v4, local_v6 }
}

pub fn spawn_net_monitor(
    interval: Duration,
) -> (watch::Receiver<NetSnapshot>, tokio::task::AbortHandle) {
    spawn_net_monitor_for(interval, None)
}

pub fn spawn_net_monitor_for(
    interval: Duration,
    peer: Option<IpAddr>,
) -> (watch::Receiver<NetSnapshot>, tokio::task::AbortHandle) {
    let initial = local_egress_snapshot_for(peer);
    let (tx, rx) = watch::channel(initial.clone());
    let task = crate::context::spawn(async move {
        let mut last = initial;
        let poll = interval.max(Duration::from_millis(500));
        loop {
            tokio::time::sleep(poll).await;
            let current = local_egress_snapshot_for(peer);
            if current != last {
                log::info!(
                    "[*] network interface change detected: {:?} -> {:?}",
                    last,
                    current
                );
                last = current.clone();
                if tx.send(current).is_err() {
                    break;
                }
            }
        }
    });
    (rx, task.abort_handle())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc1071_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ipv4_l4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> u16 {
        let mut buf = Vec::with_capacity(12 + l4.len());
        buf.extend_from_slice(&src.octets());
        buf.extend_from_slice(&dst.octets());
        buf.push(0);
        buf.push(proto);
        buf.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        buf.extend_from_slice(l4);
        rfc1071_checksum(&buf)
    }

    fn ipv6_l4_checksum(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, l4: &[u8]) -> u16 {
        let mut buf = Vec::with_capacity(40 + l4.len());
        buf.extend_from_slice(&src.octets());
        buf.extend_from_slice(&dst.octets());
        buf.extend_from_slice(&(l4.len() as u32).to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, proto]);
        buf.extend_from_slice(l4);
        rfc1071_checksum(&buf)
    }

    fn sample_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let hdr_csum = rfc1071_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        let tcp_csum = ipv4_l4_checksum(src, dst, 6, &pkt[20..40]);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn sample_ipv4_icmp(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let hdr_csum = rfc1071_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        pkt[20] = 8;
        let icmp_csum = rfc1071_checksum(&pkt[20..28]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
        pkt
    }

    fn sample_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&8u16.to_be_bytes());
        let mut udp_csum = ipv6_l4_checksum(src, dst, 17, &pkt[40..48]);
        if udp_csum == 0 {
            udp_csum = 0xffff;
        }
        pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
        pkt
    }

    #[derive(Default)]
    struct MockRouteState {
        configured: Vec<(String, u16, String, Option<String>)>,
        split_installed: Vec<(String, bool)>,
        split_removed: Vec<(String, bool)>,
        bypasses_installed: Vec<IpAddr>,
        bypasses_removed: Vec<IpAddr>,
        fail_split: bool,
        fail_bypass: bool,
    }

    struct MockRouteBackend {
        state: Arc<Mutex<MockRouteState>>,
    }

    impl RouteBackend for MockRouteBackend {
        fn configure_interface(
            &self,
            name: &str,
            mtu: u16,
            ipv4: &str,
            ipv6: Option<&str>,
        ) -> Result<()> {
            self.state.lock().configured.push((
                name.to_string(),
                mtu,
                ipv4.to_string(),
                ipv6.map(str::to_string),
            ));
            Ok(())
        }

        fn install_default_split_routes(&self, name: &str, has_v6: bool) -> Result<()> {
            let mut s = self.state.lock();
            if s.fail_split {
                return Err(AetherError::Other("mock split route failure".to_string()));
            }
            s.split_installed.push((name.to_string(), has_v6));
            Ok(())
        }

        fn remove_default_split_routes(&self, name: &str, has_v6: bool) {
            self.state
                .lock()
                .split_removed
                .push((name.to_string(), has_v6));
        }

        fn install_peer_bypass(&self, peer: IpAddr) -> Result<Option<PeerBypassEntry>> {
            let mut s = self.state.lock();
            if s.fail_bypass {
                return Err(AetherError::Other("mock bypass failure".to_string()));
            }
            s.bypasses_installed.push(peer);
            Ok(Some(PeerBypassEntry {
                peer,
                gateway: Some("192.168.1.1".to_string()),
                dev_or_index: Some("eth0".to_string()),
            }))
        }

        fn remove_peer_bypass(&self, entry: &PeerBypassEntry) {
            self.state.lock().bypasses_removed.push(entry.peer);
        }
    }

    #[test]
    fn inspect_ip_packet_parses_v4_v6_and_rejects_truncated() {
        let v4 = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            443,
        );
        let info = inspect_ip_packet(&v4).expect("valid ipv4");
        assert_eq!(info.version, 4);
        assert_eq!(info.protocol, 6);
        assert_eq!(info.dst, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(info.src_port, Some(51234));
        assert_eq!(info.dst_port, Some(443));
        assert!(!should_bypass_tun(&info));

        let v6 = sample_ipv6_udp(
            "2606:4700::2".parse().unwrap(),
            "2606:4700::1111".parse().unwrap(),
            12345,
            53,
        );
        let info6 = inspect_ip_packet(&v6).expect("valid ipv6");
        assert_eq!(info6.version, 6);
        assert_eq!(info6.protocol, 17);
        assert_eq!(info6.dst_port, Some(53));
        assert!(!should_bypass_tun(&info6));

        assert!(inspect_ip_packet(&[0x45, 0x00]).is_none());
        assert!(inspect_ip_packet(&[0x30; 20]).is_none());
    }

    #[test]
    fn rewrite_packet_ip_preserves_valid_ipv4_and_ipv6_checksums() {
        let src_old = Ipv4Addr::new(10, 200, 0, 2);
        let src_new = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let mut v4 = sample_ipv4_tcp(src_old, dst, 50000, 443);
        rewrite_packet_ip(&mut v4, true, IpAddr::V4(src_old), IpAddr::V4(src_new));
        assert_eq!(rfc1071_checksum(&v4[..20]), 0, "ipv4 header checksum valid");
        assert_eq!(
            ipv4_l4_checksum(src_new, dst, 6, &v4[20..40]),
            0,
            "ipv4 tcp checksum valid"
        );

        let v6_old: Ipv6Addr = "fd00::2".parse().unwrap();
        let v6_new: Ipv6Addr = "2606:4700:110:8a36::1".parse().unwrap();
        let v6_dst: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut v6 = sample_ipv6_udp(v6_old, v6_dst, 54321, 53);
        rewrite_packet_ip(&mut v6, true, IpAddr::V6(v6_old), IpAddr::V6(v6_new));
        assert_eq!(
            ipv6_l4_checksum(v6_new, v6_dst, 17, &v6[40..48]),
            0,
            "ipv6 udp checksum valid"
        );

        // IPv4 UDP checksum=0 means disabled per RFC 768 and must stay 0 across NAT.
        let mut v4_udp0 = vec![0u8; 28];
        v4_udp0[0] = 0x45;
        v4_udp0[2..4].copy_from_slice(&28u16.to_be_bytes());
        v4_udp0[8] = 64;
        v4_udp0[9] = 17;
        v4_udp0[12..16].copy_from_slice(&src_old.octets());
        v4_udp0[16..20].copy_from_slice(&dst.octets());
        let h = rfc1071_checksum(&v4_udp0[..20]);
        v4_udp0[10..12].copy_from_slice(&h.to_be_bytes());
        v4_udp0[20..22].copy_from_slice(&1234u16.to_be_bytes());
        v4_udp0[22..24].copy_from_slice(&53u16.to_be_bytes());
        v4_udp0[24..26].copy_from_slice(&8u16.to_be_bytes());
        rewrite_packet_ip(&mut v4_udp0, true, IpAddr::V4(src_old), IpAddr::V4(src_new));
        assert_eq!(rfc1071_checksum(&v4_udp0[..20]), 0);
        assert_eq!(&v4_udp0[26..28], &[0, 0]);

        // IPv6 ICMPv6 checksum covers the IPv6 pseudo-header and must stay valid after rewrite.
        let mut icmp6 = vec![0u8; 48];
        icmp6[0] = 0x60;
        icmp6[4..6].copy_from_slice(&8u16.to_be_bytes());
        icmp6[6] = 58;
        icmp6[7] = 64;
        icmp6[8..24].copy_from_slice(&v6_old.octets());
        icmp6[24..40].copy_from_slice(&v6_dst.octets());
        icmp6[40] = 128;
        let c6 = ipv6_l4_checksum(v6_old, v6_dst, 58, &icmp6[40..48]);
        icmp6[42..44].copy_from_slice(&c6.to_be_bytes());
        rewrite_packet_ip(&mut icmp6, true, IpAddr::V6(v6_old), IpAddr::V6(v6_new));
        assert_eq!(ipv6_l4_checksum(v6_new, v6_dst, 58, &icmp6[40..48]), 0);
    }

    #[test]
    fn bypass_rules_skip_private_and_multicast_but_keep_fake_ip() {
        let lan = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(192, 168, 1, 1),
            5000,
            80,
        );
        assert!(should_bypass_tun(&inspect_ip_packet(&lan).unwrap()));

        let multicast = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(224, 0, 0, 251),
            5353,
            5353,
        );
        assert!(should_bypass_tun(&inspect_ip_packet(&multicast).unwrap()));

        let fake_ip = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(198, 18, 0, 1),
            5000,
            443,
        );
        assert!(!should_bypass_tun(&inspect_ip_packet(&fake_ip).unwrap()));

        let tun_gw = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(172, 16, 0, 1),
            5000,
            53,
        );
        assert!(!should_bypass_tun(&inspect_ip_packet(&tun_gw).unwrap()));
    }

    #[test]
    fn inspect_ip_packet_handles_ipv4_fragments_and_ipv6_extension_headers() {
        let mut frag_v4 = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            51234,
            443,
        );
        frag_v4[6..8].copy_from_slice(&1u16.to_be_bytes());
        let info_v4 = inspect_ip_packet(&frag_v4).expect("valid ipv4 fragment");
        assert_eq!(info_v4.src_port, None);
        assert_eq!(info_v4.dst_port, None);

        let mut ext_v6 = vec![0u8; 40 + 8 + 4];
        ext_v6[0] = 0x60;
        ext_v6[4..6].copy_from_slice(&12u16.to_be_bytes());
        ext_v6[6] = 0;
        ext_v6[8..24].copy_from_slice(&"2606:4700::2".parse::<Ipv6Addr>().unwrap().octets());
        ext_v6[24..40].copy_from_slice(&"2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        ext_v6[40] = 17;
        ext_v6[41] = 0;
        ext_v6[48..50].copy_from_slice(&12345u16.to_be_bytes());
        ext_v6[50..52].copy_from_slice(&53u16.to_be_bytes());
        let info_v6 = inspect_ip_packet(&ext_v6).expect("ipv6 with hop-by-hop");
        assert_eq!(info_v6.protocol, 17);
        assert_eq!(info_v6.src_port, Some(12345));
        assert_eq!(info_v6.dst_port, Some(53));

        let mut frag_v6 = vec![0u8; 40 + 8 + 4];
        frag_v6[0] = 0x60;
        frag_v6[4..6].copy_from_slice(&12u16.to_be_bytes());
        frag_v6[6] = 44;
        frag_v6[40] = 17;
        frag_v6[42..44].copy_from_slice(&(1u16 << 3).to_be_bytes());
        frag_v6[48..50].copy_from_slice(&12345u16.to_be_bytes());
        frag_v6[50..52].copy_from_slice(&53u16.to_be_bytes());
        let info_frag_v6 = inspect_ip_packet(&frag_v6).expect("non-first ipv6 fragment");
        assert_eq!(info_frag_v6.protocol, 17);
        assert_eq!(info_frag_v6.src_port, None);
        assert_eq!(info_frag_v6.dst_port, None);
    }

    #[test]
    fn tun_config_validation_rejects_bad_names_cidrs_mtu_and_relative_dll() {
        assert!(validate_tun_name("aether0").is_ok());
        assert!(validate_tun_name("aether-tun_1.0").is_ok());
        assert!(validate_tun_name("").is_err());
        assert!(validate_tun_name("a;rm -rf /").is_err());
        assert!(validate_tun_name("-leading").is_err());
        assert!(validate_tun_name("0123456789abcdef").is_err());

        let bad_mtu = TunConfig {
            mtu: 100,
            ..TunConfig::default()
        };
        assert!(bad_mtu.validate().is_err());

        let bad_v4 = TunConfig {
            ipv4: "not-a-cidr".to_string(),
            ..TunConfig::default()
        };
        assert!(bad_v4.validate().is_err());

        let zero_prefix_v4 = TunConfig {
            ipv4: "172.16.0.2/0".to_string(),
            ..TunConfig::default()
        };
        assert!(zero_prefix_v4.validate().is_err());

        let bad_v6 = TunConfig {
            ipv6: Some("bad::/999".to_string()),
            ..TunConfig::default()
        };
        assert!(bad_v6.validate().is_err());

        #[cfg(windows)]
        {
            let rel_dll = TunConfig {
                wintun_dll: Some("wintun.dll".to_string()),
                ..TunConfig::default()
            };
            assert!(rel_dll.validate().is_err());
        }
    }

    #[tokio::test]
    async fn tun_cli_flags_and_startup_validation_enforce_safety_invariants() {
        let _setting = crate::upstream::hold_setting().await;
        let _options = crate::tls::hold_options().await;
        let keys = [
            "AETHER_TUN",
            "AETHER_TUN_NAME",
            "AETHER_TUN_MTU",
            "AETHER_TUN_IPV4",
            "AETHER_TUN_IPV6",
            "AETHER_TUN_NO_ROUTE",
            "AETHER_TUN_BYPASS_PRIVATE",
            "AETHER_WINTUN_DLL",
        ];
        for k in keys {
            crate::settings::remove(k);
        }

        crate::cli::parse_args(vec![
            "--tun".to_string(),
            "--tun-name".to_string(),
            "aether1".to_string(),
            "--tun-mtu".to_string(),
            "1400".to_string(),
            "--tun-ipv4".to_string(),
            "10.200.0.2/30".to_string(),
            "--tun-ipv6".to_string(),
            "fd00::2/128".to_string(),
            "--tun-no-route".to_string(),
            "--tun-bypass-private".to_string(),
        ])
        .expect("valid tun cli flags");

        let cfg = TunConfig::from_env_checked().expect("parsed tun config");
        assert!(cfg.enabled);
        assert_eq!(cfg.name, "aether1");
        assert_eq!(cfg.mtu, 1400);
        assert_eq!(cfg.ipv4, "10.200.0.2/30");
        assert_eq!(cfg.ipv6.as_deref(), Some("fd00::2/128"));
        assert!(cfg.no_route);
        assert!(cfg.bypass_private);

        assert!(validate_startup(true, false, false).is_err());
        assert!(validate_startup(false, true, false).is_err());
        assert!(validate_startup(false, false, true).is_ok());

        crate::settings::remove("AETHER_TUN_NO_ROUTE");
        assert!(validate_startup(false, false, true).is_err());

        crate::settings::set("AETHER_UPSTREAM", "socks5://127.0.0.1:1080");
        assert!(validate_startup(false, false, false).is_err());
        crate::settings::set("AETHER_UPSTREAM", "socks5://1.2.3.4:1080");
        assert!(validate_startup(false, false, false).is_ok());

        crate::settings::set("AETHER_TUN_MTU", "not-a-number");
        assert!(TunConfig::from_env_checked().is_err());

        assert!(crate::cli::parse_args(vec!["--tun-name".to_string()]).is_err());

        for k in keys {
            crate::settings::remove(k);
        }
    }

    #[tokio::test]
    async fn route_guard_defers_split_routes_until_activate_and_cleans_up_on_drop_and_failure() {
        let state = Arc::new(Mutex::new(MockRouteState::default()));
        let cfg = TunConfig {
            enabled: true,
            name: "aether0".to_string(),
            mtu: 1280,
            ipv4: "172.16.0.2/30".to_string(),
            ipv6: Some("fd00::2/128".to_string()),
            no_route: false,
            bypass_private: false,
            wintun_dll: None,
            tun_fd: None,
        };
        let mut guard = RouteGuard::setup(
            &cfg,
            "aether0",
            Box::new(MockRouteBackend {
                state: Arc::clone(&state),
            }),
        )
        .expect("setup");

        // Setup must configure interface only, never blackhole startup probes.
        assert_eq!(state.lock().configured.len(), 1);
        assert!(state.lock().split_installed.is_empty());
        assert!(state.lock().bypasses_installed.is_empty());

        let peer1: IpAddr = "162.159.198.1".parse().unwrap();
        let peer2: IpAddr = "162.159.198.2".parse().unwrap();
        guard.activate(1, peer1).expect("activate peer1");
        assert_eq!(state.lock().bypasses_installed, vec![peer1]);
        assert_eq!(state.lock().split_installed, vec![("aether0".to_string(), true)]);

        // Re-activating with peer2 must tear down old routes before installing new ones.
        guard.activate(2, peer2).expect("activate peer2");
        assert_eq!(state.lock().bypasses_removed, vec![peer1]);
        assert_eq!(state.lock().bypasses_installed, vec![peer1, peer2]);

        // Stale owner must not tear down active owner's routes.
        guard.deactivate_if_owner(1);
        assert_eq!(state.lock().bypasses_removed, vec![peer1]);

        // Split route failure must roll back the peer bypass route it just installed.
        state.lock().fail_split = true;
        let peer3: IpAddr = "162.159.198.3".parse().unwrap();
        assert!(guard.activate(3, peer3).is_err());
        assert_eq!(state.lock().bypasses_removed, vec![peer1, peer2, peer3]);

        // Re-enable and verify Drop restores cleanly (3 successful installs == 3 removals).
        state.lock().fail_split = false;
        guard.activate(4, peer1).expect("activate peer1 again");
        drop(guard);
        assert_eq!(state.lock().bypasses_removed.last(), Some(&peer1));
        assert_eq!(state.lock().split_installed.len(), 3);
        assert_eq!(state.lock().split_removed.len(), 3);
    }

    #[tokio::test]
    async fn tun_bridge_demuxes_os_and_netstack_flows_translates_addrs_and_survives_reconnect() {
        let state = Arc::new(Mutex::new(MockRouteState::default()));
        let (io, mut mock_os) = MockTunDevice::pair("aether0", 1280);
        let cfg = TunConfig {
            enabled: true,
            name: "aether0".to_string(),
            mtu: 1280,
            ipv4: "10.200.0.2/30".to_string(),
            ipv6: None,
            no_route: false,
            bypass_private: true,
            wintun_dll: None,
            tun_fd: None,
        };
        let rt = TunRuntime::from_io(
            io,
            cfg,
            Box::new(MockRouteBackend {
                state: Arc::clone(&state),
            }),
        )
        .expect("runtime");

        let tun_ip = Ipv4Addr::new(10, 200, 0, 2);
        let warp_ip = Ipv4Addr::new(172, 16, 0, 2);
        let remote = Ipv4Addr::new(1, 1, 1, 1);

        // Session 1: concurrent OS TCP, OS ICMP, private LAN drop, and netstack TCP.
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel(32);
        let (tun_in_tx, tun_in_rx) = mpsc::channel(32);
        let (ns_out_tx, mut ns_in_rx, guard1) =
            rt.attach(tun_out_tx, tun_in_rx, Some(warp_ip), None);
        guard1
            .activate_routes("162.159.198.1".parse().unwrap())
            .expect("activate");

        let lan_pkt = sample_ipv4_tcp(tun_ip, Ipv4Addr::new(192, 168, 1, 1), 40000, 80);
        let os_tcp = sample_ipv4_tcp(tun_ip, remote, 50001, 443);
        let os_icmp = sample_ipv4_icmp(tun_ip, remote);
        let ns_tcp = sample_ipv4_tcp(warp_ip, remote, 60001, 443);

        mock_os.to_tun.send(lan_pkt).await.unwrap();
        mock_os.to_tun.send(os_tcp).await.unwrap();
        mock_os.to_tun.send(os_icmp).await.unwrap();
        ns_out_tx.send(ns_tcp).await.unwrap();

        let mut seen_ports = Vec::new();
        let mut seen_icmp = false;
        for _ in 0..3 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), tun_out_rx.recv())
                .await
                .expect("outbound packet")
                .expect("bytes");
            let info = inspect_ip_packet(&pkt).expect("valid ip");
            assert_eq!(info.src, IpAddr::V4(warp_ip), "OS src IP translated to WARP IP");
            assert_eq!(rfc1071_checksum(&pkt[..20]), 0);
            if info.protocol == 1 {
                seen_icmp = true;
            } else {
                seen_ports.push(info.src_port.unwrap());
            }
        }
        seen_ports.sort();
        assert_eq!(seen_ports, vec![50001, 60001]);
        assert!(seen_icmp);

        // Send replies from tunnel: netstack flow -> ns_in_rx, OS TCP & ICMP -> mock_os.from_tun.
        let ns_reply = sample_ipv4_tcp(remote, warp_ip, 443, 60001);
        let os_reply = sample_ipv4_tcp(remote, warp_ip, 443, 50001);
        let icmp_reply = sample_ipv4_icmp(remote, warp_ip);
        tun_in_tx.send(ns_reply.clone()).await.unwrap();
        tun_in_tx.send(os_reply).await.unwrap();
        tun_in_tx.send(icmp_reply).await.unwrap();

        let got_ns = tokio::time::timeout(Duration::from_secs(2), ns_in_rx.recv())
            .await
            .expect("netstack reply")
            .expect("bytes");
        assert_eq!(got_ns, ns_reply);

        let mut os_got_tcp = false;
        let mut os_got_icmp = false;
        for _ in 0..2 {
            let pkt = tokio::time::timeout(Duration::from_secs(2), mock_os.from_tun.recv())
                .await
                .expect("os reply")
                .expect("bytes");
            let info = inspect_ip_packet(&pkt).expect("valid ip");
            assert_eq!(info.dst, IpAddr::V4(tun_ip), "WARP dst IP translated back to TUN IP");
            assert_eq!(rfc1071_checksum(&pkt[..20]), 0);
            if info.protocol == 6 && info.dst_port == Some(50001) {
                assert_eq!(ipv4_l4_checksum(remote, tun_ip, 6, &pkt[20..40]), 0);
                os_got_tcp = true;
            } else if info.protocol == 1 {
                os_got_icmp = true;
            }
        }
        assert!(os_got_tcp && os_got_icmp);
        assert!(ns_in_rx.try_recv().is_err(), "OS traffic must not leak into netstack");

        // Detach session 1 -> routes torn down, then attach session 2 on the same TunRuntime.
        drop(guard1);
        assert_eq!(state.lock().split_removed.len(), 1);
        assert_eq!(state.lock().bypasses_removed.len(), 1);

        let (tun_out_tx2, mut tun_out_rx2) = mpsc::channel(16);
        let (_tun_in_tx2, tun_in_rx2) = mpsc::channel(16);
        let (_ns_out_tx2, _ns_in_rx2, guard2) =
            rt.attach(tun_out_tx2, tun_in_rx2, Some(warp_ip), None);
        let updater = guard2.addr_updater();
        let new_edge_ip = Ipv4Addr::new(100, 96, 1, 5);
        updater.set(IpAddr::V4(new_edge_ip));

        let os_pkt2 = sample_ipv4_tcp(tun_ip, remote, 50002, 443);
        mock_os.to_tun.send(os_pkt2).await.unwrap();
        let forwarded2 = tokio::time::timeout(Duration::from_secs(2), tun_out_rx2.recv())
            .await
            .expect("reconnected packet")
            .expect("bytes");
        let info2 = inspect_ip_packet(&forwarded2).unwrap();
        assert_eq!(info2.src, IpAddr::V4(new_edge_ip));
        assert_eq!(info2.src_port, Some(50002));

        let (_, _, _, _, bypassed, malformed) = rt.stats().snapshot();
        assert_eq!(bypassed, 1);
        assert_eq!(malformed, 0);
        drop(guard2);
    }

    #[tokio::test]
    async fn pump_tun_channels_does_not_deadlock_when_outbound_is_full() {
        let (os_tx, os_rx) = mpsc::channel(2);
        let (to_os_tx, mut to_os_rx) = mpsc::channel(2);
        let (to_tun_tx, mut to_tun_rx) = mpsc::channel(1);
        let (from_tun_tx, from_tun_rx) = mpsc::channel(2);
        let stats = Arc::new(TunStats::default());

        let pump = tokio::spawn(pump_tun_channels(
            os_rx,
            to_os_tx,
            to_tun_tx,
            from_tun_rx,
            false,
            stats,
        ));

        let pkt = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            443,
        );
        os_tx.send(pkt.clone()).await.unwrap();
        os_tx.send(pkt.clone()).await.unwrap();

        from_tun_tx.send(pkt.clone()).await.unwrap();
        let rx = tokio::time::timeout(Duration::from_secs(2), to_os_rx.recv())
            .await
            .expect("inbound must not stall behind full outbound channel")
            .expect("packet");
        assert_eq!(rx, pkt);

        assert!(to_tun_rx.recv().await.is_some());
        assert!(to_tun_rx.recv().await.is_some());
        drop(os_tx);
        drop(from_tun_tx);
        pump.await.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn wintun_rejects_relative_unc_and_device_dll_paths() {
        for bad in [
            "wintun.dll",
            "..\\wintun.dll",
            "C:wintun.dll",
            "\\\\attacker\\share\\wintun.dll",
            "//attacker/share/wintun.dll",
            "\\\\?\\UNC\\attacker\\share\\wintun.dll",
            "\\\\.\\PhysicalDrive0",
            "C:\\bad\0wintun.dll",
        ] {
            let err = wintun::WintunLib::load(Some(bad))
                .err()
                .expect("non-local dll path must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "path={bad:?}");

            let cfg = TunConfig {
                enabled: true,
                wintun_dll: Some(bad.to_string()),
                ..TunConfig::default()
            };
            assert!(cfg.validate().is_err(), "validate must reject {bad:?}");
        }
        assert!(is_local_drive_abs_path("C:\\Program Files\\Aether\\wintun.dll"));
        assert!(is_local_drive_abs_path("\\\\?\\C:\\Aether\\wintun.dll"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_netsh_resolves_absolute_system32_binary() {
        let path = windows_netsh_path().expect("resolve System32\\netsh.exe");
        assert!(is_local_drive_abs_path(&path.to_string_lossy()));
        assert!(path.is_file());
        assert!(path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("netsh.exe")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_best_v4_route_resolves_gateway_and_if_index() {
        if let Ok((gw, if_index)) = wintun::best_v4_route(Ipv4Addr::new(1, 1, 1, 1)) {
            assert_ne!(if_index, 0);
            assert!(!gw.is_loopback());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    #[ignore = "requires administrator privileges and wintun.dll"]
    async fn live_wintun_open_and_clean_drop_smoke() {
        let cfg = TunConfig {
            enabled: true,
            name: "aether-smoke0".to_string(),
            mtu: 1280,
            ipv4: "172.16.99.2/30".to_string(),
            ipv6: None,
            no_route: true,
            bypass_private: true,
            wintun_dll: std::env::var("AETHER_WINTUN_DLL").ok(),
            tun_fd: None,
        };
        let (io, backend) = open_os_tun(&cfg).expect("open wintun");
        let rt = TunRuntime::from_io(io, cfg, backend).expect("start tun runtime");
        assert_eq!(rt.name, "aether-smoke0");
        drop(rt);
    }

    #[test]
    fn tun_config_defaults_and_env_overrides() {
        let defaults = TunConfig::default();
        assert!(!defaults.enabled);
        assert!(!defaults.bypass_private);
        assert!(!defaults.no_route);
        assert_eq!(defaults.name, "aether0");
        assert_eq!(defaults.mtu, 1280);
    }

    #[tokio::test]
    async fn pump_tun_channels_forwards_public_and_filters_private_and_malformed() {
        let (os_tx, os_rx) = mpsc::channel(8);
        let (to_os_tx, mut to_os_rx) = mpsc::channel(8);
        let (to_tun_tx, mut to_tun_rx) = mpsc::channel(8);
        let (from_tun_tx, from_tun_rx) = mpsc::channel(8);
        let stats = Arc::new(TunStats::default());

        let pump = tokio::spawn(pump_tun_channels(
            os_rx,
            to_os_tx,
            to_tun_tx,
            from_tun_rx,
            true,
            stats.clone(),
        ));

        let pub_pkt = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            40000,
            443,
        );
        let lan_pkt = sample_ipv4_tcp(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            40001,
            80,
        );
        let bad_pkt = vec![0x45, 0x00, 0x00];

        os_tx.send(bad_pkt).await.unwrap();
        os_tx.send(lan_pkt).await.unwrap();
        os_tx.send(pub_pkt.clone()).await.unwrap();

        let forwarded = tokio::time::timeout(Duration::from_secs(2), to_tun_rx.recv())
            .await
            .expect("public packet forwarded")
            .expect("packet bytes");
        assert_eq!(forwarded, pub_pkt);

        from_tun_tx.send(pub_pkt.clone()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), to_os_rx.recv())
            .await
            .expect("inbound packet returned to os")
            .expect("packet bytes");
        assert_eq!(reply, pub_pkt);

        drop(os_tx);
        drop(from_tun_tx);
        pump.await.unwrap();

        let (tx_p, tx_b, rx_p, rx_b, bypassed, malformed) = stats.snapshot();
        assert_eq!(tx_p, 1);
        assert_eq!(tx_b, 40);
        assert_eq!(rx_p, 1);
        assert_eq!(rx_b, 40);
        assert_eq!(bypassed, 1);
        assert_eq!(malformed, 1);
    }

    #[test]
    fn net_snapshot_probes_local_route_without_panicking() {
        let snap = local_egress_snapshot();
        assert!(snap.local_v4.is_none() || !snap.local_v4.unwrap().is_unspecified());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_tun_from_fd_rejects_negative_and_wraps_valid_fd() {
        let cfg = TunConfig::default();
        assert!(open_tun_from_fd(-1, &cfg).is_err());

        let mut fds = [-1i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair should succeed");

        let (mut io, _backend) = open_tun_from_fd(fds[0], &cfg).expect("open_tun_from_fd");
        let payload = [0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        let sent = unsafe {
            libc::write(fds[1], payload.as_ptr().cast::<libc::c_void>(), payload.len())
        };
        assert_eq!(sent as usize, payload.len());
        let got = tokio::time::timeout(Duration::from_secs(2), io.from_os.recv())
            .await
            .expect("tun fd read timeout")
            .expect("tun fd packet");
        assert_eq!(got, payload);
        drop(io);
        unsafe { libc::close(fds[1]) };
    }

    #[test]
    fn tcp_syn_mss_clamp_rewrites_v4_and_v6_and_preserves_valid_checksums() {
        fn tcp_checksum_v4(pkt: &[u8]) -> u16 {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let tcp = &pkt[ihl..];
            let mut sum: u32 = 0;
            for &[b0, b1] in pkt[12..20].as_chunks::<2>().0 {
                sum += u16::from_be_bytes([b0, b1]) as u32;
            }
            sum += 6u32 + (tcp.len() as u32);
            let mut i = 0;
            while i + 1 < tcp.len() {
                sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
                i += 2;
            }
            if i < tcp.len() {
                sum += (tcp[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }

        // IPv4 TCP SYN with MSS=1460 -> clamped to 1280 - 40 = 1240.
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[172, 16, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        // TCP header (24 bytes, data offset = 6)
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x60; // data offset = 6 * 4 = 24
        pkt[33] = 0x02; // SYN
        // Option: MSS (kind=2, len=4, val=1460)
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&1460u16.to_be_bytes());
        let csum = tcp_checksum_v4(&pkt);
        pkt[36..38].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(tcp_checksum_v4(&pkt), 0);

        assert!(clamp_tcp_syn_mss(&mut pkt, 1280));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1240);
        assert_eq!(tcp_checksum_v4(&pkt), 0, "RFC 1624 incremental checksum must stay valid");

        // Smaller MSS must not be raised.
        assert!(!clamp_tcp_syn_mss(&mut pkt, 1400));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1240);

        // Non-SYN packets must not be modified.
        pkt[33] = 0x10; // ACK only
        pkt[42..44].copy_from_slice(&1460u16.to_be_bytes());
        assert!(!clamp_tcp_syn_mss(&mut pkt, 1280));
        assert_eq!(u16::from_be_bytes([pkt[42], pkt[43]]), 1460);

        // IPv6 TCP SYN with MSS=1440 -> clamped to 1280 - 60 = 1220.
        let mut v6 = vec![0u8; 64];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&24u16.to_be_bytes());
        v6[6] = 6; // TCP
        v6[7] = 64;
        v6[52] = 0x60;
        v6[53] = 0x12; // SYN+ACK
        v6[60] = 2;
        v6[61] = 4;
        v6[62..64].copy_from_slice(&1440u16.to_be_bytes());
        assert!(clamp_tcp_syn_mss(&mut v6, 1280));
        assert_eq!(u16::from_be_bytes([v6[62], v6[63]]), 1220);

        // Truncated/malformed options must never panic.
        for bad_len in [0usize, 1, 20, 39, 41, 42] {
            let mut bad = vec![0x45u8; bad_len];
            if bad_len > 33 {
                bad[9] = 6;
                bad[32] = 0xf0;
                bad[33] = 0x02;
            }
            let _ = clamp_tcp_syn_mss(&mut bad, 1280);
        }
    }
}
