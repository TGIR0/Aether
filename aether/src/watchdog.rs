use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::error::AetherError;
use crate::netstack::StackHandle;

const DEFAULT_PROBE_INTERVAL_SECS: u64 = 20;
const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 5;
const DEFAULT_PROBE_MAX_FAILS: u32 = 3;
const DEFAULT_BACKOFF_MAX_SECS: u64 = 15;
const DEFAULT_COOLDOWN_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base: Duration,
    max: Duration,
    attempts: u32,
}

impl ReconnectBackoff {
    pub fn new(base: Duration) -> Self {
        let max = Duration::from_secs(DEFAULT_BACKOFF_MAX_SECS).max(base);
        Self {
            base,
            max,
            attempts: 0,
        }
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempts.min(4);
        self.attempts = self.attempts.saturating_add(1);
        let raw = self.base.saturating_mul(1u32 << shift).min(self.max);
        let jitter_range = (raw.as_millis() as u64 / 5).max(1);
        let jitter = rand::random::<u64>() % jitter_range;
        if raw >= self.max {
            // Preserve jitter at the cap so reconnect storms remain desynchronized.
            let floor = self.max.saturating_sub(Duration::from_millis(jitter_range));
            floor.saturating_add(Duration::from_millis(jitter))
        } else {
            raw.saturating_add(Duration::from_millis(jitter))
                .min(self.max)
        }
    }
}

#[derive(Debug, Default)]
pub struct PeerCooldown {
    entries: HashMap<IpAddr, Instant>,
    ttl: Duration,
}

impl PeerCooldown {
    pub fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    pub fn from_env() -> Self {
        let secs = crate::settings::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(86_400))
            .unwrap_or(DEFAULT_COOLDOWN_SECS);
        Self::new(Duration::from_secs(secs))
    }

    pub fn ban(&mut self, ip: IpAddr) {
        self.entries.insert(ip, Instant::now() + self.ttl);
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, until| *until > now);
    }

    pub fn active_set(&mut self) -> HashSet<IpAddr> {
        self.prune();
        self.entries.keys().copied().collect()
    }

    pub fn is_banned(&mut self, ip: IpAddr) -> bool {
        self.prune();
        self.entries.contains_key(&ip)
    }
}

fn probe_interval() -> Option<Duration> {
    let raw = crate::settings::var("AETHER_HEALTH_PROBE_SECS").ok();
    match raw {
        Some(v) => {
            let t = v.trim();
            if t.is_empty() {
                return Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS));
            }
            if t == "0" || t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("false") {
                return None;
            }
            match t.parse::<u64>() {
                Ok(secs) => Some(Duration::from_secs(secs.clamp(3, 600))),
                Err(_) => {
                    log::warn!(
                        "[-] ignoring invalid AETHER_HEALTH_PROBE_SECS={t:?}; using default {DEFAULT_PROBE_INTERVAL_SECS}s"
                    );
                    Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
                }
            }
        }
        None => Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS)),
    }
}

fn probe_max_fails() -> u32 {
    crate::settings::var("AETHER_HEALTH_PROBE_FAILS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(10))
        .unwrap_or(DEFAULT_PROBE_MAX_FAILS)
}

fn addr_matches_stack(addr: SocketAddr, stack: &StackHandle) -> bool {
    (addr.is_ipv4() && stack.has_v4()) || (addr.is_ipv6() && stack.has_v6())
}

fn probe_server(stack: &StackHandle) -> SocketAddr {
    if let Ok(raw) = crate::settings::var("AETHER_HEALTH_PROBE_DNS") {
        let trimmed = raw.trim();
        let parsed = trimmed
            .parse::<SocketAddr>()
            .ok()
            .or_else(|| trimmed.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)));
        if let Some(addr) = parsed.filter(|a| addr_matches_stack(*a, stack)) {
            return addr;
        }
    }
    if let Ok(raw) = crate::settings::var("AETHER_DNS") {
        for tok in raw.split([',', ';', ' ']) {
            let s = tok.trim().strip_prefix("udp://").unwrap_or(tok.trim());
            let parsed = s
                .parse::<SocketAddr>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)));
            if let Some(addr) = parsed.filter(|a| addr_matches_stack(*a, stack)) {
                return addr;
            }
        }
    }
    if !stack.has_v4() && stack.has_v6() {
        "[2606:4700:4700::1111]:53"
            .parse()
            .expect("valid static IPv6 probe address")
    } else {
        "1.1.1.1:53".parse().expect("valid static probe address")
    }
}

async fn probe_dataplane_once(stack: &StackHandle, server: SocketAddr, timeout: Duration) -> bool {
    let Ok(udp) = stack.open_udp().await else {
        return false;
    };
    let (sender, mut rx) = udp.into_split();
    let (query, txid) = crate::dns::build_query("cloudflare.com", 1);
    let ok = tokio::time::timeout(timeout, async {
        if sender.send_to(server, query).await.is_err() {
            return false;
        }
        while let Some((from, data)) = rx.recv().await {
            if from == server
                && data.len() >= 12
                && u16::from_be_bytes([data[0], data[1]]) == txid
                && (data[2] & 0x80) != 0
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    sender.close().await;
    ok
}

pub async fn watch_dataplane(stack: &StackHandle) -> AetherError {
    let Some(interval) = probe_interval() else {
        return std::future::pending().await;
    };
    let max_fails = probe_max_fails();
    let timeout = Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS);
    let mut consecutive_fails: u32 = 0;
    let mut last_rx = stack.rx_packets();

    loop {
        let wait = if consecutive_fails > 0 {
            Duration::from_secs(3).min(interval)
        } else {
            interval
        };
        tokio::time::sleep(wait).await;

        let now_rx = stack.rx_packets();
        if now_rx > last_rx {
            last_rx = now_rx;
            consecutive_fails = 0;
            continue;
        }

        let server = probe_server(stack);
        if probe_dataplane_once(stack, server, timeout).await {
            last_rx = stack.rx_packets();
            consecutive_fails = 0;
        } else {
            let after_rx = stack.rx_packets();
            if after_rx > last_rx {
                // Live user traffic arrived during the probe window; do not treat a single
                // dropped UDP DNS probe as a tunnel blackhole.
                last_rx = after_rx;
                consecutive_fails = 0;
                continue;
            }
            consecutive_fails = consecutive_fails.saturating_add(1);
            log::debug!(
                "[watchdog] data-plane probe to {server} missed ({consecutive_fails}/{max_fails})"
            );
            if consecutive_fails >= max_fails {
                log::warn!(
                    "[-] data-plane blackhole detected ({consecutive_fails} consecutive probe misses to {server}); reconnecting"
                );
                return AetherError::Other(format!(
                    "data-plane blackhole detected after {consecutive_fails} missed probes"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_interval_and_ipv6_only_probe_server_defaults() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "invalid");
        assert_eq!(
            probe_interval(),
            Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
        );
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "");
        assert_eq!(
            probe_interval(),
            Some(Duration::from_secs(DEFAULT_PROBE_INTERVAL_SECS))
        );
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "0");
        assert_eq!(probe_interval(), None);
        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");

        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let (out, _from) = tokio::sync::mpsc::channel(4);
        let v6_stack = crate::netstack::spawn("", "2606:4700:110::1", 1280, rx, out).unwrap();
        assert!(probe_server(&v6_stack).is_ipv6());
    }

    #[test]
    fn reconnect_backoff_grows_bounded_and_resets() {
        let mut bo = ReconnectBackoff::new(Duration::from_secs(1));
        let d1 = bo.next_delay();
        let d2 = bo.next_delay();
        let d3 = bo.next_delay();
        assert!(d1 >= Duration::from_secs(1) && d1 <= Duration::from_secs(15));
        assert!(d2 >= Duration::from_secs(2) && d2 <= Duration::from_secs(15));
        assert!(d3 >= Duration::from_secs(4) && d3 <= Duration::from_secs(15));
        for _ in 0..10 {
            assert!(bo.next_delay() <= Duration::from_secs(15));
        }
        bo.reset();
        let reset = bo.next_delay();
        assert!(reset < Duration::from_secs(2));
    }

    #[test]
    fn peer_cooldown_bans_and_expires() {
        let mut cd = PeerCooldown::new(Duration::from_millis(40));
        let ip: IpAddr = "162.159.199.2".parse().unwrap();
        assert!(!cd.is_banned(ip));
        cd.ban(ip);
        assert!(cd.is_banned(ip));
        assert!(cd.active_set().contains(&ip));
        std::thread::sleep(Duration::from_millis(60));
        assert!(!cd.is_banned(ip));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_detects_silent_blackhole_quickly() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "1");

        let (_to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        // Direct-route or sibling-tunnel stats traffic must not mask a blackhole on this stack.
        let noise = tokio::spawn(async {
            loop {
                crate::stats::add_down(4096);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });

        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(12), watch_dataplane(&stack))
            .await
            .expect("watchdog must fire within timeout");
        noise.abort();
        assert!(err.to_string().contains("blackhole"));
        assert!(started.elapsed() < Duration::from_secs(10));

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dataplane_watchdog_ignores_probe_miss_when_live_rx_arrives() {
        let _guard = crate::tls::hold_options().await;
        crate::settings::set("AETHER_HEALTH_PROBE_SECS", "3");
        crate::settings::set("AETHER_HEALTH_PROBE_FAILS", "1");

        let (to_stack, stack_in) = tokio::sync::mpsc::channel(16);
        let (stack_out, _from_stack) = tokio::sync::mpsc::channel(16);
        let stack = crate::netstack::spawn("172.16.0.2", "", 1280, stack_in, stack_out).unwrap();

        // Inject one inbound IPv4 packet while the probe is in flight (around t=4s),
        // keeping `to_stack` open so netstack stays alive for the test window.
        let to_stack_feeder = to_stack.clone();
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            let mut pkt = vec![0u8; 28];
            pkt[0] = 0x45;
            pkt[3] = 28;
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&[1, 1, 1, 1]);
            pkt[16..20].copy_from_slice(&[172, 16, 0, 2]);
            let _ = to_stack_feeder.send(pkt).await;
        });

        let fired = tokio::time::timeout(Duration::from_secs(9), watch_dataplane(&stack)).await;
        drop(to_stack);
        feeder.abort();
        assert!(
            fired.is_err(),
            "watchdog must not kill the tunnel when live RX traffic arrived during the probe"
        );

        crate::settings::remove("AETHER_HEALTH_PROBE_SECS");
        crate::settings::remove("AETHER_HEALTH_PROBE_FAILS");
    }
}
