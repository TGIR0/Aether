use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::Duration;

use crate::error::{AetherError, Result};
use crate::exitloc::Policy;
use crate::{handoff, netstack};

#[derive(Debug, thiserror::Error)]
pub enum Nat64Error {
    #[error("'{0}' is not a NAT64 setting; give auto, off, countries such as GB, or IPv6 /96 prefixes such as 2a00:1098:2b::1:0:0/96")]
    BadSetting(String),
    #[error("aether knows no NAT64 in {country}, only in {known}; name the /96 prefix of one there, or see if --handshake-via reaches it")]
    NoneThere { country: String, known: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    net: Ipv6Addr,
    country: Option<&'static str>,
}

impl Prefix {
    pub(crate) fn country(&self) -> Option<&'static str> {
        self.country
    }

    const fn public(country: &'static str, net: Ipv6Addr) -> Self {
        Self {
            net,
            country: Some(country),
        }
    }

    pub fn embed(&self, ip: Ipv4Addr) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.net) | u128::from(u32::from(ip)))
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/96", self.net)?;
        if let Some(country) = self.country {
            write!(f, " ({country})")?;
        }
        Ok(())
    }
}

const PUBLIC: [&[Prefix]; 3] = [
    &[
        Prefix::public("NL", Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
        Prefix::public("GB", Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
        Prefix::public(
            "DE",
            Ipv6Addr::new(0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 5, 0, 0),
        ),
    ],
    &[Prefix::public(
        "FI",
        Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0),
    )],
    &[
        Prefix::public("US", Ipv6Addr::new(0x2602, 0xfc59, 0x11, 0x64, 0, 0, 0, 0)),
        Prefix::public("US", Ipv6Addr::new(0x2602, 0xfc59, 0xb0, 0x64, 0, 0, 0, 0)),
    ],
];

/// NAT64 gateways ordered for `--handshake-via nat64` (DE first for FRA PoP
/// co-location, followed by NL, FI, GB).
const FOR_HANDSHAKE: [Prefix; 5] = [
    Prefix::public(
        "DE",
        Ipv6Addr::new(0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 5, 0, 0),
    ),
    Prefix::public(
        "DE",
        Ipv6Addr::new(0x2001, 0x67c, 0x2960, 0x6464, 0, 0, 0, 0),
    ),
    Prefix::public("NL", Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
    Prefix::public(
        "FI",
        Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0),
    ),
    Prefix::public("GB", Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    Auto,
    Off,
    Prefixes(Vec<Ipv6Addr>),
}

pub fn check_setting() -> Result<()> {
    setting().map(|_| ())
}

pub fn setting() -> Result<Setting> {
    parse(&crate::settings::var("AETHER_NAT64").unwrap_or_default())
}

pub(crate) fn named() -> Result<bool> {
    Ok(matches!(setting()?, Setting::Prefixes(_)))
}

fn parse(raw: &str) -> Result<Setting> {
    let spec = raw.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        return Ok(Setting::Auto);
    }
    if spec.eq_ignore_ascii_case("off") {
        return Ok(Setting::Off);
    }

    let mut nets = Vec::new();
    for item in spec.split(',').map(str::trim) {
        let named = if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic()) {
            in_country(item)?
        } else {
            let net = parse_prefix(item)
                .ok_or_else(|| AetherError::from(Nat64Error::BadSetting(item.to_string())))?;
            vec![net]
        };
        for net in named {
            if !nets.contains(&net) {
                nets.push(net);
            }
        }
    }
    Ok(Setting::Prefixes(nets))
}

fn in_country(code: &str) -> Result<Vec<Ipv6Addr>> {
    let country = code.to_ascii_uppercase();
    let public = || PUBLIC.iter().copied().flatten();
    let nets: Vec<Ipv6Addr> = public()
        .filter(|prefix| prefix.country == Some(country.as_str()))
        .map(|prefix| prefix.net)
        .collect();
    if nets.is_empty() {
        let mut known: Vec<&str> = public().filter_map(|prefix| prefix.country).collect();
        known.dedup();
        let known = known.join(", ");
        return Err(Nat64Error::NoneThere { country, known }.into());
    }
    Ok(nets)
}

fn country_of(net: Ipv6Addr) -> Option<&'static str> {
    PUBLIC
        .iter()
        .copied()
        .flatten()
        .chain(FOR_HANDSHAKE.iter())
        .find(|prefix| prefix.net == net)
        .and_then(|prefix| prefix.country)
}

pub(crate) fn for_handshake(spec: &str) -> Result<Vec<Prefix>> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("auto") {
        return Ok(FOR_HANDSHAKE.to_vec());
    }
    let mut picked: Vec<Prefix> = Vec::new();
    for item in spec.split(',').map(str::trim) {
        let named: Vec<Prefix> = if item.len() == 2 && item.bytes().all(|b| b.is_ascii_alphabetic())
        {
            let country = item.to_ascii_uppercase();
            let there: Vec<Prefix> = FOR_HANDSHAKE
                .iter()
                .copied()
                .filter(|prefix| prefix.country == Some(country.as_str()))
                .collect();
            if there.is_empty() {
                let mut known: Vec<&str> = FOR_HANDSHAKE.iter().filter_map(|p| p.country).collect();
                known.dedup();
                return Err(Nat64Error::NoneThere {
                    country,
                    known: known.join(", "),
                }
                .into());
            }
            there
        } else {
            let net = parse_prefix(item)
                .ok_or_else(|| AetherError::from(Nat64Error::BadSetting(item.to_string())))?;
            vec![Prefix {
                net,
                country: country_of(net),
            }]
        };
        for prefix in named {
            if !picked.iter().any(|known| known.net == prefix.net) {
                picked.push(prefix);
            }
        }
    }
    Ok(picked)
}

fn parse_prefix(text: &str) -> Option<Ipv6Addr> {
    let (addr, len) = text.split_once('/').unwrap_or((text, "96"));
    if len.trim() != "96" {
        return None;
    }
    let addr = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let net: Ipv6Addr = addr.parse().ok()?;
    Some(Ipv6Addr::from(u128::from(net) & !0xffff_ffff))
}

pub fn prefixes(setting: &Setting, policy: Option<&Policy>, seed: &str) -> Vec<Prefix> {
    order(setting, policy, spread(seed), last_good())
}

pub fn remember(prefix: &Prefix) {
    if let Ok(mut good) = LAST_GOOD.lock() {
        *good = Some(prefix.net);
    }
}

static LAST_GOOD: Mutex<Option<Ipv6Addr>> = Mutex::new(None);

fn last_good() -> Option<Ipv6Addr> {
    LAST_GOOD.lock().ok().and_then(|good| *good)
}

fn spread(seed: &str) -> u64 {
    seed.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn order(
    setting: &Setting,
    policy: Option<&Policy>,
    turn: u64,
    good: Option<Ipv6Addr>,
) -> Vec<Prefix> {
    let mut prefixes: Vec<Prefix> = match setting {
        Setting::Off => Vec::new(),
        Setting::Prefixes(nets) => nets
            .iter()
            .map(|&net| Prefix {
                net,
                country: country_of(net),
            })
            .collect(),
        Setting::Auto => PUBLIC
            .iter()
            .flat_map(|tier| {
                let mut group: Vec<Prefix> = tier
                    .iter()
                    .copied()
                    .filter(|prefix| match (policy, prefix.country) {
                        (Some(policy), Some(country)) => policy.accepts(country),
                        _ => true,
                    })
                    .collect();
                if !group.is_empty() {
                    let len = group.len() as u64;
                    group.rotate_left((turn % len) as usize);
                }
                group
            })
            .collect(),
    };

    if let Some(at) = good.and_then(|good| prefixes.iter().position(|p| p.net == good)) {
        let first = prefixes.remove(at);
        prefixes.insert(0, first);
    }
    prefixes
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub edge: SocketAddr,
    pub dial: SocketAddr,
    pub nat64: Option<Prefix>,
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.nat64 {
            Some(prefix) => write!(f, "{} through the NAT64 {prefix}", self.edge),
            None => write!(f, "{}", self.edge),
        }
    }
}

const NAT64_ANSWER_WAIT: Duration = Duration::from_secs(4);

pub fn is_public_unicast_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_cgnat
        && !is_benchmark
}

pub fn public_prefixes() -> Vec<Prefix> {
    let mut out = Vec::new();
    for prefix in PUBLIC
        .iter()
        .copied()
        .flatten()
        .chain(FOR_HANDSHAKE.iter())
    {
        if !out.iter().any(|p: &Prefix| p.net == prefix.net) {
            out.push(*prefix);
        }
    }
    out
}

pub fn check_ingress_setting() -> Result<()> {
    ingress_setting().map(|_| ())
}

pub fn ingress_setting() -> Result<Setting> {
    let raw = crate::settings::var("AETHER_INGRESS_NAT64").unwrap_or_default();
    let spec = raw.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("off") {
        return Ok(Setting::Off);
    }
    parse(spec)
}

/// Rewrites a public unicast IPv4 outer peer through `--ingress-nat64` when set.
/// Loopback, private, link-local, and IPv6 addresses are returned unchanged.
pub fn apply_ingress(addr: SocketAddr) -> Result<SocketAddr> {
    let IpAddr::V4(v4) = addr.ip() else {
        return Ok(addr);
    };
    if !is_public_unicast_v4(v4) {
        return Ok(addr);
    }
    let prefix = match ingress_setting()? {
        Setting::Prefixes(nets) => nets.first().copied(),
        Setting::Auto => PUBLIC.first().and_then(|tier| tier.first()).map(|p| p.net),
        Setting::Off => None,
    };
    let Some(net) = prefix else {
        return Ok(addr);
    };
    let p = Prefix {
        net,
        country: country_of(net),
    };
    let translated = SocketAddr::new(IpAddr::V6(p.embed(v4)), addr.port());
    log::info!("[+] ingress NAT64: dialing {addr} via {p} ({translated})");
    Ok(translated)
}

pub async fn answers(outer: &netstack::StackHandle, prefix: &Prefix) -> bool {
    let through = IpAddr::V6(prefix.embed(Ipv4Addr::new(1, 1, 1, 1)));
    let dialled = outer.open_tcp(SocketAddr::new(through, 443));
    matches!(
        tokio::time::timeout(NAT64_ANSWER_WAIT, dialled).await,
        Ok(Ok(_))
    )
}

/// Probes NAT64 UDP reachability and 1200-byte MTU by sending a QUIC Version
/// Negotiation probe (`0x0a0a0a0a`) to `[prefix::target_v4]:port`.
pub async fn answers_udp(
    outer: &netstack::StackHandle,
    prefix: &Prefix,
    target_v4: Ipv4Addr,
    port: u16,
) -> bool {
    let Ok(udp) = outer.open_udp_tunnel().await else {
        return false;
    };
    let (tx, mut rx) = udp.into_split();
    let dst = SocketAddr::new(IpAddr::V6(prefix.embed(target_v4)), port);
    let probe = crate::doctor::build_quic_vn_probe().to_vec();
    if tx.send_to(dst, probe).await.is_err() {
        tx.close().await;
        return false;
    }
    let ok = match tokio::time::timeout(NAT64_ANSWER_WAIT, rx.recv()).await {
        Ok(Some((_src, data))) => data.len() >= 7 && data[1..5] == [0, 0, 0, 0],
        _ => false,
    };
    tx.close().await;
    ok
}

pub fn plan_routes(
    edges: Vec<SocketAddr>,
    prefixes: &[Prefix],
    fall_back: bool,
    nat64_v4_fallback: Option<SocketAddr>,
) -> Vec<Route> {
    let mut routes = Vec::new();
    let target_v4 = edges
        .iter()
        .copied()
        .chain(nat64_v4_fallback)
        .find_map(|edge| match edge.ip() {
            IpAddr::V4(ip) => Some((edge, ip)),
            IpAddr::V6(_) => None,
        });
    if let Some((edge, ip)) = target_v4 {
        routes.extend(prefixes.iter().map(|prefix| Route {
            edge,
            dial: SocketAddr::new(IpAddr::V6(prefix.embed(ip)), edge.port()),
            nat64: Some(*prefix),
        }));
    }
    if routes.is_empty() || fall_back {
        routes.extend(edges.into_iter().map(|edge| Route {
            edge,
            dial: edge,
            nat64: None,
        }));
    }
    routes
}

pub async fn resolve_inner_routes(
    outer: &netstack::StackHandle,
    edges: Vec<SocketAddr>,
    policy: Option<&Policy>,
    seed: &str,
    mode: &str,
    hop: &str,
    nat64_v4_fallback: Option<SocketAddr>,
) -> Result<Vec<Route>> {
    let setting = match setting()? {
        Setting::Auto if handoff::via().is_some() => Setting::Off,
        given => given,
    };
    let mut prefixes = prefixes(&setting, policy, seed);
    let auto = setting == Setting::Auto;
    let has_v4 = edges.iter().any(SocketAddr::is_ipv4)
        || nat64_v4_fallback.is_some_and(|addr| addr.is_ipv4());
    if auto && has_v4 {
        if prefixes.is_empty() {
            log::warn!(
                "[-] {mode} knows no NAT64 in a country --exit-loc accepts, so it dials its {hop} hop directly; --handshake-via can reach other countries"
            );
        } else {
            let checks = prefixes.iter().map(|prefix| answers(outer, prefix));
            let mut checks = futures::future::join_all(checks).await.into_iter();
            prefixes.retain(|prefix| {
                let answered = checks.next().unwrap_or(false);
                if !answered {
                    log::info!("[-] the NAT64 {prefix} does not answer, leaving it out");
                }
                answered
            });
            if prefixes.is_empty() {
                log::warn!(
                    "[-] no NAT64 answers, so {mode} dials its {hop} hop directly and comes out where you connect from"
                );
            }
        }
    }
    Ok(plan_routes(edges, &prefixes, auto, nat64_v4_fallback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_routes_embeds_first_ipv4_and_controls_direct_fallback() {
        let edges = vec![
            "162.159.198.2:443".parse().unwrap(),
            "162.159.199.2:443".parse().unwrap(),
        ];
        let nl = PUBLIC[0][0];

        let with_fb = plan_routes(edges.clone(), &[nl], true, None);
        assert_eq!(with_fb.len(), 3);
        assert_eq!(with_fb[0].edge, edges[0]);
        assert_eq!(
            with_fb[0].dial,
            "[2a00:1098:2b::1:a29f:c602]:443".parse().unwrap()
        );
        assert_eq!(with_fb[0].nat64, Some(nl));
        assert_eq!(with_fb[1].dial, edges[0]);
        assert_eq!(with_fb[1].nat64, None);

        let no_fb = plan_routes(edges, &[nl], false, None);
        assert_eq!(no_fb.len(), 1);
        assert_eq!(no_fb[0].nat64, Some(nl));
    }

    #[test]
    fn plan_routes_leaves_explicit_ipv6_untouched_without_fallback() {
        let v6: SocketAddr = "[2606:4700:d0::a29f:c602]:443".parse().unwrap();
        let nl = PUBLIC[0][0];

        let direct = plan_routes(vec![v6], &[nl], false, None);
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].dial, v6);
        assert_eq!(direct[0].nat64, None);

        let fallback_v4: SocketAddr = "162.159.198.2:443".parse().unwrap();
        let via_nat64 = plan_routes(vec![v6], &[nl], true, Some(fallback_v4));
        assert_eq!(via_nat64.len(), 2);
        assert_eq!(
            via_nat64[0].dial,
            "[2a00:1098:2b::1:a29f:c602]:443".parse().unwrap()
        );
        assert_eq!(via_nat64[0].nat64, Some(nl));
        assert_eq!(via_nat64[1].dial, v6);
        assert_eq!(via_nat64[1].nat64, None);
    }

    #[test]
    fn public_unicast_guard_blocks_private_loopback_and_cgnat() {
        assert!(is_public_unicast_v4(Ipv4Addr::new(162, 159, 198, 2)));
        assert!(is_public_unicast_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::LOCALHOST));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(172, 16, 0, 2)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_public_unicast_v4(Ipv4Addr::new(198, 18, 0, 1)));
    }

    #[tokio::test]
    async fn apply_ingress_rewrites_public_v4_only_and_skips_loopback_and_v6() {
        let ctx = std::sync::Arc::new(crate::context::InstanceContext::new());
        crate::context::scope(ctx, async {
            let pub_v4: SocketAddr = "162.159.198.2:443".parse().unwrap();
            let lo_v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
            let v6: SocketAddr = "[2606:4700:d0::a29f:c602]:443".parse().unwrap();

            assert_eq!(apply_ingress(pub_v4).unwrap(), pub_v4);

            crate::settings::set("AETHER_INGRESS_NAT64", "NL");
            assert_eq!(
                apply_ingress(pub_v4).unwrap(),
                "[2a00:1098:2b::1:a29f:c602]:443".parse().unwrap()
            );
            assert_eq!(apply_ingress(lo_v4).unwrap(), lo_v4);
            assert_eq!(apply_ingress(v6).unwrap(), v6);

            crate::settings::set("AETHER_INGRESS_NAT64", "off");
            assert_eq!(apply_ingress(pub_v4).unwrap(), pub_v4);
            assert!(public_prefixes().len() >= 5);
        })
        .await;
    }
}
