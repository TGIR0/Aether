pub mod account;
pub mod aethernoize;
pub mod api;
pub mod auto_transport;
pub mod bridges;
pub mod carrier;
pub mod cli;
pub mod config;
pub mod consts;
pub mod context;
pub mod control;
pub mod dns;
pub mod doctor;
pub mod ech;
pub mod egress;
pub mod error;
pub mod exitloc;
pub mod ffi;
pub mod fragment;
pub mod h2_pool;
pub mod https;
pub mod lastconn;
pub mod local_dns;
pub mod masque;
pub mod masque_h2;
mod modes;
pub mod netstack;
pub mod noize;
pub mod oob_quic;
pub mod prober;
mod prompt;
mod provision;
pub mod proxy_guard;
pub mod psiphon;
pub mod quic;
mod relay;
pub mod resolver;
pub mod routing;
pub mod schema;
pub mod settings;
pub mod sni;
pub mod sniff;
pub mod socks;
pub mod stats;
pub mod sysprofile;
pub mod tls;
pub mod tor;
pub mod tun;
pub mod tunnelping;
pub mod upstream;
pub mod watchdog;
pub mod wg_prober;
pub mod wireguard;
pub mod zerotrust;

use std::net::SocketAddr;

use crate::carrier::{
    carrier_upstream, supervise_chain, until_core_end, watch_chain, SupervisorPolicy,
    CARRYING_THE_TUNNEL, INSIDE_THE_TUNNEL,
};
use crate::error::{AetherError, Result};
use crate::modes::endpoints::{mim_endpoints_from_env, wiw_endpoints_from_env};
use crate::modes::gool::{gool_classic, run_gool};
use crate::modes::masque::{resolve_ech, run_masque};
use crate::modes::mim::run_mim;
use crate::modes::wireguard::run_wireguard;
use crate::modes::{install_netstack_panic_guard, Listeners};
use crate::prompt::{
    needs_udp_to_warp, protocol_without_asking, select_masque_transport, select_protocol, Protocol,
};
use crate::provision::{
    derive_sibling_path, gool_identity_path, lastconn_path, load_or_provision_masque,
    load_or_provision_warp, masque_config_path, register_identities, register_request,
    warp_config_path,
};
use crate::relay::TaskGuard;

const DEFAULT_CONFIG: &str = "aether.toml";

/// Disables core dumps and non-privileged `ptrace` attachment on Linux/Android so
/// in-memory WARP keys and Zero Trust tokens cannot be harvested from crash dumps.
fn harden_process_dumpable() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` is a standard Linux syscall with no pointers.
        let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    }
}

pub(crate) fn init_rustls_ring() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[cfg(target_os = "android")]
fn android_ca_certificates() -> &'static [reqwest::Certificate] {
    use std::sync::OnceLock;
    static CERTS: OnceLock<Vec<reqwest::Certificate>> = OnceLock::new();
    CERTS.get_or_init(|| {
        let mut out = Vec::new();
        if let Ok(file) = std::env::var("SSL_CERT_FILE") {
            if let Ok(bytes) = std::fs::read(file.trim()) {
                if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&bytes) {
                    out.extend(certs);
                }
            }
        }
        let mut dirs: Vec<String> = Vec::new();
        if let Ok(dir) = std::env::var("SSL_CERT_DIR") {
            for part in dir.split(':') {
                let t = part.trim();
                if !t.is_empty() {
                    dirs.push(t.to_string());
                }
            }
        }
        dirs.push("/apex/com.android.conscrypt/cacerts".to_string());
        dirs.push("/system/etc/security/cacerts".to_string());
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let before = out.len();
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    if let Ok(certs) = reqwest::Certificate::from_pem_bundle(&bytes) {
                        out.extend(certs);
                    }
                }
            }
            if out.len() > before {
                break;
            }
        }
        out
    })
}

/// Returns a `reqwest::ClientBuilder` pre-configured with ring + Android OS CA certs so CLI/FFI
/// callers on Android never panic inside `rustls-platform-verifier` when JNI is absent.
pub(crate) fn reqwest_client_builder() -> reqwest::ClientBuilder {
    init_rustls_ring();
    let builder = reqwest::Client::builder();
    #[cfg(target_os = "android")]
    {
        let certs = android_ca_certificates();
        if !certs.is_empty() {
            return builder.tls_certs_only(certs.iter().cloned());
        }
    }
    builder
}

pub async fn run() -> Result<()> {
    Box::pin(run_with(std::env::args().skip(1).collect())).await
}

pub async fn run_with(args: Vec<String>) -> Result<()> {
    init_rustls_ring();
    let _settings = if crate::context::current().is_none() {
        Some(crate::settings::fresh())
    } else {
        None
    };
    match cli::parse_args(args)? {
        cli::Parsed::Done => return Ok(()),
        cli::Parsed::Doctor { json } => {
            let _ = egress::init();
            return Box::pin(doctor::run_cli(json)).await;
        }
        cli::Parsed::Run => {}
    }
    if let Ok(cfg_json_path) = crate::settings::var("AETHER_CONFIG_JSON_FILE") {
        let trimmed = cfg_json_path.trim();
        if !trimmed.is_empty() {
            let parsed = schema::AetherConfig::parse_file(trimmed)?;
            let issues = parsed.validate();
            if !issues.is_empty() {
                let summary: Vec<String> = issues
                    .iter()
                    .map(|i| format!("{}: {}", i.field, i.message))
                    .collect();
                return Err(AetherError::Other(format!(
                    "invalid config JSON '{trimmed}': {}",
                    summary.join("; ")
                )));
            }
            let _ = parsed.apply_to_current(false);
        }
    }
    control::apply_profile_from_env()?;

    let level = crate::settings::var("AETHER_LOG_LEVEL")
        .ok()
        .map(|v| v.trim().to_lowercase())
        .filter(|v| matches!(v.as_str(), "error" | "warn" | "info" | "debug" | "trace"))
        .unwrap_or_else(|| "info".to_string());
    let default_filter = format!("info,aether={level}");
    let log_json = crate::settings::var("AETHER_LOG_FORMAT")
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("json"));
    let mut log_builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default_filter));
    if log_json {
        use std::io::Write;
        log_builder.format(|buf, record| {
            let ts_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let target = serde_json::to_string(record.target())
                .unwrap_or_else(|_| "\"\"".to_string());
            let msg = serde_json::to_string(&record.args().to_string())
                .unwrap_or_else(|_| "\"\"".to_string());
            writeln!(
                buf,
                "{{\"ts_ms\":{ts_ms},\"level\":\"{}\",\"target\":{target},\"msg\":{msg}}}",
                record.level()
            )
        });
    } else {
        log_builder.format_timestamp_millis();
    }
    let _ = log_builder.try_init();

    log::info!("Aether v{}", env!("CARGO_PKG_VERSION"));
    harden_process_dumpable();
    sysprofile::log_summary();
    sysprofile::raise_fd_limit();
    egress::init()?;
    stats::init();
    let mut reporter = TaskGuard::new();
    if let Some(task) = control::bind_and_spawn_from_env().await? {
        reporter.push(task);
    }
    if let Some(task) = stats::spawn_reporter() {
        reporter.push(task);
    }

    install_netstack_panic_guard();
    tls::check_tls_options()?;
    sni::check_sni_options()?;
    account::check_api_settings()?;
    upstream::check_setting()?;
    proxy_guard::check_config()?;
    tun::validate_startup(
        tor::mode() == tor::Mode::Only,
        psiphon::mode() == psiphon::Mode::Only,
        tor::mode() == tor::Mode::Reverse || psiphon::mode() == psiphon::Mode::Reverse,
    )?;
    account::forget_api_ech();
    account::forget_answered_api_host();

    let base_config = schema::resolve_base_config_path(DEFAULT_CONFIG);

    if let Some(wanted) = register_request()? {
        return register_identities(wanted, &base_config).await;
    }

    let listen: SocketAddr = match crate::settings::var("AETHER_SOCKS") {
        Ok(value) if !value.trim().is_empty() => value
            .trim()
            .parse()
            .map_err(|_| AetherError::from(crate::cli::CliError::BadListen(value.clone())))?,
        _ => SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::LOCALHOST,
            1819,
        )),
    };

    let (core_end, core_ended) = tokio::sync::mpsc::unbounded_channel::<AetherError>();
    let listeners = Listeners::bind(listen, core_end.clone()).await?;

    if tor::mode() == tor::Mode::Only {
        let state = tor::state_dir(&base_config);
        return tor::run_only(listeners.into_socks(), listen, state).await;
    }

    if psiphon::mode() == psiphon::Mode::Only {
        let state = psiphon::state_dir(&base_config);
        return psiphon::run_only(listeners.into_socks(), listen, state).await;
    }

    if tor::mode() == tor::Mode::Reverse && psiphon::mode() == psiphon::Mode::Reverse {
        return Err(AetherError::from(crate::cli::CliError::TwoTunnelCarriers));
    }

    let pinned_wiw = wiw_endpoints_from_env()?;
    let pinned_mim = mim_endpoints_from_env()?;

    auto_transport::apply_default_protocol();

    let setting = |key: &str| crate::settings::var(key).ok();
    let protocol =
        match protocol_without_asking(&setting, !pinned_wiw.is_empty(), !pinned_mim.is_empty()) {
            Some(protocol) => protocol,
            None => select_protocol(&base_config).await,
        };

    tun::validate_startup(
        tor::mode() == tor::Mode::Only,
        psiphon::mode() == psiphon::Mode::Only,
        tor::mode() == tor::Mode::Reverse || psiphon::mode() == psiphon::Mode::Reverse,
    )?;

    if tor::mode() == tor::Mode::Only {
        let state = tor::state_dir(&base_config);
        return tor::run_only(listeners.into_socks(), listen, state).await;
    }

    if psiphon::mode() == psiphon::Mode::Only {
        let state = psiphon::state_dir(&base_config);
        return psiphon::run_only(listeners.into_socks(), listen, state).await;
    }

    if protocol != Protocol::WarpInWarp && !pinned_wiw.is_empty() {
        log::warn!(
            "[-] the warp-in-warp endpoints you set are ignored on {}; they only apply to --gool",
            protocol.label()
        );
    }

    if protocol != Protocol::MasqueInMasque && !pinned_mim.is_empty() {
        log::warn!(
            "[-] the masque-in-masque endpoints you set are ignored on {}; they only apply to --mim",
            protocol.label()
        );
    }

    let mut tor_and_psiphon = TaskGuard::new();
    let held = crate::socks::dialable(listeners.socks.local_addr().unwrap_or(listen));
    match tor::mode() {
        tor::Mode::Chain => {
            let through = held;
            let state = tor::state_dir(&base_config);
            supervise_chain(
                "tor",
                INSIDE_THE_TUNNEL,
                SupervisorPolicy::default(),
                move || tor::run_chain(through, state.clone()),
                core_end.clone(),
                &mut tor_and_psiphon,
            );
        }
        tor::Mode::Reverse => {
            if needs_udp_to_warp(protocol, gool_classic()) {
                return Err(AetherError::from(crate::cli::CliError::UdpOverTor(
                    protocol.label().to_string(),
                )));
            }

            let (socks, carrier) = tor::start_reverse(tor::state_dir(&base_config)).await?;
            watch_chain(
                "tor",
                CARRYING_THE_TUNNEL,
                carrier,
                core_end.clone(),
                &mut tor_and_psiphon,
            );
            crate::settings::set("AETHER_UPSTREAM", carrier_upstream("tor", socks)?);
            crate::settings::set("AETHER_MASQUE_HTTP2", "1");
            log::info!("[+] the tunnel is dialled through tor on the http/2 carrier");
        }
        tor::Mode::Only | tor::Mode::Off => {}
    }

    match psiphon::mode() {
        psiphon::Mode::Chain => {
            let through = held;
            let state = psiphon::state_dir(&base_config);
            supervise_chain(
                "psiphon",
                INSIDE_THE_TUNNEL,
                SupervisorPolicy::default(),
                move || psiphon::run_chain(through, state.clone()),
                core_end.clone(),
                &mut tor_and_psiphon,
            );
        }
        psiphon::Mode::Reverse => {
            if needs_udp_to_warp(protocol, gool_classic()) {
                return Err(AetherError::from(crate::cli::CliError::UdpOverPsiphon(
                    protocol.label().to_string(),
                )));
            }

            let (socks, carrier) = psiphon::start_reverse(psiphon::state_dir(&base_config)).await?;
            watch_chain(
                "psiphon",
                CARRYING_THE_TUNNEL,
                carrier,
                core_end.clone(),
                &mut tor_and_psiphon,
            );
            crate::settings::set("AETHER_UPSTREAM", carrier_upstream("psiphon", socks)?);
            crate::settings::set("AETHER_MASQUE_HTTP2", "1");
            log::info!("[+] the tunnel is dialled through psiphon on the http/2 carrier");
        }
        psiphon::Mode::Only | psiphon::Mode::Off => {}
    }
    drop(core_end);

    let ip_auto_v6 = if protocol == Protocol::Masque || auto_transport::ip_auto_requested() {
        auto_transport::prepare_ip_family().await
    } else {
        false
    };
    let tun_active = listeners.tun_enabled();
    let session = async {
        match protocol {
            Protocol::Masque => {
                if auto_transport::enabled() {
                    let config_path = masque_config_path(&base_config);
                    let identity = load_or_provision_masque(&config_path).await?;
                    log::info!(
                        "[+] identity ready: device={} ipv4={} ipv6={}",
                        identity.device_id,
                        identity.ipv4,
                        identity.ipv6
                    );
                    let _ech = tls::EchSession::start(resolve_ech().await?);
                    let lastconn_path = lastconn_path(&config_path);
                    return Box::pin(auto_transport::run(
                        identity,
                        listeners,
                        lastconn_path,
                        ip_auto_v6,
                    ))
                    .await;
                }
                select_masque_transport().await;
                let config_path = masque_config_path(&base_config);
                let identity = load_or_provision_masque(&config_path).await?;
                log::info!(
                    "[+] identity ready: device={} ipv4={} ipv6={}",
                    identity.device_id,
                    identity.ipv4,
                    identity.ipv6
                );
                let _ech = tls::EchSession::start(resolve_ech().await?);
                let lastconn_path = lastconn_path(&config_path);
                Box::pin(run_masque(identity, listeners, lastconn_path, None)).await
            }
            Protocol::WireGuard => {
                let config_path = warp_config_path(&base_config);
                let identity = load_or_provision_warp(&config_path).await?;
                log::info!(
                    "[+] identity ready: device={} ipv4={} ipv6={}",
                    identity.device_id,
                    identity.ipv4,
                    identity.ipv6
                );

                let lastconn_path = lastconn_path(&config_path);
                Box::pin(run_wireguard(identity, listeners, lastconn_path)).await
            }
            Protocol::WarpInWarp if !gool_classic() => {
                select_masque_transport().await;
                let config_path = masque_config_path(&base_config);
                let identity = load_or_provision_masque(&config_path).await?;
                let inner_path = gool_identity_path(&config_path);
                log::info!(
                    "[+] gool: masque device={} carries the wireguard identity in {inner_path}",
                    identity.device_id
                );
                let _ech = tls::EchSession::start(resolve_ech().await?);
                let lastconn_path = lastconn_path(&config_path);
                Box::pin(run_masque(identity, listeners, lastconn_path, Some(inner_path))).await
            }
            Protocol::WarpInWarp => {
                let primary_path = warp_config_path(&base_config);
                let secondary_path = derive_sibling_path(&primary_path, "secondary");
                let primary = load_or_provision_warp(&primary_path).await?;
                let secondary = load_or_provision_warp(&secondary_path).await?;
                log::info!(
                    "[+] outer device={} ipv4={} | inner device={} ipv4={}",
                    primary.device_id,
                    primary.ipv4,
                    secondary.device_id,
                    secondary.ipv4
                );
                Box::pin(run_gool(primary, secondary, listeners)).await
            }
            Protocol::MasqueInMasque => {
                select_masque_transport().await;
                let primary_path = masque_config_path(&base_config);
                let secondary_path = derive_sibling_path(&primary_path, "secondary");
                let primary = load_or_provision_masque(&primary_path).await?;
                let secondary = load_or_provision_masque(&secondary_path).await?;
                log::info!(
                    "[+] outer device={} ipv4={} | inner device={} ipv4={}",
                    primary.device_id,
                    primary.ipv4,
                    secondary.device_id,
                    secondary.ipv4
                );
                let _ech = tls::EchSession::start(resolve_ech().await?);
                Box::pin(run_mim(primary, secondary, listeners)).await
            }
        }
    };
    // Tear down cleanly on SIGINT/SIGTERM/CTRL_CLOSE_EVENT so TUN routes, recovery journals,
    // and child processes (psiphon/tor) are always cleaned up before exit.
    tokio::select! {
        res = until_core_end(session, core_ended) => res,
        () = tun::shutdown_signal() => {
            if tun_active {
                log::info!("[*] shutdown signal received; tearing down TUN and restoring routes");
            } else {
                log::info!("[*] shutdown signal received; closing tunnel cleanly");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_run_future_stays_small_on_stack_for_windows_1mb_limit() {
        let fut = run();
        let bytes = std::mem::size_of_val(&fut);
        assert!(
            bytes <= 4096,
            "aether::run() future must stay boxed and <=4096 bytes on stack (got {bytes})"
        );
    }

    #[test]
    fn init_rustls_ring_is_idempotent() {
        init_rustls_ring();
        init_rustls_ring();
    }
}
