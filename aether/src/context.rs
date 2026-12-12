use std::ffi::{c_char, c_void, CString};
use std::future::Future;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

/// C callback delivering structured JSON events for a specific Aether instance.
/// The `json` string is valid only for the duration of the callback invocation.
pub type EventCallback = extern "C" fn(user_data: *mut c_void, json: *const c_char);

#[derive(Clone, Copy)]
struct EventSink {
    cb: EventCallback,
    user_data: usize,
}

#[derive(Debug, Clone)]
pub struct RuntimeTelemetry {
    pub state: String,
    pub transport: String,
    pub peer: Option<String>,
    pub exit_colo: Option<String>,
    pub rtt_ms: Option<u32>,
    pub network_state: String,
}

impl Default for RuntimeTelemetry {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            transport: "masque".to_string(),
            peer: None,
            exit_colo: None,
            rtt_ms: None,
            network_state: "online".to_string(),
        }
    }
}

/// Per-instance isolated state allowing multiple independent Aether tunnels or scans
/// to run concurrently inside one process without mutating shared globals.
pub struct InstanceContext {
    pub settings: crate::settings::RuntimeContext,
    pub(crate) egress: crate::egress::EgressState,
    pub(crate) stats: crate::stats::StatsState,
    pub(crate) control: crate::control::ControlState,
    pub(crate) routes: RwLock<Option<Arc<crate::routing::RuleSet>>>,
    pub(crate) system_dns: RwLock<Vec<IpAddr>>,
    pub(crate) power_idle: AtomicBool,
    power_tx: watch::Sender<bool>,
    pub(crate) net_gen: AtomicU64,
    net_tx: watch::Sender<u64>,
    event_sink: RwLock<Option<EventSink>>,
    runtime_info: RwLock<RuntimeTelemetry>,
}

impl Default for InstanceContext {
    fn default() -> Self {
        Self::new()
    }
}

impl InstanceContext {
    pub fn new() -> Self {
        let (power_tx, _) = watch::channel(false);
        let (net_tx, _) = watch::channel(0u64);
        Self {
            settings: crate::settings::RuntimeContext::new(),
            egress: crate::egress::EgressState::new(),
            stats: crate::stats::StatsState::new(true),
            control: crate::control::ControlState::new(),
            routes: RwLock::new(None),
            system_dns: RwLock::new(Vec::new()),
            power_idle: AtomicBool::new(false),
            power_tx,
            net_gen: AtomicU64::new(0),
            net_tx,
            event_sink: RwLock::new(None),
            runtime_info: RwLock::new(RuntimeTelemetry::default()),
        }
    }

    pub fn set_event_callback(&self, cb: Option<EventCallback>, user_data: *mut c_void) {
        let entry = cb.map(|cb| EventSink {
            cb,
            user_data: user_data as usize,
        });
        *self
            .event_sink
            .write()
            .unwrap_or_else(PoisonError::into_inner) = entry;
    }

    pub fn emit(&self, kind: &str, data: serde_json::Value) {
        let sink = *self
            .event_sink
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(sink) = sink else {
            return;
        };
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let payload = serde_json::json!({
            "type": kind,
            "ts_ms": ts_ms,
            "data": data,
        });
        let Ok(cstr) = CString::new(payload.to_string()) else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            (sink.cb)(sink.user_data as *mut c_void, cstr.as_ptr());
        }));
    }

    pub fn notify_network_changed(&self, dns: Option<Vec<IpAddr>>) -> u64 {
        if let Some(servers) = dns {
            *self
                .system_dns
                .write()
                .unwrap_or_else(PoisonError::into_inner) = servers;
        }
        let gen = self.net_gen.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = self.net_tx.send(gen);
        self.emit(
            "network_changed",
            serde_json::json!({ "generation": gen }),
        );
        gen
    }

    pub fn notify_power_state(&self, idle: bool) {
        let prev = self.power_idle.swap(idle, Ordering::AcqRel);
        let _ = self.power_tx.send(idle);
        if prev != idle {
            self.emit("power_state", serde_json::json!({ "idle": idle }));
        }
    }

    pub fn is_idle(&self) -> bool {
        self.power_idle.load(Ordering::Acquire)
    }

    pub fn subscribe_power(&self) -> watch::Receiver<bool> {
        self.power_tx.subscribe()
    }

    pub fn subscribe_network(&self) -> watch::Receiver<u64> {
        self.net_tx.subscribe()
    }

    pub fn system_dns(&self) -> Vec<IpAddr> {
        self.system_dns
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn runtime_telemetry(&self) -> RuntimeTelemetry {
        self.runtime_info
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_state(&self, state: &str) {
        let changed = {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if info.state == state {
                false
            } else {
                info.state = state.to_string();
                true
            }
        };
        if changed {
            self.emit("state_changed", serde_json::json!({ "state": state }));
        }
    }

    pub fn set_active_endpoint(&self, transport: &str, peer: Option<String>, rtt_ms: Option<u32>) {
        {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            info.transport = transport.to_string();
            info.peer = peer.clone();
            if rtt_ms.is_some() {
                info.rtt_ms = rtt_ms;
            }
        }
        self.emit(
            "endpoint",
            serde_json::json!({
                "transport": transport,
                "peer": peer,
                "rtt_ms": rtt_ms,
            }),
        );
    }

    pub fn set_exit_colo(&self, colo: Option<String>) {
        {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            info.exit_colo = colo.clone();
        }
        if let Some(colo) = colo {
            self.emit("exit_colo", serde_json::json!({ "colo": colo }));
        }
    }

    pub fn set_network_state(&self, state: &str) {
        let changed = {
            let mut info = self
                .runtime_info
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if info.network_state == state {
                false
            } else {
                info.network_state = state.to_string();
                true
            }
        };
        if changed {
            self.emit("network_state", serde_json::json!({ "state": state }));
        }
    }
}

tokio::task_local! {
    static INSTANCE_CTX: Arc<InstanceContext>;
}

/// Returns the active per-instance context if running inside [`scope`], or `None` for CLI mode.
pub fn current() -> Option<Arc<InstanceContext>> {
    INSTANCE_CTX.try_with(Arc::clone).ok()
}

/// Runs `future` with both `InstanceContext` and its isolated `RuntimeContext` settings active.
pub async fn scope<F: Future>(ctx: Arc<InstanceContext>, future: F) -> F::Output {
    let settings = ctx.settings.clone();
    INSTANCE_CTX.scope(ctx, settings.scope(future)).await
}

/// Wraps a future so it inherits the caller's `InstanceContext` when polled inside a `JoinSet`.
/// Boxes `future` so the two `if let Some(ctx)` branches never duplicate large async state
/// machines on Windows' 1 MiB main thread stack.
pub fn inherit<F>(future: F) -> impl Future<Output = F::Output>
where
    F: Future,
{
    let ctx = current();
    let force_verify = crate::tls::force_verify_active();
    let future = Box::pin(future);
    async move {
        let run = async move {
            if let Some(ctx) = ctx {
                scope(ctx, future).await
            } else {
                future.await
            }
        };
        crate::tls::with_force_verify(force_verify, run).await
    }
}

/// Spawns a tokio task that automatically inherits the current `InstanceContext` (if any).
pub fn spawn<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(inherit(future))
}

pub fn emit_event(kind: &str, data: serde_json::Value) {
    if let Some(ctx) = current() {
        ctx.emit(kind, data);
    }
}

static CLI_RUNTIME_INFO: OnceLock<RwLock<RuntimeTelemetry>> = OnceLock::new();

fn cli_runtime_lock() -> &'static RwLock<RuntimeTelemetry> {
    CLI_RUNTIME_INFO.get_or_init(|| RwLock::new(RuntimeTelemetry::default()))
}

pub fn process_runtime_telemetry() -> RuntimeTelemetry {
    cli_runtime_lock()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

pub fn set_runtime_state(state: &str) {
    if let Some(ctx) = current() {
        ctx.set_state(state);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.state = state.to_string();
    }
}

pub fn set_active_endpoint(transport: &str, peer: Option<String>, rtt_ms: Option<u32>) {
    if let Some(ctx) = current() {
        ctx.set_active_endpoint(transport, peer, rtt_ms);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.transport = transport.to_string();
        info.peer = peer;
        if rtt_ms.is_some() {
            info.rtt_ms = rtt_ms;
        }
    }
}

pub fn set_exit_colo(colo: Option<String>) {
    if let Some(ctx) = current() {
        ctx.set_exit_colo(colo);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.exit_colo = colo;
    }
}

pub fn set_network_state(state: &str) {
    if let Some(ctx) = current() {
        ctx.set_network_state(state);
    } else {
        let mut info = cli_runtime_lock()
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        info.network_state = state.to_string();
    }
}

pub fn is_power_idle() -> bool {
    current().is_some_and(|ctx| ctx.is_idle())
}

pub fn subscribe_power() -> Option<watch::Receiver<bool>> {
    current().map(|ctx| ctx.subscribe_power())
}

pub fn subscribe_network_change() -> Option<watch::Receiver<u64>> {
    current().map(|ctx| ctx.subscribe_network())
}

pub fn injected_system_dns() -> Vec<IpAddr> {
    current().map(|ctx| ctx.system_dns()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::sync::Mutex;

    extern "C" fn capture_event(user_data: *mut c_void, json: *const c_char) {
        // SAFETY: Test passes `Arc::as_ptr(&events)` which stays alive until the callback is unregistered.
        let bucket = unsafe { &*(user_data as *const Mutex<Vec<String>>) };
        // SAFETY: `emit_event` passes a valid NUL-terminated CString pointer for the duration of the callback.
        let text = unsafe { CStr::from_ptr(json) }.to_string_lossy().into_owned();
        bucket.lock().unwrap().push(text);
    }

    #[tokio::test]
    async fn two_instances_stay_fully_isolated_across_spawns() {
        let ctx_a = Arc::new(InstanceContext::new());
        let ctx_b = Arc::new(InstanceContext::new());

        let events_a = Box::new(Mutex::new(Vec::<String>::new()));
        let events_b = Box::new(Mutex::new(Vec::<String>::new()));
        ctx_a.set_event_callback(Some(capture_event), (&*events_a as *const _) as *mut c_void);
        ctx_b.set_event_callback(Some(capture_event), (&*events_b as *const _) as *mut c_void);

        ctx_a.settings.set("AETHER_PROTOCOL", "masque");
        ctx_b.settings.set("AETHER_PROTOCOL", "wireguard");
        ctx_a.settings.set("AETHER_ROUTE_BLOCK", "alpha.example");
        ctx_b.settings.set("AETHER_ROUTE_BLOCK", "beta.example");
        ctx_a.notify_network_changed(Some(vec!["1.1.1.1".parse().unwrap()]));
        ctx_b.notify_network_changed(Some(vec!["9.9.9.9".parse().unwrap()]));
        ctx_a.notify_power_state(true);

        let a_handle = tokio::spawn(scope(ctx_a.clone(), async {
            crate::stats::add_up(1234);
            crate::control::inc_active_conns();
            crate::routing::reload();
            let child = spawn(async {
                (
                    crate::settings::var("AETHER_PROTOCOL").unwrap(),
                    is_power_idle(),
                    injected_system_dns(),
                    crate::routing::global().decide_query(crate::routing::RouteQuery {
                        host: crate::routing::Host::Domain("alpha.example"),
                        port: 443,
                        proto: Some(crate::routing::TransportProto::Tcp),
                    }),
                )
            });
            child.await.unwrap()
        }));

        let b_handle = tokio::spawn(scope(ctx_b.clone(), async {
            crate::stats::add_up(5678);
            crate::control::inc_reconnects();
            crate::routing::reload();
            let child = spawn(async {
                (
                    crate::settings::var("AETHER_PROTOCOL").unwrap(),
                    is_power_idle(),
                    injected_system_dns(),
                    crate::routing::global().decide_query(crate::routing::RouteQuery {
                        host: crate::routing::Host::Domain("alpha.example"),
                        port: 443,
                        proto: Some(crate::routing::TransportProto::Tcp),
                    }),
                )
            });
            child.await.unwrap()
        }));

        let (proto_a, idle_a, dns_a, route_a) = a_handle.await.unwrap();
        let (proto_b, idle_b, dns_b, route_b) = b_handle.await.unwrap();

        assert_eq!(proto_a, "masque");
        assert_eq!(proto_b, "wireguard");
        assert!(idle_a);
        assert!(!idle_b);
        assert_eq!(dns_a, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(dns_b, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(route_a, crate::routing::Action::Block);
        assert_eq!(route_b, crate::routing::Action::Proxy);

        assert_eq!(ctx_a.stats.snapshot().up, 1234);
        assert_eq!(ctx_b.stats.snapshot().up, 5678);
        assert_eq!(ctx_a.control.active_conns(), 1);
        assert_eq!(ctx_b.control.active_conns(), 0);
        assert_eq!(ctx_a.control.reconnects(), 0);
        assert_eq!(ctx_b.control.reconnects(), 1);

        assert!(!events_a.lock().unwrap().is_empty());
        assert!(!events_b.lock().unwrap().is_empty());
        ctx_a.set_event_callback(None, std::ptr::null_mut());
        ctx_b.set_event_callback(None, std::ptr::null_mut());
    }

    #[test]
    fn cli_mode_runtime_telemetry_updates_process_snapshot() {
        set_active_endpoint("masque-h3", Some("162.159.199.1:8095".to_string()), Some(95));
        set_exit_colo(Some("FRA".to_string()));
        set_network_state("online");
        let rt = process_runtime_telemetry();
        assert_eq!(rt.peer.as_deref(), Some("162.159.199.1:8095"));
        assert_eq!(rt.exit_colo.as_deref(), Some("FRA"));
        assert_eq!(rt.rtt_ms, Some(95));
        assert_eq!(rt.network_state, "online");
    }

    #[test]
    fn inherit_boxes_large_futures_to_prevent_stack_bloat() {
        let wrapped = inherit(async {
            #[allow(
                clippy::large_stack_arrays,
                reason = "deliberately oversized stack buffer to verify Box::pin future isolation"
            )]
            let big = [0u8; 8192];
            tokio::task::yield_now().await;
            big[0]
        });
        assert!(
            std::mem::size_of_val(&wrapped) < 512,
            "context::inherit must stay small on the stack (got {} bytes)",
            std::mem::size_of_val(&wrapped)
        );
    }
}
