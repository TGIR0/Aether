use std::net::SocketAddr;

use parking_lot::RwLock;

use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum TaskError {
    #[error("{0} stopped")]
    Stopped(String),
    #[error("{0} was cancelled")]
    Cancelled(String),
    #[error("{what} panicked: {reason}")]
    Panicked { what: String, reason: String },
}
use crate::{netstack, socks};

pub(crate) async fn spawn_tcp_forwarder(
    outer: &netstack::StackHandle,
    remote: SocketAddr,
) -> Result<(SocketAddr, TaskGuard)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let local = listener.local_addr()?;
    let stack = outer.clone();

    let task = crate::context::spawn(async move {
        let mut clients = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((sock, _)) = accepted else { break };
                    let _ = sock.set_nodelay(true);
                    let stack = stack.clone();
                    clients.spawn(crate::context::inherit(async move {
                        match stack.open_tcp_tunnel(remote).await {
                            Ok(conn) => {
                                let (sender, from_stack) = conn.into_split();
                                socks::relay_tunneled(
                                    sock,
                                    sender,
                                    from_stack,
                                    socks::half_close_linger(),
                                )
                                .await;
                            }
                            Err(e) => log::warn!(
                                "[-] the inner hop could not reach {remote} through the outer tunnel: {e}"
                            ),
                        }
                    }));
                }
                Some(_) = clients.join_next(), if !clients.is_empty() => {}
            }
        }
    });

    Ok((local, TaskGuard(vec![task.abort_handle()])))
}

pub(crate) struct TaskGuard(pub(crate) Vec<tokio::task::AbortHandle>);

impl TaskGuard {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn push(&mut self, handle: tokio::task::AbortHandle) {
        self.0.push(handle);
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            handle.abort();
        }
    }
}

pub(crate) async fn spawn_udp_forwarder(
    outer: &netstack::StackHandle,
    remote: SocketAddr,
) -> Result<(SocketAddr, TaskGuard)> {
    let loopback = SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        0,
    ));
    let sock = crate::egress::udp_bind(loopback)?;
    let _ = crate::egress::disable_udp_connreset(&sock);
    let sock = std::sync::Arc::new(sock);
    let local = sock.local_addr()?;

    let udp = outer.open_udp_tunnel().await?;
    let (udp_tx, mut udp_rx) = udp.into_split();

    let inner_peer: std::sync::Arc<RwLock<Option<SocketAddr>>> =
        std::sync::Arc::new(RwLock::new(None));

    let up_sock = sock.clone();
    let up_peer = inner_peer.clone();
    let up_task = crate::context::spawn(async move {
        const MAX_RELAY_BATCH: usize = 32;
        let mut buf = vec![0u8; 65536];
        let mut batch: Vec<(SocketAddr, Vec<u8>)> = Vec::with_capacity(MAX_RELAY_BATCH);
        loop {
            if up_sock.readable().await.is_err() {
                break;
            }
            batch.clear();
            while batch.len() < MAX_RELAY_BATCH {
                match up_sock.try_recv_from(&mut buf) {
                    Ok((n, from)) => batch.push((from, buf[..n].to_vec())),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if crate::egress::is_transient_socket_error(&e) => break,
                    Err(_) => {
                        udp_tx.close().await;
                        return;
                    }
                }
            }
            for (from, data) in batch.drain(..) {
                if *up_peer.read() != Some(from) {
                    let mut known = up_peer.write();
                    if *known != Some(from) {
                        if let Some(previous) = *known {
                            log::debug!("inner udp forwarder follows {from} now, was {previous}");
                        }
                        *known = Some(from);
                    }
                }
                if udp_tx.send_to(remote, data).await.is_err() {
                    udp_tx.close().await;
                    return;
                }
            }
        }
        udp_tx.close().await;
    });

    let down_sock = sock.clone();
    let down_peer = inner_peer.clone();
    let down_task = crate::context::spawn(async move {
        const MAX_TX_RETRIES: u32 = 200;
        while let Some((_src, first)) = udp_rx.recv().await {
            let mut pending = vec![first];
            for _ in 0..31 {
                match udp_rx.try_recv() {
                    Ok((_src, data)) => pending.push(data),
                    Err(_) => break,
                }
            }
            let Some(dst) = *down_peer.read() else {
                continue;
            };
            for data in pending {
                let mut retries = 0u32;
                loop {
                    match down_sock.send_to(&data, dst).await {
                        Ok(_) => break,
                        Err(e)
                            if crate::egress::is_transient_socket_error(&e)
                                && retries < MAX_TX_RETRIES =>
                        {
                            retries += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                        Err(e) => {
                            log::debug!("inner udp forwarder send_to failed: {e}");
                            break;
                        }
                    }
                }
            }
        }
    });

    let guard = TaskGuard(vec![up_task.abort_handle(), down_task.abort_handle()]);

    Ok((local, guard))
}

pub(crate) fn join_outcome(
    what: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Err(AetherError::from(TaskError::Stopped(what.to_string()))),
        Ok(Err(e)) => Err(e),
        Err(e) if e.is_cancelled() => {
            Err(AetherError::from(TaskError::Cancelled(what.to_string())))
        }
        Err(e) => Err(AetherError::from(TaskError::Panicked {
            what: what.to_string(),
            reason: e.to_string(),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn task_guard_aborts_pushed_tasks_on_drop() {
        let handle = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        });
        let mut guard = TaskGuard::new();
        guard.push(handle.abort_handle());
        drop(guard);
        let err = handle.await.expect_err("task should be aborted on guard drop");
        assert!(err.is_cancelled());
    }

    #[tokio::test]
    async fn join_outcome_classifies_stopped_error_cancelled_and_panic() {
        let stopped = join_outcome("worker", Ok(Ok(()))).unwrap_err();
        assert!(stopped.to_string().contains("worker stopped"));

        let passthrough = join_outcome("worker", Ok(Err(AetherError::NoCleanEndpoint))).unwrap_err();
        assert!(matches!(passthrough, AetherError::NoCleanEndpoint));

        let cancelled_handle = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Ok(())
        });
        cancelled_handle.abort();
        let cancelled = join_outcome("worker", cancelled_handle.await).unwrap_err();
        assert!(cancelled.to_string().contains("cancelled"));

        let panicked_handle: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async {
            panic!("boom");
        });
        let panicked = join_outcome("worker", panicked_handle.await).unwrap_err();
        assert!(panicked.to_string().contains("panicked"));
    }
}
