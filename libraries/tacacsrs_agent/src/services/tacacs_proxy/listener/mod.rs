//! TACACS+ proxy endpoint dispatch and accept loop.

use std::time::Duration;

use tacacsrs_config::local_services::ListenerEndpoint;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;

use super::TacacsProxyService;
use crate::runtime::{BindSignal, ShutdownReceiver};
use crate::services::ListenerOptions;

mod tcp;
mod unix;

pub(super) async fn serve<Connector: tacacsrs_networking::routed::EndpointConnector>(
    endpoint: ListenerEndpoint,
    service: TacacsProxyService<Connector>,
    options: ListenerOptions,
    shutdown: ShutdownReceiver,
    bound: BindSignal,
) -> anyhow::Result<()>
where
    Connector::Attempt: crate::upstream::UpstreamAttempt,
{
    match endpoint {
        ListenerEndpoint::Unix(path) => unix::serve(&path, service, options, shutdown, bound).await,
        ListenerEndpoint::Tcp(address) => {
            tcp::serve(address, service, options, shutdown, bound).await
        }
    }
}

/// Time for active proxy connections to finish before forced cancellation.
///
/// This limit prevents a client from delaying process termination with
/// continuous valid traffic. It gives a normal authorization or accounting
/// exchange time to finish.
const PROXY_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

async fn accept_loop<Listener, Stream, Connector: tacacsrs_networking::routed::EndpointConnector>(
    listener: Listener,
    service: TacacsProxyService<Connector>,
    endpoint_label: String,
    options: ListenerOptions,
    shutdown: ShutdownReceiver,
) -> anyhow::Result<()>
where
    Listener: ProxyListener<Stream>,
    Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Connector::Attempt: crate::upstream::UpstreamAttempt,
{
    let mut shutdown = Box::pin(shutdown.wait());
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => {
                tracing::info!(
                    event = "listener.tacacs_proxy.draining",
                    code = "PROXY_LISTENER_DRAINING",
                    endpoint = %endpoint_label,
                    "Shutdown requested; stopping TACACS+ proxy listener"
                );
                break;
            }
            result = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!(
                        event = "listener.tacacs_proxy.task_failed",
                        code = tacacsrs_logging::FaultCode::InternalError.as_str(),
                        endpoint = %endpoint_label,
                        error = %error,
                        "TACACS+ proxy connection task terminated unexpectedly"
                    );
                }
            }
            accepted = listener.accept_proxy_stream(), if connections.len() < options.max_connections => {
                let (stream, peer_label) = accepted?;
                let service = service.clone();
                connections.spawn(async move {
                    let result = tokio::time::timeout(options.connection_lifetime,
                        service.handle_connection(stream, peer_label.clone())).await;
                    if let Err(error) = result.map_err(anyhow::Error::from).and_then(std::convert::identity) {
                        tracing::debug!(
                            downstream.peer = %peer_label,
                            error = %format_args!("{error:#}"),
                            "TACACS+ proxy connection ended"
                        );
                    }
                });
            }
        }
    }

    drain_connections(connections, PROXY_SHUTDOWN_GRACE, &endpoint_label).await;
    Ok(())
}

/// Drains owned proxy connection tasks with a bounded grace period.
///
/// Active connections have `grace` to finish. When the time expires, this
/// function cancels and joins the remaining tasks. Thus, a downstream client
/// cannot make shutdown exceed the limit.
async fn drain_connections(mut connections: JoinSet<()>, grace: Duration, endpoint_label: &str) {
    if connections.is_empty() {
        return;
    }

    let deadline = tokio::time::sleep(grace);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            () = &mut deadline => {
                tracing::warn!(
                    event = "listener.tacacs_proxy.drain_timeout",
                    endpoint = %endpoint_label,
                    cancelled_connections = connections.len(),
                    "Proxy shutdown grace expired; cancelling remaining connections"
                );
                connections.shutdown().await;
                return;
            }
            result = connections.join_next() => {
                if result.is_none() {
                    tracing::debug!(
                        endpoint = %endpoint_label,
                        "All active TACACS+ proxy connections drained"
                    );
                    return;
                }
            }
        }
    }
}

#[async_trait::async_trait]
trait ProxyListener<Stream>: Send + Sync {
    async fn accept_proxy_stream(&self) -> anyhow::Result<(Stream, String)>;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::task::JoinSet;

    use super::drain_connections;

    struct QueuedListener {
        streams: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<tokio::io::DuplexStream>>,
        accepted: Arc<tokio::sync::Notify>,
        count: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl super::ProxyListener<tokio::io::DuplexStream> for QueuedListener {
        async fn accept_proxy_stream(&self) -> anyhow::Result<(tokio::io::DuplexStream, String)> {
            let stream = self.streams.lock().await.recv().await.unwrap();
            self.count.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.accepted.notify_one();
            Ok((stream, "test-peer".to_owned()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connection_limit_resumes_after_expiry_and_reaps_completed_tasks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher, ShutdownCoordinator};
        use crate::services::ListenerOptions;
        use crate::test_support::FakeConnector;
        use crate::upstream::manager::UpstreamManager;

        let health = RuntimeHealthPublisher::new(crate::EnabledServices::TACACS_PROXY);
        let shutdown = ShutdownCoordinator::new(health.clone());
        let manager = Arc::new(UpstreamManager::new(
            vec![],
            Arc::new(FakeConnector::new(std::collections::HashMap::new())),
            Duration::from_secs(30),
            health,
        ));
        let service = super::TacacsProxyService::new(manager, ProxyLoopGuard::new(None));
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let (first, first_peer) = tokio::io::duplex(256);
        let (second, second_peer) = tokio::io::duplex(256);
        sender.send(first).await.unwrap();
        sender.send(second).await.unwrap();
        let accepted = Arc::new(tokio::sync::Notify::new());
        let count = Arc::new(AtomicUsize::new(0));
        let listener = QueuedListener {
            streams: tokio::sync::Mutex::new(receiver),
            accepted: accepted.clone(),
            count: count.clone(),
        };
        let prepared = tacacsrs_config::local_services::prepare_local_services(
            &tacacsrs_config::tacacsrs::LocalServices {
                max_connections: 1,
                connection_lifetime_seconds: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let task = tokio::spawn(super::accept_loop(
            listener,
            service,
            "test".to_owned(),
            ListenerOptions::new(&prepared),
            shutdown.subscribe(),
        ));
        accepted.notified().await;
        assert_eq!(count.load(Ordering::Acquire), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        accepted.notified().await;
        assert_eq!(count.load(Ordering::Acquire), 2);
        shutdown.initiate_shutdown();
        drop((first_peer, second_peer));
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Tokio time.
    async fn drain_lets_short_requests_finish_before_the_deadline() {
        let guard = Arc::new(());
        let task_guard = Arc::clone(&guard);
        let mut connections = JoinSet::new();
        connections.spawn(async move {
            let _guard = task_guard;
            tokio::time::sleep(Duration::from_millis(20)).await;
        });

        let start = Instant::now();
        drain_connections(connections, Duration::from_secs(5), "test").await;

        assert!(
            start.elapsed() < Duration::from_secs(1),
            "a short request must finish before the shutdown time limit"
        );
        assert_eq!(Arc::strong_count(&guard), 1, "a clean drain must drop the connection");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // Miri does not support Tokio time.
    async fn drain_aborts_connections_that_outlast_the_grace_period() {
        let guard = Arc::new(());
        let task_guard = Arc::clone(&guard);
        let mut connections = JoinSet::new();
        connections.spawn(async move {
            let _guard = task_guard;
            // Model a client that sends valid traffic continuously.
            std::future::pending::<()>().await;
        });

        let start = Instant::now();
        drain_connections(connections, Duration::from_millis(50), "test").await;

        assert!(
            start.elapsed() < Duration::from_secs(2),
            "drain must return soon after the shutdown time limit"
        );
        assert_eq!(Arc::strong_count(&guard), 1, "cancelling the connection must drop its task");
    }
}
