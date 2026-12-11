//! Unix domain socket listener for raw TACACS+ proxy clients.

use std::path::Path;

use anyhow::Context;
use tacacsrs_unix_socket::prepare_unix_listener;

use super::{ProxyListener, accept_loop};
use crate::runtime::{BindSignal, ShutdownReceiver};
use crate::services::tacacs_proxy::TacacsProxyService;

pub(super) async fn serve<Connector: tacacsrs_networking::routed::EndpointConnector>(
    path: &Path,
    service: TacacsProxyService<Connector>,
    options: crate::services::ListenerOptions,
    shutdown: ShutdownReceiver,
    bound: BindSignal,
) -> anyhow::Result<()>
where
    Connector::Attempt: crate::upstream::UpstreamAttempt,
{
    let (listener, socket_guard) = prepare_unix_listener(path, options.socket_mode()).await?;
    bound.mark_bound();

    tracing::info!(
        event = "listener.tacacs_proxy.started",
        code = "PROXY_LISTENER_STARTED",
        transport = "unix",
        socket.path = %path.display(),
        max_connections = options.max_connections,
        "TACACS+ proxy listener accepting Unix domain socket clients"
    );
    let result = accept_loop(
        listener,
        service,
        format!("Unix domain socket {}", path.display()),
        options,
        shutdown,
    )
    .await;
    socket_guard.cleanup().await?;
    result
}

#[async_trait::async_trait]
impl ProxyListener<tokio::net::UnixStream> for tokio::net::UnixListener {
    async fn accept_proxy_stream(&self) -> anyhow::Result<(tokio::net::UnixStream, String)> {
        let (stream, address) = self
            .accept()
            .await
            .context("Failed to accept a TACACS+ proxy connection on a Unix domain socket")?;
        let peer_label = address
            .as_pathname()
            .map_or_else(|| "anonymous-unix-peer".to_owned(), |path| path.display().to_string());
        Ok((stream, peer_label))
    }
}
