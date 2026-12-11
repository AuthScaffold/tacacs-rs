//! TCP listener for raw TACACS+ proxy clients.

use std::net::SocketAddr;

use anyhow::Context;

use super::{ProxyListener, accept_loop};
use crate::runtime::{BindSignal, ShutdownReceiver};
use crate::services::tacacs_proxy::TacacsProxyService;

pub(super) async fn serve<Connector: tacacsrs_networking::routed::EndpointConnector>(
    address: SocketAddr,
    service: TacacsProxyService<Connector>,
    options: crate::services::ListenerOptions,
    shutdown: ShutdownReceiver,
    bound: BindSignal,
) -> anyhow::Result<()>
where
    Connector::Attempt: crate::upstream::UpstreamAttempt,
{
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("Failed to bind TCP TACACS+ proxy endpoint {address}"))?;
    let local_address = listener
        .local_addr()
        .with_context(|| format!("Failed to inspect TCP TACACS+ proxy endpoint {address}"))?;
    let _binding = service.bind_proxy_listener(local_address)?;
    bound.mark_bound();

    tracing::info!(
        event = "listener.tacacs_proxy.started",
        code = "PROXY_LISTENER_STARTED",
        transport = "tcp",
        local_addr = %local_address,
        max_connections = options.max_connections,
        "TACACS+ proxy listener accepting TCP clients"
    );
    accept_loop(listener, service, format!("TCP {local_address}"), options, shutdown).await
}

#[async_trait::async_trait]
impl ProxyListener<tokio::net::TcpStream> for tokio::net::TcpListener {
    async fn accept_proxy_stream(&self) -> anyhow::Result<(tokio::net::TcpStream, String)> {
        let (stream, address) = self
            .accept()
            .await
            .context("Failed to accept a TCP TACACS+ proxy connection")?;
        Ok((stream, address.to_string()))
    }
}
