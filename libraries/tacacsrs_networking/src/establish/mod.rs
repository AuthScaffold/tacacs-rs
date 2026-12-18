//! Establishes connections from prepared endpoint values.
//!
//! The dispatcher uses prepared transport values without interpreting configuration.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use tacacsrs_logging::{FaultCode, ResultFaultExt};

use crate::destination::connect_tcp;
use crate::endpoint::{ConnectionGuard, PreparedEndpoint};
use crate::transport::BoxedTransport;
use crate::transport::{tls, tls_psk};

#[cfg(all(test, target_os = "linux"))]
mod tests_binding;

/// One fully prepared transport, selected before endpoint construction.
#[derive(Clone, Debug)]
pub enum PreparedTransport {
    /// Plain TCP, with optional packet obfuscation supplied by the endpoint.
    Tcp,
    /// Certificate TLS with all required evidence attached.
    Tls(tls::TlsClientConfig),
    /// TLS 1.3 PSK with validated optional SNI in the prepared configuration.
    ///
    /// ```compile_fail
    /// use tacacsrs_networking::{PreparedTransport, PskClientConfig};
    /// fn replace_sni(config: PskClientConfig) {
    ///     let transport = PreparedTransport::Psk(config, Some("other.example".to_owned()));
    /// }
    /// ```
    Psk(tls_psk::PskClientConfig),
}

/// Optional readiness check before a prepared client is returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectPreflight {
    /// Do not run a connection preflight when constructing a client.
    #[default]
    Disabled,
    /// Send a TACACS+ accounting WATCHDOG request before returning the client.
    ///
    /// When the server configuration enables single-connection mode, this also
    /// discovers support and promotes the preflight connection if the server echoes
    /// the single-connect flag.
    AccountingWatchdog,
}

/// Connection timeout, local binding, and optional TACACS+ preflight.
///
/// Certificate verification belongs to TLS preparation, not execution controls.
///
/// ```compile_fail
/// use tacacsrs_networking::ConnectOptions;
/// let options = ConnectOptions::default().with_certificate_verification_disabled(true);
/// ```
#[derive(Debug, Clone, Default)]
pub struct ConnectOptions {
    binding: crate::LocalBinding,
    /// Connection timeout. It bounds the TCP connect and the TLS or PSK
    /// handshake together. When `None`, no timeout is applied to connection
    /// setup. Callers must apply other timeouts.
    timeout: Option<Duration>,
    /// Optional preflight operation performed by `TacacsClient::connect_prepared`.
    preflight: ConnectPreflight,
    /// Maximum encoded TACACS+ packet body length accepted when reading replies.
    packet_body_limit: crate::PacketBodyLimit,
    /// Connection pool cap and per-connection wire window bounds.
    pool: crate::PoolOptions,
}

impl ConnectOptions {
    pub(crate) fn local_binding(&self) -> &crate::LocalBinding {
        &self.binding
    }

    /// Sets the derived local source, egress, VRF, and fallback policy.
    #[must_use]
    pub fn with_local_binding(mut self, binding: crate::LocalBinding) -> Self {
        self.binding = binding;
        self
    }

    pub(crate) const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Returns options with the connection timeout set to `timeout`.
    ///
    /// The timeout bounds the TCP connect and the TLS or PSK handshake
    /// together. A server that accepts TCP and then stalls the handshake
    /// therefore fails within `timeout`, and failover can try another server.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Returns options with the connection preflight mode set to `preflight`.
    #[must_use]
    pub const fn with_preflight(mut self, preflight: ConnectPreflight) -> Self {
        self.preflight = preflight;
        self
    }

    pub(crate) const fn preflight(&self) -> ConnectPreflight {
        self.preflight
    }

    /// Sets the maximum TACACS+ packet body length accepted by reply readers.
    #[must_use]
    pub fn with_packet_body_limit(mut self, packet_body_limit: crate::PacketBodyLimit) -> Self {
        self.packet_body_limit = packet_body_limit;
        self
    }

    pub(crate) fn packet_body_limit(&self) -> crate::PacketBodyLimit {
        self.packet_body_limit.clone()
    }

    /// Overrides the per-server connection pool and per-connection wire window settings.
    #[must_use]
    pub const fn with_pool_options(mut self, pool: crate::PoolOptions) -> Self {
        self.pool = pool;
        self
    }

    /// Returns the configured connection pool and wire window options.
    #[must_use]
    pub const fn pool_options(&self) -> crate::PoolOptions {
        self.pool
    }
}

/// Opens the prepared transport without interpreting source configuration.
///
/// # Errors
///
/// Returns an error if:
/// - TCP connection fails
/// - the prepared backend fails to complete its handshake
/// - the TCP connect and handshake together exceed the connection timeout
#[cfg(test)]
pub(crate) async fn establish_stream(endpoint: &PreparedEndpoint) -> Result<BoxedTransport> {
    use crate::transport::Transport as _;
    let started_at = tokio::time::Instant::now();
    let mut attempt = crate::statistics::ConnectionAttempt::new(endpoint.counters());
    match establish_transport(endpoint, &mut attempt, None).await {
        Ok(transport) => {
            let transport = attempt.complete_transport(transport);
            crate::telemetry::log_connection_established(
                endpoint.log_identity(),
                transport.counters().as_ref(),
                transport.handshake_telemetry(),
            );
            Ok(transport)
        }
        Err(error) => {
            let peer = attempt.peer_addr();
            let is_tls = attempt.is_tls();
            attempt.failed_error(&error);
            crate::telemetry::log_connection_failed(
                endpoint.log_identity(),
                peer,
                started_at.elapsed(),
                is_tls,
                &error,
            );
            Err(error)
        }
    }
}

struct CertificateTlsConnectionGuard<'a> {
    endpoint: &'a PreparedEndpoint,
    host_guard: Option<&'a dyn ConnectionGuard>,
}

impl ConnectionGuard for CertificateTlsConnectionGuard<'_> {
    fn check_destination(&self, destination: SocketAddr) -> Result<()> {
        if let Some(host_guard) = self.host_guard {
            host_guard.check_destination(destination)?;
        }
        self.endpoint
            .validate_client_certificate_dates()
            .fault_context(
                FaultCode::TlsClientCertInvalid,
                "TLS client certificate date validation failed",
            )
            .context(crate::statistics::CertificateFailure)
    }

    fn check_connected(&self, peer: SocketAddr, local: SocketAddr) -> Result<()> {
        match self.host_guard {
            Some(host_guard) => host_guard.check_connected(peer, local),
            None => Ok(()),
        }
    }

    fn classify_rejection(&self, error: &anyhow::Error) -> FaultCode {
        if let Some(code) = FaultCode::from_error(error) {
            return code;
        }
        self.host_guard
            .map_or(FaultCode::ConnectionGuardRejected, |guard| guard.classify_rejection(error))
    }
}

pub(crate) async fn establish_transport(
    endpoint: &PreparedEndpoint,
    attempt: &mut crate::statistics::ConnectionAttempt,
    execution_deadline: Option<crate::RequestDeadline>,
) -> Result<BoxedTransport> {
    endpoint
        .validate_client_certificate_dates()
        .fault_context(
            FaultCode::TlsClientCertInvalid,
            "TLS client certificate date validation failed",
        )
        .context(crate::statistics::CertificateFailure)?;
    establish_transport_inner(endpoint, attempt, execution_deadline).await
}

async fn establish_transport_inner(
    endpoint: &PreparedEndpoint,
    attempt: &mut crate::statistics::ConnectionAttempt,
    execution_deadline: Option<crate::RequestDeadline>,
) -> Result<BoxedTransport> {
    let address = endpoint.address();
    let timeout = endpoint.options.timeout;
    tracing::debug!(
        server.name = endpoint.server_name(),
        server.addr = %address,
        server.transport = endpoint.log_identity().transport,
        timeout_ms = timeout.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        "Opening TACACS+ server transport"
    );
    let connection_deadline = timeout.map(|duration| tokio::time::Instant::now() + duration);
    let deadline = match (connection_deadline, execution_deadline) {
        (Some(connection), Some(execution)) => Some(connection.min(execution.expires_at())),
        (Some(connection), None) => Some(connection),
        (None, execution) => execution.map(crate::RequestDeadline::expires_at),
    };
    match timeout {
        Some(duration) => {
            match tokio::time::timeout(duration, connect_and_handshake(endpoint, attempt, deadline))
                .await
            {
                Ok(result) => result,
                Err(elapsed) => {
                    let fault = if attempt.is_tls() {
                        FaultCode::TlsHandshakeTimeout
                    } else {
                        FaultCode::TcpConnectTimeout
                    };
                    Err(elapsed).with_fault_context(fault, || {
                        format!(
                            "Connection to TACACS+ server {address} did not complete within {duration:?}"
                        )
                    })
                }
            }
        }
        None => connect_and_handshake(endpoint, attempt, deadline).await,
    }
}

/// Opens TCP and completes the prepared handshake, without a timeout.
///
/// `deadline` is the end of the caller's connection timeout. A revocation
/// verifier receives it so that an evidence fetch can stop in time.
async fn connect_and_handshake(
    endpoint: &PreparedEndpoint,
    attempt: &mut crate::statistics::ConnectionAttempt,
    deadline: Option<tokio::time::Instant>,
) -> Result<BoxedTransport> {
    let address = endpoint.address();
    let options = &endpoint.options;

    let certificate_tls_guard =
        matches!(&endpoint.transport, PreparedTransport::Tls(_)).then(|| {
            CertificateTlsConnectionGuard {
                endpoint,
                host_guard: endpoint.connection_guard.as_deref(),
            }
        });
    let connection_guard = certificate_tls_guard
        .as_ref()
        .map(|guard| guard as &dyn ConnectionGuard)
        .or(endpoint.connection_guard.as_deref());
    let tcp_started = tokio::time::Instant::now();
    let tcp_stream = connect_tcp(address, connection_guard, &options.binding)
        .await
        .with_context(|| format!("Failed to establish TCP connection to {address}"))?;
    // Coalescing small multiplexed writes behind an ACK can inflate the
    // first timing samples before the passive controller has a baseline.
    if endpoint.single_connection()
        && options.pool_options().congestion_control() == crate::CongestionControl::LeastOutstanding
    {
        tcp_stream
            .set_nodelay(true)
            .context("Failed to enable TCP_NODELAY")?;
    }
    let connect_ms = u64::try_from(tcp_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let peer_addr = tcp_stream.peer_addr().ok();
    let local_addr = tcp_stream.local_addr().ok();

    attempt.connected();
    attempt.peer(peer_addr);

    match &endpoint.transport {
        PreparedTransport::Tcp => Ok(BoxedTransport::new(tcp_stream).with_handshake_telemetry(
            crate::telemetry::HandshakeTelemetry {
                local_addr,
                connect_ms,
                handshake_ms: None,
                sni: None,
                peer_cert_sha256: None,
            },
        )),
        PreparedTransport::Tls(config) => {
            attempt.handshake();
            let revocation =
                endpoint
                    .revocation_verifier
                    .as_ref()
                    .map(|verifier| tls::RevocationCheck {
                        verifier: std::sync::Arc::clone(verifier),
                        network: crate::RevocationNetwork::new(
                            options.binding.clone(),
                            endpoint.connection_guard.clone(),
                        ),
                        deadline,
                        counters: endpoint.counters(),
                        endpoint_identity: std::sync::Arc::clone(endpoint.log_identity()),
                        peer_addr,
                    });
            let hs_started = tokio::time::Instant::now();
            let (transport, peer_cert_sha256) = config
                .connect_with_digest(tcp_stream, revocation.as_ref())
                .await?;
            let handshake_ms =
                Some(u64::try_from(hs_started.elapsed().as_millis()).unwrap_or(u64::MAX));
            Ok(transport.with_handshake_telemetry(crate::telemetry::HandshakeTelemetry {
                local_addr,
                connect_ms,
                handshake_ms,
                sni: config.sni_name().map(str::to_owned),
                peer_cert_sha256,
            }))
        }
        PreparedTransport::Psk(config) => {
            attempt.handshake();
            let hs_started = tokio::time::Instant::now();
            let stream = config.connect(address, tcp_stream).await?;
            let handshake_ms =
                Some(u64::try_from(hs_started.elapsed().as_millis()).unwrap_or(u64::MAX));
            let details = crate::TlsDetails::from_ssl(stream.ssl());
            Ok(BoxedTransport::new(stream)
                .with_tls_details(details)
                .with_handshake_telemetry(crate::telemetry::HandshakeTelemetry {
                    local_addr,
                    connect_ms,
                    handshake_ms,
                    sni: config.sni_name().map(str::to_owned),
                    peer_cert_sha256: None,
                }))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn connect_timeout_bounds_a_stalled_tls_handshake() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            PreparedTransport::Tls(
                crate::TlsClientConfig::prepare(
                    "localhost",
                    None,
                    crate::CertificateTrust::Platform,
                    None,
                    crate::CertificateVerification::DisabledForDevelopment,
                )
                .unwrap(),
            ),
            false,
            None,
            ConnectOptions::default().with_timeout(Duration::from_secs(1)),
        );
        // The peer accepts TCP and never answers the ClientHello.
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            received
        });
        let started = tokio::time::Instant::now();
        let error = match establish_stream(&endpoint).await {
            Ok(_) => panic!("setup completed without a TLS handshake"),
            Err(error) => error,
        };
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(error.is::<tokio::time::error::Elapsed>(), "unexpected setup error: {error:#}");
        assert_eq!(endpoint.counters().snapshot().connection_timeouts, 1);
        assert!(!peer.await.unwrap().is_empty(), "TLS must start before the timeout");
    }
}
