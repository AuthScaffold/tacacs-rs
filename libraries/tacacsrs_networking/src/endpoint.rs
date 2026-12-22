//! Connection-ready values derived from authoritative configuration.
//!
//! Prepared endpoints own native TLS contexts and protected credential bytes.
//! They are not a configuration schema and do not retain the source snapshot.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tacacsrs_secrets::SecretBytes;

use crate::establish::{ConnectOptions, PreparedTransport};

pub(crate) type PoolLogIdentity =
    Arc<std::sync::RwLock<Arc<tacacsrs_logging::EndpointLogIdentity>>>;

/// Host-owned checks for resolved and connected TCP destinations.
///
/// Guards must be thread-safe and must not perform network I/O. Endpoint clones
/// share the guard so listener state can change without rewriting configuration.
pub trait ConnectionGuard: Send + Sync {
    /// Checks one resolved destination immediately before a connection attempt.
    ///
    /// # Errors
    ///
    /// Returns an error when the destination or current host state is not permitted.
    fn check_destination(&self, destination: SocketAddr) -> anyhow::Result<()>;

    /// Checks the connected socket before TLS or TACACS+ I/O.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket or current host state is not permitted.
    fn check_connected(&self, peer: SocketAddr, local: SocketAddr) -> anyhow::Result<()>;

    /// Classifies an error returned by [`Self::check_destination`] or
    /// [`Self::check_connected`] into an operational [`FaultCode`](tacacsrs_logging::FaultCode).
    ///
    /// Defaults to any explicit [`FaultCode`](tacacsrs_logging::FaultCode) already carried on
    /// `error`, or [`FaultCode::ConnectionGuardRejected`](tacacsrs_logging::FaultCode::ConnectionGuardRejected).
    fn classify_rejection(&self, error: &anyhow::Error) -> tacacsrs_logging::FaultCode {
        tacacsrs_logging::FaultCode::from_error(error)
            .unwrap_or(tacacsrs_logging::FaultCode::ConnectionGuardRejected)
    }
}

/// An immutable endpoint with validated native transport material.
///
/// Callers supply a structured address, prepared transport, and protected packet key.
/// Clones share native contexts but not connection or session state.
#[derive(Clone)]
pub struct PreparedEndpoint {
    pub(crate) address: crate::ServerAddress,
    pub(crate) single_connection: bool,
    pub(crate) supports_accounting: bool,
    pub(crate) obfuscation_key: Option<SecretBytes>,
    pub(crate) transport: PreparedTransport,
    pub(crate) options: ConnectOptions,
    pub(crate) connection_guard: Option<Arc<dyn ConnectionGuard>>,
    pub(crate) revocation_verifier: Option<Arc<dyn crate::RevocationVerifier>>,
    pub(crate) operation_weights: Option<Arc<crate::SharedOperationWeights>>,
    pub(crate) socket_budget: Arc<crate::PhysicalSocketBudget>,
    pub(crate) counters: crate::ServerCounters,
    pub(crate) preparation_payload: crate::PreparationPayload,
    pub(crate) route_payload: crate::PreparationPayload,
    pub(crate) log_identity: Arc<tacacsrs_logging::EndpointLogIdentity>,
    pub(crate) pool_identity: Option<PoolLogIdentity>,
}

impl PreparedEndpoint {
    /// Finalizes an endpoint from one fully prepared transport.
    ///
    /// The packet layer applies `obfuscation_key` when present. This constructor
    /// does not resolve the address or open a connection. Security cannot be replaced.
    ///
    /// ```compile_fail
    /// use tacacsrs_networking::{ConnectOptions, PreparedEndpoint};
    /// let endpoint = PreparedEndpoint::tcp("localhost:49", false, None, ConnectOptions::default());
    /// ```
    ///
    /// ```compile_fail
    /// use tacacsrs_networking::PreparedEndpoint;
    /// fn reselect(endpoint: PreparedEndpoint) {
    ///     endpoint.with_certificate_tls("localhost", None, tacacsrs_networking::CertificateTrust::Platform, None);
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// use tacacsrs_networking::{PreparedEndpoint, PskHash};
    /// fn reselect(endpoint: PreparedEndpoint) {
    ///     endpoint.with_psk("client", b"valid-test-psk-material", PskHash::Sha256, &[], None);
    /// }
    /// ```
    ///
    ///
    ///
    #[must_use]
    pub fn new(
        address: crate::ServerAddress,
        transport: PreparedTransport,
        single_connection: bool,
        obfuscation_key: Option<SecretBytes>,
        options: ConnectOptions,
    ) -> Self {
        let transport_label = match &transport {
            PreparedTransport::Tcp => "tcp",
            PreparedTransport::Tls(cfg)
                if cfg.verification() == crate::CertificateVerification::DisabledForDevelopment =>
            {
                "tls-insecure"
            }
            PreparedTransport::Tls(_) => "tls",
            PreparedTransport::Psk(_) => "psk",
        };
        let client_cert_sha256 = match &transport {
            PreparedTransport::Tls(cfg) => cfg.client_certificate_sha256().map(Arc::from),
            PreparedTransport::Tcp | PreparedTransport::Psk(_) => None,
        };
        let binding = options.local_binding();
        let (source_ip, source_iface) = match binding.source() {
            Some(crate::SourceBinding::Ip(ip)) => (Some(*ip), None),
            Some(crate::SourceBinding::Interface(iface)) => (None, Some(iface.as_str())),
            None => (None, None),
        };
        let mut log_identity =
            tacacsrs_logging::EndpointLogIdentity::new(address.to_string(), transport_label);
        log_identity.vrf = binding.vrf().map(Arc::from);
        log_identity.interface = binding.egress_interface().or(source_iface).map(Arc::from);
        log_identity.source_ip = source_ip;
        log_identity.client_cert_sha256 = client_cert_sha256;

        let max_conns = usize::from(options.pool_options().max_connections().get());
        let socket_budget = crate::PhysicalSocketBudget::new(max_conns);
        let mut counters = crate::ServerCounters::default();
        if single_connection {
            counters.bind_socket_budget(&socket_budget);
        }

        Self {
            address,
            single_connection,
            supports_accounting: true,
            obfuscation_key,
            transport,
            options,
            connection_guard: None,
            revocation_verifier: None,
            operation_weights: None,
            socket_budget,
            counters,
            preparation_payload: crate::PreparationPayload::default(),
            route_payload: crate::PreparationPayload::default(),
            log_identity: Arc::new(log_identity),
            pool_identity: None,
        }
    }

    /// Associates a logical configured server name with this prepared endpoint.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<Arc<str>>) -> Self {
        Arc::make_mut(&mut self.log_identity).name = Some(name.into());
        self
    }

    /// Returns the logical server name, if one was configured.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.log_identity.name.as_deref()
    }

    /// Returns the pre-allocated structured logging identity for this endpoint.
    #[must_use]
    pub fn log_identity(&self) -> &Arc<tacacsrs_logging::EndpointLogIdentity> {
        &self.log_identity
    }

    /// Pins the current published pool name for the lifetime of one new socket.
    pub(crate) fn for_dial(&self) -> Self {
        let mut endpoint = self.clone();
        if let Some(identity) = endpoint.pool_identity.take() {
            endpoint.log_identity = identity
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
        }
        endpoint
    }

    /// Records whether the configured server accepts accounting requests.
    ///
    /// When `false`, [`crate::ConnectPreflight::AccountingWatchdog`] is skipped
    /// so authentication-only or authorization-only servers do not receive
    /// unsupported accounting packets.
    #[must_use]
    pub const fn with_supports_accounting(mut self, supports_accounting: bool) -> Self {
        self.supports_accounting = supports_accounting;
        self
    }

    /// Returns whether the configured server accepts accounting requests.
    #[must_use]
    pub const fn supports_accounting(&self) -> bool {
        self.supports_accounting
    }

    /// Overrides the connection preflight policy for clients opened from this endpoint.
    #[must_use]
    pub fn with_preflight(mut self, preflight: crate::ConnectPreflight) -> Self {
        self.options = self.options.with_preflight(preflight);
        self
    }

    /// Returns the configured connection preflight policy.
    #[must_use]
    pub const fn preflight(&self) -> crate::ConnectPreflight {
        self.options.preflight()
    }

    /// Overrides the maximum packet body length accepted when reading replies.
    #[must_use]
    pub fn with_packet_body_limit(mut self, packet_body_limit: crate::PacketBodyLimit) -> Self {
        self.options = self.options.with_packet_body_limit(packet_body_limit);
        self
    }

    pub(crate) fn packet_body_limit(&self) -> crate::PacketBodyLimit {
        self.options.packet_body_limit()
    }

    /// Overrides the per-server connection pool and per-connection wire window options.
    ///
    /// Allocates an isolated [`crate::PhysicalSocketBudget`] for the modified clone so
    /// candidate preparation never mutates a live endpoint's cap before commit.
    #[must_use]
    pub fn with_pool_options(mut self, pool: crate::PoolOptions) -> Self {
        self.options = self.options.with_pool_options(pool);
        self.socket_budget =
            crate::PhysicalSocketBudget::new(usize::from(pool.max_connections().get()));
        if self.single_connection {
            self.counters.bind_socket_budget(&self.socket_budget);
        }
        self
    }

    /// Shares an existing [`crate::PhysicalSocketBudget`] across a re-prepared server identity.
    #[must_use]
    pub fn with_shared_socket_budget(mut self, budget: Arc<crate::PhysicalSocketBudget>) -> Self {
        self.socket_budget = budget;
        if self.single_connection {
            self.counters.bind_socket_budget(&self.socket_budget);
        }
        self
    }

    /// Returns the shared physical socket budget for this endpoint.
    #[must_use]
    pub fn socket_budget(&self) -> Arc<crate::PhysicalSocketBudget> {
        Arc::clone(&self.socket_budget)
    }

    /// Returns the configured per-server connection pool and wire window options.
    #[must_use]
    pub const fn pool_options(&self) -> crate::PoolOptions {
        self.options.pool_options()
    }

    /// Attaches shared work-conserving operation weights used by the endpoint's scheduler.
    #[must_use]
    pub fn with_operation_weights(mut self, weights: Arc<crate::SharedOperationWeights>) -> Self {
        self.operation_weights = Some(weights);
        self
    }

    /// Returns the attached shared operation weights, if any.
    #[must_use]
    pub const fn operation_weights(&self) -> Option<&Arc<crate::SharedOperationWeights>> {
        self.operation_weights.as_ref()
    }

    /// Retains accounting for endpoint strings, keys, and native callback payload.
    #[must_use]
    pub fn with_preparation_payload(mut self, payload: crate::PreparationPayload) -> Self {
        self.preparation_payload = payload;
        self
    }

    /// Returns retained Rust preparation payload, excluding native allocations.
    #[must_use]
    pub fn retained_payload_bytes(&self) -> u64 {
        self.transport_payload_bytes() + self.route_payload.retained_bytes()
    }

    /// Returns the payload shared by all aliases of this transport.
    #[must_use]
    pub fn transport_payload_bytes(&self) -> u64 {
        self.preparation_payload.retained_bytes()
    }

    /// Attaches the independent name reservation for this route.
    #[must_use]
    pub fn with_route_payload(mut self, payload: crate::PreparationPayload) -> Self {
        self.route_payload = payload;
        self
    }

    /// Attaches execution-time host checks without changing the source configuration.
    #[must_use]
    pub fn with_connection_guard(mut self, guard: impl ConnectionGuard + 'static) -> Self {
        self.connection_guard = Some(Arc::new(guard));
        self
    }

    /// Attaches a revocation verifier to certificate TLS connections.
    ///
    /// Each new certificate TLS handshake asks the verifier for a decision.
    /// Established connections are never closed because of revocation state. TCP
    /// and PSK endpoints ignore the verifier. Certificate verification disabled
    /// for development skips the check.
    #[must_use]
    pub fn with_revocation_verifier(
        mut self,
        verifier: Arc<dyn crate::RevocationVerifier>,
    ) -> Self {
        self.revocation_verifier = Some(verifier);
        self
    }

    /// Returns whether a revocation verifier is attached.
    #[must_use]
    pub fn has_revocation_verifier(&self) -> bool {
        self.revocation_verifier.is_some()
    }

    /// Returns whether this endpoint uses certificate TLS with verification enabled.
    #[must_use]
    pub fn verifies_server_certificate(&self) -> bool {
        matches!(&self.transport, PreparedTransport::Tls(config) if config.verification() == crate::CertificateVerification::Required)
    }

    /// Returns the prepared host and port without resolving DNS.
    #[must_use]
    pub fn address(&self) -> &crate::ServerAddress {
        &self.address
    }

    /// Returns the counter owner shared by this endpoint's clones and connections.
    #[must_use]
    pub fn counters(&self) -> crate::ServerCounters {
        self.counters.clone()
    }

    /// Returns whether this endpoint requests TACACS+ single-connection mode.
    #[must_use]
    pub const fn single_connection(&self) -> bool {
        self.single_connection
    }

    /// Returns the TCP connection timeout, if one was prepared.
    #[must_use]
    pub const fn connection_timeout(&self) -> Option<Duration> {
        self.options.timeout()
    }

    /// Returns the derived local TCP constraints.
    #[must_use]
    pub fn local_binding(&self) -> &crate::LocalBinding {
        self.options.local_binding()
    }

    /// Returns the SHA-256 fingerprint of the prepared TLS client certificate.
    ///
    /// The value is the lowercase hex digest of the DER certificate. It is public
    /// data and identifies which certificate the endpoint presents. The value is
    /// `None` for TCP, PSK, and TLS endpoints without a client certificate.
    #[must_use]
    pub fn client_certificate_sha256(&self) -> Option<String> {
        match &self.transport {
            PreparedTransport::Tls(config) => config.client_certificate_sha256(),
            PreparedTransport::Tcp | PreparedTransport::Psk(_) => None,
        }
    }

    pub(crate) fn validate_client_certificate_dates(&self) -> anyhow::Result<()> {
        match &self.transport {
            PreparedTransport::Tls(config) => config.validate_client_certificate_dates(),
            PreparedTransport::Tcp | PreparedTransport::Psk(_) => Ok(()),
        }
    }

    pub(crate) const fn security_label(&self) -> &'static str {
        match self.transport {
            PreparedTransport::Tls(_) | PreparedTransport::Psk(_) => "tls",
            PreparedTransport::Tcp if self.obfuscation_key.is_some() => "obfuscation",
            PreparedTransport::Tcp => "plain-tcp",
        }
    }
}

impl fmt::Debug for PreparedEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedEndpoint")
            .field("address", &self.address)
            .field("single_connection", &self.single_connection)
            .field("security", &self.security_label())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertificateTrust, TlsClientConfig, PskClientConfig, PskHash};

    struct DenyConnection;

    impl ConnectionGuard for DenyConnection {
        fn check_destination(&self, _: SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("blocked test destination")
        }

        fn check_connected(&self, _: SocketAddr, _: SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("blocked test connection")
        }
    }

    #[tokio::test]
    async fn rejected_destination_never_connects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        )
        .with_connection_guard(DenyConnection);
        let result = crate::establish::establish_stream(&endpoint).await;
        assert!(result.is_err(), "execution must enforce the destination guard");
        assert!(tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err());
    }

    struct RejectConnected;

    impl ConnectionGuard for RejectConnected {
        fn check_destination(&self, _: SocketAddr) -> anyhow::Result<()> {
            Ok(())
        }
        fn check_connected(&self, _: SocketAddr, _: SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("host state changed before the connection completed")
        }
    }

    #[tokio::test]
    async fn post_connect_rejection_sends_no_plain_tls_or_psk_bytes() {
        use tokio::io::AsyncReadExt;

        for security in ["plain", "tls", "psk"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let transport = match security {
                "tls" => PreparedTransport::Tls(
                    TlsClientConfig::prepare(
                        "localhost",
                        None,
                        CertificateTrust::Platform,
                        None,
                        crate::CertificateVerification::Required,
                    )
                    .unwrap(),
                ),
                "psk" => PreparedTransport::Psk(
                    PskClientConfig::prepare(
                        "client",
                        b"valid-test-psk-material",
                        PskHash::Sha256,
                        &[],
                        None,
                    )
                    .unwrap(),
                ),
                _ => PreparedTransport::Tcp,
            };
            let endpoint = PreparedEndpoint::new(
                listener.local_addr().unwrap().try_into().unwrap(),
                transport,
                false,
                None,
                ConnectOptions::default(),
            )
            .with_connection_guard(RejectConnected);
            tokio::time::timeout(Duration::from_secs(2), async {
                let (accepted, opened) =
                    tokio::join!(listener.accept(), crate::establish::establish_stream(&endpoint));
                assert!(opened.is_err(), "guard must reject {security}");
                let (mut stream, _) = accepted.unwrap();
                let mut byte = [0];
                assert_eq!(
                    stream.read(&mut byte).await.unwrap(),
                    0,
                    "{security} must send no bytes"
                );
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn explicit_endpoint_needs_no_source_model_or_network_io() {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:1", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            false,
            Some(SecretBytes::new(b"private-key".to_vec())),
            ConnectOptions::default(),
        );
        assert_eq!(endpoint.address().to_string(), "127.0.0.1:1");
        assert!(!endpoint.single_connection());
        assert_eq!(endpoint.connection_timeout(), None);
        assert!(!format!("{endpoint:?}").contains("private-key"));
        crate::TacacsClient::connect_prepared(endpoint)
            .await
            .unwrap();
    }
}
