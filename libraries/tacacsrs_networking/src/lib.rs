//! TACACS+ client-side transport setup and exchange execution.
//!
//! Run fixed operations through [`TacacsClient::execute`]. Open a
//! [`ClientConversation`] for transparent proxy and interactive use cases. Raw
//! packet codecs are available only to adapter layers that bridge TACACS+
//! connections.
//! Use [`routed::RoutedClient`] to select operation-eligible endpoints and share
//! circuit and reconnect state without an agent or configuration source.
//!
//! Hosts can attach a [`ConnectionGuard`] through [`PreparedEndpoint::with_connection_guard`].
//! Establishment checks each resolved destination before TCP connect and checks the
//! connected socket before TLS or TACACS+ I/O. Endpoint clones share the guard.
//! The host owns listener state and guard-specific interface discovery.
//! Networking resolves local binding resources during each connection. It does not interpret YANG.
//!
//! Certificate TLS validates local and peer authentication dates during each
//! handshake. Established connections continue after those dates expire.
//! Revocation checks also run only during connection establishment.
//!
//! On 32-bit musl, use musl 1.2 or later and compile dependencies with `--cfg=libc_unstable_musl_v1_2` in `RUSTFLAGS`. This selects the 64-bit time ABI required by modern system OpenSSL.
//!
//! Prepare security once, then finalize an endpoint without resolving DNS:
//!
//! ```
//! use tacacsrs_networking::{
//!     CertificateTrust, CertificateVerification, ConnectOptions, PreparedEndpoint, PreparedTransport,
//!     ServerAddress, TlsClientConfig,
//! };
//!
//! let tls = TlsClientConfig::prepare(
//!     "server.example", None, CertificateTrust::Platform, None, CertificateVerification::Required,
//! )?;
//! let endpoint = PreparedEndpoint::new(
//!     ServerAddress::new("server.example", 300)?, PreparedTransport::Tls(tls),
//!     true, None, ConnectOptions::default(),
//! );
//! assert_eq!(endpoint.address().port(), 300);
//! # anyhow::Ok(())
//! ```

#[cfg(all(target_os = "linux", target_env = "musl", target_pointer_width = "32"))]
const _: () = assert!(
    std::mem::size_of::<libc::time_t>() == 8,
    "32-bit musl requires musl 1.2+ and RUSTFLAGS=--cfg=libc_unstable_musl_v1_2 for the OpenSSL time ABI"
);

mod client;
pub mod admission;
mod congestion;
mod pool;
mod deadline;
mod codec;
mod endpoint;
mod preparation_payload;
mod establish;
mod exchange_error;
mod destination;
mod binding;
pub mod retry;
pub mod revocation;
pub mod routed;
mod scheduler;
mod indexed_fifo;
mod connection;
mod session;
mod single_connect;
mod telemetry;
mod transport;
mod statistics;
mod transport_observation;

#[cfg(test)]
mod complexity;

#[cfg(test)]
mod model_check;

pub use client::TacacsClient;
pub use pool::{
    CongestionControl, ConnectionSelection, DEFAULT_MAX_CONNECTIONS_PER_SERVER,
    DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION, MAX_CONNECTIONS_PER_SERVER_LIMIT, PoolOptions,
};
pub use scheduler::{
    DEFAULT_OPERATION_WEIGHTS, OperationWeights, PhysicalSocketBudget, SharedOperationWeights,
    SmoothWrr,
};
pub use telemetry::classify_exchange_fault;
pub use statistics::{
    ConnectionDetails, DiagnosticsSnapshot, DisconnectReason, OperationStatistics, ServerCounters,
    StatisticsSnapshot, TlsDetails,
};
pub use deadline::{DeadlineElapsed, ExchangeDeadline, ExecutionBudget, RequestDeadline};
pub use codec::{
    DecodedFrame, FrameBodyLengthExceeded, FrameDecoder, FramePolicy, PacketBodyLimit,
    PacketReadResult, PacketReader, PacketWriteResult, PacketWriter, WireObfuscation,
};
pub use endpoint::{ConnectionGuard, PreparedEndpoint};
pub use preparation_payload::{PreparationPayload, PreparationPayloadLedger};
pub use destination::ServerAddress;
pub use binding::{BindingPolicy, LocalBinding, SourceBinding};
pub use transport::tls::{
    CertificateIdentity, CertificateTrust, CertificateVerification, PrivateKeyEncoding,
    TlsClientConfig, asn1_system_time,
};
pub use revocation::{
    DistributionPointPattern, DistributionPointUrl, RevocationDecision, RevocationEnforcement,
    RevocationNetwork, RevocationRejection, RevocationRejectionKind, RevocationSettings,
    RevocationVerifier, VerifiedPath,
};
pub use transport::tls_psk::{PskClientConfig, PskHash, PskDheGroup};
pub use establish::{ConnectOptions, ConnectPreflight, PreparedTransport};
pub use exchange_error::{FixedExchangeError, PacketNotSent, TransmissionState};
pub use connection::failure::ConnectionFailure;
pub use session::{ClientConversation, InvalidConversationRequest};
pub use transport_observation::{ObservedTransport, TransportEpoch, TransportOrigin, TransportPhase};
pub(crate) use transport_observation::TransportObservation;
