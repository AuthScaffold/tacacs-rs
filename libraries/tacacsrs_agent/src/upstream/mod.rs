//! Service adapters for prepared upstream catalogs and TACACS+ exchanges.
//!
//! Networking owns route selection, circuits, reconnect serialization, and the
//! conservative retry executor. The agent projects canonical configuration and
//! retains admission, source metadata, health, and local service policy.
//!
//! # Transport selection
//!
//! Each [`tacacsrs_config::TacacsPlusServer`] contains the YANG model fields
//! that select the transport for the TACACS+ server connection:
//!
//! | Security | Transport |
//! |----------|-----------|
//! | `shared-secret` only | Plain TCP |
//! | No TLS fields and no `shared-secret` | Plain TCP without TACACS+ obfuscation |
//! | `client-identity` / `server-authentication` (certificate) | mTLS (X.509) |
//! | `client-identity` with `tls13-epsk` | TLS-PSK |
//!
//! # Connection reuse
//!
//! Each endpoint has one adaptive client shared by all operations. It caches
//! a TCP/TLS connection when both peers negotiate single-connection mode.
//! Otherwise, each session opens a dedicated connection. Circuits and active
//! routes remain per operation. Prepared endpoint identities control cache
//! reuse across published catalogs.

mod admission;
mod attempt;
mod connection;
pub(crate) mod ingress;
pub(crate) mod manager;
mod network;
mod proxy_transport;
mod revocation;
mod router;
pub(crate) mod telemetry;

pub(crate) use connection::UpstreamAttempt;
#[cfg(test)]
pub(crate) use connection::{UpstreamConnection, UpstreamConnector};
pub(crate) use attempt::{UpstreamRequestError, classify_binding_failure};
pub(crate) use admission::{AdmissionError, AdmissionPermit};
pub(crate) use network::NetworkUpstreamConnector;
pub(crate) use proxy_transport::ProxyTransportSettings;
pub use revocation::UpstreamRevocation;
pub(crate) use router::{OperationRouter, RequestRouting};
pub use tacacsrs_networking::routed::OperationKind;
