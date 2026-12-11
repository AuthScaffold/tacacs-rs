//! Typed operational object fields and zero-double-escape JSON splicing.
//!
//! [`EndpointLogIdentity`] and [`ConnectionLogIdentity`] are constructed once
//! when configuration is prepared or a physical socket is established, keeping
//! request and packet multiplexing hot paths free of allocations and spans.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

static NEXT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

/// Allocates a process-unique monotonic connection identifier (`>= 1`).
#[must_use]
pub fn next_connection_id() -> u64 {
    NEXT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Immutable server and egress binding identity shared by clones of a prepared endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointLogIdentity {
    /// Logical configured server name (e.g. from YANG `name`), if known.
    pub name: Option<Arc<str>>,
    /// Configured `host:port` target before DNS resolution.
    pub addr: Arc<str>,
    /// Prepared transport mode (`"tcp"`, `"tls"`, `"tls-insecure"`, or `"psk"`).
    pub transport: &'static str,
    /// Optional local VRF / network-instance name.
    pub vrf: Option<Arc<str>>,
    /// Optional local egress interface name.
    pub interface: Option<Arc<str>>,
    /// Optional pinned local source IP.
    pub source_ip: Option<IpAddr>,
    /// Optional SHA-256 hex fingerprint of the prepared client certificate.
    pub client_cert_sha256: Option<Arc<str>>,
}

impl EndpointLogIdentity {
    /// Creates an endpoint log identity for `addr` and `transport`.
    #[must_use]
    pub fn new(addr: impl Into<Arc<str>>, transport: &'static str) -> Self {
        Self {
            name: None,
            addr: addr.into(),
            transport,
            vrf: None,
            interface: None,
            source_ip: None,
            client_cert_sha256: None,
        }
    }

    /// Borrowed serializable `server` object view, optionally enriched with a connected `peer_addr`.
    #[must_use]
    pub fn server_fields(&self, peer_addr: Option<SocketAddr>) -> ServerLogFields<'_> {
        ServerLogFields {
            name: self.name.as_deref(),
            addr: &self.addr,
            peer_addr,
            transport: self.transport,
            vrf: self.vrf.as_deref(),
            interface: self.interface.as_deref(),
            source_ip: self.source_ip,
        }
    }
}

/// Physical connection identity stored once per established upstream connection.
#[derive(Debug, Clone)]
pub struct ConnectionLogIdentity {
    /// Shared prepared endpoint identity.
    pub endpoint: Arc<EndpointLogIdentity>,
    /// Process-unique monotonic connection identifier.
    pub conn_id: u64,
    /// Connected remote socket address.
    pub peer_addr: Option<SocketAddr>,
    /// Connected local socket address.
    pub local_addr: Option<SocketAddr>,
    /// Connection mode (`"multiplexed"` or `"dedicated"`).
    pub mode: &'static str,
}

impl ConnectionLogIdentity {
    /// Creates a connection identity for one established transport.
    #[must_use]
    pub fn new(
        endpoint: Arc<EndpointLogIdentity>,
        conn_id: u64,
        peer_addr: Option<SocketAddr>,
        local_addr: Option<SocketAddr>,
        mode: &'static str,
    ) -> Self {
        Self {
            endpoint,
            conn_id,
            peer_addr,
            local_addr,
            mode,
        }
    }

    /// Borrowed serializable `server` object view including `peer_addr`.
    #[must_use]
    pub fn server_fields(&self) -> ServerLogFields<'_> {
        self.endpoint.server_fields(self.peer_addr)
    }

    /// Borrowed serializable `conn` object view.
    #[must_use]
    pub fn conn_fields(&self) -> ConnectionLogFields<'_> {
        ConnectionLogFields {
            id: self.conn_id,
            mode: self.mode,
            local_addr: self.local_addr,
            single_connect: None,
            active_sessions: None,
            pending_replies: None,
            late_replies_ignored: None,
            sessions_served: None,
            age_ms: None,
        }
    }
}

/// Serializable `server` object included on upstream, TLS, CRL, and routing events.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ServerLogFields<'a> {
    /// Logical server name when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    /// Configured `host:port` address.
    pub addr: &'a str,
    /// Connected or attempted resolved socket address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_addr: Option<SocketAddr>,
    /// Transport security mode (`"tcp"`, `"tls"`, `"tls-insecure"`, `"psk"`).
    pub transport: &'a str,
    /// Configured VRF / network-instance name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrf: Option<&'a str>,
    /// Configured egress network interface.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<&'a str>,
    /// Configured local source IP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
}

/// Serializable `conn` object included on connection lifecycle events.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ConnectionLogFields<'a> {
    /// Monotonic connection identifier.
    pub id: u64,
    /// Connection multiplexing mode (`"multiplexed"` or `"dedicated"`).
    pub mode: &'a str,
    /// Local bound socket address if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<SocketAddr>,
    /// Negotiated single-connection capability (`"supported"` or `"not_supported"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub single_connect: Option<&'a str>,
    /// Active sessions at the moment of the event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<usize>,
    /// Sessions with an in-flight request awaiting a server reply at the moment of the event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_replies: Option<usize>,
    /// Late server replies ignored after session completion or timeout over the connection's lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub late_replies_ignored: Option<u64>,
    /// Total sessions served over the connection's lifetime.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions_served: Option<u64>,
    /// Connection age in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_ms: Option<u64>,
}

/// Serializable `tls` object included on TLS and PSK connection events.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TlsLogFields<'a> {
    /// Negotiated TLS protocol version (e.g. `"TLSv1.3"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<&'a str>,
    /// Negotiated cipher suite name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<&'a str>,
    /// Server Name Indication sent during the handshake, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<&'a str>,
    /// SHA-256 fingerprint of the peer server certificate, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_cert_sha256: Option<&'a str>,
    /// SHA-256 fingerprint of the client certificate, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert_sha256: Option<&'a str>,
}

/// Serializable `cert` object included on certificate and CRL revocation events.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct CertLogFields<'a> {
    /// Certificate subject summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<&'a str>,
    /// Certificate issuer summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<&'a str>,
    /// Hex-encoded certificate serial number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<&'a str>,
    /// Hex-encoded SHA-256 digest of the certificate DER.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<&'a str>,
}

/// Serializable `crl` object included on CRL fetch, verification, and decision events.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct CrlLogFields<'a> {
    /// CRL distribution point URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<&'a str>,
    /// Enforcement policy (`"hard-fail"`, `"soft-fail"`, `"warn-only"`, `"off"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<&'a str>,
    /// CRL `thisUpdate` formatted as UTC RFC 3339, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_update: Option<&'a str>,
    /// CRL `nextUpdate` formatted as UTC RFC 3339, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_update: Option<&'a str>,
    /// Retry backoff delay in milliseconds after a failed or stale fetch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
}

/// Per-operation failure evidence included in aggregate retirement logs.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct OperationEvidenceLogFields<'a> {
    /// Failure kind (`"server-timeout"` or `"server-error"`).
    pub kind: &'a str,
    /// Milliseconds elapsed since the failure was recorded.
    pub age_ms: u64,
}

/// Per-operation breakdown included when aggregate failures retire a shared connection.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AggregateEvidenceLogFields<'a> {
    /// Authentication failure evidence if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<OperationEvidenceLogFields<'a>>,
    /// Authorization failure evidence if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<OperationEvidenceLogFields<'a>>,
    /// Accounting failure evidence if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accounting: Option<OperationEvidenceLogFields<'a>>,
}

thread_local! {
    static JSON_CAPTURE_ACTIVE: Cell<bool> = const { Cell::new(false) };
    static RAW_JSON_HANDOFF: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

pub(crate) struct CaptureGuard {
    previous: bool,
}

impl CaptureGuard {
    pub(crate) fn enter() -> Self {
        let previous = JSON_CAPTURE_ACTIVE.with(|active| active.replace(true));
        RAW_JSON_HANDOFF.with(|slot| {
            if let Some(mut buf) = slot.borrow_mut().take() {
                buf.clear();
            }
        });
        Self { previous }
    }
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        JSON_CAPTURE_ACTIVE.with(|active| active.set(self.previous));
    }
}

pub(crate) fn take_raw_json_handoff() -> Option<Vec<u8>> {
    RAW_JSON_HANDOFF.with(|slot| slot.borrow_mut().take())
}

/// Wraps a [`Serialize`] value so `tracing` events splice it directly as raw JSON.
///
/// Use with `%` in `tracing` macros, for example `server = %JsonField(&fields)`.
/// When [`crate::CompactJsonLayer`] visits the event, the serialized JSON bytes
/// are spliced directly without string double-escaping. Other `tracing`
/// subscribers receive the compact JSON text via [`fmt::Display`].
pub struct JsonField<'a, T: ?Sized>(pub &'a T);

impl<T: Serialize + ?Sized> fmt::Display for JsonField<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let capture = JSON_CAPTURE_ACTIVE.with(Cell::get);
        if capture {
            let mut bytes = Vec::with_capacity(128);
            if serde_json::to_writer(&mut bytes, self.0).is_ok() {
                RAW_JSON_HANDOFF.with(|slot| {
                    *slot.borrow_mut() = Some(bytes);
                });
                return Ok(());
            }
        }
        let rendered = serde_json::to_string(self.0).map_err(|_| fmt::Error)?;
        formatter.write_str(&rendered)
    }
}

impl<T: Serialize + ?Sized> fmt::Debug for JsonField<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}
