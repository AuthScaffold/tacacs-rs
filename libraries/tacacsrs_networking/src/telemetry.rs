//! Cold-path structured operational telemetry and fault classification for networking.
//!
//! All logging helpers in this module are marked `#[cold]` and `#[inline(never)]`
//! so structured field serialization stays off the hot packet and routing paths.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tacacsrs_logging::{ConnectionLogFields, EndpointLogIdentity, FaultCode, JsonField, TlsLogFields};

use crate::exchange_error::ProtocolFailure;
use crate::routed::{ConnectionRetirementReason, OperationKind};
use crate::statistics::{CertificateFailure, ServerCounters};
use crate::{ConnectionFailure, DeadlineElapsed};

/// Classifies an establishment, transport, or exchange error into a stable [`FaultCode`].
#[must_use]
pub fn classify_exchange_fault(error: &anyhow::Error) -> FaultCode {
    if let Some(tls_fault) = crate::statistics::classify_tls_fault(error) {
        return tls_fault;
    }
    for cause in error.chain() {
        if cause.is::<DeadlineElapsed>() || cause.is::<tokio::time::error::Elapsed>() {
            return FaultCode::ServerTimeout;
        }
        if cause.is::<ProtocolFailure>() {
            return FaultCode::ProtocolReplyInvalid;
        }
        if cause.is::<CertificateFailure>() {
            return FaultCode::TlsClientCertInvalid;
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            return match io_err.kind() {
                io::ErrorKind::ConnectionRefused => FaultCode::TcpConnectRefused,
                io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkDown => FaultCode::TcpConnectUnreachable,
                io::ErrorKind::TimedOut => FaultCode::TcpConnectTimeout,
                io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe => FaultCode::ConnClosedMidFlight,
                _ => FaultCode::TcpConnectFailed,
            };
        }
    }
    let text = format!("{error:#}");
    if text.contains("multiplexed TACACS+ connection closed") || error.is::<ConnectionFailure>() {
        return FaultCode::ConnClosedMidFlight;
    }
    if text.contains("blocked") || text.contains("guard") || text.contains("not permitted") {
        return FaultCode::ConnectionGuardRejected;
    }
    if text.contains("resolve") || text.contains("DNS") {
        return FaultCode::DnsResolveFailed;
    }
    if text.contains("did not complete within") {
        return FaultCode::TcpConnectTimeout;
    }
    if text.contains("PSK") {
        return FaultCode::TlsPskHandshakeFailed;
    }
    FaultCode::TcpConnectFailed
}

#[derive(Clone, Default)]
pub(crate) struct HandshakeTelemetry {
    pub(crate) local_addr: Option<SocketAddr>,
    pub(crate) connect_ms: u64,
    pub(crate) handshake_ms: Option<u64>,
    pub(crate) sni: Option<String>,
    pub(crate) peer_cert_sha256: Option<String>,
}

#[cold]
#[inline(never)]
pub(crate) fn log_connection_established(
    endpoint: &EndpointLogIdentity,
    counters: Option<&ServerCounters>,
    meta: Option<&HandshakeTelemetry>,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    let server = endpoint.server_fields(peer);
    let conn = ConnectionLogFields {
        id: conn_id,
        mode: "upstream",
        local_addr: meta.and_then(|m| m.local_addr),
        single_connect: None,
        active_sessions: None,
        sessions_served: None,
        age_ms: None,
    };
    let connect_ms = meta.map_or(0, |m| m.connect_ms);
    let handshake_ms = meta.and_then(|m| m.handshake_ms);

    if let Some(tls_details) = details.and_then(|d| d.tls.as_ref()) {
        let tls = TlsLogFields {
            version: Some(tls_details.version.as_str()),
            cipher: tls_details.cipher.as_deref(),
            sni: meta.and_then(|m| m.sni.as_deref()),
            peer_cert_sha256: meta.and_then(|m| m.peer_cert_sha256.as_deref()),
            client_cert_sha256: endpoint.client_cert_sha256.as_deref(),
        };
        tracing::info!(
            event = "upstream.connection.established",
            code = "CONN_ESTABLISHED",
            server = %JsonField(&server),
            conn = %JsonField(&conn),
            tls = %JsonField(&tls),
            connect_ms,
            handshake_ms,
            "Connected to TACACS+ server"
        );
    } else {
        tracing::info!(
            event = "upstream.connection.established",
            code = "CONN_ESTABLISHED",
            server = %JsonField(&server),
            conn = %JsonField(&conn),
            connect_ms,
            "Connected to TACACS+ server"
        );
    }
}

#[cold]
#[inline(never)]
pub(crate) fn log_connection_failed(
    endpoint: &EndpointLogIdentity,
    peer_addr: Option<SocketAddr>,
    elapsed: Duration,
    is_tls: bool,
    error: &anyhow::Error,
) {
    let mut code = classify_exchange_fault(error);
    if is_tls && code == FaultCode::ServerTimeout {
        code = FaultCode::TlsHandshakeTimeout;
    } else if !is_tls && code == FaultCode::ServerTimeout {
        code = FaultCode::TcpConnectTimeout;
    }
    let server = endpoint.server_fields(peer_addr);
    #[allow(clippy::cast_possible_truncation)]
    let duration_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
    tracing::warn!(
        event = "upstream.connection.failed",
        code = code.as_str(),
        server = %JsonField(&server),
        duration_ms,
        error = %format_args!("{error:#}"),
        "Failed to establish TACACS+ server connection"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn log_single_connect_negotiated(
    endpoint: Option<&EndpointLogIdentity>,
    counters: Option<&ServerCounters>,
    supported: bool,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    let state_label = if supported {
        "supported"
    } else {
        "not_supported"
    };
    let conn = ConnectionLogFields {
        id: conn_id,
        mode: "multiplexed",
        local_addr: None,
        single_connect: Some(state_label),
        active_sessions: None,
        sessions_served: None,
        age_ms: None,
    };
    if let Some(endpoint) = endpoint {
        let server = endpoint.server_fields(peer);
        if supported {
            tracing::info!(
                event = "upstream.single_connect.negotiated",
                code = "SINGLE_CONNECT_SUPPORTED",
                server = %JsonField(&server),
                conn = %JsonField(&conn),
                "Negotiated TACACS+ single-connection mode"
            );
        } else {
            tracing::warn!(
                event = "upstream.single_connect.negotiated",
                code = "SINGLE_CONNECT_UNSUPPORTED",
                server = %JsonField(&server),
                conn = %JsonField(&conn),
                "TACACS+ server did not echo single-connection flag; closing after initial session"
            );
        }
    } else if supported {
        tracing::info!(
            event = "upstream.single_connect.negotiated",
            code = "SINGLE_CONNECT_SUPPORTED",
            conn = %JsonField(&conn),
            "Negotiated TACACS+ single-connection mode"
        );
    } else {
        tracing::warn!(
            event = "upstream.single_connect.negotiated",
            code = "SINGLE_CONNECT_UNSUPPORTED",
            conn = %JsonField(&conn),
            "TACACS+ server did not echo single-connection flag; closing after initial session"
        );
    }
}

#[cold]
#[inline(never)]
pub(crate) fn log_multiplexed_closed(
    endpoint: Option<&EndpointLogIdentity>,
    counters: Option<&ServerCounters>,
    active_sessions: usize,
    sessions_served: u64,
    age: Duration,
    clean_reason_code: Option<&'static str>,
    error: Option<&anyhow::Error>,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    #[allow(clippy::cast_possible_truncation)]
    let age_ms = age.as_millis().min(u128::from(u64::MAX)) as u64;
    let conn = ConnectionLogFields {
        id: conn_id,
        mode: "multiplexed",
        local_addr: None,
        single_connect: details.and_then(|d| {
            d.single_connect.map(|s| {
                if s {
                    "supported"
                } else {
                    "not_supported"
                }
            })
        }),
        active_sessions: Some(active_sessions),
        sessions_served: Some(sessions_served),
        age_ms: Some(age_ms),
    };

    if let Some(error) = error {
        let fault = classify_exchange_fault(error);
        if let Some(endpoint) = endpoint {
            let server = endpoint.server_fields(peer);
            tracing::warn!(
                event = "upstream.connection.closed",
                code = fault.as_str(),
                server = %JsonField(&server),
                conn = %JsonField(&conn),
                error = %format_args!("{error:#}"),
                "Multiplexed TACACS+ connection terminated with an error"
            );
        } else {
            tracing::warn!(
                event = "upstream.connection.closed",
                code = fault.as_str(),
                conn = %JsonField(&conn),
                error = %format_args!("{error:#}"),
                "Multiplexed TACACS+ connection terminated with an error"
            );
        }
    } else {
        let code = clean_reason_code.unwrap_or("CONN_RETIRED");
        let msg = if code == "CONN_IDLE_EOF" {
            "Upstream peer closed idle TACACS+ connection"
        } else {
            "Closed retired TACACS+ connection after draining sessions"
        };
        if let Some(endpoint) = endpoint {
            let server = endpoint.server_fields(peer);
            tracing::info!(
                event = "upstream.connection.closed",
                code,
                server = %JsonField(&server),
                conn = %JsonField(&conn),
                "{msg}"
            );
        } else {
            tracing::info!(
                event = "upstream.connection.closed",
                code,
                conn = %JsonField(&conn),
                "{msg}"
            );
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn log_circuit_opened(
    endpoint: &EndpointLogIdentity,
    operation: OperationKind,
    generation: u64,
    reason: &'static str,
) {
    let server = endpoint.server_fields(None);
    tracing::warn!(
        event = "routing.circuit.opened",
        code = "CIRCUIT_OPENED",
        server = %JsonField(&server),
        operation = operation.name(),
        conn.gen = generation,
        reason,
        "Opened operation circuit for TACACS+ server"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn log_circuit_recovered(
    endpoint: &EndpointLogIdentity,
    operation: OperationKind,
    generation: u64,
) {
    let server = endpoint.server_fields(None);
    tracing::info!(
        event = "routing.circuit.recovered",
        code = "CIRCUIT_RECOVERED",
        server = %JsonField(&server),
        operation = operation.name(),
        conn.gen = generation,
        "Recovered operation circuit for TACACS+ server"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn log_preference_changed(
    operation: OperationKind,
    from_server: &EndpointLogIdentity,
    to_server: &EndpointLogIdentity,
    reason: &'static str,
) {
    tracing::info!(
        event = "routing.preference.changed",
        code = "ROUTE_PREFERENCE_CHANGED",
        operation = operation.name(),
        from_server = %JsonField(&from_server.server_fields(None)),
        server = %JsonField(&to_server.server_fields(None)),
        reason,
        "Changed preferred TACACS+ server for operation"
    );
}

#[cold]
#[inline(never)]
pub(crate) fn log_connection_retired(
    endpoint: &EndpointLogIdentity,
    generation: u64,
    reason: ConnectionRetirementReason,
) {
    let server = endpoint.server_fields(None);
    match reason {
        ConnectionRetirementReason::AggregateFailure
        | ConnectionRetirementReason::TransportFailure => {
            tracing::warn!(
                event = "routing.connection.retired",
                code = "CONN_GENERATION_RETIRED",
                server = %JsonField(&server),
                conn.gen = generation,
                reason = reason.as_str(),
                "Retired shared TACACS+ connection generation after failure"
            );
        }
        ConnectionRetirementReason::IdleExpiry
        | ConnectionRetirementReason::ConfigurationRemoved => {
            tracing::info!(
                event = "routing.connection.retired",
                code = "CONN_GENERATION_RETIRED",
                server = %JsonField(&server),
                conn.gen = generation,
                reason = reason.as_str(),
                "Retired TACACS+ connection generation"
            );
        }
    }
}
