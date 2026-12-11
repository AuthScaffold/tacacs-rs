//! Cold-path structured operational telemetry and fault classification for networking.
//!
//! All logging helpers in this module are marked `#[cold]` and `#[inline(never)]`
//! so structured field serialization stays off the hot packet and routing paths.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tacacsrs_logging::{
    AggregateEvidenceLogFields, ConnectionLogFields, EndpointLogIdentity, FaultClassified,
    FaultCode, JsonField, OperationEvidenceLogFields, TlsLogFields,
};

use crate::exchange_error::{PacketNotSent, ProtocolFailure};
use crate::routed::{ConnectionRetirementReason, OperationFailureKind, OperationKind};
use crate::statistics::{CertificateFailure, ServerCounters};
use crate::{ConnectionFailure, DeadlineElapsed, InvalidConversationRequest};

/// Extracts the operational [`FaultCode`] classified at the error's origin.
///
/// Subsystems and injected collaborators (`ConnectionGuard`, `RevocationVerifier`,
/// DNS resolution, TCP binding, TLS/PSK handshakes, and packet/session codecs)
/// attach structured [`FaultCode`] metadata or typed [`FaultClassified`] errors at
/// the failure boundary so classification never inspects rendered error text.
#[must_use]
pub fn classify_exchange_fault(error: &anyhow::Error) -> FaultCode {
    if let Some(code) = FaultCode::from_error(error) {
        return code;
    }
    for cause in error.chain() {
        if let Some(protocol) = cause.downcast_ref::<ProtocolFailure>() {
            return protocol.fault_code();
        }
        if let Some(unsent) = cause.downcast_ref::<PacketNotSent>() {
            return unsent.fault_code();
        }
        if let Some(deadline) = cause.downcast_ref::<DeadlineElapsed>() {
            return deadline.fault_code();
        }
        if cause.is::<tokio::time::error::Elapsed>() {
            return FaultCode::ServerTimeout;
        }
        if let Some(invalid_req) = cause.downcast_ref::<InvalidConversationRequest>() {
            return invalid_req.fault_code();
        }
        if cause.is::<CertificateFailure>() {
            return FaultCode::TlsClientCertInvalid;
        }
    }
    if let Some(tls_fault) = crate::statistics::classify_tls_fault(error) {
        return tls_fault;
    }
    for cause in error.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            return classify_io_fault(io_err);
        }
    }
    if let Some(delivered) = error.downcast_ref::<ConnectionFailure>() {
        return delivered.fault_code();
    }
    FaultCode::TcpConnectFailed
}

fn classify_io_fault(io_err: &io::Error) -> FaultCode {
    match io_err.kind() {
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
    }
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
        pending_replies: None,
        late_replies_ignored: None,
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
        pending_replies: None,
        late_replies_ignored: None,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MultiplexedCloseReason {
    IdleEof,
    Retired,
    SingleConnectUnsupported,
    SingleConnectNegotiationAborted,
    ForceAborted,
}

impl MultiplexedCloseReason {
    const fn code_and_message(self) -> (&'static str, &'static str, bool) {
        match self {
            Self::IdleEof => (
                "CONN_IDLE_EOF",
                "Upstream peer closed idle TACACS+ connection",
                false,
            ),
            Self::Retired => (
                "CONN_RETIRED",
                "Closed retired TACACS+ connection after draining sessions",
                false,
            ),
            Self::SingleConnectUnsupported => (
                "CONN_SINGLE_CONNECT_COMPLETE",
                "Closed TACACS+ connection after single-session exchange",
                false,
            ),
            Self::SingleConnectNegotiationAborted => (
                "SINGLE_CONNECT_NEGOTIATION_ABORTED",
                "Closed TACACS+ connection after initial single-connection request ended without a reply",
                true,
            ),
            Self::ForceAborted => (
                "CONN_FORCE_ABORTED",
                "Aborted retired TACACS+ connection before active sessions drained",
                true,
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct MultiplexedCloseMetrics {
    pub(crate) active_sessions: usize,
    pub(crate) pending_replies: usize,
    pub(crate) late_replies_ignored: u64,
    pub(crate) sessions_served: u64,
    pub(crate) age: Duration,
}

#[cold]
#[inline(never)]
pub(crate) fn log_multiplexed_closed(
    endpoint: Option<&EndpointLogIdentity>,
    counters: Option<&ServerCounters>,
    metrics: MultiplexedCloseMetrics,
    clean_reason: Option<MultiplexedCloseReason>,
    error: Option<&anyhow::Error>,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    #[allow(clippy::cast_possible_truncation)]
    let age_ms = metrics.age.as_millis().min(u128::from(u64::MAX)) as u64;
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
        active_sessions: Some(metrics.active_sessions),
        pending_replies: Some(metrics.pending_replies),
        late_replies_ignored: (metrics.late_replies_ignored > 0)
            .then_some(metrics.late_replies_ignored),
        sessions_served: Some(metrics.sessions_served),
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
        let (code, msg, is_warn) = clean_reason
            .unwrap_or(MultiplexedCloseReason::Retired)
            .code_and_message();
        match (endpoint, is_warn) {
            (Some(endpoint), true) => {
                let server = endpoint.server_fields(peer);
                tracing::warn!(
                    event = "upstream.connection.closed",
                    code,
                    server = %JsonField(&server),
                    conn = %JsonField(&conn),
                    "{msg}"
                );
            }
            (Some(endpoint), false) => {
                let server = endpoint.server_fields(peer);
                tracing::info!(
                    event = "upstream.connection.closed",
                    code,
                    server = %JsonField(&server),
                    conn = %JsonField(&conn),
                    "{msg}"
                );
            }
            (None, true) => {
                tracing::warn!(
                    event = "upstream.connection.closed",
                    code,
                    conn = %JsonField(&conn),
                    "{msg}"
                );
            }
            (None, false) => {
                tracing::info!(
                    event = "upstream.connection.closed",
                    code,
                    conn = %JsonField(&conn),
                    "{msg}"
                );
            }
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn log_packet_rejected(
    endpoint: Option<&EndpointLogIdentity>,
    counters: Option<&ServerCounters>,
    session_id: u32,
    body_bounds: Option<(u32, u32)>,
    msg: &'static str,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
    match (endpoint, body_bounds) {
        (Some(endpoint), Some((body_length, max_length))) => {
            let server = endpoint.server_fields(peer);
            tracing::warn!(
                event = "upstream.packet.rejected",
                code = FaultCode::ProtocolFrameInvalid.as_str(),
                server = %JsonField(&server),
                conn.id = conn_id,
                session_id = %correlation,
                body_length,
                max_length,
                "{msg}"
            );
        }
        (Some(endpoint), None) => {
            let server = endpoint.server_fields(peer);
            tracing::warn!(
                event = "upstream.packet.rejected",
                code = FaultCode::ProtocolFrameInvalid.as_str(),
                server = %JsonField(&server),
                conn.id = conn_id,
                session_id = %correlation,
                "{msg}"
            );
        }
        (None, Some((body_length, max_length))) => {
            tracing::warn!(
                event = "upstream.packet.rejected",
                code = FaultCode::ProtocolFrameInvalid.as_str(),
                conn.id = conn_id,
                session_id = %correlation,
                body_length,
                max_length,
                "{msg}"
            );
        }
        (None, None) => {
            tracing::warn!(
                event = "upstream.packet.rejected",
                code = FaultCode::ProtocolFrameInvalid.as_str(),
                conn.id = conn_id,
                session_id = %correlation,
                "{msg}"
            );
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn log_packet_discarded(
    endpoint: Option<&EndpointLogIdentity>,
    counters: Option<&ServerCounters>,
    event: &'static str,
    fault: FaultCode,
    session_id: Option<u32>,
    error: &dyn std::fmt::Display,
    msg: &'static str,
) {
    let details = counters.and_then(ServerCounters::connection_details);
    let conn_id = details.map_or(0, |d| d.id);
    let peer = details.and_then(|d| d.peer);
    let correlation = session_id.map(tacacsrs_protocol::header::wire_correlation);
    match (endpoint, correlation) {
        (Some(endpoint), Some(correlation)) => {
            let server = endpoint.server_fields(peer);
            tracing::warn!(
                event,
                code = fault.as_str(),
                server = %JsonField(&server),
                conn.id = conn_id,
                session_id = %correlation,
                error = %error,
                "{msg}"
            );
        }
        (Some(endpoint), None) => {
            let server = endpoint.server_fields(peer);
            tracing::warn!(
                event,
                code = fault.as_str(),
                server = %JsonField(&server),
                conn.id = conn_id,
                error = %error,
                "{msg}"
            );
        }
        (None, Some(correlation)) => {
            tracing::warn!(
                event,
                code = fault.as_str(),
                conn.id = conn_id,
                session_id = %correlation,
                error = %error,
                "{msg}"
            );
        }
        (None, None) => {
            tracing::warn!(
                event,
                code = fault.as_str(),
                conn.id = conn_id,
                error = %error,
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
    cooldown: Duration,
) {
    let server = endpoint.server_fields(None);
    #[allow(clippy::cast_possible_truncation)]
    let cooldown_ms = cooldown.as_millis().min(u128::from(u64::MAX)) as u64;
    tracing::warn!(
        event = "routing.circuit.opened",
        code = "CIRCUIT_OPENED",
        server = %JsonField(&server),
        operation = operation.name(),
        conn.gen = generation,
        cooldown_ms,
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
    cooldown: Option<Duration>,
    transport_epoch: Option<u64>,
    aggregate_evidence: Option<[Option<(OperationFailureKind, u64)>; 3]>,
) {
    let server = endpoint.server_fields(None);
    #[allow(clippy::cast_possible_truncation)]
    let cooldown_ms = cooldown.map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64);
    match reason {
        ConnectionRetirementReason::AggregateFailure => {
            let evidence = aggregate_evidence.map(|entries| AggregateEvidenceLogFields {
                authentication: entries[OperationKind::Authentication.index()].map(
                    |(kind, age_ms)| OperationEvidenceLogFields {
                        kind: kind.as_str(),
                        age_ms,
                    },
                ),
                authorization: entries[OperationKind::Authorization.index()].map(
                    |(kind, age_ms)| OperationEvidenceLogFields {
                        kind: kind.as_str(),
                        age_ms,
                    },
                ),
                accounting: entries[OperationKind::Accounting.index()].map(|(kind, age_ms)| {
                    OperationEvidenceLogFields {
                        kind: kind.as_str(),
                        age_ms,
                    }
                }),
            });
            if let Some(evidence) = &evidence {
                tracing::warn!(
                    event = "routing.connection.retired",
                    code = "CONN_GENERATION_RETIRED",
                    server = %JsonField(&server),
                    conn.gen = generation,
                    transport_epoch,
                    cooldown_ms,
                    reason = reason.as_str(),
                    evidence = %JsonField(evidence),
                    "Retired shared TACACS+ connection generation after aggregate operation failures"
                );
            } else {
                tracing::warn!(
                    event = "routing.connection.retired",
                    code = "CONN_GENERATION_RETIRED",
                    server = %JsonField(&server),
                    conn.gen = generation,
                    transport_epoch,
                    cooldown_ms,
                    reason = reason.as_str(),
                    "Retired shared TACACS+ connection generation after aggregate operation failures"
                );
            }
        }
        ConnectionRetirementReason::TransportFailure => {
            tracing::warn!(
                event = "routing.connection.retired",
                code = "CONN_GENERATION_RETIRED",
                server = %JsonField(&server),
                conn.gen = generation,
                transport_epoch,
                cooldown_ms,
                reason = reason.as_str(),
                "Retired shared TACACS+ connection generation after transport failure"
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CertificateTrust, CertificateVerification, ConnectOptions, ConnectionGuard,
        PreparedEndpoint, PreparedTransport, PskClientConfig, PskHash, TlsClientConfig,
    };

    struct LoopTargetGuard;

    impl ConnectionGuard for LoopTargetGuard {
        fn check_destination(&self, _: SocketAddr) -> anyhow::Result<()> {
            // Deliberately omits words like "guard", "blocked", or "not permitted"
            // to prove classification uses the ConnectionGuard contract rather than prose.
            anyhow::bail!("Upstream connection targets the local TACACS+ proxy")
        }

        fn check_connected(&self, _: SocketAddr, _: SocketAddr) -> anyhow::Result<()> {
            Ok(())
        }
    }

    struct CustomFaultGuard;

    impl ConnectionGuard for CustomFaultGuard {
        fn check_destination(&self, _: SocketAddr) -> anyhow::Result<()> {
            anyhow::bail!("administrative shutdown window")
        }

        fn check_connected(&self, _: SocketAddr, _: SocketAddr) -> anyhow::Result<()> {
            Ok(())
        }

        fn classify_rejection(&self, _error: &anyhow::Error) -> FaultCode {
            FaultCode::ServiceClosed
        }
    }

    #[tokio::test]
    async fn guard_rejections_classify_via_trait_contract_without_prose_matching() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let default_endpoint = PreparedEndpoint::new(
            addr.try_into().unwrap(),
            PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        )
        .with_connection_guard(LoopTargetGuard);
        let err = crate::establish::establish_stream(&default_endpoint)
            .await
            .err()
            .expect("loop guard must reject destination");
        assert_eq!(classify_exchange_fault(&err), FaultCode::ConnectionGuardRejected);

        let custom_endpoint = PreparedEndpoint::new(
            addr.try_into().unwrap(),
            PreparedTransport::Tcp,
            false,
            None,
            ConnectOptions::default(),
        )
        .with_connection_guard(CustomFaultGuard);
        let custom_err = crate::establish::establish_stream(&custom_endpoint)
            .await
            .err()
            .expect("custom guard must reject destination");
        assert_eq!(classify_exchange_fault(&custom_err), FaultCode::ServiceClosed);
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_tls_handshake_and_psk_handshake_classify_structured_faults() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_endpoint = PreparedEndpoint::new(
            addr.try_into().unwrap(),
            PreparedTransport::Tls(
                TlsClientConfig::prepare(
                    "localhost",
                    None,
                    CertificateTrust::Platform,
                    None,
                    CertificateVerification::DisabledForDevelopment,
                )
                .unwrap(),
            ),
            false,
            None,
            ConnectOptions::default().with_timeout(Duration::from_secs(1)),
        );
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let tls_timeout_err = crate::establish::establish_stream(&tls_endpoint)
            .await
            .err()
            .expect("stalled TLS handshake must time out");
        assert_eq!(classify_exchange_fault(&tls_timeout_err), FaultCode::TlsHandshakeTimeout);
        peer.abort();

        // Peer immediately closes TCP when PSK ClientHello arrives -> must classify as
        // TlsPskHandshakeFailed rather than generic TcpConnectFailed or TlsHandshakeFailed.
        let psk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let psk_addr = psk_listener.local_addr().unwrap();
        let psk_endpoint = PreparedEndpoint::new(
            psk_addr.try_into().unwrap(),
            PreparedTransport::Psk(
                PskClientConfig::prepare(
                    "client-id",
                    b"valid-test-psk-material",
                    PskHash::Sha256,
                    &[],
                    None,
                )
                .unwrap(),
            ),
            false,
            None,
            ConnectOptions::default(),
        );
        let psk_peer = tokio::spawn(async move {
            let (stream, _) = psk_listener.accept().await.unwrap();
            drop(stream);
        });
        let psk_err = crate::establish::establish_stream(&psk_endpoint)
            .await
            .err()
            .expect("closed PSK handshake must fail");
        psk_peer.await.unwrap();
        assert_eq!(classify_exchange_fault(&psk_err), FaultCode::TlsPskHandshakeFailed);
    }

    #[test]
    fn protocol_framing_and_reply_faults_stay_distinct_under_outer_context() {
        let frame_err = crate::exchange_error::protocol_frame_failure(anyhow::anyhow!("opaque"))
            .context("outer wrapper");
        let reply_err = crate::exchange_error::protocol_reply_failure(anyhow::anyhow!("opaque"))
            .context("outer wrapper");
        assert_eq!(classify_exchange_fault(&frame_err), FaultCode::ProtocolFrameInvalid);
        assert_eq!(classify_exchange_fault(&reply_err), FaultCode::ProtocolReplyInvalid);
    }
}
