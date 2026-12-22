//! Read-only connection and operation telemetry. No packet contents are retained.
//!
//! Wire updates lock only their connection's gauge record. Snapshot, registration,
//! and disconnect paths lock the scope registry before server counters. Snapshots
//! release the counter lock before reading connection gauges. Snapshot
//! aggregation samples each connection once; disconnect removes its scope and
//! fences late updates before releasing the server lock.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use tacacsrs_protocol::enumerations::{
    TacacsType, TacacsAuthenticationStatus, TacacsAuthorizationStatus, TacacsAccountingStatus,
};
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use super::ServerCounters;

const MAX_CONNECTION_DETAILS: usize = 32;

/// Negotiated public TLS parameters. FIPS state is unknown unless the backend reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsDetails {
    pub version: String,
    pub cipher: Option<String>,
    pub fips_enabled: Option<bool>,
}

impl TlsDetails {
    pub(crate) fn from_ssl(ssl: &openssl::ssl::SslRef) -> Self {
        Self {
            version: ssl.version_str().to_owned(),
            cipher: ssl.current_cipher().map(|cipher| cipher.name().to_owned()),
            fips_enabled: None,
        }
    }
}

/// A connection's public transport state, not its credentials or payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDetails {
    pub id: u64,
    pub peer: Option<SocketAddr>,
    pub established_at: SystemTime,
    pub single_connect: Option<bool>,
    pub wire_in_flight: u64,
    pub orphaned_in_flight: u64,
    pub effective_window: Option<u64>,
    pub tls: Option<TlsDetails>,
}

/// Why an established connection closed. Cleanup does not overwrite the first cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DisconnectReason {
    Graceful = 1,
    Peer = 2,
    MalformedPacket = 3,
    NoResponse = 4,
    WriteError = 5,
    ReadError = 6,
    Other = 8,
}

impl DisconnectReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Graceful => "graceful",
            Self::Peer => "peer",
            Self::MalformedPacket => "malformed-packet",
            Self::NoResponse => "no-response",
            Self::WriteError => "write-error",
            Self::ReadError => "read-error",
            Self::Other => "other",
        }
    }

    fn from_code(value: u8) -> Self {
        match value {
            1 => Self::Graceful,
            2 => Self::Peer,
            3 => Self::MalformedPacket,
            4 => Self::NoResponse,
            5 => Self::WriteError,
            6 => Self::ReadError,
            _ => Self::Other,
        }
    }
}

/// Per-operation request and reply outcomes for one server.
///
/// `passed`, `denied`, and `errors` count validated terminal replies.
/// `invalid_replies` counts replies whose header matched the outstanding
/// request but whose body or status failed validation. A reply header that
/// does not match the request counts in
/// [`DiagnosticsSnapshot::malformed_disconnects`] instead. Every outcome
/// except `passed` extends `consecutive_failures`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationStatistics {
    /// Initial packets dispatched to the writer, including WATCHDOG requests
    /// and writes that later fail. Sampled independently of reply outcomes.
    pub requests: u64,
    pub passed: u64,
    pub denied: u64,
    pub errors: u64,
    pub invalid_replies: u64,
    pub consecutive_failures: u64,
}

impl OperationStatistics {
    fn reply(&mut self, passed: bool, denied: bool) {
        if passed {
            self.passed = self.passed.wrapping_add(1);
            self.consecutive_failures = 0;
        } else {
            if denied {
                self.denied = self.denied.wrapping_add(1);
            } else {
                self.errors = self.errors.wrapping_add(1);
            }
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        }
    }

    fn invalid_reply(&mut self) {
        self.invalid_replies = self.invalid_replies.wrapping_add(1);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

/// Additional measured statistics. Unsupported watchdog and idle policies are not fabricated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiagnosticsSnapshot {
    pub connecting: u64,
    pub connected: u64,
    pub expected_replies: u64,
    pub orphaned_in_flight: u64,
    pub scale_out_max_connections: Option<u16>,
    pub shared_max_connections: Option<u16>,
    pub pooled_connections_in_use: Option<u64>,
    pub last_attempt: Option<SystemTime>,
    pub last_success: Option<SystemTime>,
    pub last_disconnect: Option<SystemTime>,
    pub last_disconnect_reason: Option<DisconnectReason>,
    pub connections: Vec<ConnectionDetails>,
    pub connections_omitted: u64,
    pub last_connection: Option<ConnectionDetails>,
    pub handshake_attempts: u64,
    pub handshake_successes: u64,
    pub handshake_failures: u64,
    pub tls_read_errors: u64,
    pub tls_write_errors: u64,
    pub tls_certificate_errors: u64,
    pub tls_revoked_certificates: u64,
    pub revocation_evidence_waits: u64,
    pub revocation_unverified_accepts: u64,
    pub revocation_pinned_skips: u64,
    pub tls_untrusted_ca: u64,
    pub tls_expired_certificates: u64,
    pub tls_protocol_mismatches: u64,
    pub tls_cipher_mismatches: u64,
    pub tls_other_errors: u64,
    pub read_errors: u64,
    pub write_errors: u64,
    pub receive_timeouts: u64,
    pub send_timeouts: u64,
    pub resets: u64,
    pub peer_disconnects: u64,
    pub malformed_disconnects: u64,
    pub no_response_disconnects: u64,
    pub other_disconnects: u64,
    pub packets_since_reset_sent: u64,
    pub packets_since_reset_received: u64,
    pub watchdog_preflights: u64,
    pub watchdog_successes: u64,
    pub watchdog_failures: u64,
    pub watchdog_preflights_since_reset: u64,
    pub authentication: OperationStatistics,
    pub authorization: OperationStatistics,
    pub accounting: OperationStatistics,
}

#[derive(Debug)]
pub(super) struct ConnectionScope {
    details: ConnectionDetails,
    // Only the registry lock protects this index. The atomic permits updates through Arc.
    registry_index: AtomicUsize,
    reason: AtomicU8,
    wire: Mutex<ConnectionWireState>,
}

#[derive(Debug, Default)]
struct ConnectionWireState {
    disconnected: bool,
    in_flight: u64,
    orphaned: u64,
    single_connect: Option<bool>,
    window: Option<u64>,
}

impl ConnectionWireState {
    fn sample(&self, connection: &mut ConnectionDetails) {
        connection.wire_in_flight = self.in_flight;
        connection.orphaned_in_flight = self.orphaned;
        connection.single_connect = self.single_connect;
        connection.effective_window = self.window;
    }
}

impl ServerCounters {
    pub(super) fn sample_wire_state(
        scopes: &[Arc<ConnectionScope>],
        diagnostics: &mut DiagnosticsSnapshot,
    ) {
        diagnostics.expected_replies = 0;
        diagnostics.orphaned_in_flight = 0;
        diagnostics.connections = Vec::with_capacity(scopes.len().min(MAX_CONNECTION_DETAILS));
        diagnostics.connections_omitted =
            u64::try_from(scopes.len().saturating_sub(MAX_CONNECTION_DETAILS)).unwrap_or(u64::MAX);
        for scope in scopes {
            let detail = (diagnostics.connections.len() < MAX_CONNECTION_DETAILS)
                .then(|| scope.details.clone());
            let wire = scope.wire.lock().unwrap_or_else(PoisonError::into_inner);
            diagnostics.expected_replies =
                diagnostics.expected_replies.saturating_add(wire.in_flight);
            diagnostics.orphaned_in_flight =
                diagnostics.orphaned_in_flight.saturating_add(wire.orphaned);
            if let Some(mut detail) = detail {
                wire.sample(&mut detail);
                diagnostics.connections.push(detail);
            }
            if let Some(last) = &mut diagnostics.last_connection {
                if last.id == scope.details.id {
                    wire.sample(last);
                }
            }
        }
        diagnostics.connections.sort_unstable_by_key(|row| row.id);
    }

    pub(crate) fn connection_details(&self) -> Option<&ConnectionDetails> {
        self.1.as_ref().map(|scope| &scope.details)
    }

    pub(crate) fn watchdog_preflight(&self) -> WatchdogPreflight {
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snapshot.diagnostics.watchdog_preflights =
            snapshot.diagnostics.watchdog_preflights.wrapping_add(1);
        snapshot.diagnostics.watchdog_preflights_since_reset = snapshot
            .diagnostics
            .watchdog_preflights_since_reset
            .wrapping_add(1);
        WatchdogPreflight {
            counters: self.clone(),
            succeeded: false,
        }
    }

    pub(crate) fn for_connection(&self, peer: Option<SocketAddr>, tls: Option<TlsDetails>) -> Self {
        let mut scopes = self.3.lock().unwrap_or_else(PoisonError::into_inner);
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        let details = ConnectionDetails {
            id: snapshot_id(),
            peer,
            tls,
            established_at: SystemTime::now(),
            single_connect: None,
            wire_in_flight: 0,
            orphaned_in_flight: 0,
            effective_window: None,
        };
        diagnostics.connected += 1;
        diagnostics.last_connection = Some(details.clone());
        let scope = Arc::new(ConnectionScope {
            details,
            registry_index: AtomicUsize::new(scopes.len()),
            reason: AtomicU8::new(0),
            wire: Mutex::default(),
        });
        scopes.push(Arc::clone(&scope));
        Self(
            Arc::clone(&self.0),
            Some(scope),
            self.2.clone(),
            Arc::clone(&self.3),
            Arc::clone(&self.4),
        )
    }

    pub(crate) fn disconnect_reason(&self, reason: DisconnectReason) {
        if let Some(scope) = &self.1 {
            let _ =
                scope
                    .reason
                    .compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire);
        }
    }

    pub(super) fn disconnected(&self, graceful: bool) {
        let Some(scope) = &self.1 else {
            return;
        };
        self.disconnect_reason(if graceful {
            DisconnectReason::Graceful
        } else {
            DisconnectReason::Other
        });
        let reason = DisconnectReason::from_code(scope.reason.load(Ordering::Acquire));
        let mut scopes = self.3.lock().unwrap_or_else(PoisonError::into_inner);
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut wire = scope.wire.lock().unwrap_or_else(PoisonError::into_inner);
        if wire.disconnected {
            return;
        }
        wire.disconnected = true;
        wire.in_flight = 0;
        wire.orphaned = 0;
        let index = scope.registry_index.load(Ordering::Relaxed);
        scopes.swap_remove(index);
        if let Some(moved) = scopes.get(index) {
            moved.registry_index.store(index, Ordering::Relaxed);
        }
        let diagnostics = &mut snapshot.diagnostics;
        if let Some(last) = &mut diagnostics.last_connection {
            if last.id == scope.details.id {
                wire.sample(last);
            }
        }
        drop(wire);
        drop(scopes);
        diagnostics.connected = diagnostics.connected.saturating_sub(1);
        diagnostics.last_disconnect = Some(SystemTime::now());
        diagnostics.last_disconnect_reason = Some(reason);
        if reason != DisconnectReason::Graceful {
            diagnostics.resets = diagnostics.resets.wrapping_add(1);
            diagnostics.packets_since_reset_sent = 0;
            diagnostics.packets_since_reset_received = 0;
            diagnostics.watchdog_preflights_since_reset = 0;
            let counter = match reason {
                DisconnectReason::Peer => &mut diagnostics.peer_disconnects,
                DisconnectReason::MalformedPacket => &mut diagnostics.malformed_disconnects,
                DisconnectReason::NoResponse => &mut diagnostics.no_response_disconnects,
                _ => &mut diagnostics.other_disconnects,
            };
            *counter = counter.wrapping_add(1);
        }
    }

    pub(crate) fn update_connection_wire_state(
        &self,
        wire_in_flight: u64,
        orphaned_in_flight: u64,
        effective_window: Option<u64>,
    ) {
        if let Some(scope) = &self.1 {
            let mut wire = scope.wire.lock().unwrap_or_else(PoisonError::into_inner);
            if wire.disconnected {
                return;
            }
            wire.in_flight = wire_in_flight;
            wire.orphaned = orphaned_in_flight;
            wire.window = effective_window;
        }
    }

    pub(crate) fn record_operation_request(&self, packet: &Packet) {
        if packet.header().seq_no != 1 {
            return;
        }
        let requests = match packet.header().tacacs_type {
            TacacsType::TacPlusAuthentication => &self.4.authentication,
            TacacsType::TacPlusAuthorisation => &self.4.authorization,
            TacacsType::TacPlusAccounting => &self.4.accounting,
        };
        requests.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn single_connect(&self, supported: bool, initial_window: usize) {
        let Some(scope) = &self.1 else {
            return;
        };
        let mut wire = scope.wire.lock().unwrap_or_else(PoisonError::into_inner);
        if !wire.disconnected {
            wire.single_connect = Some(supported);
            wire.window = supported.then(|| u64::try_from(initial_window).unwrap_or(u64::MAX));
        }
    }

    pub(crate) fn io_error(&self, error: &std::io::Error, writing: bool) {
        let reason = match error.kind() {
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof => {
                DisconnectReason::Peer
            }
            _ if writing => DisconnectReason::WriteError,
            std::io::ErrorKind::TimedOut => DisconnectReason::NoResponse,
            _ => DisconnectReason::ReadError,
        };
        if let Some(scope) = &self.1 {
            if scope
                .reason
                .compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return;
            }
        }
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        let count = if writing {
            &mut diagnostics.write_errors
        } else {
            &mut diagnostics.read_errors
        };
        *count = count.wrapping_add(1);
        if self
            .1
            .as_ref()
            .is_some_and(|scope| scope.details.tls.is_some())
        {
            let count = if writing {
                &mut diagnostics.tls_write_errors
            } else {
                &mut diagnostics.tls_read_errors
            };
            *count = count.wrapping_add(1);
        }
        if error.kind() == std::io::ErrorKind::TimedOut {
            let count = if writing {
                &mut diagnostics.send_timeouts
            } else {
                &mut diagnostics.receive_timeouts
            };
            *count = count.wrapping_add(1);
        }
    }

    pub(crate) fn terminal_reply(&self, packet: &Packet) {
        // The caller validated the reply. Read only its status: strict typed
        // decoding here would silently drop outcomes for intentionally opaque
        // proxy text, making telemetry disagree with the forwarded decision.
        let result = match packet.header().tacacs_type {
            TacacsType::TacPlusAuthentication => AuthenticationReply::status_from_packet(packet)
                .map(|status| {
                    (
                        status == TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8,
                        status == TacacsAuthenticationStatus::TacPlusAuthenStatusFail as u8,
                    )
                }),
            TacacsType::TacPlusAuthorisation => {
                AuthorizationReply::status_from_packet(packet).map(|status| {
                    (
                        status == TacacsAuthorizationStatus::TacPlusPassAdd as u8
                            || status == TacacsAuthorizationStatus::TacPlusPassRepl as u8,
                        status == TacacsAuthorizationStatus::TacPlusFail as u8,
                    )
                })
            }
            TacacsType::TacPlusAccounting => {
                AccountingReply::status_from_packet(packet).map(|status| {
                    (status == TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8, false)
                })
            }
        };
        let Some((passed, denied)) = result else {
            return;
        };
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        let operation = match packet.header().tacacs_type {
            TacacsType::TacPlusAuthentication => &mut diagnostics.authentication,
            TacacsType::TacPlusAuthorisation => &mut diagnostics.authorization,
            TacacsType::TacPlusAccounting => &mut diagnostics.accounting,
        };
        operation.reply(passed, denied);
    }

    pub(crate) fn invalid_reply(&self, packet_type: TacacsType) {
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        match packet_type {
            TacacsType::TacPlusAuthentication => &mut diagnostics.authentication,
            TacacsType::TacPlusAuthorisation => &mut diagnostics.authorization,
            TacacsType::TacPlusAccounting => &mut diagnostics.accounting,
        }
        .invalid_reply();
    }

    pub(crate) fn request_timeout(&self) {
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        snapshot.diagnostics.receive_timeouts =
            snapshot.diagnostics.receive_timeouts.wrapping_add(1);
    }

    pub(crate) fn tls_failure(&self, error: &anyhow::Error) {
        let category = error
            .downcast_ref::<CertificateVerificationCode>()
            .map(|code| match code.0 {
                openssl_sys::X509_V_ERR_CERT_REVOKED => TlsFailure::Revoked,
                openssl_sys::X509_V_ERR_CERT_HAS_EXPIRED
                | openssl_sys::X509_V_ERR_CERT_NOT_YET_VALID => TlsFailure::Expired,
                openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                | openssl_sys::X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
                | openssl_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                | openssl_sys::X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN => TlsFailure::Untrusted,
                _ => TlsFailure::Certificate,
            })
            .or_else(|| {
                error
                    .chain()
                    .find_map(|source| source.downcast_ref::<openssl::error::ErrorStack>())
                    .and_then(|stack| {
                        stack.errors().iter().find_map(|error| {
                            if error.library_code() != OPENSSL_SSL_LIBRARY {
                                return None;
                            }
                            match error.reason_code() {
                                SSL_UNSUPPORTED_PROTOCOL
                                | SSL_WRONG_VERSION
                                | SSL_VERSION_TOO_HIGH
                                | SSL_VERSION_TOO_LOW
                                | SSL_ALERT_PROTOCOL_VERSION => Some(TlsFailure::Protocol),
                                SSL_NO_CIPHERS | SSL_NO_SHARED_CIPHER => Some(TlsFailure::Cipher),
                                _ => None,
                            }
                        })
                    })
            })
            .unwrap_or(if error.is::<super::CertificateFailure>() {
                TlsFailure::Certificate
            } else {
                TlsFailure::Other
            });
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        if matches!(
            category,
            TlsFailure::Certificate
                | TlsFailure::Revoked
                | TlsFailure::Expired
                | TlsFailure::Untrusted
        ) {
            diagnostics.tls_certificate_errors = diagnostics.tls_certificate_errors.wrapping_add(1);
        }
        let counter = match category {
            TlsFailure::Revoked => &mut diagnostics.tls_revoked_certificates,
            TlsFailure::Expired => &mut diagnostics.tls_expired_certificates,
            TlsFailure::Untrusted => &mut diagnostics.tls_untrusted_ca,
            TlsFailure::Protocol => &mut diagnostics.tls_protocol_mismatches,
            TlsFailure::Cipher => &mut diagnostics.tls_cipher_mismatches,
            TlsFailure::Other => &mut diagnostics.tls_other_errors,
            TlsFailure::Certificate => return,
        };
        *counter = counter.wrapping_add(1);
    }
}

impl ServerCounters {
    pub(crate) fn revocation_event(&self, event: RevocationEvent) {
        let mut snapshot = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let diagnostics = &mut snapshot.diagnostics;
        let counter = match event {
            RevocationEvent::EvidenceWait => &mut diagnostics.revocation_evidence_waits,
            RevocationEvent::UnverifiedAccept => &mut diagnostics.revocation_unverified_accepts,
            RevocationEvent::PinnedSkip => &mut diagnostics.revocation_pinned_skips,
        };
        *counter = counter.wrapping_add(1);
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RevocationEvent {
    EvidenceWait,
    UnverifiedAccept,
    PinnedSkip,
}

pub(crate) const fn classify_verify_result(raw_code: i32) -> tacacsrs_logging::FaultCode {
    use tacacsrs_logging::FaultCode;

    match raw_code {
        openssl_sys::X509_V_ERR_CERT_REVOKED => FaultCode::CertRevoked,
        openssl_sys::X509_V_ERR_APPLICATION_VERIFICATION => FaultCode::CrlEvidenceUnavailable,
        openssl_sys::X509_V_ERR_CERT_HAS_EXPIRED | openssl_sys::X509_V_ERR_CERT_NOT_YET_VALID => {
            FaultCode::TlsCertExpired
        }
        openssl_sys::X509_V_ERR_HOSTNAME_MISMATCH | openssl_sys::X509_V_ERR_IP_ADDRESS_MISMATCH => {
            FaultCode::TlsCertIdentityMismatch
        }
        openssl_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | openssl_sys::X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE
        | openssl_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        | openssl_sys::X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN => FaultCode::TlsUntrustedCa,
        _ => FaultCode::TlsHandshakeFailed,
    }
}

pub(crate) fn classify_tls_fault(error: &anyhow::Error) -> Option<tacacsrs_logging::FaultCode> {
    use tacacsrs_logging::FaultCode;

    if let Some(code) = error.downcast_ref::<CertificateVerificationCode>() {
        return Some(classify_verify_result(code.0));
    }
    error
        .chain()
        .find_map(|source| source.downcast_ref::<openssl::error::ErrorStack>())
        .map(|stack| {
            stack
                .errors()
                .iter()
                .find_map(|err| {
                    if err.library_code() != OPENSSL_SSL_LIBRARY {
                        return None;
                    }
                    match err.reason_code() {
                        SSL_UNSUPPORTED_PROTOCOL
                        | SSL_WRONG_VERSION
                        | SSL_VERSION_TOO_HIGH
                        | SSL_VERSION_TOO_LOW
                        | SSL_ALERT_PROTOCOL_VERSION
                        | SSL_NO_CIPHERS
                        | SSL_NO_SHARED_CIPHER => Some(FaultCode::TlsProtocolCipherMismatch),
                        _ => None,
                    }
                })
                .unwrap_or(FaultCode::TlsHandshakeFailed)
        })
}

/// OpenSSL's stable library and reason identifiers from err.h and sslerr.h.
const OPENSSL_SSL_LIBRARY: i32 = 20;
const SSL_NO_CIPHERS: i32 = 181;
const SSL_NO_SHARED_CIPHER: i32 = 193;
const SSL_UNSUPPORTED_PROTOCOL: i32 = 258;
const SSL_WRONG_VERSION: i32 = 267;
const SSL_VERSION_TOO_HIGH: i32 = 166;
const SSL_VERSION_TOO_LOW: i32 = 396;
const SSL_ALERT_PROTOCOL_VERSION: i32 = 1070;

enum TlsFailure {
    Certificate,
    Revoked,
    Expired,
    Untrusted,
    Protocol,
    Cipher,
    Other,
}

#[derive(Debug)]
pub(crate) struct CertificateVerificationCode(pub(crate) i32);
impl std::fmt::Display for CertificateVerificationCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Certificate verification code {}", self.0)
    }
}
impl std::error::Error for CertificateVerificationCode {}

fn snapshot_id() -> u64 {
    static NEXT_CONNECTION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed)
}

pub(crate) struct WatchdogPreflight {
    counters: ServerCounters,
    pub(crate) succeeded: bool,
}

impl Drop for WatchdogPreflight {
    fn drop(&mut self) {
        let mut snapshot = self
            .counters
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counter = if self.succeeded {
            &mut snapshot.diagnostics.watchdog_successes
        } else {
            &mut snapshot.diagnostics.watchdog_failures
        };
        *counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statistics::ConnectionRecord;

    #[test]
    fn feedback_registry_disconnect_moves_only_the_last_scope() {
        let counters = ServerCounters::default();
        let connections = (0..128)
            .map(|_| counters.for_connection(None, None))
            .collect::<Vec<_>>();
        connections[1].disconnected(true);
        {
            let scopes = counters.3.lock().unwrap();
            assert_eq!(scopes.len(), 127);
            assert!(Arc::ptr_eq(&scopes[1], connections[127].1.as_ref().unwrap()));
            assert!(Arc::ptr_eq(&scopes[2], connections[2].1.as_ref().unwrap()));
        }
        connections[127].disconnected(true);
        connections[1].disconnected(true);
        for connection in &connections {
            connection.update_connection_wire_state(1, 0, None);
        }
        let snapshot = counters.snapshot().diagnostics;
        assert_eq!(snapshot.expected_replies, 126);
        assert_eq!(snapshot.connections_omitted, 94);
        assert_eq!(snapshot.last_connection.unwrap().wire_in_flight, 0);
    }

    #[test]
    fn gemini_snapshot_shows_surviving_socket_after_a_burst() {
        let counters = ServerCounters::default();
        let records = (0..MAX_CONNECTION_DETAILS)
            .map(|_| ConnectionRecord::new(counters.for_connection(None, None)))
            .collect::<Vec<_>>();
        let survivor = counters.for_connection(None, None);
        survivor.single_connect(true, 12);
        survivor.update_connection_wire_state(3, 1, Some(12));
        assert_eq!(counters.snapshot().diagnostics.connections_omitted, 1);
        drop(records);
        let snapshot = counters.snapshot().diagnostics;
        assert_eq!(snapshot.connected, 1);
        assert_eq!(snapshot.connections_omitted, 0);
        assert_eq!(snapshot.connections.len(), 1);
        let row = &snapshot.connections[0];
        assert_eq!(row.id, survivor.connection_details().unwrap().id);
        assert_eq!(row.single_connect, Some(true));
        assert_eq!(row.effective_window, Some(12));
        assert_eq!((row.wire_in_flight, row.orphaned_in_flight), (3, 1));
    }

    #[test]
    fn connection_details_are_bounded_and_close_once() {
        let counters = ServerCounters::default();
        let records = (0..40)
            .map(|_| {
                let connected = counters.for_connection(None, None);
                connected.disconnect_reason(DisconnectReason::MalformedPacket);
                connected.disconnect_reason(DisconnectReason::Other);
                ConnectionRecord::new(connected)
            })
            .collect::<Vec<_>>();
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.diagnostics.connected, 40);
        assert_eq!(snapshot.diagnostics.connections.len(), 32);
        assert_eq!(snapshot.diagnostics.connections_omitted, 8);
        for record in &records {
            record.close(false);
            record.close(false);
        }
        drop(records);
        let snapshot = counters.snapshot();
        assert_eq!(snapshot.diagnostics.connected, 0);
        assert_eq!(snapshot.diagnostics.connections_omitted, 0);
        assert_eq!(snapshot.diagnostics.malformed_disconnects, 40);
        assert_eq!(snapshot.diagnostics.other_disconnects, 0);
    }

    fn initial_packet() -> Packet {
        Packet::new(
            tacacsrs_protocol::header::Header {
                major_version:
                    tacacsrs_protocol::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
                minor_version:
                    tacacsrs_protocol::enumerations::TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 1,
                flags: tacacsrs_protocol::enumerations::TacacsFlags::empty(),
                session_id: 1,
                length: 0,
            },
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn feedback_snapshot_packet_counters_progress_while_sampling_wire_state() {
        use crate::statistics::CounterEvent;
        use std::time::{Duration, Instant};

        let counters = ServerCounters::default();
        let connection = counters.for_connection(None, None);
        let wire = connection.1.as_ref().unwrap().wire.lock().unwrap();
        let reader = counters.clone();
        let snapshot = std::thread::spawn(move || reader.snapshot());
        let limit = Instant::now() + Duration::from_secs(2);
        while counters.3.try_lock().is_ok() {
            assert!(Instant::now() < limit);
            std::thread::yield_now();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = counters.clone();
        let packets = std::thread::spawn(move || {
            writer.record(CounterEvent::MessageSent);
            writer.record(CounterEvent::MessageReceived);
            tx.send(()).unwrap();
        });
        let result = rx.recv_timeout(Duration::from_secs(2));
        drop(wire);
        snapshot.join().unwrap();
        packets.join().unwrap();
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn writer_counts_dispatch_while_server_snapshot_is_locked() {
        let counters = ServerCounters::default();
        let writer = counters.for_connection(None, None);
        let (tx, rx) = std::sync::mpsc::channel();
        let guard = counters.0.lock().unwrap();
        let worker = std::thread::spawn(move || {
            writer.record_operation_request(&initial_packet());
            tx.send(()).unwrap();
        });
        let result = rx.recv_timeout(std::time::Duration::from_secs(2));
        drop(guard);
        worker.join().unwrap();
        assert_eq!(result, Ok(()));
        assert_eq!(counters.snapshot().diagnostics.authentication.requests, 1);
    }

    #[test]
    fn wire_state_tracks_orphans_and_reconciles_on_disconnect() {
        let counters = ServerCounters::default();
        let packet = initial_packet();
        counters.record_operation_request(&packet);
        let conn1 = counters.for_connection(None, None);
        let rec1 = ConnectionRecord::new(conn1.clone());
        conn1.update_connection_wire_state(3, 1, Some(48));
        let snap = counters.snapshot().diagnostics;
        assert_eq!(snap.expected_replies, 3);
        assert_eq!(snap.orphaned_in_flight, 1);
        assert_eq!(snap.connections[0].wire_in_flight, 3);
        assert_eq!(snap.connections[0].orphaned_in_flight, 1);
        assert_eq!(snap.connections[0].effective_window, Some(48));
        assert_eq!(snap.authentication.requests, 1);

        // Late reply frees the orphan while 2 active remain, then abrupt disconnect clears all.
        conn1.update_connection_wire_state(2, 0, Some(48));
        assert_eq!(counters.snapshot().diagnostics.expected_replies, 2);
        assert_eq!(counters.snapshot().diagnostics.orphaned_in_flight, 0);
        rec1.close(false);
        assert_eq!(counters.snapshot().diagnostics.expected_replies, 0);
        assert_eq!(counters.snapshot().diagnostics.orphaned_in_flight, 0);
    }

    #[test]
    fn denial_streaks_reset_on_pass_without_changing_transport_failures() {
        let mut outcomes = OperationStatistics::default();
        outcomes.reply(false, true);
        outcomes.reply(false, false);
        assert_eq!(outcomes.consecutive_failures, 2);
        outcomes.reply(true, false);
        assert_eq!(outcomes.consecutive_failures, 0);
        assert_eq!((outcomes.passed, outcomes.denied, outcomes.errors), (1, 1, 1));
    }

    #[test]
    fn opaque_terminal_replies_count_outcomes_and_clear_failure_streaks() {
        use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion};
        use tacacsrs_protocol::header::Header;

        for (kind, error, denial, passes) in [
            (
                TacacsType::TacPlusAuthentication,
                TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8,
                TacacsAuthenticationStatus::TacPlusAuthenStatusFail as u8,
                &[TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8][..],
            ),
            (
                TacacsType::TacPlusAuthorisation,
                TacacsAuthorizationStatus::TacPlusError as u8,
                TacacsAuthorizationStatus::TacPlusFail as u8,
                &[
                    TacacsAuthorizationStatus::TacPlusPassAdd as u8,
                    TacacsAuthorizationStatus::TacPlusPassRepl as u8,
                ][..],
            ),
            (
                TacacsType::TacPlusAccounting,
                TacacsAccountingStatus::TacPlusAcctStatusError as u8,
                TacacsAccountingStatus::TacPlusAcctStatusFollow as u8,
                &[TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8][..],
            ),
        ] {
            let counters = ServerCounters::default();
            let snapshot = || {
                let diagnostics = counters.snapshot().diagnostics;
                match kind {
                    TacacsType::TacPlusAuthentication => diagnostics.authentication,
                    TacacsType::TacPlusAuthorisation => diagnostics.authorization,
                    TacacsType::TacPlusAccounting => diagnostics.accounting,
                }
            };
            for status in [error, denial].into_iter().chain(passes.iter().copied()) {
                let mut body = match kind {
                    TacacsType::TacPlusAuthentication => vec![status, 0, 0, 3, 0, 3],
                    TacacsType::TacPlusAuthorisation => vec![status, 2, 0, 3, 0, 3, 0, 3],
                    TacacsType::TacPlusAccounting => vec![0, 3, 0, 3, status],
                };
                body.extend_from_slice(b"\xff\r\0\xc3\xa9\n");
                if kind == TacacsType::TacPlusAuthorisation {
                    body.extend_from_slice(b"\xff\r\0");
                }
                let packet = Packet::new(
                    Header {
                        major_version: TacacsMajorVersion::TacacsPlusMajor1,
                        minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                        tacacs_type: kind,
                        seq_no: 2,
                        flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                        session_id: 1,
                        length: u32::try_from(body.len()).unwrap(),
                    },
                    body,
                )
                .unwrap();
                assert!(crate::statistics::reply_classification(&packet)
                    .unwrap()
                    .is_terminal());
                counters.terminal_reply(&packet);
                if status == denial {
                    assert_eq!(snapshot().consecutive_failures, 2);
                }
            }
            let stats = snapshot();
            let is_accounting = kind == TacacsType::TacPlusAccounting;
            assert_eq!(stats.passed, passes.len() as u64);
            assert_eq!(stats.denied, u64::from(!is_accounting));
            assert_eq!(
                stats.errors,
                if is_accounting {
                    2
                } else {
                    1
                }
            );
            assert_eq!(stats.consecutive_failures, 0);
            assert_eq!(stats.invalid_replies, 0);
        }
    }

    #[test]
    fn typed_certificate_failures_have_specific_counters() {
        let counters = ServerCounters::default();
        for code in [
            openssl_sys::X509_V_ERR_CERT_REVOKED,
            openssl_sys::X509_V_ERR_CERT_HAS_EXPIRED,
            openssl_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
        ] {
            counters.tls_failure(&anyhow::Error::new(CertificateVerificationCode(code)));
        }
        let snapshot = counters.snapshot().diagnostics;
        assert_eq!(snapshot.tls_certificate_errors, 3);
        assert_eq!(snapshot.tls_revoked_certificates, 1);
        assert_eq!(snapshot.tls_expired_certificates, 1);
        assert_eq!(snapshot.tls_untrusted_ca, 1);
        assert_eq!(snapshot.tls_other_errors, 0);
    }

    #[test]
    fn cleanup_io_errors_do_not_replace_or_recount_the_first_failure() {
        let owner = ServerCounters::default();
        let connection = owner.for_connection(None, None);
        let record = ConnectionRecord::new(connection.clone());
        connection.io_error(&std::io::Error::from(std::io::ErrorKind::ConnectionReset), false);
        connection.io_error(&std::io::Error::from(std::io::ErrorKind::BrokenPipe), true);
        record.close(false);
        let snapshot = owner.snapshot().diagnostics;
        assert_eq!(snapshot.read_errors, 1);
        assert_eq!(snapshot.write_errors, 0);
        assert_eq!(snapshot.peer_disconnects, 1);
    }

    #[test]
    fn post_disconnect_wire_updates_cannot_resurrect_expected_or_orphaned_gauges() {
        let owner = ServerCounters::default();
        let conn = owner.for_connection(None, None);
        let late_clone = conn.clone();
        let record = ConnectionRecord::new(conn);

        late_clone.update_connection_wire_state(8, 3, Some(28));
        assert_eq!(owner.snapshot().diagnostics.expected_replies, 8);
        assert_eq!(owner.snapshot().diagnostics.orphaned_in_flight, 3);

        record.close(false);
        let closed_snap = owner.snapshot().diagnostics;
        assert_eq!(closed_snap.connected, 0);
        assert_eq!(closed_snap.expected_replies, 0);
        assert_eq!(closed_snap.orphaned_in_flight, 0);

        // Late/stale wire-state publication on a cloned handle after disconnect must be fenced out.
        late_clone.update_connection_wire_state(12, 5, Some(28));
        let after_late = owner.snapshot().diagnostics;
        assert_eq!(after_late.connected, 0);
        assert_eq!(after_late.expected_replies, 0);
        assert_eq!(after_late.orphaned_in_flight, 0);
        assert!(after_late.connections.is_empty());
    }

    mod proptest_fencing {
        use proptest::prelude::*;
        use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

        use super::*;
        use crate::{TransportEpoch, TransportOrigin};

        #[derive(Clone, Debug)]
        struct RefConn {
            open: bool,
            wire: u64,
            orphan: u64,
        }

        #[derive(Clone, Debug)]
        struct RefDiagEpochState {
            epoch: u64,
            origins: Vec<u64>,
            conns: Vec<RefConn>,
        }

        #[derive(Clone, Debug)]
        enum DiagEpochTransition {
            AdvanceEpoch,
            SiblingOrigin,
            InvalidateEpoch,
            OpenConn,
            UpdateWire { idx: usize, wire: u64, orphan: u64 },
            CloseConn { idx: usize, graceful: bool },
        }

        struct DiagEpochMachine;

        impl ReferenceStateMachine for DiagEpochMachine {
            type State = RefDiagEpochState;
            type Transition = DiagEpochTransition;

            fn init_state() -> BoxedStrategy<Self::State> {
                Just(RefDiagEpochState {
                    epoch: 0,
                    origins: Vec::new(),
                    conns: Vec::new(),
                })
                .boxed()
            }

            fn transitions(state: &Self::State) -> BoxedStrategy<Self::Transition> {
                let mut choices: Vec<BoxedStrategy<Self::Transition>> = vec![
                    Just(DiagEpochTransition::AdvanceEpoch).boxed(),
                    Just(DiagEpochTransition::SiblingOrigin).boxed(),
                    Just(DiagEpochTransition::InvalidateEpoch).boxed(),
                    Just(DiagEpochTransition::OpenConn).boxed(),
                ];
                let len = state.conns.len();
                if len > 0 {
                    choices.push(
                        (0..len, 0_u64..=56, 0_u64..=28)
                            .prop_map(|(idx, wire, orphan)| DiagEpochTransition::UpdateWire {
                                idx,
                                wire: wire.max(orphan),
                                orphan,
                            })
                            .boxed(),
                    );
                    choices.push(
                        (0..len, any::<bool>())
                            .prop_map(|(idx, graceful)| DiagEpochTransition::CloseConn {
                                idx,
                                graceful,
                            })
                            .boxed(),
                    );
                }
                proptest::strategy::Union::new(choices).boxed()
            }

            fn preconditions(state: &Self::State, transition: &Self::Transition) -> bool {
                match *transition {
                    DiagEpochTransition::UpdateWire { idx, .. }
                    | DiagEpochTransition::CloseConn { idx, .. } => idx < state.conns.len(),
                    _ => true,
                }
            }

            fn apply(mut state: Self::State, transition: &Self::Transition) -> Self::State {
                match *transition {
                    DiagEpochTransition::AdvanceEpoch => {
                        state.epoch += 1;
                        state.origins.push(state.epoch);
                    }
                    DiagEpochTransition::SiblingOrigin => {
                        state.origins.push(state.epoch);
                    }
                    DiagEpochTransition::InvalidateEpoch => {
                        state.epoch += 1;
                    }
                    DiagEpochTransition::OpenConn => {
                        state.conns.push(RefConn {
                            open: true,
                            wire: 0,
                            orphan: 0,
                        });
                    }
                    DiagEpochTransition::UpdateWire { idx, wire, orphan } => {
                        if state.conns[idx].open {
                            state.conns[idx].wire = wire;
                            state.conns[idx].orphan = orphan;
                        }
                    }
                    DiagEpochTransition::CloseConn { idx, .. } => {
                        state.conns[idx].open = false;
                        state.conns[idx].wire = 0;
                        state.conns[idx].orphan = 0;
                    }
                }
                state
            }
        }

        struct LiveDiagEpochSut {
            epoch: TransportEpoch,
            origins: Vec<(u64, TransportOrigin)>,
            owner: ServerCounters,
            conns: Vec<(ServerCounters, Option<ConnectionRecord>)>,
        }

        impl StateMachineTest for DiagEpochMachine {
            type SystemUnderTest = LiveDiagEpochSut;
            type Reference = Self;

            fn init_test(
                _: &<Self::Reference as ReferenceStateMachine>::State,
            ) -> Self::SystemUnderTest {
                LiveDiagEpochSut {
                    epoch: TransportEpoch::default(),
                    origins: Vec::new(),
                    owner: ServerCounters::default(),
                    conns: Vec::new(),
                }
            }

            fn apply(
                mut sut: Self::SystemUnderTest,
                ref_state: &<Self::Reference as ReferenceStateMachine>::State,
                transition: <Self::Reference as ReferenceStateMachine>::Transition,
            ) -> Self::SystemUnderTest {
                match transition {
                    DiagEpochTransition::AdvanceEpoch => {
                        sut.origins.push((ref_state.epoch, sut.epoch.advance()));
                    }
                    DiagEpochTransition::SiblingOrigin => {
                        let origin = sut
                            .epoch
                            .sibling_origin()
                            .unwrap_or_else(|| sut.epoch.current_origin());
                        sut.origins.push((ref_state.epoch, origin));
                    }
                    DiagEpochTransition::InvalidateEpoch => {
                        sut.epoch.invalidate();
                    }
                    DiagEpochTransition::OpenConn => {
                        let c = sut.owner.for_connection(None, None);
                        let rec = ConnectionRecord::new(c.clone());
                        sut.conns.push((c, Some(rec)));
                    }
                    DiagEpochTransition::UpdateWire { idx, wire, orphan } => {
                        // Intentionally callable even after `CloseConn` via the retained `ServerCounters` clone!
                        sut.conns[idx]
                            .0
                            .update_connection_wire_state(wire, orphan, Some(48));
                    }
                    DiagEpochTransition::CloseConn { idx, graceful } => {
                        if let Some(rec) = sut.conns[idx].1.take() {
                            rec.close(graceful);
                        }
                    }
                }
                sut
            }

            fn check_invariants(
                sut: &Self::SystemUnderTest,
                ref_state: &<Self::Reference as ReferenceStateMachine>::State,
            ) {
                for &(born, ref origin) in &sut.origins {
                    assert_eq!(origin.with_current(|| ()).is_some(), born == ref_state.epoch);
                }
                let snap = sut.owner.snapshot().diagnostics;
                let open_count =
                    u64::try_from(ref_state.conns.iter().filter(|c| c.open).count()).unwrap();
                let total_wire: u64 = ref_state.conns.iter().map(|c| c.wire).sum();
                let total_orphan: u64 = ref_state.conns.iter().map(|c| c.orphan).sum();
                assert_eq!(snap.connected, open_count);
                assert_eq!(snap.expected_replies, total_wire);
                assert_eq!(snap.orphaned_in_flight, total_orphan);
            }

            fn teardown(
                mut sut: Self::SystemUnderTest,
                _: <Self::Reference as ReferenceStateMachine>::State,
            ) {
                sut.conns.clear();
                let snap = sut.owner.snapshot().diagnostics;
                assert_eq!(snap.connected, 0);
                assert_eq!(snap.expected_replies, 0);
                assert_eq!(snap.orphaned_in_flight, 0);
            }
        }

        prop_state_machine! {
            #![proptest_config(ProptestConfig {
                cases: 96,
                failure_persistence: None,
                .. ProptestConfig::default()
            })]

            #[test]
            fn epoch_and_connection_diagnostics_match_reference_state_machine(
                sequential 1..40 => DiagEpochMachine
            );
        }
    }
}
