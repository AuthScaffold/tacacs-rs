//! Stable operational fault codes for fleet-wide querying and lock-free rollups.
//!
//! [`FaultCode`] uses a compact `#[repr(u8)]` representation so per-server and
//! per-surface rollup tables can index fixed-size atomic arrays without locks
//! or hash lookups.

use serde::Serialize;

/// Closed taxonomy of operational fault codes across transport, TLS, CRL, routing, and config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FaultCode {
    /// DNS host resolution failed or panicked.
    DnsResolveFailed = 0,
    /// Host `ConnectionGuard` rejected the destination or connected peer (e.g. loopback self-proxy).
    ConnectionGuardRejected = 1,
    /// TCP connection setup exceeded its configured timeout.
    TcpConnectTimeout = 2,
    /// TCP peer actively refused the connection (`ECONNREFUSED`).
    TcpConnectRefused = 3,
    /// No route to host or network unreachable (`ENETUNREACH` / `EHOSTUNREACH`).
    TcpConnectUnreachable = 4,
    /// Other TCP connect or local socket binding failure.
    TcpConnectFailed = 5,
    /// TLS or PSK handshake exceeded the connection deadline.
    TlsHandshakeTimeout = 6,
    /// Server certificate chain was not signed by a trusted CA or pin.
    TlsUntrustedCa = 7,
    /// Server certificate is expired or not yet valid.
    TlsCertExpired = 8,
    /// Server certificate SAN/identity did not match the configured target.
    TlsCertIdentityMismatch = 9,
    /// TLS protocol version or cipher suite negotiation failed.
    TlsProtocolCipherMismatch = 10,
    /// Local client certificate is expired, not yet valid, or rejected.
    TlsClientCertInvalid = 11,
    /// TLS 1.3 PSK handshake failed.
    TlsPskHandshakeFailed = 12,
    /// General TLS handshake failure.
    TlsHandshakeFailed = 13,
    /// Certificate is listed as revoked on a verified CRL.
    CertRevoked = 14,
    /// Revocation check failed because CRL evidence could not be obtained.
    CrlEvidenceUnavailable = 15,
    /// CRL `nextUpdate` has passed outside any soft-fail grace window.
    CrlStaleExpired = 16,
    /// Downloaded CRL signature did not match the certificate issuer key.
    CrlSignatureMismatch = 17,
    /// HTTP fetch from a CRL distribution point failed.
    CrlFetchFailed = 18,
    /// HTTP fetch from a CRL distribution point timed out.
    CrlFetchTimeout = 19,
    /// CRL bytes failed X.509 CRL parsing or validation.
    CrlParseInvalid = 20,
    /// Certificate had no distribution points permitted by policy.
    CrlDpUnallowed = 21,
    /// Upstream connection closed before the pending TACACS+ reply arrived.
    ConnClosedMidFlight = 22,
    /// Writing a TACACS+ packet to the upstream connection failed.
    ConnWriteFailed = 23,
    /// Upstream packet header or framing violated RFC 8907 or body size limits.
    ProtocolFrameInvalid = 24,
    /// Upstream reply failed TACACS+ sequence, type, or body validation.
    ProtocolReplyInvalid = 25,
    /// Upstream TACACS+ server returned a valid `ERROR` status reply.
    ServerReplyError = 26,
    /// Upstream server exchange exceeded its per-attempt server timeout.
    ServerTimeout = 27,
    /// Overall caller or request execution budget elapsed.
    RequestDeadlineElapsed = 28,
    /// Local admission queue is full.
    AdmissionQueueFull = 29,
    /// Local admission rate limit or wait budget rejected the request.
    AdmissionRateLimited = 30,
    /// Request body exceeds the configured maximum body length.
    AdmissionBodyTooLarge = 31,
    /// No configured upstream server is eligible for the requested TACACS+ operation.
    NoEligibleServer = 32,
    /// Local service or upstream manager is shutting down / closed.
    ServiceClosed = 33,
    /// Downstream client sent an invalid IPC or raw proxy TACACS+ packet.
    InvalidClientRequest = 34,
    /// Downstream client socket or IPC stream closed or failed during delivery.
    DownstreamIoFailed = 35,
    /// Configuration datastore could not be reached or its stream ended.
    DatastoreUnavailable = 36,
    /// Candidate configuration or runtime policy failed validation.
    ConfigCandidateInvalid = 37,
    /// Credential materialization failed for a candidate configuration.
    CredentialResolutionFailed = 38,
    /// Unclassified or internal operational error.
    InternalError = 39,
}

impl FaultCode {
    /// Total number of [`FaultCode`] variants for fixed-size rollup arrays.
    pub const COUNT: usize = 40;

    /// Ordered table of all [`FaultCode`] variants matching their `u8` discriminants.
    pub const ALL: [Self; Self::COUNT] = [
        Self::DnsResolveFailed,
        Self::ConnectionGuardRejected,
        Self::TcpConnectTimeout,
        Self::TcpConnectRefused,
        Self::TcpConnectUnreachable,
        Self::TcpConnectFailed,
        Self::TlsHandshakeTimeout,
        Self::TlsUntrustedCa,
        Self::TlsCertExpired,
        Self::TlsCertIdentityMismatch,
        Self::TlsProtocolCipherMismatch,
        Self::TlsClientCertInvalid,
        Self::TlsPskHandshakeFailed,
        Self::TlsHandshakeFailed,
        Self::CertRevoked,
        Self::CrlEvidenceUnavailable,
        Self::CrlStaleExpired,
        Self::CrlSignatureMismatch,
        Self::CrlFetchFailed,
        Self::CrlFetchTimeout,
        Self::CrlParseInvalid,
        Self::CrlDpUnallowed,
        Self::ConnClosedMidFlight,
        Self::ConnWriteFailed,
        Self::ProtocolFrameInvalid,
        Self::ProtocolReplyInvalid,
        Self::ServerReplyError,
        Self::ServerTimeout,
        Self::RequestDeadlineElapsed,
        Self::AdmissionQueueFull,
        Self::AdmissionRateLimited,
        Self::AdmissionBodyTooLarge,
        Self::NoEligibleServer,
        Self::ServiceClosed,
        Self::InvalidClientRequest,
        Self::DownstreamIoFailed,
        Self::DatastoreUnavailable,
        Self::ConfigCandidateInvalid,
        Self::CredentialResolutionFailed,
        Self::InternalError,
    ];

    /// Array index matching the `#[repr(u8)]` discriminant.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Reconstructs a [`FaultCode`] from a valid index.
    #[must_use]
    pub const fn from_index(index: usize) -> Option<Self> {
        if index < Self::COUNT {
            Some(Self::ALL[index])
        } else {
            None
        }
    }

    /// Stable uppercase identifier emitted in JSON `code` fields.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsResolveFailed => "DNS_RESOLVE_FAILED",
            Self::ConnectionGuardRejected => "CONN_GUARD_REJECTED",
            Self::TcpConnectTimeout => "TCP_CONNECT_TIMEOUT",
            Self::TcpConnectRefused => "TCP_CONNECT_REFUSED",
            Self::TcpConnectUnreachable => "TCP_CONNECT_UNREACHABLE",
            Self::TcpConnectFailed => "TCP_CONNECT_FAILED",
            Self::TlsHandshakeTimeout => "TLS_HANDSHAKE_TIMEOUT",
            Self::TlsUntrustedCa => "TLS_UNTRUSTED_CA",
            Self::TlsCertExpired => "TLS_CERT_EXPIRED",
            Self::TlsCertIdentityMismatch => "TLS_CERT_IDENTITY_MISMATCH",
            Self::TlsProtocolCipherMismatch => "TLS_PROTOCOL_CIPHER_MISMATCH",
            Self::TlsClientCertInvalid => "TLS_CLIENT_CERT_INVALID",
            Self::TlsPskHandshakeFailed => "TLS_PSK_HANDSHAKE_FAILED",
            Self::TlsHandshakeFailed => "TLS_HANDSHAKE_FAILED",
            Self::CertRevoked => "CERT_REVOKED",
            Self::CrlEvidenceUnavailable => "CRL_EVIDENCE_UNAVAILABLE",
            Self::CrlStaleExpired => "CRL_STALE_EXPIRED",
            Self::CrlSignatureMismatch => "CRL_SIGNATURE_MISMATCH",
            Self::CrlFetchFailed => "CRL_FETCH_FAILED",
            Self::CrlFetchTimeout => "CRL_FETCH_TIMEOUT",
            Self::CrlParseInvalid => "CRL_PARSE_INVALID",
            Self::CrlDpUnallowed => "CRL_DP_UNALLOWED",
            Self::ConnClosedMidFlight => "CONN_CLOSED_MID_FLIGHT",
            Self::ConnWriteFailed => "CONN_WRITE_FAILED",
            Self::ProtocolFrameInvalid => "PROTOCOL_FRAME_INVALID",
            Self::ProtocolReplyInvalid => "PROTOCOL_REPLY_INVALID",
            Self::ServerReplyError => "SERVER_REPLY_ERROR",
            Self::ServerTimeout => "SERVER_TIMEOUT",
            Self::RequestDeadlineElapsed => "REQUEST_DEADLINE_ELAPSED",
            Self::AdmissionQueueFull => "ADMISSION_QUEUE_FULL",
            Self::AdmissionRateLimited => "ADMISSION_RATE_LIMITED",
            Self::AdmissionBodyTooLarge => "ADMISSION_BODY_TOO_LARGE",
            Self::NoEligibleServer => "NO_ELIGIBLE_SERVER",
            Self::ServiceClosed => "SERVICE_CLOSED",
            Self::InvalidClientRequest => "INVALID_CLIENT_REQUEST",
            Self::DownstreamIoFailed => "DOWNSTREAM_IO_FAILED",
            Self::DatastoreUnavailable => "DATASTORE_UNAVAILABLE",
            Self::ConfigCandidateInvalid => "CONFIG_CANDIDATE_INVALID",
            Self::CredentialResolutionFailed => "CREDENTIAL_RESOLUTION_FAILED",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }

    /// Broad operational fault category for fleet dashboard grouping.
    #[must_use]
    pub const fn category(self) -> &'static str {
        match self {
            Self::DnsResolveFailed
            | Self::ConnectionGuardRejected
            | Self::TcpConnectTimeout
            | Self::TcpConnectRefused
            | Self::TcpConnectUnreachable
            | Self::TcpConnectFailed
            | Self::ConnClosedMidFlight
            | Self::ConnWriteFailed => "transport",
            Self::TlsHandshakeTimeout
            | Self::TlsUntrustedCa
            | Self::TlsCertExpired
            | Self::TlsCertIdentityMismatch
            | Self::TlsProtocolCipherMismatch
            | Self::TlsClientCertInvalid
            | Self::TlsPskHandshakeFailed
            | Self::TlsHandshakeFailed => "tls",
            Self::CertRevoked
            | Self::CrlEvidenceUnavailable
            | Self::CrlStaleExpired
            | Self::CrlSignatureMismatch
            | Self::CrlFetchFailed
            | Self::CrlFetchTimeout
            | Self::CrlParseInvalid
            | Self::CrlDpUnallowed => "revocation",
            Self::ProtocolFrameInvalid | Self::ProtocolReplyInvalid | Self::ServerReplyError => {
                "protocol"
            }
            Self::ServerTimeout | Self::RequestDeadlineElapsed => "timeout",
            Self::AdmissionQueueFull | Self::AdmissionRateLimited | Self::AdmissionBodyTooLarge => {
                "admission"
            }
            Self::NoEligibleServer | Self::ServiceClosed => "routing",
            Self::InvalidClientRequest | Self::DownstreamIoFailed => "downstream",
            Self::DatastoreUnavailable
            | Self::ConfigCandidateInvalid
            | Self::CredentialResolutionFailed => "configuration",
            Self::InternalError => "internal",
        }
    }
}

impl std::fmt::Display for FaultCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for FaultCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_table_matches_discriminant_indices() {
        for (idx, code) in FaultCode::ALL.into_iter().enumerate() {
            assert_eq!(code.index(), idx);
            assert_eq!(FaultCode::from_index(idx), Some(code));
            assert!(!code.as_str().is_empty());
            assert!(!code.category().is_empty());
        }
        assert_eq!(FaultCode::from_index(FaultCode::COUNT), None);
    }
}
