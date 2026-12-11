//! Semantic outcomes of validated terminal responses.

use super::{AccountingResponseStatus, AuthenticationResponseStatus, AuthorizationResponseStatus};

/// What a terminal response says about the requested action.
///
/// This classification preserves existing routing and retry policy, and leaves
/// authorization response attribute enforcement to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationOutcome {
    /// The server accepted the operation.
    Success,
    /// The server explicitly denied authentication or authorization.
    PolicyDenial,
    /// The server returned a protocol `ERROR`.
    ProtocolError,
    /// A referral or restart requires behavior that this client does not support.
    Unsupported,
}

impl From<AccountingResponseStatus> for OperationOutcome {
    fn from(status: AccountingResponseStatus) -> Self {
        match status {
            AccountingResponseStatus::Success => Self::Success,
            AccountingResponseStatus::Error => Self::ProtocolError,
            AccountingResponseStatus::Follow => Self::Unsupported,
        }
    }
}

impl From<AuthorizationResponseStatus> for OperationOutcome {
    fn from(status: AuthorizationResponseStatus) -> Self {
        match status {
            AuthorizationResponseStatus::PassAdd | AuthorizationResponseStatus::PassRepl => {
                Self::Success
            }
            AuthorizationResponseStatus::Fail => Self::PolicyDenial,
            AuthorizationResponseStatus::Error => Self::ProtocolError,
            AuthorizationResponseStatus::Follow => Self::Unsupported,
        }
    }
}

impl From<AuthenticationResponseStatus> for OperationOutcome {
    fn from(status: AuthenticationResponseStatus) -> Self {
        match status {
            AuthenticationResponseStatus::Pass => Self::Success,
            AuthenticationResponseStatus::Fail => Self::PolicyDenial,
            AuthenticationResponseStatus::Error => Self::ProtocolError,
        }
    }
}
