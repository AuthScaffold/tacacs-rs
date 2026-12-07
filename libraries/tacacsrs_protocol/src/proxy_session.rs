//! Zero-allocation RFC 8907 validation and state machine for raw TACACS+ proxy sessions.
//!
//! [`ProxySessionState`] validates initial requests, continuing authentication
//! packets, and upstream `ERROR` replies directly over borrowed packet byte
//! slices without allocating intermediate strings or buffers.

use anyhow::{Context, bail, ensure};

use crate::accounting::{reply::AccountingReply, request::AccountingRequest};
use crate::authentication::{
    continue_packet::AuthenticationContinue, reply::AuthenticationReply, start::AuthenticationStart,
};
use crate::authorization::{reply::AuthorizationReply, request::AuthorizationRequest};
use crate::enumerations::{
    TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationAction,
    TacacsAuthenticationContinueFlags, TacacsAuthenticationStatus, TacacsAuthenticationType,
    TacacsAuthorizationStatus, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
};
use crate::operations::AuthorizationArg;
use crate::packet::{Packet, PacketTrait};

/// Classification of a validated TACACS+ server reply packet.
///
/// Encoding the three legal RFC 8907 reply classes as an enum makes the
/// impossible `(error = true, terminal = false)` state unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyClassification {
    /// Interactive authentication challenge (`GETDATA`, `GETUSER`, or `GETPASS`); session continues.
    Challenge,
    /// Non-error terminal decision (`PASS`, `FAIL`, `FOLLOW`, `RESTART`, `PASS_ADD`, `PASS_REPL`, `SUCCESS`).
    TerminalDecision,
    /// Validated protocol `ERROR` reply, which always terminates the session.
    TerminalError,
}

impl ReplyClassification {
    /// Returns `true` when the reply reports a protocol `ERROR` status.
    #[must_use]
    pub const fn is_error(self) -> bool {
        matches!(self, Self::TerminalError)
    }

    /// Returns `true` when the reply completes the TACACS+ session.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::TerminalDecision | Self::TerminalError)
    }
}

/// How a raw proxy session should proceed after inspecting an upstream reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyReplyOutcome {
    /// The reply status requests another client `CONTINUE` packet.
    Challenge,
    /// The reply completes the session with a non-`ERROR` terminal status.
    TerminalDecision,
    /// The reply completes the session with a validated `ERROR` status.
    TerminalError,
    /// The reply status is outside RFC 8907 or invalid for this session kind.
    Unsupported(u8),
}

/// Validated metadata for one downstream authentication `CONTINUE` packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyContinuation {
    /// Whether `TAC_PLUS_CONTINUE_FLAG_ABORT` is set.
    pub is_abort: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitingReply { reply_seq: u8 },
    AwaitingContinue { next_client_seq: Option<u8> },
    Completed,
}

/// Tracks sequence progression and exchange rules for one proxied TACACS+ session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxySessionState {
    tacacs_type: TacacsType,
    interactive_allowed: bool,
    phase: Phase,
}

impl ProxySessionState {
    /// Validates the initial client packet (`seq_no == 1`) without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the header version, sequence number, minor version,
    /// privilege level, accounting flag combination, argument syntax, or exact
    /// body framing violates RFC 8907.
    pub fn start(packet: &Packet) -> anyhow::Result<Self> {
        let header = packet.header();
        ensure!(
            header.major_version == TacacsMajorVersion::TacacsPlusMajor1,
            "invalid TACACS+ major version"
        );
        ensure!(
            header.seq_no == 1,
            "initial TACACS+ proxy request must use sequence 1, got {}",
            header.seq_no
        );

        let interactive_allowed = match header.tacacs_type {
            TacacsType::TacPlusAuthentication => {
                validate_authentication_start(header.minor_version, packet.body())?
            }
            TacacsType::TacPlusAuthorisation => {
                validate_authorization_request(header.minor_version, packet.body())?;
                false
            }
            TacacsType::TacPlusAccounting => {
                validate_accounting_request(header.minor_version, packet.body())?;
                false
            }
        };

        Ok(Self {
            tacacs_type: header.tacacs_type,
            interactive_allowed,
            phase: Phase::AwaitingReply { reply_seq: 2 },
        })
    }

    /// Validates an upstream reply against the current session state and advances the phase.
    ///
    /// Complete body framing is enforced whenever the reply status indicates
    /// `ERROR` so a truncated or trailing-byte `ERROR` frame is never treated
    /// as a valid server rejection for retry replay.
    ///
    /// # Errors
    /// Returns an error if the session is not awaiting a reply or an `ERROR`
    /// reply body fails exact wire validation.
    pub fn on_reply(&mut self, packet: &Packet) -> anyhow::Result<ProxyReplyOutcome> {
        let Phase::AwaitingReply { reply_seq } = self.phase else {
            bail!("TACACS+ proxy session received a reply while not awaiting one");
        };
        let is_error =
            is_validated_error_reply(packet).context("Invalid TACACS+ upstream ERROR reply")?;
        if is_error {
            self.phase = Phase::Completed;
            return Ok(ProxyReplyOutcome::TerminalError);
        }

        let outcome = classify_non_error_reply(packet, self.interactive_allowed);
        self.phase = match outcome {
            ProxyReplyOutcome::Challenge => Phase::AwaitingContinue {
                next_client_seq: reply_seq.checked_add(1).filter(|&seq| seq < u8::MAX),
            },
            ProxyReplyOutcome::TerminalDecision
            | ProxyReplyOutcome::TerminalError
            | ProxyReplyOutcome::Unsupported(_) => Phase::Completed,
        };
        Ok(outcome)
    }

    /// Resets the state back to awaiting the first reply when `ordered-safe-retry`
    /// discards a rejected first-packet `ERROR` reply and tries the next server.
    pub fn reset_for_first_packet_retry(&mut self) {
        self.phase = Phase::AwaitingReply { reply_seq: 2 };
    }

    /// Validates a continuing client authentication packet without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the session is not awaiting a continuation, sequence
    /// space is exhausted, or the header/body violates RFC 8907.
    pub fn on_continue(&mut self, packet: &Packet) -> anyhow::Result<ProxyContinuation> {
        let Phase::AwaitingContinue { next_client_seq } = self.phase else {
            bail!("TACACS+ proxy session is not awaiting a continuation packet");
        };
        let header = packet.header();
        ensure!(
            header.major_version == TacacsMajorVersion::TacacsPlusMajor1,
            "invalid TACACS+ major version"
        );
        ensure!(
            header.tacacs_type == TacacsType::TacPlusAuthentication && self.interactive_allowed,
            "only interactive TACACS+ ASCII authentication supports continuation packets"
        );
        ensure!(
            header.minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
            "TACACS+ authentication continuation requires minor version 0"
        );
        let expected = next_client_seq.context("TACACS+ conversation sequence exhausted")?;
        ensure!(
            header.seq_no == expected,
            "unexpected TACACS+ continuation sequence {}, expected {expected}",
            header.seq_no
        );
        let reply_seq = expected
            .checked_add(1)
            .context("TACACS+ conversation sequence exhausted")?;
        let wire = AuthenticationContinue::validate_wire(packet.body())
            .context("invalid TACACS+ authentication continue body")?;
        let is_abort = wire
            .flags
            .contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT);
        self.phase = if is_abort {
            Phase::Completed
        } else {
            Phase::AwaitingReply { reply_seq }
        };
        Ok(ProxyContinuation { is_abort })
    }
}

/// Validates whether `packet` is a well-formed RFC 8907 `ERROR` reply without allocating.
///
/// # Errors
/// Returns an error when the status byte indicates `ERROR` and the body fails
/// exact wire validation.
pub fn is_validated_error_reply(packet: &Packet) -> anyhow::Result<bool> {
    match packet.header().tacacs_type {
        TacacsType::TacPlusAccounting
            if AccountingReply::status_from_packet(packet)
                == Some(TacacsAccountingStatus::TacPlusAcctStatusError as u8) =>
        {
            AccountingReply::validate_wire(packet.body())?;
            Ok(true)
        }
        TacacsType::TacPlusAuthorisation
            if AuthorizationReply::status_from_packet(packet)
                == Some(TacacsAuthorizationStatus::TacPlusError as u8) =>
        {
            AuthorizationReply::validate_wire(packet.body())?;
            Ok(true)
        }
        TacacsType::TacPlusAuthentication
            if AuthenticationReply::status_from_packet(packet)
                == Some(TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8) =>
        {
            AuthenticationReply::validate_wire(packet.body())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Classifies a valid server reply packet without heap allocation.
#[must_use]
pub fn classify_reply_packet(packet: &Packet) -> Option<ReplyClassification> {
    if !packet.header().seq_no.is_multiple_of(2) {
        return None;
    }
    match packet.header().tacacs_type {
        TacacsType::TacPlusAuthentication => {
            let reply = AuthenticationReply::validate_wire(packet.body()).ok()?;
            let class = match reply.status {
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata
                | TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser
                | TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass => {
                    ReplyClassification::Challenge
                }
                TacacsAuthenticationStatus::TacPlusAuthenStatusError => {
                    ReplyClassification::TerminalError
                }
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass
                | TacacsAuthenticationStatus::TacPlusAuthenStatusFail
                | TacacsAuthenticationStatus::TacPlusAuthenStatusRestart
                | TacacsAuthenticationStatus::TacPlusAuthenStatusFollow => {
                    ReplyClassification::TerminalDecision
                }
            };
            Some(class)
        }
        TacacsType::TacPlusAuthorisation => {
            let reply = AuthorizationReply::validate_wire(packet.body()).ok()?;
            Some(if reply.status == TacacsAuthorizationStatus::TacPlusError {
                ReplyClassification::TerminalError
            } else {
                ReplyClassification::TerminalDecision
            })
        }
        TacacsType::TacPlusAccounting => {
            let reply = AccountingReply::validate_wire(packet.body()).ok()?;
            Some(if reply.status == TacacsAccountingStatus::TacPlusAcctStatusError {
                ReplyClassification::TerminalError
            } else {
                ReplyClassification::TerminalDecision
            })
        }
    }
}

/// Classifies the reply status byte of `packet` without validating non-status fields.
#[must_use]
pub fn classify_proxy_reply_status(packet: &Packet) -> ProxyReplyOutcome {
    classify_non_error_reply(packet, true)
}

fn classify_non_error_reply(packet: &Packet, interactive_allowed: bool) -> ProxyReplyOutcome {
    match packet.header().tacacs_type {
        TacacsType::TacPlusAccounting => {
            let status = AccountingReply::status_from_packet(packet).unwrap_or_default();
            match TacacsAccountingStatus::try_from(status) {
                Ok(TacacsAccountingStatus::TacPlusAcctStatusError) => {
                    ProxyReplyOutcome::TerminalError
                }
                Ok(
                    TacacsAccountingStatus::TacPlusAcctStatusSuccess
                    | TacacsAccountingStatus::TacPlusAcctStatusFollow,
                ) => ProxyReplyOutcome::TerminalDecision,
                Err(_) => ProxyReplyOutcome::Unsupported(status),
            }
        }
        TacacsType::TacPlusAuthorisation => {
            let status = AuthorizationReply::status_from_packet(packet).unwrap_or_default();
            match TacacsAuthorizationStatus::try_from(status) {
                Ok(TacacsAuthorizationStatus::TacPlusError) => ProxyReplyOutcome::TerminalError,
                Ok(
                    TacacsAuthorizationStatus::TacPlusPassAdd
                    | TacacsAuthorizationStatus::TacPlusPassRepl
                    | TacacsAuthorizationStatus::TacPlusFail
                    | TacacsAuthorizationStatus::TacPlusFollow,
                ) => ProxyReplyOutcome::TerminalDecision,
                Err(_) => ProxyReplyOutcome::Unsupported(status),
            }
        }
        TacacsType::TacPlusAuthentication => {
            let status = AuthenticationReply::status_from_packet(packet).unwrap_or_default();
            match TacacsAuthenticationStatus::try_from(status) {
                Ok(
                    TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata
                    | TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser
                    | TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                ) => {
                    if interactive_allowed {
                        ProxyReplyOutcome::Challenge
                    } else {
                        ProxyReplyOutcome::Unsupported(status)
                    }
                }
                Ok(TacacsAuthenticationStatus::TacPlusAuthenStatusError) => {
                    ProxyReplyOutcome::TerminalError
                }
                Ok(
                    TacacsAuthenticationStatus::TacPlusAuthenStatusPass
                    | TacacsAuthenticationStatus::TacPlusAuthenStatusFail
                    | TacacsAuthenticationStatus::TacPlusAuthenStatusRestart
                    | TacacsAuthenticationStatus::TacPlusAuthenStatusFollow,
                ) => ProxyReplyOutcome::TerminalDecision,
                Err(_) => ProxyReplyOutcome::Unsupported(status),
            }
        }
    }
}

fn validate_authentication_start(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<bool> {
    let start = AuthenticationStart::validate_wire(body)
        .context("invalid TACACS+ authentication start body")?;
    if start.action == TacacsAuthenticationAction::TacPlusAuthenSendauth {
        bail!("TACACS+ authentication SENDAUTH action is deprecated in RFC 8907");
    }

    match start.authen_type {
        TacacsAuthenticationType::TacPlusAuthenTypeNotSet => {
            bail!("TACACS+ authentication START must specify an authentication type")
        }
        TacacsAuthenticationType::TacPlusAuthenTypeAscii => {
            ensure!(
                minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
                "TACACS+ ASCII authentication requires minor version 0"
            );
            Ok(true)
        }
        TacacsAuthenticationType::TacPlusAuthenTypePap
        | TacacsAuthenticationType::TacPlusAuthenTypeChap
        | TacacsAuthenticationType::TacPlusAuthenTypeMschap
        | TacacsAuthenticationType::TacPlusAuthenTypeMschapv2 => {
            ensure!(
                minor_version == TacacsMinorVersion::TacacsPlusMinorVerOne,
                "TACACS+ single-exchange authentication requires minor version 1"
            );
            ensure!(
                start.action == TacacsAuthenticationAction::TacPlusAuthenLogin,
                "TACACS+ single-exchange authentication requires LOGIN action"
            );
            ensure!(
                !start.user.is_empty(),
                "TACACS+ single-exchange authentication requires a username"
            );
            match start.authen_type {
                TacacsAuthenticationType::TacPlusAuthenTypeChap => ensure!(
                    start.data.len() >= 18,
                    "TACACS+ CHAP authentication START data is too short"
                ),
                TacacsAuthenticationType::TacPlusAuthenTypeMschap
                | TacacsAuthenticationType::TacPlusAuthenTypeMschapv2 => ensure!(
                    start.data.len() >= 50,
                    "TACACS+ MS-CHAP authentication START data is too short"
                ),
                _ => {}
            }
            Ok(false)
        }
    }
}

fn validate_authorization_request(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<()> {
    ensure!(
        minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
        "TACACS+ authorization requires minor version 0"
    );
    let request = AuthorizationRequest::validate_wire(body)
        .context("invalid TACACS+ authorization request body")?;
    ensure!(
        request.args().len() > 0,
        "TACACS+ authorization request requires at least one argument"
    );
    for argument in request.args() {
        AuthorizationArg::validate_wire(argument)
            .map_err(|_| anyhow::anyhow!("invalid TACACS+ authorization argument"))?;
    }
    Ok(())
}

fn validate_accounting_request(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<()> {
    ensure!(
        minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
        "TACACS+ accounting requires minor version 0"
    );
    let request = AccountingRequest::validate_wire(body)
        .context("invalid TACACS+ accounting request body")?;
    ensure!(
        !request.flags.is_empty(),
        "TACACS+ accounting request requires at least one record flag"
    );
    ensure!(
        !(request.flags.contains(TacacsAccountingFlags::START)
            && request.flags.contains(TacacsAccountingFlags::STOP)),
        "TACACS+ accounting START and STOP flags are mutually exclusive"
    );
    ensure!(
        !(request.flags.contains(TacacsAccountingFlags::STOP)
            && request.flags.contains(TacacsAccountingFlags::WATCHDOG)),
        "TACACS+ accounting STOP and WATCHDOG flags are mutually exclusive"
    );
    for argument in request.args() {
        AuthorizationArg::validate_wire(argument)
            .map_err(|_| anyhow::anyhow!("invalid TACACS+ accounting argument"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::body::TacacsBodyTrait;
    use crate::enumerations::{
        TacacsAuthenticationMethod, TacacsAuthenticationReplyFlags, TacacsAuthenticationService,
        TacacsFlags,
    };
    use crate::header::Header;
    use crate::privilege::PrivilegeLevel;

    use super::*;

    fn packet(
        tacacs_type: TacacsType,
        minor_version: TacacsMinorVersion,
        seq_no: u8,
        body: Vec<u8>,
    ) -> Packet {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version,
                tacacs_type,
                seq_no,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap()
    }

    #[test]
    fn ascii_session_tracks_challenges_continuations_and_retry_reset() {
        let start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let mut state = ProxySessionState::start(&packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            start,
        ))
        .unwrap();

        let err_reply = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "down".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        assert_eq!(
            state
                .on_reply(&packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    err_reply.clone()
                ))
                .unwrap(),
            ProxyReplyOutcome::TerminalError
        );
        assert_eq!(
            classify_reply_packet(&packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                2,
                err_reply
            )),
            Some(ReplyClassification::TerminalError)
        );
        state.reset_for_first_packet_retry();

        let challenge = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "Password:".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        assert_eq!(
            state
                .on_reply(&packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    challenge
                ))
                .unwrap(),
            ProxyReplyOutcome::Challenge
        );

        let cont = AuthenticationContinue {
            user_msg: "secret".to_owned(),
            data: Vec::new(),
            flags: TacacsAuthenticationContinueFlags::empty(),
        }
        .to_bytes()
        .unwrap();
        assert!(state
            .on_continue(&packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                5,
                cont.clone()
            ))
            .is_err());
        assert_eq!(
            state
                .on_continue(&packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    3,
                    cont
                ))
                .unwrap(),
            ProxyContinuation { is_abort: false }
        );
    }

    #[test]
    fn single_exchange_pap_rejects_challenge_reply() {
        let pap = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            data: b"pw".to_vec(),
        }
        .to_bytes()
        .unwrap();
        let mut state = ProxySessionState::start(&packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerOne,
            1,
            pap,
        ))
        .unwrap();
        let challenge = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: String::new(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        assert_eq!(
            state
                .on_reply(&packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerOne,
                    2,
                    challenge
                ))
                .unwrap(),
            ProxyReplyOutcome::Unsupported(
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8
            )
        );
    }

    #[test]
    fn authorization_and_accounting_reject_invalid_flags_or_args() {
        let bad_acct = AccountingRequest {
            flags: TacacsAccountingFlags::START | TacacsAccountingFlags::STOP,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
            priv_lvl: PrivilegeLevel::MIN,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["service=shell".to_owned()],
        }
        .to_bytes()
        .unwrap();
        assert!(ProxySessionState::start(&packet(
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            bad_acct
        ))
        .is_err());

        let bad_authz = AuthorizationRequest {
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["missing-separator".to_owned()],
        }
        .to_bytes()
        .unwrap();
        assert!(ProxySessionState::start(&packet(
            TacacsType::TacPlusAuthorisation,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            bad_authz
        ))
        .is_err());
    }

    #[test]
    fn single_exchange_authentication_rejects_empty_user_and_truncated_challenge_data() {
        for (authen_type, user, data) in [
            (TacacsAuthenticationType::TacPlusAuthenTypePap, "", b"secret".as_slice()),
            (TacacsAuthenticationType::TacPlusAuthenTypeChap, "", &[0_u8; 18]),
            (TacacsAuthenticationType::TacPlusAuthenTypeChap, "bob", &[0_u8; 17]),
            (TacacsAuthenticationType::TacPlusAuthenTypeMschap, "bob", &[0_u8; 49]),
            (TacacsAuthenticationType::TacPlusAuthenTypeMschapv2, "", &[0_u8; 50]),
        ] {
            let body = AuthenticationStart {
                action: TacacsAuthenticationAction::TacPlusAuthenLogin,
                priv_lvl: PrivilegeLevel::USER,
                authen_type,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: user.to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                data: data.to_vec(),
            }
            .to_bytes()
            .unwrap();
            let candidate = packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                1,
                body,
            );
            assert!(ProxySessionState::start(&candidate).is_err(), "{authen_type:?}");
        }
    }

    #[test]
    fn invalid_argument_errors_omit_sensitive_argument_contents() {
        for bad_arg in ["enable-secret-sentinel", "=secret-sentinel"] {
            let authz_body = AuthorizationRequest {
                authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
                priv_lvl: PrivilegeLevel::USER,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                args: vec![bad_arg.to_owned()],
            }
            .to_bytes()
            .unwrap();
            let authz_err = ProxySessionState::start(&packet(
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                authz_body,
            ))
            .unwrap_err();
            assert!(!format!("{authz_err:#} {authz_err:?}").contains("secret-sentinel"));

            let acct_body = AccountingRequest {
                flags: TacacsAccountingFlags::STOP,
                authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
                priv_lvl: PrivilegeLevel::USER,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                args: vec![bad_arg.to_owned()],
            }
            .to_bytes()
            .unwrap();
            let acct_err = ProxySessionState::start(&packet(
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                acct_body,
            ))
            .unwrap_err();
            assert!(!format!("{acct_err:#} {acct_err:?}").contains("secret-sentinel"));
        }
    }

    #[test]
    fn error_replies_require_complete_valid_bodies_and_unknown_statuses_report_unsupported() {
        for (ptype, mut body, status_offset) in [
            (
                TacacsType::TacPlusAccounting,
                AccountingReply {
                    status: TacacsAccountingStatus::TacPlusAcctStatusError,
                    server_msg: "ok".to_owned(),
                    data: "display".to_owned(),
                }
                .to_bytes()
                .unwrap(),
                crate::accounting::reply::ACCOUNTING_REPLY_STATUS_OFFSET,
            ),
            (
                TacacsType::TacPlusAuthorisation,
                AuthorizationReply {
                    status: TacacsAuthorizationStatus::TacPlusError,
                    server_msg: "ok".to_owned(),
                    data: "display".to_owned(),
                    args: vec!["priv-lvl=15".to_owned()],
                }
                .to_bytes()
                .unwrap(),
                crate::authorization::reply::AUTHORIZATION_REPLY_STATUS_OFFSET,
            ),
            (
                TacacsType::TacPlusAuthentication,
                AuthenticationReply {
                    status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
                    flags: TacacsAuthenticationReplyFlags::empty(),
                    server_msg: "ok".to_owned(),
                    data: vec![1, 2, 3],
                }
                .to_bytes()
                .unwrap(),
                crate::authentication::reply::AUTHENTICATION_REPLY_STATUS_OFFSET,
            ),
        ] {
            let valid =
                packet(ptype, TacacsMinorVersion::TacacsPlusMinorVerDefault, 2, body.clone());
            assert!(is_validated_error_reply(&valid).unwrap());
            let truncated = packet(
                ptype,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                2,
                body[..body.len() - 1].to_vec(),
            );
            assert!(is_validated_error_reply(&truncated).is_err());
            let mut trailing_bytes = body.clone();
            trailing_bytes.push(0);
            assert!(is_validated_error_reply(&packet(
                ptype,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                2,
                trailing_bytes
            ))
            .is_err());

            body[status_offset] = 0xff;
            assert_eq!(
                classify_proxy_reply_status(&packet(
                    ptype,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    body
                )),
                ProxyReplyOutcome::Unsupported(0xff)
            );
        }
    }
}
