//! Zero-allocation framing validation and state machine for raw TACACS+ proxy sessions.
//!
//! [`ProxySessionState`] validates initial requests, continuing authentication
//! packets, and upstream replies directly over borrowed packet byte
//! slices without allocating intermediate strings or buffers. Variable-length
//! field contents remain opaque and are forwarded without text or AV-pair checks.
//!
//! This is an intentional interoperability boundary: deployed peers can exchange
//! non-RFC text. Enforcing ASCII or UTF-8 here can reject working authentication,
//! authorization, or accounting flows. The proxy does not police that content.
//! Keep framing, fixed fields, resource limits, and conversation checks strict;
//! typed operations that interpret payloads retain their own content validation.

use anyhow::{Context, bail, ensure};

use crate::accounting::reply::AccountingReply;
use crate::authentication::reply::AuthenticationReply;
use crate::authorization::reply::AuthorizationReply;
use crate::enumerations::{
    TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationAction,
    TacacsAuthenticationContinueFlags, TacacsAuthenticationStatus, TacacsAuthenticationType,
    TacacsAuthorizationStatus, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
};
use crate::packet::{Packet, PacketTrait};

mod framing;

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
    identity: (TacacsType, TacacsMinorVersion),
    interactive_allowed: bool,
    accounting_watchdog: bool,
    phase: Phase,
}

impl ProxySessionState {
    /// Validates the initial client packet (`seq_no == 1`) without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the header version, sequence number, minor version,
    /// privilege level, accounting flag combination, or exact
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

        let mut accounting_watchdog = false;
        let interactive_allowed = match header.tacacs_type {
            TacacsType::TacPlusAuthentication => {
                validate_authentication_start(header.minor_version, packet.body())?
            }
            TacacsType::TacPlusAuthorisation => {
                validate_authorization_request(header.minor_version, packet.body())?;
                false
            }
            TacacsType::TacPlusAccounting => {
                let flags = validate_accounting_request(header.minor_version, packet.body())?;
                accounting_watchdog = flags.contains(TacacsAccountingFlags::WATCHDOG);
                false
            }
        };

        Ok(Self {
            identity: (header.tacacs_type, header.minor_version),
            interactive_allowed,
            accounting_watchdog,
            phase: Phase::AwaitingReply { reply_seq: 2 },
        })
    }

    /// Validates an upstream reply against the current session state and advances the phase.
    ///
    /// Every reply must pass exact body framing and status validation for its
    /// packet type. Variable-length field contents are opaque. A malformed reply is
    /// never forwarded to the client or treated as a server rejection for
    /// retry replay.
    ///
    /// # Errors
    /// Returns an error if the session is not awaiting a reply, the version
    /// or type differs from the request, the reply sequence is unexpected, or
    /// the body is invalid.
    /// The upstream transport owns session ID validation because the proxy can
    /// use a different session ID on each side.
    pub fn on_reply(&mut self, packet: &Packet) -> anyhow::Result<ReplyClassification> {
        let Phase::AwaitingReply { reply_seq } = self.phase else {
            bail!("TACACS+ proxy session received a reply while not awaiting one");
        };
        ensure!(
            crate::conversation::matches_reply_header(packet.header(), self.identity, reply_seq),
            "unexpected TACACS+ proxy response header"
        );
        let outcome = classify_validated_reply(packet, self.interactive_allowed)
            .context("Invalid TACACS+ upstream reply")?;
        self.phase = match outcome {
            ReplyClassification::Challenge => Phase::AwaitingContinue {
                next_client_seq: reply_seq.checked_add(1).filter(|&seq| seq < u8::MAX),
            },
            ReplyClassification::TerminalDecision | ReplyClassification::TerminalError => {
                Phase::Completed
            }
        };
        Ok(outcome)
    }

    /// Resets the state back to awaiting the first reply when `ordered-safe-retry`
    /// discards a rejected first-packet `ERROR` reply and tries the next server.
    pub fn reset_for_first_packet_retry(&mut self) {
        self.phase = Phase::AwaitingReply { reply_seq: 2 };
    }

    /// Reports whether this session carries an accounting `WATCHDOG` record.
    #[must_use]
    pub const fn is_accounting_watchdog(&self) -> bool {
        self.accounting_watchdog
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
        let flags = framing::authentication_continue(packet.body())
            .context("invalid TACACS+ authentication continue body")?;
        let is_abort =
            flags.contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT);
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
            framing::accounting_reply(packet.body())?;
            Ok(true)
        }
        TacacsType::TacPlusAuthorisation
            if AuthorizationReply::status_from_packet(packet)
                == Some(TacacsAuthorizationStatus::TacPlusError as u8) =>
        {
            framing::authorization_reply(packet.body())?;
            Ok(true)
        }
        TacacsType::TacPlusAuthentication
            if AuthenticationReply::status_from_packet(packet)
                == Some(TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8) =>
        {
            framing::authentication_reply(packet.body())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Classifies a valid server reply packet without heap allocation.
///
/// Returns `None` for an odd sequence number or a reply that fails the same
/// validation as [`ProxySessionState::on_reply`] for an interactive session.
#[must_use]
pub fn classify_reply_packet(packet: &Packet) -> Option<ReplyClassification> {
    if !packet.header().seq_no.is_multiple_of(2) {
        return None;
    }
    classify_validated_reply(packet, true).ok()
}

/// Interprets a framing-valid reply without decoding its opaque text fields.
///
/// Challenges return `None`. A successful authorization status does not mean
/// that the caller has applied the returned attributes.
///
/// # Errors
/// Returns an error for invalid reply framing, status, or an odd sequence number.
pub fn terminal_reply_outcome(
    packet: &Packet,
) -> anyhow::Result<Option<crate::operations::OperationOutcome>> {
    use crate::operations::OperationOutcome;
    ensure!(packet.header().seq_no.is_multiple_of(2), "reply sequence must be even");
    let outcome = match packet.header().tacacs_type {
        TacacsType::TacPlusAccounting => match framing::accounting_reply(packet.body())? {
            TacacsAccountingStatus::TacPlusAcctStatusSuccess => OperationOutcome::Success,
            TacacsAccountingStatus::TacPlusAcctStatusError => OperationOutcome::ProtocolError,
            TacacsAccountingStatus::TacPlusAcctStatusFollow => OperationOutcome::Unsupported,
        },
        TacacsType::TacPlusAuthorisation => match framing::authorization_reply(packet.body())? {
            TacacsAuthorizationStatus::TacPlusPassAdd
            | TacacsAuthorizationStatus::TacPlusPassRepl => OperationOutcome::Success,
            TacacsAuthorizationStatus::TacPlusFail => OperationOutcome::PolicyDenial,
            TacacsAuthorizationStatus::TacPlusError => OperationOutcome::ProtocolError,
            TacacsAuthorizationStatus::TacPlusFollow => OperationOutcome::Unsupported,
        },
        TacacsType::TacPlusAuthentication => match framing::authentication_reply(packet.body())? {
            TacacsAuthenticationStatus::TacPlusAuthenStatusPass => OperationOutcome::Success,
            TacacsAuthenticationStatus::TacPlusAuthenStatusFail => OperationOutcome::PolicyDenial,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError => OperationOutcome::ProtocolError,
            TacacsAuthenticationStatus::TacPlusAuthenStatusRestart
            | TacacsAuthenticationStatus::TacPlusAuthenStatusFollow => {
                OperationOutcome::Unsupported
            }
            TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata
            | TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser
            | TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass => return Ok(None),
        },
    };
    Ok(Some(outcome))
}

fn classify_validated_reply(
    packet: &Packet,
    interactive_allowed: bool,
) -> anyhow::Result<ReplyClassification> {
    let outcome = match packet.header().tacacs_type {
        TacacsType::TacPlusAccounting => match framing::accounting_reply(packet.body())? {
            TacacsAccountingStatus::TacPlusAcctStatusError => ReplyClassification::TerminalError,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
            | TacacsAccountingStatus::TacPlusAcctStatusFollow => {
                ReplyClassification::TerminalDecision
            }
        },
        TacacsType::TacPlusAuthorisation => {
            let status = framing::authorization_reply(packet.body())?;
            if status == TacacsAuthorizationStatus::TacPlusError {
                ReplyClassification::TerminalError
            } else {
                ReplyClassification::TerminalDecision
            }
        }
        TacacsType::TacPlusAuthentication => match framing::authentication_reply(packet.body())? {
            status @ (TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata
            | TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser
            | TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass) => {
                ensure!(
                        interactive_allowed,
                        "TACACS+ server requested {status:?} in a single-exchange authentication session"
                    );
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
        },
    };
    Ok(outcome)
}

fn validate_authentication_start(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<bool> {
    let start =
        framing::authentication_start(body).context("invalid TACACS+ authentication start body")?;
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
    framing::authorization_request(body).context("invalid TACACS+ authorization request body")
}

fn validate_accounting_request(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<TacacsAccountingFlags> {
    ensure!(
        minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
        "TACACS+ accounting requires minor version 0"
    );
    framing::accounting_request(body).context("invalid TACACS+ accounting request body")
}

#[cfg(test)]
mod tests {
    use crate::accounting::request::AccountingRequest;
    use crate::authentication::{continue_packet::AuthenticationContinue, start::AuthenticationStart};
    use crate::authorization::request::AuthorizationRequest;
    use crate::body::TacacsBodyTrait;
    use crate::enumerations::{
        TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationReplyFlags,
        TacacsAuthenticationService, TacacsFlags,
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
    fn terminal_outcomes_preserve_denials_referrals_and_opaque_text() {
        use crate::operations::OperationOutcome;
        for (kind, body, expected) in [
            (
                TacacsType::TacPlusAuthorisation,
                vec![0x10, 0, 0, 1, 0, 0, 0xff],
                Some(OperationOutcome::PolicyDenial),
            ),
            (
                TacacsType::TacPlusAuthorisation,
                vec![0x21, 0, 0, 1, 0, 0, 0xff],
                Some(OperationOutcome::Unsupported),
            ),
            (
                TacacsType::TacPlusAccounting,
                vec![0, 1, 0, 0, 0x21, 0xff],
                Some(OperationOutcome::Unsupported),
            ),
            (
                TacacsType::TacPlusAuthentication,
                vec![0x06, 0, 0, 1, 0, 0, 0xff],
                Some(OperationOutcome::Unsupported),
            ),
            (TacacsType::TacPlusAuthentication, vec![0x05, 0, 0, 1, 0, 0, 0xff], None),
        ] {
            let reply = packet(kind, TacacsMinorVersion::TacacsPlusMinorVerDefault, 2, body);
            assert_eq!(terminal_reply_outcome(&reply).unwrap(), expected);
        }
        let malformed = packet(
            TacacsType::TacPlusAccounting,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            2,
            vec![0, 1, 0, 0, 1],
        );
        assert!(terminal_reply_outcome(&malformed).is_err());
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
            ReplyClassification::TerminalError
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
        for (kind, minor, seq) in [
            (TacacsType::TacPlusAccounting, TacacsMinorVersion::TacacsPlusMinorVerDefault, 2),
            (TacacsType::TacPlusAuthentication, TacacsMinorVersion::TacacsPlusMinorVerOne, 2),
            (TacacsType::TacPlusAuthentication, TacacsMinorVersion::TacacsPlusMinorVerDefault, 4),
        ] {
            let reply = packet(kind, minor, seq, challenge.clone());
            assert_eq!(
                state.on_reply(&reply).unwrap_err().to_string(),
                "unexpected TACACS+ proxy response header"
            );
        }
        assert_eq!(
            state
                .on_reply(&packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    challenge
                ))
                .unwrap(),
            ReplyClassification::Challenge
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
    fn pap_proxy_distinguishes_space_only_username_from_empty() {
        let mut start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "   ".to_owned(),
            port: String::new(),
            rem_address: String::new(),
            data: b"pw".to_vec(),
        };
        let pap_packet = |start: &AuthenticationStart| {
            packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                1,
                start.to_bytes().unwrap(),
            )
        };
        assert!(ProxySessionState::start(&pap_packet(&start)).is_ok());
        start.user.clear();
        assert!(ProxySessionState::start(&pap_packet(&start)).is_err());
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
        assert!(state
            .on_reply(&packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                2,
                challenge
            ))
            .is_err());
    }

    #[test]
    fn accounting_rejects_invalid_flags_and_authorization_accepts_opaque_args() {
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
        .is_ok());
    }

    #[test]
    fn malformed_non_error_replies_are_rejected() {
        let request = AuthorizationRequest {
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
            priv_lvl: PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["service=shell".to_owned()],
        }
        .to_bytes()
        .unwrap();
        let state = ProxySessionState::start(&packet(
            TacacsType::TacPlusAuthorisation,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            request,
        ))
        .unwrap();
        let reply = |args: &[&str]| {
            AuthorizationReply {
                status: TacacsAuthorizationStatus::TacPlusPassAdd,
                server_msg: String::new(),
                data: String::new(),
                args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            }
            .to_bytes()
            .unwrap()
        };
        let valid = reply(&["priv-lvl=15"]);
        let mut truncated = valid.clone();
        truncated.pop();
        let mut unknown_status = valid.clone();
        unknown_status[crate::authorization::reply::AUTHORIZATION_REPLY_STATUS_OFFSET] = 0xff;
        let mut error = reply(&["missing-separator"]);
        error[crate::authorization::reply::AUTHORIZATION_REPLY_STATUS_OFFSET] =
            TacacsAuthorizationStatus::TacPlusError as u8;
        assert_eq!(
            state
                .clone()
                .on_reply(&packet(
                    TacacsType::TacPlusAuthorisation,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    error
                ))
                .unwrap(),
            ReplyClassification::TerminalError
        );

        assert_eq!(
            state
                .clone()
                .on_reply(&packet(
                    TacacsType::TacPlusAuthorisation,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    valid
                ))
                .unwrap(),
            ReplyClassification::TerminalDecision
        );
        for body in [truncated, unknown_status] {
            assert!(state
                .clone()
                .on_reply(&packet(
                    TacacsType::TacPlusAuthorisation,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    body
                ))
                .is_err());
        }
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
    fn malformed_body_errors_omit_sensitive_argument_contents() {
        for bad_arg in ["enable-secret-sentinel", "=secret-sentinel"] {
            let mut authz_body = AuthorizationRequest {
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
            authz_body.push(0);
            let authz_err = ProxySessionState::start(&packet(
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                authz_body,
            ))
            .unwrap_err();
            assert!(!format!("{authz_err:#} {authz_err:?}").contains("secret-sentinel"));

            let mut acct_body = AccountingRequest {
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
            acct_body.push(0);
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
    fn proxy_accepts_opaque_fields_but_rejects_incomplete_or_trailing_payloads() {
        const OPAQUE: &[u8] = b"\xff\0\r\n\xc3\xa9";
        let payload = |mut header: Vec<u8>, fields: usize, arguments: bool| {
            for _ in 0..fields {
                header.extend_from_slice(OPAQUE);
            }
            if arguments {
                header.extend_from_slice(b"raw");
            }
            header
        };
        let auth_start = payload(vec![1, 1, 2, 1, 6, 6, 6, 6], 4, false);
        let auth_reply = payload(vec![1, 1, 0, 6, 0, 6], 2, false);
        let author_request = payload(vec![6, 1, 1, 1, 6, 6, 6, 3, 0, 6, 3], 4, true);
        let author_reply = payload(vec![1, 3, 0, 6, 0, 6, 0, 6, 3], 3, true);
        let acct_request = payload(vec![8, 6, 1, 1, 1, 6, 6, 6, 3, 0, 6, 3], 4, true);
        let acct_reply = payload(vec![0, 6, 0, 6, 1], 2, false);

        assert!(AuthenticationStart::from_bytes(&auth_start).is_err());
        assert!(AuthenticationReply::from_bytes(&auth_reply).is_err());
        assert!(AuthorizationRequest::from_bytes(&author_request).is_err());
        assert!(AuthorizationReply::from_bytes(&author_reply).is_err());
        assert!(AccountingRequest::from_bytes(&acct_request).is_err());
        assert!(AccountingReply::from_bytes(&acct_reply).is_err());

        for (kind, minor, request, reply) in [
            (
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                auth_start.clone(),
                auth_reply.clone(),
            ),
            (
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                author_request,
                author_reply,
            ),
            (
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                acct_request,
                acct_reply,
            ),
        ] {
            let state = ProxySessionState::start(&packet(kind, minor, 1, request.clone())).unwrap();
            assert_eq!(state.is_accounting_watchdog(), kind == TacacsType::TacPlusAccounting);
            assert_eq!(
                state
                    .clone()
                    .on_reply(&packet(kind, minor, 2, reply.clone()))
                    .unwrap(),
                ReplyClassification::TerminalDecision
            );
            for length in 0..request.len() {
                assert!(ProxySessionState::start(&packet(
                    kind,
                    minor,
                    1,
                    request[..length].to_vec()
                ))
                .is_err());
            }
            for length in 0..reply.len() {
                assert!(state
                    .clone()
                    .on_reply(&packet(kind, minor, 2, reply[..length].to_vec()))
                    .is_err());
            }
            let mut trailing = request;
            trailing.push(0);
            assert!(ProxySessionState::start(&packet(kind, minor, 1, trailing)).is_err());
            let mut trailing = reply;
            trailing.push(0);
            assert!(state
                .clone()
                .on_reply(&packet(kind, minor, 2, trailing))
                .is_err());
        }

        let mut ascii = auth_start;
        ascii[2] = TacacsAuthenticationType::TacPlusAuthenTypeAscii as u8;
        let minor = TacacsMinorVersion::TacacsPlusMinorVerDefault;
        let kind = TacacsType::TacPlusAuthentication;
        let mut state = ProxySessionState::start(&packet(kind, minor, 1, ascii)).unwrap();
        let mut challenge = auth_reply;
        challenge[0] = TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser as u8;
        state.on_reply(&packet(kind, minor, 2, challenge)).unwrap();
        let continuation = payload(vec![0, 6, 0, 6, 0], 2, false);
        assert!(AuthenticationContinue::from_bytes(&continuation).is_err());
        for length in 0..continuation.len() {
            assert!(state
                .clone()
                .on_continue(&packet(kind, minor, 3, continuation[..length].to_vec()))
                .is_err());
        }
        let mut trailing = continuation.clone();
        trailing.push(0);
        assert!(state
            .clone()
            .on_continue(&packet(kind, minor, 3, trailing))
            .is_err());
        assert!(
            !state
                .clone()
                .on_continue(&packet(kind, minor, 3, continuation.clone()))
                .unwrap()
                .is_abort
        );
        let mut abort = continuation;
        abort[4] = TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT.bits();
        assert!(
            state
                .on_continue(&packet(kind, minor, 3, abort))
                .unwrap()
                .is_abort
        );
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
                    data: b"log".to_vec(),
                }
                .to_bytes()
                .unwrap(),
                crate::authentication::reply::AUTHENTICATION_REPLY_STATUS_OFFSET,
            ),
        ] {
            *body.last_mut().unwrap() = 0xff;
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
                classify_reply_packet(&packet(
                    ptype,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    2,
                    body
                )),
                None
            );
        }
    }
}
