//! Local validation of raw TACACS+ proxy client requests before upstream routing.
//!
//! Validating client headers, minor versions, privilege bounds, accounting flag
//! combinations, and complete request bodies locally prevents a malformed or
//! protocol-invalid downstream packet from tearing down a shared upstream
//! single-connect transport or opening upstream circuits across retries.

use anyhow::{Context, bail, ensure};

use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::authentication::start::AuthenticationStart;
use tacacsrs_protocol::authorization::request::AuthorizationRequest;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingFlags, TacacsAuthenticationAction, TacacsAuthenticationType,
    TacacsMajorVersion, TacacsMinorVersion, TacacsType,
};
use tacacsrs_protocol::operations::AuthorizationArg;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::privilege::PrivilegeLevel;

/// Validates the first downstream packet of a raw proxy session before admission.
pub(super) fn validate_initial_request(packet: &Packet) -> anyhow::Result<()> {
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

    match header.tacacs_type {
        TacacsType::TacPlusAuthentication => {
            validate_authentication_start(header.minor_version, packet.body())
        }
        TacacsType::TacPlusAuthorisation => {
            validate_authorization_request(header.minor_version, packet.body())
        }
        TacacsType::TacPlusAccounting => {
            validate_accounting_request(header.minor_version, packet.body())
        }
    }
}

/// Validates and decodes a continuing authentication packet before admission.
pub(super) fn validate_continuation_request(
    packet: &Packet,
    expected_seq_no: Option<u8>,
) -> anyhow::Result<AuthenticationContinue> {
    let header = packet.header();
    ensure!(
        header.major_version == TacacsMajorVersion::TacacsPlusMajor1,
        "invalid TACACS+ major version"
    );
    ensure!(
        header.tacacs_type == TacacsType::TacPlusAuthentication,
        "only TACACS+ authentication supports continuation packets"
    );
    ensure!(
        header.minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
        "TACACS+ authentication continuation requires minor version 0"
    );
    let expected = expected_seq_no.context("TACACS+ conversation sequence exhausted")?;
    ensure!(
        header.seq_no == expected,
        "unexpected TACACS+ continuation sequence {}, expected {expected}",
        header.seq_no
    );
    AuthenticationContinue::from_bytes_exact(packet.body())
        .context("invalid TACACS+ authentication continue body")
}

fn validate_authentication_start(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<()> {
    let start = AuthenticationStart::from_bytes_exact(body)
        .context("invalid TACACS+ authentication start body")?;
    PrivilegeLevel::try_from(start.priv_lvl)
        .context("invalid TACACS+ authentication privilege level")?;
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
        }
    }
    Ok(())
}

fn validate_authorization_request(
    minor_version: TacacsMinorVersion,
    body: &[u8],
) -> anyhow::Result<()> {
    ensure!(
        minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault,
        "TACACS+ authorization requires minor version 0"
    );
    let request = AuthorizationRequest::from_bytes_exact(body)
        .context("invalid TACACS+ authorization request body")?;
    PrivilegeLevel::try_from(request.priv_lvl)
        .context("invalid TACACS+ authorization privilege level")?;
    ensure!(
        !request.args.is_empty(),
        "TACACS+ authorization request requires at least one argument"
    );
    for argument in &request.args {
        AuthorizationArg::parse(argument)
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
    let request = AccountingRequest::from_bytes_exact(body)
        .context("invalid TACACS+ accounting request body")?;
    PrivilegeLevel::try_from(request.priv_lvl)
        .context("invalid TACACS+ accounting privilege level")?;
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
    for argument in &request.args {
        AuthorizationArg::parse(argument)
            .map_err(|_| anyhow::anyhow!("invalid TACACS+ accounting argument"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::{
        TacacsAuthenticationMethod, TacacsAuthenticationService, TacacsFlags,
    };
    use tacacsrs_protocol::header::Header;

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
                priv_lvl: 1,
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
            assert!(validate_initial_request(&candidate).is_err(), "{authen_type:?}");
        }
    }

    #[test]
    fn invalid_argument_errors_omit_sensitive_argument_contents() {
        for bad_arg in [
            "enable-secret-sentinel",
            "=secret-sentinel",
            "bad=name=secret-sentinel",
        ] {
            if AuthorizationArg::parse(bad_arg).is_ok() {
                continue;
            }
            let authz_body = AuthorizationRequest {
                authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
                priv_lvl: 1,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                args: vec![bad_arg.to_owned()],
            }
            .to_bytes()
            .unwrap();
            let authz_err = validate_initial_request(&packet(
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
                priv_lvl: 1,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                args: vec![bad_arg.to_owned()],
            }
            .to_bytes()
            .unwrap();
            let acct_err = validate_initial_request(&packet(
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                acct_body,
            ))
            .unwrap_err();
            assert!(!format!("{acct_err:#} {acct_err:?}").contains("secret-sentinel"));
        }
    }
}
