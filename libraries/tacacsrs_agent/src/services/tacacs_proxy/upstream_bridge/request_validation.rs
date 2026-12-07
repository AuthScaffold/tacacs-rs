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
        AuthorizationArg::parse(argument).context("invalid TACACS+ authorization argument")?;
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
        AuthorizationArg::parse(argument).context("invalid TACACS+ accounting argument")?;
    }
    Ok(())
}
