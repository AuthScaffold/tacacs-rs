//! Raw proxy body framing without interpreting variable-length field contents.
//!
//! Do not decode these payloads as ASCII, UTF-8, or AV pairs. Content checks
//! introduce an operational failure point between peers that already exchange
//! non-RFC bytes. Read bounded slices and verify exact framing instead; typed
//! codecs remain responsible for content they interpret.

use anyhow::Context;
use num_enum::TryFromPrimitive;

use crate::accounting::request::validate_record_flags;
use crate::enumerations::{
    TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationAction,
    TacacsAuthenticationContinueFlags, TacacsAuthenticationMethod, TacacsAuthenticationReplyFlags,
    TacacsAuthenticationService, TacacsAuthenticationStatus, TacacsAuthenticationType,
    TacacsAuthorizationStatus,
};
use crate::privilege::PrivilegeLevel;
use crate::wire_io::WireReader;

pub(super) struct AuthenticationStart<'a> {
    pub(super) action: TacacsAuthenticationAction,
    pub(super) authen_type: TacacsAuthenticationType,
    pub(super) user: &'a [u8],
    pub(super) data: &'a [u8],
}

pub(super) fn authentication_start(body: &[u8]) -> anyhow::Result<AuthenticationStart<'_>> {
    let mut reader = WireReader::new(body);
    let action = TacacsAuthenticationAction::try_from_primitive(reader.read_u8("action")?)
        .context("invalid authentication action")?;
    PrivilegeLevel::try_from(reader.read_u8("privilege level")?)?;
    let authen_type =
        TacacsAuthenticationType::try_from_primitive(reader.read_u8("authentication type")?)
            .context("invalid authentication type")?;
    TacacsAuthenticationService::try_from_primitive(reader.read_u8("authentication service")?)
        .context("invalid authentication service")?;
    let user_len = usize::from(reader.read_u8("username length")?);
    let port_len = usize::from(reader.read_u8("port length")?);
    let address_len = usize::from(reader.read_u8("remote address length")?);
    let data_len = usize::from(reader.read_u8("data length")?);
    let user = reader.read_bytes(user_len, "username")?;
    reader.read_bytes(port_len, "port")?;
    reader.read_bytes(address_len, "remote address")?;
    let data = reader.read_bytes(data_len, "authentication data")?;
    reader.finish("authentication start")?;
    Ok(AuthenticationStart {
        action,
        authen_type,
        user,
        data,
    })
}

pub(super) fn authentication_continue(
    body: &[u8],
) -> anyhow::Result<TacacsAuthenticationContinueFlags> {
    let mut reader = WireReader::new(body);
    let message_len = usize::from(reader.read_u16("user message length")?);
    let data_len = usize::from(reader.read_u16("data length")?);
    let flags = TacacsAuthenticationContinueFlags::from_bits(reader.read_u8("continue flags")?)
        .context("invalid authentication continue flags")?;
    finish_payload(reader, &[message_len, data_len], 0, "authentication continue")?;
    Ok(flags)
}

pub(super) fn authorization_request(body: &[u8]) -> anyhow::Result<()> {
    let count = request_context(WireReader::new(body), "authorization request")?;
    anyhow::ensure!(count > 0, "TACACS+ authorization request requires at least one argument");
    Ok(())
}

pub(super) fn accounting_request(body: &[u8]) -> anyhow::Result<TacacsAccountingFlags> {
    let mut reader = WireReader::new(body);
    let flags = TacacsAccountingFlags::from_bits(reader.read_u8("accounting flags")?)
        .context("invalid accounting flags")?;
    validate_record_flags(flags)?;
    request_context(reader, "accounting request")?;
    Ok(flags)
}

fn request_context(mut reader: WireReader<'_>, kind: &str) -> anyhow::Result<u8> {
    TacacsAuthenticationMethod::try_from_primitive(reader.read_u8("authentication method")?)
        .context("invalid authentication method")?;
    PrivilegeLevel::try_from(reader.read_u8("privilege level")?)?;
    TacacsAuthenticationType::try_from_primitive(reader.read_u8("authentication type")?)
        .context("invalid authentication type")?;
    TacacsAuthenticationService::try_from_primitive(reader.read_u8("authentication service")?)
        .context("invalid authentication service")?;
    let user_len = usize::from(reader.read_u8("username length")?);
    let port_len = usize::from(reader.read_u8("port length")?);
    let address_len = usize::from(reader.read_u8("remote address length")?);
    let count = reader.read_u8("argument count")?;
    finish_payload(reader, &[user_len, port_len, address_len], count, kind)?;
    Ok(count)
}

pub(super) fn authentication_reply(body: &[u8]) -> anyhow::Result<TacacsAuthenticationStatus> {
    let mut reader = WireReader::new(body);
    let status = TacacsAuthenticationStatus::try_from_primitive(reader.read_u8("status")?)
        .context("invalid authentication status")?;
    TacacsAuthenticationReplyFlags::from_bits(reader.read_u8("reply flags")?)
        .context("invalid authentication reply flags")?;
    let message_len = usize::from(reader.read_u16("server message length")?);
    let data_len = usize::from(reader.read_u16("data length")?);
    finish_payload(reader, &[message_len, data_len], 0, "authentication reply")?;
    Ok(status)
}

pub(super) fn authorization_reply(body: &[u8]) -> anyhow::Result<TacacsAuthorizationStatus> {
    let mut reader = WireReader::new(body);
    let status = TacacsAuthorizationStatus::try_from_primitive(reader.read_u8("status")?)
        .context("invalid authorization status")?;
    let count = reader.read_u8("argument count")?;
    let message_len = usize::from(reader.read_u16("server message length")?);
    let data_len = usize::from(reader.read_u16("data length")?);
    finish_payload(reader, &[message_len, data_len], count, "authorization reply")?;
    Ok(status)
}

pub(super) fn accounting_reply(body: &[u8]) -> anyhow::Result<TacacsAccountingStatus> {
    let mut reader = WireReader::new(body);
    let message_len = usize::from(reader.read_u16("server message length")?);
    let data_len = usize::from(reader.read_u16("data length")?);
    let status = TacacsAccountingStatus::try_from_primitive(reader.read_u8("status")?)
        .context("invalid accounting status")?;
    finish_payload(reader, &[message_len, data_len], 0, "accounting reply")?;
    Ok(status)
}

fn finish_payload(
    mut reader: WireReader<'_>,
    field_lengths: &[usize],
    count: u8,
    kind: &str,
) -> anyhow::Result<()> {
    let argument_lengths = reader.read_bytes(usize::from(count), "argument lengths")?;
    for &length in field_lengths {
        reader.read_bytes(length, "field payload")?;
    }
    for &length in argument_lengths {
        reader.read_bytes(usize::from(length), "argument payload")?;
    }
    reader.finish(kind)
}
