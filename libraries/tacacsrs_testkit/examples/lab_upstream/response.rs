use anyhow::{Context, Result};

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authentication::start::AuthenticationStart;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus as Status,
    TacacsAuthenticationType, TacacsAuthorizationStatus, TacacsFlags, TacacsType,
};
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::ProxySessionState;

pub(super) struct Prompt {
    pub state: ProxySessionState,
    pub status: Status,
}

impl Prompt {
    pub(super) fn next_status(&self) -> Status {
        if self.status == Status::TacPlusAuthenStatusGetuser {
            Status::TacPlusAuthenStatusGetpass
        } else {
            Status::TacPlusAuthenStatusPass
        }
    }
}

pub(super) fn initial_status(request: &Packet) -> Result<Status> {
    if request.header().tacacs_type == TacacsType::TacPlusAuthentication {
        let start = AuthenticationStart::from_packet(request)?;
        if start.authen_type == TacacsAuthenticationType::TacPlusAuthenTypeAscii {
            return Ok(if start.user.is_empty() {
                Status::TacPlusAuthenStatusGetuser
            } else {
                Status::TacPlusAuthenStatusGetpass
            });
        }
    }
    Ok(Status::TacPlusAuthenStatusPass)
}

/// Creates an error reply of the same TACACS+ type as `request`.
pub(super) fn error(request: &Packet, multiplex: bool) -> Result<Packet> {
    reply(request, multiplex, Status::TacPlusAuthenStatusError)
}

/// Creates the next reply in the session of `request`.
///
/// The reply has the next sequence number, is unencrypted, and keeps single-connect mode when
/// `multiplex` is `true`.
pub(super) fn reply(request: &Packet, multiplex: bool, status: Status) -> Result<Packet> {
    let mut header = request.header().clone();
    let body = body(header.tacacs_type, status)?;
    header.seq_no = header.seq_no.checked_add(1).context("sequence exhausted")?;
    header.length = body.len().try_into()?;
    header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
    if multiplex {
        header.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    }
    Packet::new(header, body)
}

/// Encodes a reply body for `kind`.
///
/// Authentication replies use `status` directly. Authorization and accounting replies have no
/// prompts, so they report an error for the error status and success for every other status.
fn body(kind: TacacsType, status: Status) -> Result<Vec<u8>> {
    let error = status == Status::TacPlusAuthenStatusError;
    match kind {
        TacacsType::TacPlusAuthentication => AuthenticationReply {
            status,
            flags: if status == Status::TacPlusAuthenStatusGetpass {
                TacacsAuthenticationReplyFlags::TAC_PLUS_REPLY_FLAG_NOECHO
            } else {
                TacacsAuthenticationReplyFlags::empty()
            },
            server_msg: String::new(),
            data: Vec::new(),
        }
        .to_bytes(),
        TacacsType::TacPlusAuthorisation => AuthorizationReply {
            status: if error {
                TacacsAuthorizationStatus::TacPlusError
            } else {
                TacacsAuthorizationStatus::TacPlusPassAdd
            },
            server_msg: String::new(),
            args: Vec::new(),
            data: String::new(),
        }
        .to_bytes(),
        TacacsType::TacPlusAccounting => AccountingReply {
            status: if error {
                TacacsAccountingStatus::TacPlusAcctStatusError
            } else {
                TacacsAccountingStatus::TacPlusAcctStatusSuccess
            },
            server_msg: String::new(),
            data: String::new(),
        }
        .to_bytes(),
    }
}
