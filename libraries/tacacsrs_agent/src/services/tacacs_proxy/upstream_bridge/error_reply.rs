//! Type-correct local TACACS+ error replies.

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
    TacacsAuthorizationStatus, TacacsFlags, TacacsType,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::Packet;
use tacacsrs_protocol::body::TacacsBodyTrait;

/// Builds a local `ERROR` reply to the request that `request` describes.
pub(super) fn local_error_reply(request: &Header, message: &str) -> anyhow::Result<Packet> {
    let sequence = request
        .seq_no
        .checked_add(1)
        .filter(|sequence| sequence.is_multiple_of(2))
        .ok_or_else(|| anyhow::anyhow!("No valid TACACS+ error reply sequence for this request"))?;
    let body = match request.tacacs_type {
        TacacsType::TacPlusAuthentication => AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: message.to_owned(),
            data: Vec::new(),
        }
        .to_bytes()?,
        TacacsType::TacPlusAuthorisation => AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusError,
            server_msg: message.to_owned(),
            data: String::new(),
            args: Vec::new(),
        }
        .to_bytes()?,
        TacacsType::TacPlusAccounting => AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusError,
            server_msg: message.to_owned(),
            data: String::new(),
        }
        .to_bytes()?,
    };
    let length = u32::try_from(body.len())?;
    Packet::new(
        Header {
            major_version: request.major_version,
            minor_version: request.minor_version,
            tacacs_type: request.tacacs_type,
            seq_no: sequence,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: request.session_id,
            length,
        },
        body,
    )
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::enumerations::{TacacsMajorVersion, TacacsMinorVersion};
    use tacacsrs_protocol::packet::PacketTrait;

    use super::*;

    #[test]
    fn local_error_requires_an_available_server_sequence() {
        let mut request = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 253,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 17,
            length: 0,
        };
        assert_eq!(
            local_error_reply(&request, "Invalid request")
                .unwrap()
                .header()
                .seq_no,
            254
        );
        for sequence in [0, 2, 254, 255] {
            request.seq_no = sequence;
            assert!(local_error_reply(&request, "Invalid request").is_err());
        }
    }
}
