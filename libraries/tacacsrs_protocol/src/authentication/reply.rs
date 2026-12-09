use anyhow::Context;
use num_enum::TryFromPrimitive;

use crate::body::TacacsBodyTrait;
use crate::enumerations::{TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus};
use crate::packet::{Packet, PacketTrait};
use crate::wire_io::{WireReader, validate_printable_ascii};

const AUTHENTICATION_REPLY_MIN_LENGTH: usize = 6;

fn validate_reply_data(status: TacacsAuthenticationStatus, data: &[u8]) -> anyhow::Result<()> {
    if status == TacacsAuthenticationStatus::TacPlusAuthenStatusError {
        validate_printable_ascii(data, "authentication error data")?;
    }
    Ok(())
}

/// The byte offset of the status field within an authentication reply body.
pub const AUTHENTICATION_REPLY_STATUS_OFFSET: usize = 0;

/// Borrowed, validated view over an authentication `REPLY` body without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationReplyWire<'a> {
    pub status: TacacsAuthenticationStatus,
    pub flags: TacacsAuthenticationReplyFlags,
    pub server_msg: &'a str,
    pub data: &'a [u8],
}

//  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |     status     |      flags     |        server_msg_len           |
// +----------------+----------------+----------------+----------------+
// |           data_len              |        server_msg ...
// +----------------+----------------+----------------+----------------+
// |           data ...
// +----------------+----------------+

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationReply {
    pub status: TacacsAuthenticationStatus,
    pub flags: TacacsAuthenticationReplyFlags,
    pub server_msg: String,
    pub data: Vec<u8>,
}

impl AuthenticationReply {
    #[must_use]
    pub fn status_from_packet(packet: &Packet) -> Option<u8> {
        Self::status_from_bytes(packet.body())
    }

    #[must_use]
    pub fn status_from_bytes(data: &[u8]) -> Option<u8> {
        data.get(AUTHENTICATION_REPLY_STATUS_OFFSET).copied()
    }

    /// Validates and borrows a complete authentication `REPLY` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AuthenticationReplyWire<'_>> {
        if data.len() < AUTHENTICATION_REPLY_MIN_LENGTH {
            anyhow::bail!(
                "invalid authentication reply body length: expected at least {AUTHENTICATION_REPLY_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let status = TacacsAuthenticationStatus::try_from_primitive(
            reader.read_u8("failed to read authentication status")?,
        )
        .context("invalid authentication status")?;
        let flags = TacacsAuthenticationReplyFlags::from_bits(
            reader.read_u8("failed to read authentication reply flags")?,
        )
        .context("invalid authentication reply flags")?;
        let msg_len = usize::from(reader.read_u16("failed to read msg_len")?);
        let data_len = usize::from(reader.read_u16("failed to read data_len")?);

        let expected = AUTHENTICATION_REPLY_MIN_LENGTH + msg_len + data_len;
        reader.ensure_exact_length(expected, "authentication reply")?;

        let server_msg = reader.read_ascii(msg_len, "authentication reply server_msg")?;
        let payload = reader.read_bytes(data_len, "failed to read data")?;
        validate_reply_data(status, payload)?;
        reader.finish("authentication reply")?;

        Ok(AuthenticationReplyWire {
            status,
            flags,
            server_msg,
            data: payload,
        })
    }

    /// Decodes a complete authentication `REPLY` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> anyhow::Result<Self> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ authentication reply")
    }

    /// Decodes a complete authentication `REPLY` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let wire = Self::validate_wire(data)?;
        Ok(Self {
            status: wire.status,
            flags: wire.flags,
            server_msg: wire.server_msg.to_owned(),
            data: wire.data.to_vec(),
        })
    }
}

impl TacacsBodyTrait for AuthenticationReply {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let msg_len = u16::try_from(self.server_msg.len())
            .context("authentication reply server_msg exceeds 65535 bytes")?;
        let data_len = u16::try_from(self.data.len())
            .context("authentication reply data exceeds 65535 bytes")?;
        validate_printable_ascii(self.server_msg.as_bytes(), "authentication reply server_msg")?;
        validate_reply_data(self.status, &self.data)?;

        let total = AUTHENTICATION_REPLY_MIN_LENGTH + self.server_msg.len() + self.data.len();

        let mut bytes = Vec::with_capacity(total);
        bytes.push(self.status as u8);
        bytes.push(self.flags.bits());
        bytes.extend(msg_len.to_be_bytes());
        bytes.extend(data_len.to_be_bytes());
        bytes.extend(self.server_msg.as_bytes());
        bytes.extend(&self.data);

        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
    use crate::header::Header;

    #[test]
    fn authentication_reply_round_trips() {
        let reply = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
            flags: TacacsAuthenticationReplyFlags::TAC_PLUS_REPLY_FLAG_NOECHO,
            server_msg: "Password:".to_owned(),
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let decoded = AuthenticationReply::from_bytes(&reply.to_bytes().unwrap()).unwrap();

        assert_eq!(decoded, reply);
    }

    #[test]
    fn authentication_error_reply_checks_data_as_text() {
        let mut reply = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: String::new(),
            data: b"message".to_vec(),
        };
        let mut body = reply.to_bytes().unwrap();
        assert_eq!(AuthenticationReply::from_bytes(&body).unwrap(), reply);

        reply.data[0] = b'\n';
        body[AUTHENTICATION_REPLY_MIN_LENGTH] = b'\n';
        assert!(reply.to_bytes().is_err());
        assert!(AuthenticationReply::from_bytes(&body).is_err());
    }

    #[test]
    fn authentication_reply_status_from_bytes() {
        let reply = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "Password:".to_owned(),
            data: Vec::new(),
        };
        let body = reply.to_bytes().unwrap();

        let status = AuthenticationReply::status_from_bytes(&body).unwrap();

        assert_eq!(status, TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8);
    }

    #[test]
    fn authentication_reply_from_packet_validates_length() {
        let body = vec![
            TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8,
            TacacsAuthenticationReplyFlags::empty().bits(),
            0,
            10,
            0,
            0,
            b'o',
            b'k',
        ];
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 2,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap();

        let err = AuthenticationReply::from_packet(&packet).unwrap_err();
        let message = format!("{err:#}");

        assert!(
            message.contains("invalid authentication reply body length"),
            "Actual error: {message}"
        );
    }

    #[test]
    fn authentication_reply_status_from_packet() {
        let reply = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "ok".to_owned(),
            data: Vec::new(),
        };
        let body = reply.to_bytes().unwrap();
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 2,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap();

        let status = AuthenticationReply::status_from_packet(&packet).unwrap();

        assert_eq!(status, TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8);
    }

    #[test]
    fn authentication_reply_rejects_invalid_status() {
        let mut body = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: String::new(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        body[AUTHENTICATION_REPLY_STATUS_OFFSET] = 0xff;

        let err = AuthenticationReply::from_bytes(&body).unwrap_err();

        assert!(err.to_string().contains("invalid authentication status"), "Actual error: {err}");
    }
}
