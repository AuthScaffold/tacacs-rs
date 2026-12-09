use anyhow::Context;
use num_enum::TryFromPrimitive;

use crate::body::TacacsBodyTrait;
use crate::enumerations::TacacsAuthorizationStatus;
use crate::operations::AuthorizationArg;
use crate::packet::{Packet, PacketTrait};
use crate::wire_io::{WireArgIter, WireReader, validate_printable_ascii};

const AUTHORIZATION_REPLY_MIN_LENGTH: usize = 6;

/// The byte offset of the status field within an authorization reply body.
pub const AUTHORIZATION_REPLY_STATUS_OFFSET: usize = 0;

/// Borrowed, validated view over an authorization `REPLY` body without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationReplyWire<'a> {
    pub status: TacacsAuthorizationStatus,
    pub server_msg: &'a str,
    pub data: &'a str,
    arg_lengths: &'a [u8],
    args_payload: &'a [u8],
}

impl<'a> AuthorizationReplyWire<'a> {
    /// Returns a zero-allocation iterator over the validated printable US-ASCII arguments.
    pub fn args(&self) -> impl ExactSizeIterator<Item = &'a str> {
        WireArgIter::new(self.arg_lengths, self.args_payload)
    }

    pub(crate) fn validate_argument_syntax(&self) -> anyhow::Result<()> {
        if self.status != TacacsAuthorizationStatus::TacPlusError {
            for argument in self.args() {
                AuthorizationArg::validate_wire(argument)
                    .context("invalid TACACS+ authorization reply argument")?;
            }
        }
        Ok(())
    }
}

//  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |    status      |     arg_cnt    |         server_msg len          |
// +----------------+----------------+----------------+----------------+
// +            data_len             |    arg_1_len   |    arg_2_len   |
// +----------------+----------------+----------------+----------------+
// |      ...       |   arg_N_len    |         server_msg ...
// +----------------+----------------+----------------+----------------+
// |   data ...
// +----------------+----------------+----------------+----------------+
// |   arg_1 ...
// +----------------+----------------+----------------+----------------+
// |   arg_2 ...
// +----------------+----------------+----------------+----------------+
// |   ...
// +----------------+----------------+----------------+----------------+
// |   arg_N ...
// +----------------+----------------+----------------+----------------+

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationReply {
    pub status: TacacsAuthorizationStatus,
    pub server_msg: String,
    pub data: String,
    pub args: Vec<String>,
}

impl AuthorizationReply {
    #[must_use]
    pub fn status_from_packet(packet: &Packet) -> Option<u8> {
        Self::status_from_bytes(packet.body())
    }

    #[must_use]
    pub fn status_from_bytes(data: &[u8]) -> Option<u8> {
        data.get(AUTHORIZATION_REPLY_STATUS_OFFSET).copied()
    }

    /// Validates and borrows a complete authorization `REPLY` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AuthorizationReplyWire<'_>> {
        if data.len() < AUTHORIZATION_REPLY_MIN_LENGTH {
            anyhow::bail!(
                "invalid authorization reply body length: expected at least {AUTHORIZATION_REPLY_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let status = TacacsAuthorizationStatus::try_from_primitive(
            reader.read_u8("failed to read authorization status")?,
        )
        .context("invalid authorization status")?;
        let arg_cnt = usize::from(reader.read_u8("failed to read arg_cnt")?);
        let msg_len = usize::from(reader.read_u16("failed to read msg_len")?);
        let data_len = usize::from(reader.read_u16("failed to read data_len")?);

        let arg_lengths = reader.read_bytes(
            arg_cnt,
            "authorization reply body is too short for argument length fields",
        )?;
        let args_total_len: usize = arg_lengths.iter().map(|&len| usize::from(len)).sum();
        let expected =
            AUTHORIZATION_REPLY_MIN_LENGTH + arg_cnt + msg_len + data_len + args_total_len;
        reader.ensure_exact_length(expected, "authorization reply")?;

        let server_msg = reader.read_ascii(msg_len, "authorization reply server_msg")?;
        let data_str = reader.read_ascii(data_len, "authorization reply data")?;
        let args_payload = reader.read_bytes(args_total_len, "failed to read args")?;
        reader.finish("authorization reply")?;

        let mut arg_reader = WireReader::new(args_payload);
        for &arg_len in arg_lengths {
            arg_reader.read_ascii(usize::from(arg_len), "authorization reply argument")?;
        }
        arg_reader.finish("authorization reply arguments")?;

        Ok(AuthorizationReplyWire {
            status,
            server_msg,
            data: data_str,
            arg_lengths,
            args_payload,
        })
    }

    /// Decodes a complete authorization `REPLY` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let wire = Self::validate_wire(data)?;
        Ok(Self::from_wire(wire, wire.args().map(str::to_owned).collect()))
    }

    pub(crate) fn from_wire(wire: AuthorizationReplyWire<'_>, args: Vec<String>) -> Self {
        Self {
            status: wire.status,
            server_msg: wire.server_msg.to_owned(),
            data: wire.data.to_owned(),
            args,
        }
    }
}

impl TacacsBodyTrait for AuthorizationReply {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let arg_cnt =
            u8::try_from(self.args.len()).context("authorization reply args count exceeds 255")?;
        let msg_len = u16::try_from(self.server_msg.len())
            .context("authorization reply server_msg exceeds 65535 bytes")?;
        let data_len = u16::try_from(self.data.len())
            .context("authorization reply data exceeds 65535 bytes")?;
        validate_printable_ascii(self.server_msg.as_bytes(), "authorization reply server_msg")?;
        validate_printable_ascii(self.data.as_bytes(), "authorization reply data")?;

        let total = AUTHORIZATION_REPLY_MIN_LENGTH
            + self.args.len()
            + self.server_msg.len()
            + self.data.len()
            + self.args.iter().map(String::len).sum::<usize>();

        let mut bytes = Vec::with_capacity(total);
        bytes.push(self.status as u8);
        bytes.push(arg_cnt);
        bytes.extend(msg_len.to_be_bytes());
        bytes.extend(data_len.to_be_bytes());

        for arg in &self.args {
            let arg_len = u8::try_from(arg.len())
                .context("authorization reply arg field exceeds 255 bytes")?;
            validate_printable_ascii(arg.as_bytes(), "authorization reply argument")?;
            bytes.push(arg_len);
        }

        bytes.extend(self.server_msg.as_bytes());
        bytes.extend(self.data.as_bytes());
        for arg in &self.args {
            bytes.extend(arg.as_bytes());
        }

        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_reply_round_trips() {
        let reply = AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassAdd,
            server_msg: "ok".to_owned(),
            data: "display".to_owned(),
            args: vec!["priv-lvl=15".to_owned()],
        };

        let decoded = AuthorizationReply::from_bytes(&reply.to_bytes().unwrap()).unwrap();

        assert_eq!(decoded, reply);
    }

    #[test]
    fn authorization_reply_requires_printable_ascii_in_each_text_field() {
        let reply = AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassAdd,
            server_msg: "a ~".to_owned(),
            data: "b ~".to_owned(),
            args: vec!["label=c ~".to_owned()],
        };
        let body = reply.to_bytes().unwrap();
        assert_eq!(AuthorizationReply::from_bytes(&body).unwrap(), reply);

        for invalid in ["\u{e9}", "\x00a", "\x1fa", "\x7fa"] {
            for offset in [8, 11, 20] {
                let mut invalid_body = body.clone();
                invalid_body[offset..offset + 2].copy_from_slice(invalid.as_bytes());
                assert!(AuthorizationReply::from_bytes(&invalid_body).is_err());
            }
            for invalid_reply in [
                AuthorizationReply {
                    server_msg: invalid.to_owned(),
                    ..reply.clone()
                },
                AuthorizationReply {
                    data: invalid.to_owned(),
                    ..reply.clone()
                },
                AuthorizationReply {
                    args: vec![format!("label={invalid}")],
                    ..reply.clone()
                },
            ] {
                assert!(invalid_reply.to_bytes().is_err());
            }
        }
    }

    #[test]
    fn authorization_reply_status_from_bytes() {
        let reply = AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassAdd,
            server_msg: "ok".to_owned(),
            data: "display".to_owned(),
            args: vec!["priv-lvl=15".to_owned()],
        };
        let body = reply.to_bytes().unwrap();

        let status = AuthorizationReply::status_from_bytes(&body).unwrap();

        assert_eq!(status, TacacsAuthorizationStatus::TacPlusPassAdd as u8);
    }

    #[test]
    fn authorization_reply_status_from_packet() {
        let reply = AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassRepl,
            server_msg: "ok".to_owned(),
            data: "display".to_owned(),
            args: Vec::new(),
        };
        let body = reply.to_bytes().unwrap();
        let packet = Packet::new(
            crate::header::Header {
                major_version: crate::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: crate::enumerations::TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: crate::enumerations::TacacsType::TacPlusAuthorisation,
                seq_no: 2,
                flags: crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap();

        let status = AuthorizationReply::status_from_packet(&packet).unwrap();

        assert_eq!(status, TacacsAuthorizationStatus::TacPlusPassRepl as u8);
    }
}
