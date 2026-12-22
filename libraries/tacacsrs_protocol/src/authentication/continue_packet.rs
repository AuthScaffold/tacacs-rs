use anyhow::Context;

use crate::body::TacacsBodyTrait;
use crate::enumerations::{TacacsAuthenticationContinueFlags, TacacsMinorVersion, TacacsType};
use crate::header::Header;
use crate::packet::{Packet, PacketTrait};
use crate::wire_io::{WireReader, validate_printable_ascii};

const AUTHENTICATION_CONTINUE_MIN_LENGTH: usize = 5;

fn validate_continue_data(
    flags: TacacsAuthenticationContinueFlags,
    data: &[u8],
) -> anyhow::Result<()> {
    if flags.contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT) {
        validate_printable_ascii(data, "authentication abort message")?;
    }
    Ok(())
}

/// Borrowed, validated view over an authentication `CONTINUE` body without heap allocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationContinueWire<'a> {
    pub user_msg: &'a str,
    pub data: &'a [u8],
    pub flags: TacacsAuthenticationContinueFlags,
}

impl std::fmt::Debug for AuthenticationContinueWire<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticationContinueWire")
            .field("user_msg_length", &self.user_msg.len())
            .field("data_length", &self.data.len())
            .field("flags", &self.flags)
            .finish()
    }
}

//  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |          user_msg len           |            data_len             |
// +----------------+----------------+----------------+----------------+
// |     flags      |  user_msg ...
// +----------------+----------------+----------------+----------------+
// |    data ...
// +----------------+

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationContinue {
    pub user_msg: String,
    pub data: Vec<u8>,
    pub flags: TacacsAuthenticationContinueFlags,
}

impl AuthenticationContinue {
    /// Length of the fixed `CONTINUE` header before its variable-length fields.
    pub const HEADER_LENGTH: usize = AUTHENTICATION_CONTINUE_MIN_LENGTH;
    /// Largest body: five fixed bytes and two fields with 16-bit lengths.
    pub const MAX_BODY_LENGTH: u32 = 5 + 2 * u16::MAX as u32;

    /// Checks whether this header can describe a client continuation before reading its body.
    #[must_use]
    pub fn possible_header(header: &Header) -> bool {
        header.tacacs_type == TacacsType::TacPlusAuthentication
            && header.minor_version == TacacsMinorVersion::TacacsPlusMinorVerDefault
            && (3..u8::MAX).contains(&header.seq_no)
            && header.seq_no % 2 == 1
            && (5..=Self::MAX_BODY_LENGTH).contains(&header.length)
    }

    /// Recognizes ABORT framing without interpreting opaque proxy fields.
    /// The conversation still checks the expected sequence and session identity.
    #[must_use]
    pub fn is_abort(header: &Header, body_or_prefix: &[u8]) -> bool {
        Self::possible_header(header)
            && body_or_prefix
                .get(..Self::HEADER_LENGTH)
                .and_then(|bytes| bytes.try_into().ok())
                .and_then(|prefix| Self::flags_from_prefix(prefix, header.length).ok())
                .is_some_and(|flags| {
                    flags.contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT)
                })
    }

    /// Reads flags from a fixed header whose lengths match the declared body.
    ///
    /// This does not validate the unread message or data fields. It lets a
    /// receiver identify ABORT before rejecting an oversized body.
    ///
    /// # Errors
    /// Returns an error for unknown flags or inconsistent declared lengths.
    pub fn flags_from_prefix(
        prefix: &[u8; Self::HEADER_LENGTH],
        body_length: u32,
    ) -> anyhow::Result<TacacsAuthenticationContinueFlags> {
        let mut reader = WireReader::new(prefix);
        let user_length = u32::from(reader.read_u16("user message length")?);
        let data_length = u32::from(reader.read_u16("data length")?);
        let flags = TacacsAuthenticationContinueFlags::from_bits(reader.read_u8("continue flags")?)
            .context("invalid authentication continue flags")?;
        anyhow::ensure!(
            body_length == u32::try_from(Self::HEADER_LENGTH)? + user_length + data_length,
            "authentication continue lengths do not match the declared body"
        );
        Ok(flags)
    }

    /// Validates and borrows a complete authentication `CONTINUE` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AuthenticationContinueWire<'_>> {
        if data.len() < AUTHENTICATION_CONTINUE_MIN_LENGTH {
            anyhow::bail!(
                "invalid authentication continue body length: expected at least {AUTHENTICATION_CONTINUE_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let user_msg_len = usize::from(reader.read_u16("failed to read user_msg_len")?);
        let data_len = usize::from(reader.read_u16("failed to read data_len")?);
        let flags = TacacsAuthenticationContinueFlags::from_bits(
            reader.read_u8("failed to read authentication continue flags")?,
        )
        .context("invalid authentication continue flags")?;

        let expected = AUTHENTICATION_CONTINUE_MIN_LENGTH + user_msg_len + data_len;
        reader.ensure_exact_length(expected, "authentication continue")?;

        let user_msg = reader.read_ascii(user_msg_len, "authentication continue user_msg")?;
        let payload = reader.read_bytes(data_len, "failed to read data")?;
        validate_continue_data(flags, payload)?;
        reader.finish("authentication continue")?;

        Ok(AuthenticationContinueWire {
            user_msg,
            data: payload,
            flags,
        })
    }

    /// Decodes a complete authentication `CONTINUE` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> anyhow::Result<Self> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ authentication continue")
    }

    /// Decodes a complete authentication `CONTINUE` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let wire = Self::validate_wire(data)?;
        Ok(Self {
            user_msg: wire.user_msg.to_owned(),
            data: wire.data.to_vec(),
            flags: wire.flags,
        })
    }
}

impl TacacsBodyTrait for AuthenticationContinue {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let user_msg_len = u16::try_from(self.user_msg.len())
            .context("authentication continue user_msg exceeds 65535 bytes")?;
        let data_len = u16::try_from(self.data.len())
            .context("authentication continue data exceeds 65535 bytes")?;
        validate_printable_ascii(self.user_msg.as_bytes(), "authentication continue user_msg")?;
        validate_continue_data(self.flags, &self.data)?;

        let total = AUTHENTICATION_CONTINUE_MIN_LENGTH + self.user_msg.len() + self.data.len();

        let mut bytes = Vec::with_capacity(total);
        bytes.extend(user_msg_len.to_be_bytes());
        bytes.extend(data_len.to_be_bytes());
        bytes.push(self.flags.bits());
        bytes.extend(self.user_msg.as_bytes());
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
    fn prefix_inspection_requires_consistent_lengths_and_known_flags() {
        let abort = TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT;
        assert_eq!(AuthenticationContinue::flags_from_prefix(&[0, 2, 0, 3, 1], 10).unwrap(), abort);
        assert_eq!(
            AuthenticationContinue::flags_from_prefix(&[255, 255, 255, 255, 0], 131_075).unwrap(),
            TacacsAuthenticationContinueFlags::empty()
        );
        assert!(AuthenticationContinue::flags_from_prefix(&[0, 2, 0, 3, 1], 9).is_err());
        assert!(AuthenticationContinue::flags_from_prefix(&[0, 2, 0, 3, 2], 10).is_err());
    }

    #[test]
    fn authentication_continue_round_trips() {
        let continue_packet = AuthenticationContinue {
            user_msg: "password".to_owned(),
            data: vec![1, 2, 3, 4],
            flags: TacacsAuthenticationContinueFlags::empty(),
        };

        let decoded =
            AuthenticationContinue::from_bytes(&continue_packet.to_bytes().unwrap()).unwrap();

        assert_eq!(decoded, continue_packet);
        let mut trailing = continue_packet.to_bytes().unwrap();
        trailing.push(0);
        assert!(AuthenticationContinue::from_bytes(&trailing).is_err());
    }

    #[test]
    fn authentication_continue_checks_user_message_and_abort_text() {
        let mut packet = AuthenticationContinue {
            user_msg: "ok".to_owned(),
            data: b"\xc3\xa9".to_vec(),
            flags: TacacsAuthenticationContinueFlags::empty(),
        };
        let body = packet.to_bytes().unwrap();
        assert_eq!(AuthenticationContinue::from_bytes(&body).unwrap(), packet);

        let mut invalid_user = body.clone();
        invalid_user[5..7].copy_from_slice(&packet.data);
        packet.user_msg = "\u{e9}".to_owned();
        assert!(packet.to_bytes().is_err());
        assert!(AuthenticationContinue::from_bytes(&invalid_user).is_err());

        let mut invalid_abort = body;
        packet.user_msg = "ok".to_owned();
        packet.flags = TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT;
        invalid_abort[4] = packet.flags.bits();
        assert!(packet.to_bytes().is_err());
        assert!(AuthenticationContinue::from_bytes(&invalid_abort).is_err());
    }

    #[test]
    fn authentication_continue_wire_debug_redacts_credentials() {
        let body = AuthenticationContinue {
            user_msg: "super-secret-passcode".to_owned(),
            data: b"raw-secret-challenge-bytes".to_vec(),
            flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
        }
        .to_bytes()
        .unwrap();
        let wire = AuthenticationContinue::validate_wire(&body).unwrap();
        for formatted in [format!("{wire:?}"), format!("{wire:#?}")] {
            assert!(!formatted.contains("super-secret-passcode"));
            assert!(!formatted.contains("raw-secret-challenge-bytes"));
            assert!(!formatted.contains(&format!("{:?}", b"raw-secret-challenge-bytes")));
            assert!(formatted.contains("user_msg_length: 21"));
            assert!(formatted.contains("data_length: 26"));
            assert!(formatted.contains("TAC_PLUS_CONTINUE_FLAG_ABORT"));
        }
    }

    #[test]
    fn authentication_continue_from_packet_validates_length() {
        let body = vec![
            0,
            10,
            0,
            0,
            TacacsAuthenticationContinueFlags::empty().bits(),
            b'a',
        ];
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 3,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap();

        let err = AuthenticationContinue::from_packet(&packet).unwrap_err();
        let message = format!("{err:#}");

        assert!(
            message.contains("invalid authentication continue body length"),
            "Actual error: {message}"
        );
    }

    #[test]
    fn authentication_continue_rejects_invalid_flags() {
        let mut body = AuthenticationContinue {
            user_msg: String::new(),
            data: Vec::new(),
            flags: TacacsAuthenticationContinueFlags::empty(),
        }
        .to_bytes()
        .unwrap();
        body[4] = 0xff;

        let err = AuthenticationContinue::from_bytes(&body).unwrap_err();

        assert!(
            err.to_string()
                .contains("invalid authentication continue flags"),
            "Actual error: {err}"
        );
    }
}
