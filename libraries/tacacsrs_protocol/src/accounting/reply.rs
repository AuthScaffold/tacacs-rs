use anyhow::Context;
use num_enum::TryFromPrimitive;

use crate::body::TacacsBodyTrait;
use crate::constants::TACACS_ACCOUNTING_REPLY_MIN_LENGTH;
use crate::enumerations::TacacsAccountingStatus;
use crate::packet::{Packet, PacketTrait};
use crate::wire_io::{WireReader, validate_printable_ascii};

// 1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |         server_msg len          |            data_len             |
// +----------------+----------------+----------------+----------------+
// |     status     |         server_msg ...
// +----------------+----------------+----------------+----------------+
// |     data ...
// +----------------+

/// The byte offset of the status field within an accounting reply body.
pub const ACCOUNTING_REPLY_STATUS_OFFSET: usize = 4;

/// Borrowed, validated view over an accounting `REPLY` body without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountingReplyWire<'a> {
    pub status: TacacsAccountingStatus,
    pub server_msg: &'a str,
    pub data: &'a str,
}

#[derive(Debug)]
pub struct AccountingReply {
    pub status: TacacsAccountingStatus,
    pub server_msg: String,
    pub data: String,
}

impl AccountingReply {
    #[must_use]
    pub fn status_from_packet(packet: &Packet) -> Option<u8> {
        Self::status_from_bytes(packet.body())
    }

    #[must_use]
    pub fn status_from_bytes(bytes: &[u8]) -> Option<u8> {
        bytes.get(ACCOUNTING_REPLY_STATUS_OFFSET).copied()
    }

    /// Validates and borrows a complete accounting `REPLY` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(bytes: &[u8]) -> anyhow::Result<AccountingReplyWire<'_>> {
        if bytes.len() < TACACS_ACCOUNTING_REPLY_MIN_LENGTH {
            anyhow::bail!(
                "invalid accounting reply body length: expected at least {TACACS_ACCOUNTING_REPLY_MIN_LENGTH}, actual {}",
                bytes.len()
            );
        }
        let mut reader = WireReader::new(bytes);
        let server_msg_len = usize::from(reader.read_u16("failed to read server_msg_len")?);
        let data_len = usize::from(reader.read_u16("failed to read data_len")?);
        let status =
            TacacsAccountingStatus::try_from_primitive(reader.read_u8("failed to read status")?)
                .context("invalid accounting status")?;

        let expected = TACACS_ACCOUNTING_REPLY_MIN_LENGTH + server_msg_len + data_len;
        reader.ensure_exact_length(expected, "accounting reply")?;

        let server_msg = reader.read_ascii(server_msg_len, "accounting reply server_msg")?;
        let data = reader.read_ascii(data_len, "accounting reply data")?;
        reader.finish("accounting reply")?;

        Ok(AccountingReplyWire {
            status,
            server_msg,
            data,
        })
    }

    /// Decodes a complete accounting `REPLY` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> Result<Self, anyhow::Error> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ accounting reply")
    }

    /// Decodes a complete accounting `REPLY` body.
    ///
    /// # Errors
    /// Returns an error if `bytes` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, anyhow::Error> {
        let wire = Self::validate_wire(bytes)?;
        Ok(Self {
            status: wire.status,
            server_msg: wire.server_msg.to_owned(),
            data: wire.data.to_owned(),
        })
    }
}

impl TacacsBodyTrait for AccountingReply {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let server_msg_len = u16::try_from(self.server_msg.len())
            .context("accounting reply server_msg exceeds 65535 bytes")?;
        let data_len =
            u16::try_from(self.data.len()).context("accounting reply data exceeds 65535 bytes")?;
        validate_printable_ascii(self.server_msg.as_bytes(), "accounting reply server_msg")?;
        validate_printable_ascii(self.data.as_bytes(), "accounting reply data")?;

        let total = TACACS_ACCOUNTING_REPLY_MIN_LENGTH + self.server_msg.len() + self.data.len();

        let mut bytes = Vec::with_capacity(total);
        bytes.extend(server_msg_len.to_be_bytes());
        bytes.extend(data_len.to_be_bytes());
        bytes.push(self.status as u8);
        bytes.extend(self.server_msg.as_bytes());
        bytes.extend(self.data.as_bytes());
        Ok(bytes)
    }
}

#[cfg(test)]
pub mod tests {
    use crate::{
        enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType},
        header::Header,
    };

    use super::*;

    #[allow(clippy::cast_possible_truncation)] // The test data is small.
    fn generate_accounting_reply_data() -> Vec<u8> {
        let server_message_string = "server_msg";
        let data_string = "data";

        let mut data: Vec<u8> = Vec::new();
        data.extend((server_message_string.len() as u16).to_be_bytes()); // 0: server_msg_len
        data.extend((data_string.len() as u16).to_be_bytes()); // 1: data_len
        data.push(TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8); // 2: status

        data.extend(server_message_string.as_bytes());
        data.extend(data_string.as_bytes());

        data
    }

    #[test]
    fn test_reply_from_bytes() {
        let bytes = generate_accounting_reply_data();
        let reply = AccountingReply::from_bytes(&bytes).unwrap();

        assert_eq!(reply.server_msg, "server_msg");
        assert_eq!(reply.data, "data");
        assert_eq!(reply.status, TacacsAccountingStatus::TacPlusAcctStatusSuccess);
    }

    #[test]
    fn test_status_from_bytes() {
        let bytes = generate_accounting_reply_data();

        let status = AccountingReply::status_from_bytes(&bytes).unwrap();

        assert_eq!(status, TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8);
    }

    #[test]
    fn test_read_bytes_incorrect_status() {
        let mut data = generate_accounting_reply_data();
        data[4] = 0xff; // Set status to 0xff.

        let reply = AccountingReply::from_bytes(&data);

        assert!(reply.is_err());

        let error = reply.unwrap_err();
        assert!(error.to_string().contains("invalid accounting status"), "Actual error: {error}");
    }

    #[test]
    fn test_read_bytes_truncated() {
        let data = generate_accounting_reply_data();
        let reply = AccountingReply::from_bytes(&data[..data.len() - 1]);

        assert!(reply.is_err());

        let error = reply.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid accounting reply body length"),
            "Actual error: {error}"
        );
    }

    #[test]
    fn test_reply_to_bytes() {
        let bytes = generate_accounting_reply_data();
        let reply = AccountingReply::from_bytes(&bytes).unwrap();

        assert_eq!(reply.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn test_reply_rejects_trailing_bytes() {
        let mut bytes = generate_accounting_reply_data();
        bytes.push(0);
        assert!(AccountingReply::from_bytes(&bytes).is_err());
    }

    #[test]
    fn test_reply_from_packet() {
        let data = generate_accounting_reply_data();
        #[allow(clippy::cast_possible_truncation)] // The test data is small.
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 1,
            flags: TacacsFlags::empty(),
            session_id: 0,
            length: data.len() as u32,
        };

        let packet = Packet::new(header, data).unwrap();
        let reply = AccountingReply::from_packet(&packet).unwrap();

        assert_eq!(reply.server_msg, "server_msg");
        assert_eq!(reply.data, "data");
        assert_eq!(reply.status, TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        assert_eq!(
            AccountingReply::status_from_packet(&packet),
            Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8)
        );
    }

    #[test]
    fn test_reply_from_packet_invalid_length() {
        let mut data = generate_accounting_reply_data();
        data[0] = 0xff; // Set the first server_msg_len octet to 0xff.

        #[allow(clippy::cast_possible_truncation)] // The test data is small.
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 1,
            flags: TacacsFlags::empty(),
            session_id: 0,
            length: data.len() as u32,
        };

        let packet = Packet::new(header, data).unwrap();
        let reply = AccountingReply::from_packet(&packet);

        assert!(reply.is_err());
        let message = format!("{:#}", reply.unwrap_err());
        assert!(message.contains("invalid accounting reply body length"));
    }
}
