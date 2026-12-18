use std::fmt;

use zeroize::Zeroize;

use crate::enumerations::TacacsFlags;
use crate::{constants::TACACS_HEADER_LENGTH, header::Header};
use crate::obfuscation::{convert, convert_inplace};

pub trait PacketTrait {
    fn header(&self) -> &Header;
    fn body(&self) -> &[u8];
}

#[derive(Clone)]
pub struct Packet {
    header: Header,
    body: Vec<u8>,
}

impl Packet {
    /// Deobfuscates a body prefix without allocating the rest of the packet.
    ///
    /// RFC 8907's pad depends on the session ID, version, sequence number, and
    /// key, so a prefix uses the same pad as the full body. Cleartext prefixes
    /// remain unchanged, and the supplied header is not modified.
    ///
    /// # Errors
    /// Returns an error if the prefix is longer than the declared body.
    pub fn deobfuscate_prefix(
        header: &Header,
        prefix: &mut [u8],
        obfuscation_key: &[u8],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            u64::try_from(prefix.len()).unwrap_or(u64::MAX) <= u64::from(header.length),
            "body prefix exceeds the declared packet length"
        );
        if !header
            .flags
            .contains(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
        {
            convert_inplace(header, prefix, obfuscation_key);
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error if the body length differs from the declared length.
    pub fn new(header: Header, body: Vec<u8>) -> anyhow::Result<Self> {
        if body.len() != (header.length as usize) {
            let expected_length = header.length as usize;
            let actual_length = body.len();
            let error_message = format!(
                "invalid packet body length: expected {expected_length}, actual {actual_length}"
            );
            return Err(anyhow::Error::msg(error_message));
        }

        Ok(Self { header, body })
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(TACACS_HEADER_LENGTH + self.body.len());
        bytes.extend_from_slice(&self.header.to_bytes());
        bytes.extend_from_slice(&self.body);
        bytes
    }

    /// # Errors
    /// Returns an error if the header is invalid or the body length differs from its declared length.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let header = Header::from_bytes(data)?;
        let body = data[TACACS_HEADER_LENGTH..].to_vec();
        Self::new(header, body)
    }

    /// Replaces the packet session identifier without copying its body.
    #[must_use]
    pub fn with_session_id(mut self, session_id: u32) -> Self {
        self.header.session_id = session_id;
        self
    }

    /// Replaces the packet flags without copying its body.
    #[must_use]
    pub fn with_flags(mut self, flags: TacacsFlags) -> Self {
        self.header.flags = flags;
        self
    }

    /// # Panics
    /// Panics if the obfuscated body length is inconsistent with the header.
    #[must_use]
    pub fn as_obfuscated(&self, obfuscation_key: &[u8]) -> Option<Self> {
        let is_obfuscated = !self
            .header
            .flags
            .contains(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        if is_obfuscated {
            return None;
        }

        let mut cloned_header = self.header.clone();
        cloned_header
            .flags
            .remove(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);

        let obfuscated_body = convert(&self.header, &self.body, obfuscation_key);
        Some(Self::new(cloned_header, obfuscated_body).unwrap())
    }

    /// # Panics
    /// Panics if the deobfuscated body length is inconsistent with the header.
    #[must_use]
    pub fn as_deobfuscated(&self, obfuscation_key: &[u8]) -> Option<Self> {
        let is_deobfuscated = self
            .header
            .flags
            .contains(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        if is_deobfuscated {
            return None;
        }

        let mut cloned_header = self.header.clone();
        cloned_header
            .flags
            .insert(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);

        let deobfuscated_body = convert(&self.header, &self.body, obfuscation_key);
        Some(Self::new(cloned_header, deobfuscated_body).unwrap())
    }

    #[must_use]
    pub fn to_obfuscated(mut self, obfuscation_key: &[u8]) -> Self {
        let is_obfuscated = !self
            .header
            .flags
            .contains(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        if !is_obfuscated {
            self.header
                .flags
                .set(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG, false);
            convert_inplace(&self.header, &mut self.body, obfuscation_key);
        }
        self
    }

    #[must_use]
    pub fn to_deobfuscated(mut self, obfuscation_key: &[u8]) -> Self {
        let is_deobfuscated = self
            .header
            .flags
            .contains(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        if !is_deobfuscated {
            self.header
                .flags
                .set(crate::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG, true);
            convert_inplace(&self.header, &mut self.body, obfuscation_key);
        }
        self
    }
}

impl fmt::Debug for Packet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Packet")
            .field("header", &self.header)
            .field("body_length", &self.body.len())
            .field("body", &"<redacted>")
            .finish()
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl PacketTrait for Packet {
    fn header(&self) -> &Header {
        &self.header
    }

    fn body(&self) -> &[u8] {
        self.body.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use crate::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};

    use super::*;

    fn test_header(length: u32) -> Header {
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 1,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 1,
            length,
        }
    }

    #[test]
    fn prefix_deobfuscation_matches_complete_packets_and_rejects_overrun() {
        let body: Vec<_> = (0_u8..64).collect();
        for obfuscated in [false, true] {
            let packet = Packet::new(test_header(64), body.clone()).unwrap();
            let wire = if obfuscated {
                packet.to_obfuscated(b"fixture-key")
            } else {
                packet
            };
            for length in [0, 5, 16, 17, 31, 64] {
                let mut prefix = wire.body()[..length].to_vec();
                Packet::deobfuscate_prefix(wire.header(), &mut prefix, b"fixture-key").unwrap();
                assert_eq!(prefix, body[..length]);
            }
            let mut too_long = vec![7; 65];
            assert!(
                Packet::deobfuscate_prefix(wire.header(), &mut too_long, b"fixture-key").is_err()
            );
            assert_eq!(too_long, vec![7; 65]);
        }
    }

    #[test]
    fn packet_construction_requires_exact_body_length() {
        for actual in [0, 3, 5] {
            assert!(
                Packet::new(test_header(4), vec![0; actual]).is_err(),
                "accepted {actual} body bytes with declared length 4",
            );
        }
        assert!(Packet::new(test_header(4), vec![0; 4]).is_ok());
        assert!(Packet::new(test_header(0), Vec::new()).is_ok());
    }

    #[test]
    fn complete_packet_parser_requires_exact_body_length() {
        for actual in [0, 3, 5] {
            let mut bytes = test_header(4).to_bytes().to_vec();
            bytes.extend(vec![0; actual]);
            assert!(
                Packet::from_bytes(&bytes).is_err(),
                "accepted {actual} body bytes with declared length 4",
            );
        }
    }

    #[test]
    fn complete_packet_parser_round_trips_exact_frames() -> anyhow::Result<()> {
        for body in [Vec::new(), b"body".to_vec()] {
            let packet = Packet::new(test_header(u32::try_from(body.len())?), body.clone())?;
            let bytes = packet.to_bytes();
            let decoded = Packet::from_bytes(&bytes)?;
            assert_eq!(decoded.body(), body);
            assert_eq!(decoded.to_bytes(), bytes);
        }
        Ok(())
    }

    #[test]
    fn packet_debug_redacts_body() {
        let secret = b"not-in-packet-debug";
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerOne,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 1,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(secret.len()).unwrap(),
            },
            secret.to_vec(),
        )
        .unwrap();

        let debug = format!("{packet:?}");
        assert!(!debug.contains("not-in-packet-debug"));
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("body_length: 19"));
    }

    #[test]
    fn with_session_id_preserves_body_without_reconstruction() {
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAccounting,
                seq_no: 2,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: 4,
            },
            b"body".to_vec(),
        )
        .unwrap()
        .with_session_id(2);

        assert_eq!(packet.header().session_id, 2);
        assert_eq!(packet.body(), b"body");
    }
}
