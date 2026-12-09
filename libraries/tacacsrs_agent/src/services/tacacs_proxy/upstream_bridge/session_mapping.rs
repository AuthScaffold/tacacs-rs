//! TACACS+ session ID and header flag normalization for the raw proxy.

use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::packet::Packet;

pub(super) fn rewrite_session_id(packet: Packet, session_id: u32) -> Packet {
    packet.with_session_id(session_id)
}

/// Rewrites the session ID and normalizes request flags to internal cleartext form.
///
/// Downstream `SINGLE_CONNECT` and custom flags belong to the local hop only.
/// Upstream single-connect negotiation and body obfuscation are applied by the
/// upstream connection runtime and [`tacacsrs_networking::PacketWriter`].
///
/// Leave the body unchanged. Decoding or normalizing peer text here would add
/// content restrictions to a proxy that intentionally forwards non-RFC bytes.
pub(super) fn prepare_upstream_packet(packet: Packet, upstream_session_id: u32) -> Packet {
    packet
        .with_session_id(upstream_session_id)
        .with_flags(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    use super::rewrite_session_id;

    fn test_packet(tacacs_type: TacacsType, session_id: u32, body: Vec<u8>) -> Packet {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type,
                seq_no: 2,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap()
    }

    #[test]
    fn rewrite_session_id_preserves_body_and_header_fields() {
        let packet = test_packet(TacacsType::TacPlusAccounting, 0x1111_2222, b"body".to_vec());
        let tacacs_type = packet.header().tacacs_type;
        let seq_no = packet.header().seq_no;
        let flags = packet.header().flags;
        let body = packet.body().to_vec();

        let rewritten = rewrite_session_id(packet, 0x3333_4444);

        assert_eq!(rewritten.header().session_id, 0x3333_4444);
        assert_eq!(rewritten.header().tacacs_type, tacacs_type);
        assert_eq!(rewritten.header().seq_no, seq_no);
        assert_eq!(rewritten.header().flags, flags);
        assert_eq!(rewritten.body(), &body);
    }
}
