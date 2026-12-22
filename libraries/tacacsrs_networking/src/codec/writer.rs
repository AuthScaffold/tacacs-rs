use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::packet::Packet;
use tacacsrs_protocol::packet::PacketTrait;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tacacsrs_secrets::SecretBytes;

/// Result of writing a packet to a connection.
#[derive(Debug)]
pub enum PacketWriteResult {
    /// The packet was written.
    Success,
    /// Writing the packet failed.
    WriteError(std::io::Error),
}

/// Writes TACACS+ packets, including optional body obfuscation.
pub struct PacketWriter {
    obfuscation_key: Option<SecretBytes>,
    counters: Option<crate::ServerCounters>,
}

impl PacketWriter {
    /// Creates a `PacketWriter` with an optional obfuscation key.
    /// The writer retains the protected key owner until it drops.
    ///
    /// # Arguments
    /// * `obfuscation_key` - Optional key used to obfuscate outgoing packets.
    ///   If `None`, packets are sent unencrypted.
    #[must_use]
    pub const fn new(obfuscation_key: Option<SecretBytes>) -> Self {
        Self {
            obfuscation_key,
            counters: None,
        }
    }

    pub(crate) fn with_counters(mut self, counters: Option<crate::ServerCounters>) -> Self {
        self.counters = counters;
        self
    }

    pub(crate) fn counters(&self) -> Option<crate::ServerCounters> {
        self.counters.clone()
    }

    /// Returns the configured packet obfuscation key, if one is present.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn obfuscation_key(&self) -> Option<&SecretBytes> {
        self.obfuscation_key.as_ref()
    }

    /// Applies configured TACACS+ body obfuscation in place.
    #[must_use]
    pub fn prepare_packet(&self, mut packet: Packet) -> Packet {
        let is_packet_deobfuscated = packet
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);

        if let Some(key) = &self.obfuscation_key {
            if is_packet_deobfuscated {
                let session_id = packet.header().session_id;
                packet = packet.to_obfuscated(key.expose_secret());
                if tracing::enabled!(tracing::Level::TRACE) {
                    let correlation = tacacsrs_protocol::header::wire_correlation(session_id);
                    tracing::trace!(session_id = %correlation, "Obfuscated TACACS+ packet");
                }
            }
        }

        packet
    }

    /// Encodes and writes one TACACS+ packet as one contiguous buffer.
    ///
    /// When no obfuscation key is configured, the packet must carry
    /// [`TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG`] so an obfuscated frame cannot
    /// be transmitted on a keyless TCP or TLS connection.
    pub async fn write_packet<Writer>(
        &self,
        writer: &mut Writer,
        packet: Packet,
    ) -> PacketWriteResult
    where
        Writer: AsyncWrite + Unpin + ?Sized,
    {
        if self.obfuscation_key.is_none()
            && !packet
                .header()
                .flags
                .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
        {
            return PacketWriteResult::WriteError(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "rejected obfuscated TACACS+ packet: keyless writer requires TAC_PLUS_UNENCRYPTED_FLAG",
            ));
        }
        let packet = self.prepare_packet(packet);
        let bytes = packet.to_bytes();
        if let Some(counters) = &self.counters {
            counters.record_operation_request(&packet);
        }

        match writer.write_all(&bytes).await {
            Ok(()) => {
                if let Some(counters) = &self.counters {
                    counters.record(crate::statistics::CounterEvent::MessageSent);
                }
                PacketWriteResult::Success
            }
            Err(error) => {
                if let Some(counters) = &self.counters {
                    counters.io_error(&error, true);
                }
                PacketWriteResult::WriteError(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsType, TacacsMajorVersion, TacacsMinorVersion,
    };
    use tacacsrs_protocol::header::Header;
    use tokio::io::AsyncWrite;

    #[derive(Default)]
    struct CountingWriter {
        bytes: Vec<u8>,
        write_count: usize,
    }

    #[test]
    fn owned_key_debug_is_redacted() {
        let sentinel = b"writer-owned-key-sentinel";
        let key = SecretBytes::new(sentinel.to_vec());
        let allocation = key.expose_secret().as_ptr();
        let writer = PacketWriter::new(Some(key));
        let owned: &SecretBytes = writer.obfuscation_key.as_ref().unwrap();
        assert!(owned.expose_secret().as_ptr() == allocation);
        assert!(owned.expose_secret() == sentinel);
        for output in [
            format!("{:?}", writer.obfuscation_key),
            format!("{:#?}", writer.obfuscation_key),
        ] {
            assert!(!output.contains(&format!("{sentinel:?}")), "Debug exposed key bytes");
            assert!(!output.contains(&format!("{sentinel:#?}")), "Debug exposed key bytes");
        }
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.write_count += 1;
            self.bytes.extend_from_slice(buffer);
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn create_test_header(session_id: u32, body_length: u32, flags: TacacsFlags) -> Header {
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthentication,
            seq_no: 1,
            flags,
            session_id,
            length: body_length,
        }
    }

    #[allow(clippy::cast_possible_truncation)] // test data is small
    fn create_test_packet(session_id: u32, body: Vec<u8>, flags: TacacsFlags) -> Packet {
        let header = create_test_header(session_id, body.len() as u32, flags);
        Packet::new(header, body).unwrap()
    }

    #[tokio::test]
    async fn counters_only_record_complete_packet_io() {
        let counters = crate::ServerCounters::default();
        let writer = PacketWriter::new(None).with_counters(Some(counters.clone()));
        let reader = crate::PacketReader::new(None).with_counters(Some(counters.clone()));
        let packet =
            create_test_packet(12345, vec![1, 2, 3], TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        let mut output = Vec::new();
        assert!(matches!(
            writer.write_packet(&mut output, packet).await,
            PacketWriteResult::Success
        ));
        assert_eq!(counters.snapshot().messages_sent, 1);
        assert!(matches!(
            reader.read_packet(&mut std::io::Cursor::new(&output)).await,
            crate::PacketReadResult::Success(_)
        ));
        assert_eq!(counters.snapshot().messages_received, 1);
        output.pop();
        assert!(matches!(
            reader.read_packet(&mut std::io::Cursor::new(&output)).await,
            crate::PacketReadResult::BodyReadError { .. }
        ));
        assert_eq!(counters.snapshot().messages_received, 1);
    }

    #[tokio::test]
    async fn test_write_packet_uses_single_write() {
        let packet = create_test_packet(
            12345,
            vec![0x01, 0x02, 0x03, 0x04],
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
        );
        let expected_bytes = packet.to_bytes();

        let mut writer = CountingWriter::default();
        let packet_writer = PacketWriter::new(None);

        match packet_writer.write_packet(&mut writer, packet).await {
            PacketWriteResult::Success => {
                assert_eq!(writer.bytes, expected_bytes);
                assert_eq!(writer.write_count, 1);
            }
            PacketWriteResult::WriteError(error) => panic!("expected success: {error}"),
        }
    }

    #[tokio::test]
    async fn test_prepare_packet_no_obfuscation_key() {
        let body = vec![0x01, 0x02, 0x03, 0x04];
        let packet =
            create_test_packet(12345, body.clone(), TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        let packet_writer = PacketWriter::new(None);

        let prepared = packet_writer.prepare_packet(packet);

        // Without an obfuscation key, the packet must not change.
        assert!(prepared
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_eq!(prepared.body(), &body);
    }

    #[tokio::test]
    async fn test_prepare_packet_with_obfuscation_key() {
        let body = vec![0x01, 0x02, 0x03, 0x04];
        let packet =
            create_test_packet(12345, body.clone(), TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG);
        let obfuscation_key = b"test_key".to_vec();
        let packet_writer = PacketWriter::new(Some(SecretBytes::new(obfuscation_key)));

        let prepared = packet_writer.prepare_packet(packet);

        // With an obfuscation key, the flag is removed and the body changes.
        assert!(!prepared
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_ne!(prepared.body(), &body); // Obfuscation changes the body.
    }

    #[tokio::test]
    async fn test_prepare_packet_already_obfuscated() {
        let body = vec![0x01, 0x02, 0x03, 0x04];
        // A packet without the unencrypted flag is already obfuscated.
        let packet = create_test_packet(12345, body.clone(), TacacsFlags::empty());
        let obfuscation_key = b"test_key".to_vec();
        let packet_writer = PacketWriter::new(Some(SecretBytes::new(obfuscation_key)));

        let prepared = packet_writer.prepare_packet(packet);

        // Do not obfuscate an obfuscated packet again.
        assert!(!prepared
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_eq!(prepared.body(), &body); // The body must not change.
    }

    #[tokio::test]
    async fn keyless_writer_rejects_obfuscated_packet_without_writing_bytes() {
        let counters = crate::ServerCounters::default();
        let writer = PacketWriter::new(None).with_counters(Some(counters.clone()));
        for flags in [
            TacacsFlags::empty(),
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        ] {
            let packet = create_test_packet(12345, vec![0x01, 0x02], flags);
            let mut output = CountingWriter::default();
            match writer.write_packet(&mut output, packet).await {
                PacketWriteResult::WriteError(error) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
                }
                PacketWriteResult::Success => {
                    panic!("keyless writer must reject packets without TAC_PLUS_UNENCRYPTED_FLAG")
                }
            }
            assert!(output.bytes.is_empty());
            assert_eq!(output.write_count, 0);
        }
        assert_eq!(counters.snapshot().messages_sent, 0);
    }
}
