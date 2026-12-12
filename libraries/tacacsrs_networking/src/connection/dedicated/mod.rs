//! One-shot TACACS+ packet connection.
//!
//! [`DedicatedConnection`] writes packets and reads responses over one
//! transport without spawning background tasks or managing multiplexed sessions.
//! Request/reply body construction belongs to fixed exchange descriptors or
//! mutable client conversations layered above this runtime.

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use tacacsrs_logging::{FaultCode, ResultFaultExt};
use tacacsrs_protocol::packet::Packet;
use tacacsrs_secrets::SecretBytes;

use crate::codec::{PacketReadResult, PacketReader, PacketWriteResult, PacketWriter};
use crate::exchange_error::protocol_frame_failure;
use crate::transport::Transport;

/// A TACACS+ connection that carries packet exchanges over one
/// transport.
///
/// Unlike [`MultiplexedConnection`](super::MultiplexedConnection), this type
/// does not spawn background tasks or multiplex sessions. Higher-level code can
/// wrap it in an internal facade to run an exchange over a one-shot connection.
pub(crate) struct DedicatedConnection<R, W> {
    reader_half: R,
    writer_half: W,
    reader: PacketReader,
    writer: PacketWriter,
}

impl<R, W> DedicatedConnection<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Creates a dedicated connection by splitting a [`Transport`] into
    /// its read and write halves.
    ///
    /// If `obfuscation_key` is provided, outgoing packets are obfuscated and
    /// incoming packets are deobfuscated using the TACACS+ MD5-based XOR pad.
    #[cfg(test)]
    pub(crate) fn new<T>(transport: T, obfuscation_key: Option<&[u8]>) -> Self
    where
        T: Transport<ReadHalf = R, WriteHalf = W>,
    {
        Self::new_with_limit(transport, obfuscation_key, crate::PacketBodyLimit::default(), None)
    }

    pub(crate) fn new_with_limit<T>(
        transport: T,
        obfuscation_key: Option<&[u8]>,
        max_body_length: crate::PacketBodyLimit,
        endpoint_identity: Option<std::sync::Arc<tacacsrs_logging::EndpointLogIdentity>>,
    ) -> Self
    where
        T: Transport<ReadHalf = R, WriteHalf = W>,
    {
        let key = obfuscation_key.map(|key| SecretBytes::new(key.to_vec()));
        let counters = transport.counters();
        let (reader_half, writer_half) = transport.split();
        Self {
            reader_half,
            writer_half,
            reader: PacketReader::new(key.clone())
                .with_max_body_length(max_body_length)
                .with_counters(counters.clone())
                .with_endpoint_identity(endpoint_identity),
            writer: PacketWriter::new(key).with_counters(counters),
        }
    }

    /// Writes one TACACS+ packet to the underlying transport.
    ///
    /// # Errors
    ///
    /// Returns an error if the packet cannot be written to the transport.
    pub(crate) async fn write_packet(&mut self, packet: Packet) -> anyhow::Result<()> {
        match self
            .writer
            .write_packet(&mut self.writer_half, packet)
            .await
        {
            PacketWriteResult::Success => Ok(()),
            PacketWriteResult::WriteError(error) => Err(error)
                .fault_context(FaultCode::ConnWriteFailed, "failed to write TACACS+ packet"),
        }
    }

    /// Reads one TACACS+ packet from the underlying transport.
    ///
    /// # Errors
    ///
    /// Returns an error if the response header or body cannot be read or
    /// parsed.
    pub(crate) async fn read_packet(&mut self) -> anyhow::Result<Packet> {
        match self.reader.read_packet(&mut self.reader_half).await {
            PacketReadResult::Success(packet) => Ok(packet),
            PacketReadResult::HeaderReadError(error) => Err(error).fault_context(
                FaultCode::ConnClosedMidFlight,
                "failed to read TACACS+ response header",
            ),
            PacketReadResult::HeaderParseError(error) => Err(protocol_frame_failure(
                error.context("failed to parse TACACS+ response header"),
            )),
            PacketReadResult::BodyReadError { error, .. } => Err(error).fault_context(
                FaultCode::ConnClosedMidFlight,
                "failed to read TACACS+ response body",
            ),
            PacketReadResult::BodyLengthExceeded {
                body_length,
                max_length,
                ..
            } => Err(protocol_frame_failure(anyhow::anyhow!(
                "response body length {body_length} exceeds maximum {max_length}"
            ))),
            PacketReadResult::UnencryptedPacket { .. } => {
                Err(protocol_frame_failure(anyhow::anyhow!(
                "rejected unencrypted TACACS+ response: a shared secret requires body obfuscation"
            )))
            }
            PacketReadResult::PacketCreateError { error, .. } => Err(error).fault_context(
                FaultCode::ProtocolFrameInvalid,
                "failed to create packet from response",
            ),
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        let _ = tokio::time::timeout(
            crate::connection::multiplexed::CLEAN_WRITER_SHUTDOWN_TIMEOUT,
            self.writer_half.shutdown(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests;
