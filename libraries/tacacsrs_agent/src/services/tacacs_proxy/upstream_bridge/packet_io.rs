//! TACACS+ packet I/O helpers for the raw proxy.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use anyhow::Context;
use tacacsrs_networking::{DecodedFrame, FrameDecoder, FramePolicy};
#[cfg(test)]
use tacacsrs_networking::{PacketWriteResult, PacketWriter};
use tacacsrs_protocol::packet::Packet;
use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
use tacacsrs_protocol::header::Header;
use tacacsrs_secrets::SecretBytes;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
#[cfg(test)]
use tokio::io::AsyncWrite;
use tokio::time::Instant;

use super::error::ProxyConnectionError;

pub(super) use tacacsrs_networking::WireObfuscation as DownstreamObfuscation;

pub(super) struct DownstreamPacket {
    pub(super) packet: Packet,
    pub(super) reply_obfuscation: DownstreamObfuscation,
}

// A resumed reader can find both the timer and the remaining bytes ready.
// Unlike timeout_at, check the frame deadline before consuming those bytes.
async fn read_before<T>(deadline: Instant, read: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        () = tokio::time::sleep_until(deadline) => None,
        result = read => Some(result),
    }
}

/// Cancellation-safe packet reader for one downstream proxy client.
///
/// The connection loop polls [`next_packet`](Self::next_packet) inside
/// `select!`. Every partially read byte is stored in [`FrameDecoder`] rather
/// than in the returned future, so a losing `select!` branch cannot discard
/// bytes and desynchronise the TACACS+ frame boundary.
///
/// Framing violations, truncated packets, and read timeouts return
/// [`ProxyConnectionError::Downstream`], which closes only this client
/// connection without stopping other client connections or the proxy listener.
pub(super) struct DownstreamReader<Stream> {
    stream: BufReader<Stream>,
    decoder: FrameDecoder,
    timeout: Duration,
    idle_timeout: Duration,
    deadline: Option<Instant>,
    rejection_key: Option<SecretBytes>,
}

impl<Stream> DownstreamReader<Stream>
where
    Stream: AsyncRead + Unpin + Send,
{
    pub(super) fn new(
        stream: Stream,
        timeout: Duration,
        idle_timeout: Duration,
        obfuscation_key: Option<SecretBytes>,
    ) -> Self {
        Self {
            stream: BufReader::new(stream),
            decoder: FrameDecoder::for_client_requests(FramePolicy::strict(
                obfuscation_key.clone(),
            )),
            timeout,
            idle_timeout,
            deadline: None,
            rejection_key: obfuscation_key,
        }
    }

    /// Reads the next complete downstream packet.
    ///
    /// Returns `None` when the client closes the connection between packets.
    /// A close inside a packet returns [`ProxyConnectionError::Downstream`] so
    /// the caller closes only this client connection.
    ///
    /// Idle time starts between frames after all sessions and local writes finish.
    /// A partial frame retains its own deadline across session completions.
    pub(super) async fn next_packet(
        &mut self,
        connection_active: bool,
        max_body_length: impl Fn() -> NonZeroU32,
    ) -> Result<Option<DownstreamPacket>, ProxyConnectionError> {
        if self.deadline.is_none() {
            if let Some(result) = self.poll_read_frame_once(&max_body_length) {
                return result
                    .map(|frame| frame.map(Self::into_packet))
                    .map_err(ProxyConnectionError::Downstream);
            }
        }

        if self.decoder.is_at_frame_boundary() {
            let first_byte = self.stream.fill_buf();
            let result = if connection_active {
                first_byte.await
            } else {
                tokio::time::timeout(self.idle_timeout, first_byte)
                    .await
                    .context("Downstream TACACS+ connection idle timeout")
                    .map_err(ProxyConnectionError::Downstream)?
            };
            result
                .context("Failed to read TACACS+ proxy header")
                .map_err(ProxyConnectionError::Downstream)?;
            if let Some(result) = self.poll_read_frame_once(&max_body_length) {
                return result
                    .map(|frame| frame.map(Self::into_packet))
                    .map_err(ProxyConnectionError::Downstream);
            }
        }

        let deadline = *self
            .deadline
            .get_or_insert_with(|| Instant::now() + self.timeout);
        let timeout = self.timeout;

        match read_before(deadline, self.decoder.read_frame(&mut self.stream, &max_body_length))
            .await
        {
            Some(Ok(frame)) => {
                self.deadline = None;
                Ok(frame.map(Self::into_packet))
            }
            Some(Err(error)) => Err(ProxyConnectionError::Downstream(error)),
            None => Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                "No downstream TACACS+ packet arrived within {timeout:?}"
            ))),
        }
    }

    /// Inspects only the fixed prefix of a size-rejected authentication continuation.
    ///
    /// The caller must close the connection afterward; the remaining body is unread.
    pub(super) async fn oversized_is_abort(&mut self, header: &Header) -> anyhow::Result<bool> {
        if !AuthenticationContinue::possible_header(header) {
            return Ok(false);
        }
        let mut prefix = [0; AuthenticationContinue::HEADER_LENGTH];
        let deadline = *self
            .deadline
            .get_or_insert_with(|| Instant::now() + self.timeout);
        read_before(deadline, self.stream.read_exact(&mut prefix))
            .await
            .context("Timed out reading the rejected authentication continuation prefix")?
            .context("Failed to read the rejected authentication continuation prefix")?;
        if let Some(key) = &self.rejection_key {
            Packet::deobfuscate_prefix(header, &mut prefix, key.expose_secret())?;
        }
        Ok(AuthenticationContinue::is_abort(header, &prefix))
    }

    fn poll_read_frame_once(
        &mut self,
        max_body_length: &impl Fn() -> NonZeroU32,
    ) -> Option<anyhow::Result<Option<DecodedFrame>>> {
        let mut context = TaskContext::from_waker(Waker::noop());
        match pin!(self.decoder.read_frame(&mut self.stream, max_body_length)).poll(&mut context) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        }
    }

    fn into_packet(frame: DecodedFrame) -> DownstreamPacket {
        DownstreamPacket {
            packet: frame.packet,
            reply_obfuscation: frame.wire_obfuscation,
        }
    }
}

#[cfg(test)]
pub(super) async fn write_downstream_packet<Stream>(
    writer: &PacketWriter,
    stream: &mut Stream,
    packet: Packet,
    obfuscation: DownstreamObfuscation,
) -> Result<(), ProxyConnectionError>
where
    Stream: AsyncWrite + Unpin + Send,
{
    let result = match obfuscation {
        DownstreamObfuscation::Obfuscated => writer.write_packet(stream, packet).await,
        DownstreamObfuscation::Unobfuscated => {
            PacketWriter::new(None).write_packet(stream, packet).await
        }
    };

    match result {
        PacketWriteResult::Success => Ok(()),
        PacketWriteResult::WriteError(error) => Err(ProxyConnectionError::Downstream(
            anyhow::Error::new(error).context("Failed to write a TACACS+ proxy reply downstream"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn continuation_header(length: u32) -> Header {
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAuthentication,
            seq_no: 3,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id: 1,
            length,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_frame_cannot_overtake_its_deadline_after_preemption() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut reader =
            DownstreamReader::new(stream, Duration::from_secs(1), Duration::from_secs(10), None);
        let header = continuation_header(1);
        peer.write_all(&header.to_bytes()).await.unwrap();
        let mut frame = Box::pin(reader.next_packet(true, || NonZeroU32::MIN));
        assert!(frame
            .as_mut()
            .poll(&mut TaskContext::from_waker(Waker::noop()))
            .is_pending());
        drop(frame);
        tokio::time::advance(Duration::from_secs(2)).await;
        peer.write_all(&[0]).await.unwrap();
        assert!(matches!(
            reader.next_packet(false, || NonZeroU32::MIN).await,
            Err(ProxyConnectionError::Downstream(error)) if error.to_string().contains("within")
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn late_rejected_prefix_cannot_overtake_its_frame_deadline() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut reader =
            DownstreamReader::new(stream, Duration::from_secs(1), Duration::from_secs(10), None);
        let header = continuation_header(10);
        peer.write_all(&header.to_bytes()).await.unwrap();
        assert!(matches!(reader.next_packet(true, || NonZeroU32::MIN).await,
            Err(ProxyConnectionError::Downstream(error))
                if error.is::<tacacsrs_networking::FrameBodyLengthExceeded>()));
        let mut prefix = Box::pin(reader.oversized_is_abort(&header));
        assert!(prefix
            .as_mut()
            .poll(&mut TaskContext::from_waker(Waker::noop()))
            .is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        peer.write_all(&[0; AuthenticationContinue::HEADER_LENGTH])
            .await
            .unwrap();
        assert!(prefix.await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_continuation_prefix_keeps_the_original_frame_deadline() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut reader =
            DownstreamReader::new(stream, Duration::from_secs(1), Duration::from_secs(10), None);
        let header = continuation_header(10);
        let started = Instant::now();
        peer.write_all(&header.to_bytes()[..1]).await.unwrap();
        let mut frame = Box::pin(reader.next_packet(false, || NonZeroU32::new(8).unwrap()));
        std::future::poll_fn(|context| {
            assert!(frame.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        tokio::time::advance(Duration::from_millis(900)).await;
        peer.write_all(&header.to_bytes()[1..]).await.unwrap();
        assert!(matches!(frame.await,
            Err(ProxyConnectionError::Downstream(error))
                if error.is::<tacacsrs_networking::FrameBodyLengthExceeded>()));
        assert!(reader.oversized_is_abort(&header).await.is_err());
        assert_eq!(started.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn first_byte_replaces_idle_deadline_with_full_frame_timeout() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let mut reader =
            DownstreamReader::new(stream, Duration::from_secs(2), Duration::from_secs(10), None);
        let started = Instant::now();
        let send = async {
            tokio::time::sleep(Duration::from_secs(9)).await;
            peer.write_all(&[0xc0]).await.unwrap();
        };
        let (result, ()) = tokio::join!(reader.next_packet(false, || NonZeroU32::MIN), send);
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
        assert_eq!(started.elapsed(), Duration::from_secs(11));
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_client_sequence_is_rejected_without_reading_the_body() {
        for obfuscated in [false, true] {
            let (mut peer, stream) = tokio::io::duplex(64);
            let key = obfuscated.then(|| SecretBytes::new(b"test key".to_vec()));
            let mut reader = DownstreamReader::new(
                stream,
                Duration::from_secs(10),
                Duration::from_secs(30),
                key,
            );
            let flags = if obfuscated {
                TacacsFlags::empty()
            } else {
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
            };
            let header = Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 2,
                flags,
                session_id: 1,
                length: 16,
            };
            peer.write_all(&header.to_bytes()).await.unwrap();
            let result = reader
                .next_packet(false, || NonZeroU32::new(64).unwrap())
                .await;
            let Err(ProxyConnectionError::Downstream(error)) = result else {
                panic!("an invalid client header must fail before admission");
            };
            assert!(error
                .to_string()
                .contains("must use an odd sequence number"));
        }
    }
}
