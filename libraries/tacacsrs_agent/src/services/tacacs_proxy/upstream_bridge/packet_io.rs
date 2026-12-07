//! TACACS+ packet I/O helpers for the raw proxy.

use std::future::Future;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use anyhow::{Context, bail};
use tacacsrs_protocol::constants::TACACS_HEADER_LENGTH;
use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_networking::{PacketWriteResult, PacketWriter};
use tacacsrs_secrets::SecretBytes;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::time::Instant;

use super::error::ProxyConnectionError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DownstreamObfuscation {
    Unobfuscated,
    Obfuscated,
}

pub(super) struct DownstreamPacket {
    pub(super) packet: Packet,
    pub(super) reply_obfuscation: DownstreamObfuscation,
}

/// Cancellation-safe packet reader for one downstream proxy client.
///
/// The connection loop polls [`next_packet`](Self::next_packet) inside
/// `select!`. Every partially read byte is stored in this struct rather than in
/// the returned future, so a losing `select!` branch cannot discard bytes and
/// desynchronise the TACACS+ frame boundary.
///
/// Framing violations, truncated packets, and read timeouts return
/// [`ProxyConnectionError::Downstream`], which closes only this client
/// connection without stopping other client connections or the proxy listener.
/// A configured key requires obfuscated packets, including continuations.
/// Without a key, every packet must set [`TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG`].
/// Disallowed headers are rejected before body allocation or reads.
pub(super) struct DownstreamReader<Stream> {
    stream: BufReader<Stream>,
    obfuscation_key: Option<SecretBytes>,
    timeout: Duration,
    deadline: Option<Instant>,
    header_bytes: [u8; TACACS_HEADER_LENGTH],
    header_filled: usize,
    header: Option<Header>,
    body: Vec<u8>,
    body_filled: usize,
}

impl<Stream> DownstreamReader<Stream>
where
    Stream: AsyncRead + Unpin + Send,
{
    pub(super) fn new(
        stream: Stream,
        timeout: Duration,
        obfuscation_key: Option<SecretBytes>,
    ) -> Self {
        Self {
            // Buffering lets one syscall deliver a whole small TACACS+ packet;
            // larger packet bodies bypass the internal buffer directly.
            stream: BufReader::new(stream),
            obfuscation_key,
            timeout,
            deadline: None,
            header_bytes: [0_u8; TACACS_HEADER_LENGTH],
            header_filled: 0,
            header: None,
            body: Vec::new(),
            body_filled: 0,
        }
    }

    /// Reads the next complete downstream packet.
    ///
    /// Returns `None` when the client closes the connection between packets.
    /// A close inside a packet returns [`ProxyConnectionError::Downstream`] so
    /// the caller closes only this client connection.
    ///
    /// The read deadline covers one whole packet, so a client cannot hold the
    /// connection open by sending a frame one byte at a time.
    ///
    /// Set `sessions_in_flight` when the connection has sessions that still
    /// wait for a reply. A client that waits for a reply is not idle, so the
    /// deadline starts only when the next frame starts to arrive. When no
    /// session is in flight, the deadline also limits idle time between
    /// packets.
    pub(super) async fn next_packet(
        &mut self,
        sessions_in_flight: bool,
        max_body_length: impl Fn() -> NonZeroU32,
    ) -> Result<Option<DownstreamPacket>, ProxyConnectionError> {
        // Buffered bytes often already hold a whole packet. Completing here
        // avoids arming and disarming a timer for every request.
        if let Some(result) = self.poll_read_frame_once(&max_body_length) {
            self.deadline = None;
            return result.map_err(ProxyConnectionError::Downstream);
        }

        if sessions_in_flight && self.header_filled == 0 {
            self.deadline = None;
            // `fill_buf` is cancellation safe and keeps the received bytes in
            // the buffer. It returns when a frame starts or the client closes.
            self.stream
                .fill_buf()
                .await
                .context("Failed to read TACACS+ proxy header")
                .map_err(ProxyConnectionError::Downstream)?;
            if let Some(result) = self.poll_read_frame_once(&max_body_length) {
                return result.map_err(ProxyConnectionError::Downstream);
            }
        }

        let deadline = *self
            .deadline
            .get_or_insert_with(|| Instant::now() + self.timeout);
        let timeout = self.timeout;

        match tokio::time::timeout_at(deadline, self.read_frame(&max_body_length)).await {
            Ok(Ok(packet)) => {
                self.deadline = None;
                Ok(packet)
            }
            Ok(Err(error)) => Err(ProxyConnectionError::Downstream(error)),
            Err(_) => Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                "No downstream TACACS+ packet arrived within {timeout:?}"
            ))),
        }
    }

    /// Polls one read attempt without registering a real waker.
    ///
    /// Partial progress stays in `self`, so discarding the future is safe.
    fn poll_read_frame_once(
        &mut self,
        max_body_length: &impl Fn() -> NonZeroU32,
    ) -> Option<anyhow::Result<Option<DownstreamPacket>>> {
        let mut context = TaskContext::from_waker(Waker::noop());
        match pin!(self.read_frame(max_body_length)).poll(&mut context) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        }
    }

    /// Reads one complete TACACS+ header and body from this client stream.
    ///
    /// Errors returned here are wrapped into [`ProxyConnectionError::Downstream`]
    /// by [`next_packet`](Self::next_packet) and terminate only this client
    /// connection.
    async fn read_frame(
        &mut self,
        max_body_length: &impl Fn() -> NonZeroU32,
    ) -> anyhow::Result<Option<DownstreamPacket>> {
        while self.header_filled < TACACS_HEADER_LENGTH {
            let Self {
                stream,
                header_bytes,
                header_filled,
                ..
            } = &mut *self;
            let read = stream
                .read(&mut header_bytes[*header_filled..])
                .await
                .context("Failed to read TACACS+ proxy header")?;
            if read == 0 {
                if *header_filled == 0 {
                    return Ok(None);
                }
                bail!("Failed to read TACACS+ proxy header: early eof");
            }
            *header_filled += read;
        }

        if self.header.is_none() {
            let header = Header::from_bytes(&self.header_bytes)
                .context("Failed to parse TACACS+ proxy header")?;
            let max_bytes = max_body_length().get();
            if header.length > max_bytes {
                bail!(
                    "TACACS+ proxy packet for session {:#x} declares body length {}, which exceeds the configured maximum of {}",
                    header.session_id,
                    header.length,
                    max_bytes,
                );
            }
            if self.obfuscation_key.is_some()
                && header
                    .flags
                    .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
            {
                bail!(
                    "Rejected unencrypted TACACS+ proxy packet: a downstream shared secret requires body obfuscation"
                );
            }
            if self.obfuscation_key.is_none()
                && !header
                    .flags
                    .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
            {
                bail!(
                    "Rejected obfuscated TACACS+ proxy packet: an unobfuscated downstream proxy requires TAC_PLUS_UNENCRYPTED_FLAG"
                );
            }
            if header.flags.intersects(
                TacacsFlags::TAC_PLUS_CUSTOM_FLAG_1 | TacacsFlags::TAC_PLUS_CUSTOM_FLAG_2,
            ) {
                bail!("Rejected TACACS+ proxy packet with nonstandard reserved header flags");
            }
            let body_length = usize::try_from(header.length)
                .context("TACACS+ proxy packet body length exceeds platform usize")?;
            let mut body = Vec::new();
            body.try_reserve_exact(body_length)
                .context("Failed to allocate TACACS+ proxy packet body")?;
            body.resize(body_length, 0);
            self.body = body;
            self.body_filled = 0;
            self.header = Some(header);
        }

        let body_length = self.body.len();
        while self.body_filled < body_length {
            let Self {
                stream,
                body,
                body_filled,
                ..
            } = &mut *self;
            let read = stream
                .read(&mut body[*body_filled..])
                .await
                .context("Failed to read a TACACS+ proxy body")?;
            if read == 0 {
                bail!("Failed to read a TACACS+ proxy body: early eof");
            }
            *body_filled += read;
        }

        let header = self.header.take().expect("the header is parsed above");
        let body = std::mem::take(&mut self.body);
        self.header_filled = 0;
        self.body_filled = 0;

        let correlation = tacacsrs_protocol::header::wire_correlation(header.session_id);
        let reply_obfuscation = if header
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
        {
            DownstreamObfuscation::Unobfuscated
        } else {
            DownstreamObfuscation::Obfuscated
        };

        let mut packet = Packet::new(header, body).with_context(|| {
            format!("Failed to create TACACS+ proxy packet for session {correlation}")
        })?;

        log::debug!(
            "Read a downstream TACACS+ proxy packet: correlation={}, seq_no={}, type={}, flags={:?}, body_length={}, obfuscated={}",
            correlation,
            packet.header().seq_no,
            packet.header().tacacs_type,
            packet.header().flags,
            packet.body().len(),
            reply_obfuscation == DownstreamObfuscation::Obfuscated,
        );

        if let Some(key) = &self.obfuscation_key {
            log::debug!(
                "Deobfuscating a downstream TACACS+ proxy packet body for session {correlation}"
            );
            packet = packet.to_deobfuscated(key.expose_secret());
        }

        Ok(Some(DownstreamPacket {
            packet,
            reply_obfuscation,
        }))
    }
}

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
