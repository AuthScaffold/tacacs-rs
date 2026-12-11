//! Cancellation-safe TACACS+ frame accumulator and header flag policy.
//!
//! [`FrameDecoder`] retains partial header and body bytes inside its struct so
//! callers polling inside `tokio::select!` never lose framing across branch
//! cancellations. Both upstream packet readers and downstream proxy readers
//! share its header limit, flag-policy, and fallible allocation checks.

use std::num::NonZeroU32;

use anyhow::{Context, bail};
use tacacsrs_protocol::constants::TACACS_HEADER_LENGTH;
use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_secrets::SecretBytes;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Wire obfuscation policy enforced on each incoming TACACS+ header before body allocation.
#[derive(Clone, Debug)]
pub enum FramePolicy {
    /// Accepts any valid RFC 8907 header flags and leaves the body untouched.
    Raw,
    /// Requires [`TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG`] and rejects custom flags.
    CleartextOnly,
    /// Rejects [`TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG`] and custom flags, then deobfuscates.
    Obfuscated(SecretBytes),
}

impl FramePolicy {
    /// Creates either [`Self::Obfuscated`] or [`Self::CleartextOnly`] from an optional key.
    #[must_use]
    pub fn strict(obfuscation_key: Option<SecretBytes>) -> Self {
        match obfuscation_key {
            Some(key) => Self::Obfuscated(key),
            None => Self::CleartextOnly,
        }
    }
}

/// Whether a received frame arrived in cleartext or MD5-obfuscated wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireObfuscation {
    Unobfuscated,
    Obfuscated,
}

/// One complete, deobfuscated TACACS+ frame along with its wire obfuscation mode.
#[derive(Debug)]
pub struct DecodedFrame {
    pub packet: Packet,
    pub wire_obfuscation: WireObfuscation,
}

/// A parsed header whose body exceeds the frame allocation limit.
///
/// The body has not been read. A caller may use the header to return a local
/// error, but must then close the connection because its frame remains unread.
#[derive(Debug)]
pub struct FrameBodyLengthExceeded {
    /// Header of the rejected frame.
    pub header: Header,
    /// Maximum permitted body length in bytes.
    pub maximum: u32,
}

impl std::fmt::Display for FrameBodyLengthExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "TACACS+ packet for session {:#x} declares body length {}, which exceeds the configured maximum of {}",
            self.header.session_id, self.header.length, self.maximum,
        )
    }
}

impl std::error::Error for FrameBodyLengthExceeded {}

/// Fallible body buffer allocation that never panics on large frames or OOM.
///
/// # Errors
/// Returns an `OutOfMemory` I/O error if the allocator rejects `body_length`.
pub(crate) fn try_allocate_body(body_length: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut buffer = Vec::new();
    buffer.try_reserve_exact(body_length).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            anyhow::Error::new(error).context("failed to allocate TACACS+ packet body"),
        )
    })?;
    buffer.resize(body_length, 0);
    Ok(buffer)
}

pub(super) fn validate_strict_flags(flags: TacacsFlags, obfuscated: bool) -> anyhow::Result<()> {
    if obfuscated && flags.contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG) {
        bail!("Rejected unencrypted TACACS+ packet: a shared secret requires body obfuscation");
    }
    if !obfuscated && !flags.contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG) {
        bail!(
            "Rejected obfuscated TACACS+ packet: an unobfuscated endpoint requires TAC_PLUS_UNENCRYPTED_FLAG"
        );
    }
    if flags.intersects(TacacsFlags::TAC_PLUS_CUSTOM_FLAG_1 | TacacsFlags::TAC_PLUS_CUSTOM_FLAG_2) {
        bail!("Rejected TACACS+ packet with nonstandard reserved header flags");
    }
    Ok(())
}

/// Stateful, cancellation-safe TACACS+ frame reader.
pub struct FrameDecoder {
    policy: FramePolicy,
    client_requests_only: bool,
    header_bytes: [u8; TACACS_HEADER_LENGTH],
    header_filled: usize,
    header: Option<Header>,
    body: Vec<u8>,
    body_filled: usize,
}

impl FrameDecoder {
    /// Creates a new cancellation-safe frame decoder with `policy`.
    #[must_use]
    pub const fn new(policy: FramePolicy) -> Self {
        Self::with_client_sequence_check(policy, false)
    }

    const fn with_client_sequence_check(policy: FramePolicy, client_requests_only: bool) -> Self {
        Self {
            policy,
            client_requests_only,
            header_bytes: [0_u8; TACACS_HEADER_LENGTH],
            header_filled: 0,
            header: None,
            body: Vec::new(),
            body_filled: 0,
        }
    }

    /// Creates a decoder that accepts only frames with a client request sequence number.
    #[must_use]
    pub const fn for_client_requests(policy: FramePolicy) -> Self {
        Self::with_client_sequence_check(policy, true)
    }

    /// Returns `true` when no bytes of the next frame have been buffered yet.
    #[must_use]
    pub const fn is_at_frame_boundary(&self) -> bool {
        self.header_filled == 0 && self.header.is_none()
    }

    /// Reads one complete frame from `reader`, returning `Ok(None)` on clean EOF at a boundary.
    ///
    /// Partial reads stay in `self` if the returned future is dropped mid-poll.
    ///
    /// # Errors
    /// Returns an error on mid-frame EOF, header parse failure, body length
    /// limit violation, direction or flag-policy violation, or allocation/I/O error.
    pub async fn read_frame<Reader>(
        &mut self,
        reader: &mut Reader,
        max_body_length: impl Fn() -> NonZeroU32,
    ) -> anyhow::Result<Option<DecodedFrame>>
    where
        Reader: AsyncRead + Unpin + ?Sized,
    {
        while self.header_filled < TACACS_HEADER_LENGTH {
            let read = reader
                .read(&mut self.header_bytes[self.header_filled..])
                .await
                .context("Failed to read TACACS+ header")?;
            if read == 0 {
                if self.header_filled == 0 {
                    return Ok(None);
                }
                bail!("Failed to read TACACS+ header: early eof");
            }
            self.header_filled += read;
        }

        if self.header.is_none() {
            let header =
                Header::from_bytes(&self.header_bytes).context("Failed to parse TACACS+ header")?;
            if self.client_requests_only && header.seq_no.is_multiple_of(2) {
                bail!("A downstream TACACS+ request must use an odd sequence number");
            }
            Self::validate_flags(&self.policy, header.flags)?;
            let max_bytes = max_body_length().get();
            if header.length > max_bytes {
                return Err(FrameBodyLengthExceeded {
                    header,
                    maximum: max_bytes,
                }
                .into());
            }
            let body_length = usize::try_from(header.length)
                .context("TACACS+ packet body length exceeds platform usize")?;
            self.body =
                try_allocate_body(body_length).context("Failed to allocate TACACS+ packet body")?;
            self.body_filled = 0;
            self.header = Some(header);
        }

        let body_length = self.body.len();
        while self.body_filled < body_length {
            let read = reader
                .read(&mut self.body[self.body_filled..])
                .await
                .context("Failed to read TACACS+ body")?;
            if read == 0 {
                bail!("Failed to read TACACS+ body: early eof");
            }
            self.body_filled += read;
        }

        let header = self
            .header
            .take()
            .context("missing parsed TACACS+ header")?;
        let body = std::mem::take(&mut self.body);
        self.header_filled = 0;
        self.body_filled = 0;

        let correlation = tacacsrs_protocol::header::wire_correlation(header.session_id);
        let wire_obfuscation = if header
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
        {
            WireObfuscation::Unobfuscated
        } else {
            WireObfuscation::Obfuscated
        };

        let mut packet = Packet::new(header, body).with_context(|| {
            format!("Failed to create TACACS+ packet for session {correlation}")
        })?;

        if tracing::enabled!(tracing::Level::TRACE) {
            tracing::trace!(
                session_id = %correlation,
                seq_no = packet.header().seq_no,
                tacacs_type = %packet.header().tacacs_type,
                body_length = packet.body().len(),
                obfuscated = wire_obfuscation == WireObfuscation::Obfuscated,
                "Decoded TACACS+ frame"
            );
        }

        if let FramePolicy::Obfuscated(key) = &self.policy {
            packet = packet.to_deobfuscated(key.expose_secret());
        }

        Ok(Some(DecodedFrame {
            packet,
            wire_obfuscation,
        }))
    }

    fn validate_flags(policy: &FramePolicy, flags: TacacsFlags) -> anyhow::Result<()> {
        match policy {
            FramePolicy::Raw => Ok(()),
            FramePolicy::CleartextOnly => validate_strict_flags(flags, false),
            FramePolicy::Obfuscated(_) => validate_strict_flags(flags, true),
        }
    }
}
