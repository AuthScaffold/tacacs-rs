//! Serialized downstream writes and their per-session delivery results.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Poll, ready};

use tacacsrs_networking::{PacketWriter, RequestDeadline};
use tacacsrs_protocol::enumerations::TacacsFlags;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::ReplyClassification;
use tacacsrs_secrets::SecretBytes;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use super::client_turn::{ClaimedTurnWrite, ClientTurnOpener, TurnIngressObserver};
use super::error::ProxyConnectionError;
use super::packet_io::DownstreamObfuscation;
use crate::upstream::ingress::IngressRequest;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReplyDelivery {
    Written,
    ExpiredBeforeWrite,
    EncodingFailed,
}

#[derive(Clone, Copy)]
pub(super) enum TrackedReplyKind {
    Primary(Option<ReplyClassification>),
    FallbackError,
}

enum ReplyIngress {
    Tracked {
        observer: TurnIngressObserver,
        kind: TrackedReplyKind,
    },
    UntrackedError(IngressRequest),
}

enum ClaimedReplyIngress {
    Tracked {
        write: ClaimedTurnWrite,
        kind: TrackedReplyKind,
    },
    UntrackedError(IngressRequest),
}

impl ReplyIngress {
    fn claim(self) -> Option<ClaimedReplyIngress> {
        match self {
            Self::Tracked { observer, kind } => Some(ClaimedReplyIngress::Tracked {
                write: observer.claim_write()?,
                kind,
            }),
            Self::UntrackedError(ingress) => Some(ClaimedReplyIngress::UntrackedError(ingress)),
        }
    }

    fn on_writer_aborted(self) {
        match self {
            Self::Tracked { observer, .. } => observer.fail_unclaimed(false, true),
            Self::UntrackedError(ingress) => ingress.fail(false, true),
        }
    }
}

impl ClaimedReplyIngress {
    fn on_delivery(self, delivery: Result<ReplyDelivery, &ProxyConnectionError>) {
        match self {
            Self::Tracked { write, kind } => match (kind, delivery) {
                (
                    TrackedReplyKind::Primary(Some(ReplyClassification::Challenge)),
                    Ok(ReplyDelivery::Written),
                )
                | (TrackedReplyKind::Primary(_), Ok(ReplyDelivery::ExpiredBeforeWrite)) => {
                    write.release_non_terminal();
                }
                (
                    TrackedReplyKind::Primary(Some(ReplyClassification::Terminal(outcome))),
                    Ok(ReplyDelivery::Written),
                ) => {
                    write.complete(outcome);
                }
                (
                    TrackedReplyKind::Primary(None) | TrackedReplyKind::FallbackError,
                    Ok(ReplyDelivery::Written),
                ) => {
                    write.fail(true, false);
                }
                (TrackedReplyKind::FallbackError, Ok(ReplyDelivery::ExpiredBeforeWrite))
                | (_, Ok(ReplyDelivery::EncodingFailed) | Err(_)) => write.fail(false, true),
            },
            Self::UntrackedError(ingress) => match delivery {
                Ok(ReplyDelivery::Written) => ingress.fail(true, false),
                Ok(ReplyDelivery::ExpiredBeforeWrite | ReplyDelivery::EncodingFailed) | Err(_) => {
                    ingress.fail(false, true);
                }
            },
        }
    }
}

pub(super) struct SessionReply {
    packet: Packet,
    obfuscation: DownstreamObfuscation,
    deadline: RequestDeadline,
    next_turn: Option<ClientTurnOpener>,
    acknowledgement: Option<ReplyAcknowledgement>,
    local_write: Option<oneshot::Sender<()>>,
    ingress: Option<ReplyIngress>,
}

impl SessionReply {
    pub(super) const fn new(
        packet: Packet,
        obfuscation: DownstreamObfuscation,
        deadline: RequestDeadline,
    ) -> Self {
        Self {
            packet,
            obfuscation,
            deadline,
            next_turn: None,
            acknowledgement: None,
            local_write: None,
            ingress: None,
        }
    }

    pub(super) fn observe_tracked(
        mut self,
        observer: TurnIngressObserver,
        kind: TrackedReplyKind,
    ) -> Self {
        self.ingress = Some(ReplyIngress::Tracked { observer, kind });
        self
    }

    pub(super) fn with_untracked_error(
        mut self,
        ingress: Option<IngressRequest>,
        done: oneshot::Sender<()>,
    ) -> Self {
        self.ingress = ingress.map(ReplyIngress::UntrackedError);
        self.local_write = Some(done);
        self
    }

    pub(super) fn fail_rejected(self) {
        if let Some(ingress) = self.ingress {
            ingress.on_writer_aborted();
        }
    }

    pub(super) fn track(mut self, next_turn: Option<ClientTurnOpener>) -> (Self, ReplyReceipt) {
        let (sender, receiver) = oneshot::channel();
        let claimed = Arc::new(AtomicBool::new(false));
        self.next_turn = next_turn;
        self.acknowledgement = Some(ReplyAcknowledgement {
            claimed: Arc::clone(&claimed),
            sender,
        });
        let deadline = self.deadline;
        (
            self,
            ReplyReceipt {
                claimed,
                receiver,
                deadline,
            },
        )
    }
}

struct ReplyAcknowledgement {
    claimed: Arc<AtomicBool>,
    sender: oneshot::Sender<ReplyDelivery>,
}

/// A queued reply can expire behind an unrelated write. Either the writer
/// claims the reply and reports its result, or the waiter claims it on expiry
/// and prevents any write.
pub(super) struct ReplyReceipt {
    claimed: Arc<AtomicBool>,
    receiver: oneshot::Receiver<ReplyDelivery>,
    deadline: RequestDeadline,
}

impl ReplyReceipt {
    pub(super) async fn wait(mut self) -> Result<ReplyDelivery, ProxyConnectionError> {
        let result = match self.deadline.run(&mut self.receiver).await {
            Ok(result) => result,
            Err(_) if !self.claimed.swap(true, Ordering::Relaxed) => {
                return Ok(ReplyDelivery::ExpiredBeforeWrite);
            }
            Err(_) => self.receiver.await,
        };
        result.map_err(|_| {
            ProxyConnectionError::Downstream(anyhow::anyhow!(
                "The downstream TACACS+ reply writer stopped before confirming delivery"
            ))
        })
    }
}

pub(super) async fn run_downstream_writer<Writer>(
    mut writer: Writer,
    obfuscation_key: Option<SecretBytes>,
    mut replies: mpsc::Receiver<SessionReply>,
) -> Result<(), ProxyConnectionError>
where
    Writer: AsyncWrite + Unpin + Send,
{
    let packet_writer = obfuscation_key.map(|key| PacketWriter::new(Some(key)));
    while let Some(mut reply) = replies.recv().await {
        if reply
            .acknowledgement
            .as_ref()
            .is_some_and(|ack| ack.claimed.swap(true, Ordering::Relaxed))
        {
            continue;
        }
        // An oversized frame can close input while a challenge is queued.
        // Return a terminal error instead of requesting input we cannot read.
        if reply
            .next_turn
            .as_ref()
            .is_some_and(ClientTurnOpener::read_loop_stopped)
        {
            let mut request = reply.packet.header().clone();
            request.seq_no = request.seq_no.saturating_sub(1);
            reply.packet =
                super::error_reply::local_error_reply(&request, "Downstream connection closing")
                    .map_err(ProxyConnectionError::Downstream)?
                    .with_flags(request.flags);
            reply.next_turn = None;
            if let Some(ReplyIngress::Tracked { kind, .. }) = &mut reply.ingress {
                *kind = TrackedReplyKind::FallbackError;
            }
        }
        let claimed_ingress = reply.ingress.and_then(ReplyIngress::claim);
        if reply
            .acknowledgement
            .as_ref()
            .is_some_and(|ack| ack.sender.is_closed())
        {
            drop(claimed_ingress);
            continue;
        }
        let delivery = write_reply(
            &mut writer,
            packet_writer.as_ref(),
            reply.packet,
            reply.obfuscation,
            reply.deadline,
        )
        .await;
        if let Some(ingress) = claimed_ingress {
            ingress.on_delivery(delivery.as_ref().copied());
        }
        let delivery = match delivery {
            Ok(delivery) => delivery,
            Err(error) => {
                replies.close();
                while let Some(queued) = replies.recv().await {
                    let abandoned = queued.acknowledgement.as_ref().is_some_and(|ack| {
                        ack.claimed.swap(true, Ordering::Relaxed) || ack.sender.is_closed()
                    });
                    if !abandoned {
                        if let Some(ingress) = queued.ingress {
                            ingress.on_writer_aborted();
                        }
                    }
                }
                return Err(error);
            }
        };
        if delivery == ReplyDelivery::EncodingFailed {
            tracing::warn!(
                event = "proxy.reply.encode_failed",
                code = tacacsrs_logging::FaultCode::DownstreamIoFailed.as_str(),
                "Could not encode TACACS+ reply in downstream connection mode"
            );
        }
        if delivery == ReplyDelivery::Written {
            if let Some(next_turn) = reply.next_turn {
                next_turn.open();
            }
        }
        if let Some(ack) = reply.acknowledgement {
            let _received = ack.sender.send(delivery);
        }
        if let Some(done) = reply.local_write {
            let _ = done.send(());
        }
    }
    let _closed = writer.shutdown().await;
    Ok(())
}

async fn write_reply<Writer: AsyncWrite + Unpin>(
    writer: &mut Writer,
    packet_writer: Option<&PacketWriter>,
    packet: Packet,
    obfuscation: DownstreamObfuscation,
    deadline: RequestDeadline,
) -> Result<ReplyDelivery, ProxyConnectionError> {
    if deadline.check().is_err() {
        return Ok(ReplyDelivery::ExpiredBeforeWrite);
    }
    if !packet
        .header()
        .flags
        .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG)
    {
        return Ok(ReplyDelivery::EncodingFailed);
    }
    let packet = match obfuscation {
        DownstreamObfuscation::Unobfuscated => packet,
        DownstreamObfuscation::Obfuscated => {
            let Some(packet_writer) = packet_writer else {
                return Ok(ReplyDelivery::EncodingFailed);
            };
            packet_writer.prepare_packet(packet)
        }
    };
    let bytes = packet.to_bytes();
    let mut written = 0;
    let result = deadline
        .run(poll_fn(|context| loop {
            if deadline.check().is_err() {
                return Poll::Ready(Ok(false));
            }
            match ready!(Pin::new(&mut *writer).poll_write(context, &bytes[written..])) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(count) => {
                    written += count;
                    if written == bytes.len() {
                        return Poll::Ready(Ok(true));
                    }
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }))
        .await;
    match result {
        Ok(Ok(true)) => Ok(ReplyDelivery::Written),
        Ok(Ok(false)) | Err(_) if written == 0 => Ok(ReplyDelivery::ExpiredBeforeWrite),
        Ok(Ok(false)) | Err(_) => Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
            "The TACACS+ reply deadline expired after a partial downstream write"
        ))),
        Ok(Err(error)) => Err(ProxyConnectionError::Downstream(
            anyhow::Error::new(error).context("Failed to write a TACACS+ proxy reply downstream"),
        )),
    }
}
