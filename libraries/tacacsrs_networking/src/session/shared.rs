//! Sessions that borrow a route on a multiplexed TACACS+ connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tacacsrs_logging::{FaultCode, ResultFaultExt};
use tacacsrs_protocol::packet::Packet;
use tokio::sync::{mpsc, oneshot};

use crate::exchange_error::PacketNotSent;

use super::{ExpectedResponseHeader, OutboundPacket, SessionManager};

/// One TACACS+ session on a shared connection.
///
/// The session sends requests through the connection writer queue. Each
/// [`round_trip`](Self::round_trip) arms a one-shot reply slot in the
/// [`SessionManager`] before it sends the request, so the connection read loop
/// can hand the matching reply over without waiting for this session.
pub(crate) struct SharedSession {
    pub(crate) connection_owner: Option<Arc<crate::connection::MultiplexedConnection>>,
    id: u32,
    outbound: mpsc::Sender<OutboundPacket>,
    complete: AtomicBool,
    manager: Arc<SessionManager>,
}

impl SharedSession {
    pub(crate) fn new(
        id: u32,
        outbound: mpsc::Sender<OutboundPacket>,
        manager: Arc<SessionManager>,
    ) -> Self {
        Self {
            connection_owner: None,
            id,
            outbound,
            complete: AtomicBool::new(false),
            manager,
        }
    }

    pub(crate) const fn session_id(&self) -> u32 {
        self.id
    }

    /// Sends one request and waits for its reply.
    ///
    /// The reply header must carry the request version and type and the next
    /// sequence number. The driver publishes any terminal transport failure
    /// before this call can observe closure of the writer queue or reply slot.
    ///
    /// # Errors
    /// Returns an error if another request is outstanding, the connection
    /// writer is closed, the connection closes first, or the reply is invalid.
    pub(crate) async fn round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        let reply = self
            .manager
            .arm_reply(self.id, ExpectedResponseHeader::for_request(&packet))?;
        self.enqueue(OutboundPacket {
            packet,
            abort_written: None,
        })
        .await?;
        reply.await.unwrap_or_else(|_| {
            Err(FaultCode::ConnClosedMidFlight
                .error("multiplexed TACACS+ connection closed before the reply arrived"))
        })
    }

    /// Waits until the writer finishes writing an authentication abort.
    ///
    /// # Errors
    /// Returns an error if the writer rejects the abort or cannot confirm the write.
    pub(crate) async fn send_abort(&self, packet: Packet) -> anyhow::Result<()> {
        self.manager.begin_abort(self.id)?;
        let (abort_written, written) = oneshot::channel();
        self.enqueue(OutboundPacket {
            packet,
            abort_written: Some(abort_written),
        })
        .await?;
        written.await.fault_context(
            FaultCode::ConnClosedMidFlight,
            "multiplexed TACACS+ writer closed before confirming the abort write",
        )
    }

    async fn enqueue(&self, packet: OutboundPacket) -> anyhow::Result<()> {
        self.outbound.send(packet).await.map_err(|_| {
            PacketNotSent::new(
                FaultCode::ConnClosedMidFlight,
                "multiplexed TACACS+ writer is closed",
            )
            .into()
        })
    }

    fn mark_complete(&self) -> bool {
        !self.complete.swap(true, Ordering::AcqRel)
    }

    pub(crate) fn complete(&self) {
        if self.mark_complete() {
            self.manager.remove_session(self.id);
        }
    }
}

impl Drop for SharedSession {
    fn drop(&mut self) {
        self.complete();
    }
}
