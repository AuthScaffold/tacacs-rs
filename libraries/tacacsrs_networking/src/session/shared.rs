//! Sessions that borrow a route on a multiplexed TACACS+ connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use tacacsrs_protocol::packet::Packet;
use tokio::sync::mpsc;

use super::{ExpectedResponseHeader, SessionManager};

/// One TACACS+ session on a shared connection.
///
/// The session sends requests through the connection writer queue. Each
/// [`round_trip`](Self::round_trip) arms a one-shot reply slot in the
/// [`SessionManager`] before it sends the request, so the connection read loop
/// can hand the matching reply over without waiting for this session.
pub(crate) struct SharedSession {
    pub(crate) connection_owner: Option<Arc<crate::connection::MultiplexedConnection>>,
    id: u32,
    outbound: mpsc::Sender<Packet>,
    complete: AtomicBool,
    manager: Arc<SessionManager>,
}

impl SharedSession {
    pub(crate) fn new(
        id: u32,
        outbound: mpsc::Sender<Packet>,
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
    /// sequence number. If the request fails, the call waits for the connection
    /// driver to finish, so the caller observes the recorded connection failure.
    ///
    /// # Errors
    /// Returns an error if another request is outstanding, the connection
    /// writer is closed, the connection closes first, or the reply is invalid.
    pub(crate) async fn round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        let reply = self
            .manager
            .arm_reply(self.id, ExpectedResponseHeader::for_request(&packet))?;
        self.outbound
            .send(packet)
            .await
            .context("multiplexed TACACS+ writer is closed")?;
        let result = reply.await.unwrap_or_else(|_| {
            Err(anyhow::anyhow!("multiplexed TACACS+ connection closed before the reply arrived"))
        });
        if result.is_err() {
            if let Some(connection) = &self.connection_owner {
                connection.wait_driver_finished().await;
            }
        }
        result
    }

    /// Sends a request that has no reply, such as an authentication abort.
    ///
    /// # Errors
    /// Returns an error if the connection writer is closed.
    pub(crate) async fn send_abort(&self, packet: Packet) -> anyhow::Result<()> {
        self.outbound
            .send(packet)
            .await
            .context("multiplexed TACACS+ writer is closed")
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
