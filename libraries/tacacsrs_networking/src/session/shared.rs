//! Sessions that borrow a route on a multiplexed TACACS+ connection.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tacacsrs_logging::{FaultClassified as _, FaultCode, ResultFaultExt};
use tacacsrs_protocol::packet::Packet;

use crate::ExchangeDeadline;
use crate::exchange_error::PacketNotSent;

use super::SessionManager;

struct RoundTripGuard<'session> {
    manager: &'session SessionManager,
    observation: Option<&'session crate::TransportObservation>,
    session_id: u32,
    ticket: u64,
    completed: bool,
}

impl RoundTripGuard<'_> {
    fn cancel_or_orphan(mut self) -> bool {
        self.completed = true;
        self.withdraw()
    }

    fn withdraw(&self) -> bool {
        let unsent = self
            .manager
            .cancel_or_orphan_round_trip(self.session_id, self.ticket);
        if unsent {
            if let Some(observation) = self.observation {
                observation.withdrawn();
            }
        }
        unsent
    }
}

impl Drop for RoundTripGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.withdraw();
        }
    }
}

/// One TACACS+ session on a shared connection.
///
/// The session submits requests to [`SessionManager`], which pulls packets onto
/// the wire only when the connection's wire window permits. Cancelling or
/// timing out before the writer pulls the packet leaves zero bytes on the wire
/// and reports [`PacketNotSent`]. Cancelling after wire transmission transitions
/// the route to an orphaned slot until the late server reply arrives or the
/// connection closes.
pub(crate) struct SharedSession {
    pub(crate) connection_owner: Option<Arc<crate::connection::MultiplexedConnection>>,
    pub(super) observation: Option<crate::TransportObservation>,
    id: u32,
    complete: AtomicBool,
    manager: Arc<SessionManager>,
}

impl SharedSession {
    pub(crate) fn new(id: u32, manager: Arc<SessionManager>) -> Self {
        Self {
            connection_owner: None,
            observation: None,
            id,
            complete: AtomicBool::new(false),
            manager,
        }
    }

    pub(crate) const fn session_id(&self) -> u32 {
        self.id
    }

    /// Sends one request and waits for its reply without an explicit exchange deadline.
    #[cfg(test)]
    pub(crate) async fn round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        self.round_trip_until(packet, None).await
    }

    /// Sends one request and waits for its reply within an optional [`ExchangeDeadline`].
    ///
    /// If `deadline` expires before the connection writer pulls the packet for
    /// transmission, the queued request is removed atomically and [`PacketNotSent`]
    /// is returned so callers can safely fail over.
    pub(crate) async fn round_trip_until(
        &self,
        packet: Packet,
        deadline: Option<ExchangeDeadline>,
    ) -> anyhow::Result<Packet> {
        if let Some(deadline) = deadline {
            if let Err(elapsed) = deadline.check() {
                return Err(PacketNotSent::from_source(elapsed.fault_code(), elapsed).into());
            }
        }
        if let Some(observation) = &self.observation {
            observation.submitted();
        }
        self.submit(packet, deadline).await.inspect_err(|error| {
            if error.is::<PacketNotSent>() {
                if let Some(observation) = &self.observation {
                    observation.withdrawn();
                }
            }
        })
    }

    async fn submit(
        &self,
        packet: Packet,
        deadline: Option<ExchangeDeadline>,
    ) -> anyhow::Result<Packet> {
        let (ticket, mut reply) = self
            .manager
            .enqueue_round_trip_until(self.id, packet, deadline)?;
        let mut guard = RoundTripGuard {
            manager: &self.manager,
            observation: self.observation.as_ref(),
            session_id: self.id,
            ticket,
            completed: false,
        };
        match deadline {
            Some(deadline) => match deadline.run(&mut reply).await {
                Ok(received) => {
                    guard.completed = true;
                    received.unwrap_or_else(|_| {
                        Err(FaultCode::ConnClosedMidFlight.error(
                            "multiplexed TACACS+ connection closed before the reply arrived",
                        ))
                    })
                }
                Err(elapsed) => {
                    if guard.cancel_or_orphan() {
                        Err(PacketNotSent::from_source(elapsed.fault_code(), elapsed).into())
                    } else {
                        match reply.try_recv() {
                            Ok(received) => received,
                            Err(_) => Err(elapsed.into()),
                        }
                    }
                }
            },
            None => {
                let received = reply.await;
                guard.completed = true;
                received.unwrap_or_else(|_| {
                    Err(FaultCode::ConnClosedMidFlight
                        .error("multiplexed TACACS+ connection closed before the reply arrived"))
                })
            }
        }
    }

    /// Waits until the writer finishes writing an authentication abort.
    pub(crate) async fn send_abort(&self, packet: Packet) -> anyhow::Result<()> {
        let written = self.manager.enqueue_abort(self.id, packet)?;
        written.await.fault_context(
            FaultCode::ConnClosedMidFlight,
            "multiplexed TACACS+ writer closed before confirming the abort write",
        )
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
