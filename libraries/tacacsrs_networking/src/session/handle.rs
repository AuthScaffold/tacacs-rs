//! Internal client session transport facade.

use tacacsrs_protocol::enumerations::TacacsType;
use tacacsrs_protocol::packet::Packet;

use super::{DedicatedSession, SharedSession};

/// Hides whether an operation uses a dedicated or shared transport.
pub(crate) struct ClientSession {
    inner: ClientSessionInner,
    counters: Option<crate::ServerCounters>,
    counted: std::sync::atomic::AtomicBool,
}

enum ClientSessionInner {
    Shared(SharedSession),
    Dedicated {
        session: Box<DedicatedSession>,
        slot_permit: std::sync::Mutex<Option<crate::scheduler::DedicatedSlotPermit>>,
    },
}

impl ClientSession {
    pub(crate) fn transport_origin(&self) -> crate::TransportOrigin {
        match &self.inner {
            ClientSessionInner::Shared(session) => session
                .connection_owner
                .as_ref()
                .map(|owner| owner.transport_origin()),
            ClientSessionInner::Dedicated { .. } => None,
        }
        .unwrap_or_else(|| crate::TransportOrigin::fixed(None))
    }

    pub(crate) fn shared(session: SharedSession) -> Self {
        Self {
            inner: ClientSessionInner::Shared(session),
            counters: None,
            counted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn dedicated(session: DedicatedSession) -> Self {
        Self::dedicated_with_permit(session, None)
    }

    pub(crate) fn dedicated_with_permit(
        session: DedicatedSession,
        permit: Option<crate::scheduler::DedicatedSlotPermit>,
    ) -> Self {
        Self {
            inner: ClientSessionInner::Dedicated {
                session: Box::new(session),
                slot_permit: std::sync::Mutex::new(permit),
            },
            counters: None,
            counted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn with_counters(mut self, counters: crate::ServerCounters) -> Self {
        self.counters = Some(counters);
        self
    }

    pub(crate) fn record_terminal_reply(&self, reply: &Packet) {
        if crate::statistics::reply_classification(reply)
            .is_some_and(tacacsrs_protocol::proxy_session::ReplyClassification::is_terminal)
            && !self.counted.swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            if let Some(counters) = &self.counters {
                counters.record(crate::statistics::CounterEvent::SessionCompleted);
                counters.terminal_reply(reply);
            }
        }
    }

    pub(crate) fn session_id(&self) -> u32 {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.session_id(),
            ClientSessionInner::Dedicated { session, .. } => session.session_id(),
        }
    }

    pub(crate) fn record_request(&self, packet: &Packet) {
        if let Some(counters) = &self.counters {
            counters.record_operation_request(packet);
        }
    }

    pub(crate) fn record_timeout(&self) {
        if let Some(counters) = &self.counters {
            counters.request_timeout();
        }
        match &self.inner {
            ClientSessionInner::Shared(session) => {
                if let Some(connection) = &session.connection_owner {
                    connection.record_negotiation_timeout();
                }
            }
            ClientSessionInner::Dedicated { session, .. } => session.record_timeout(),
        }
    }

    /// Sends one request and waits for its reply within an optional [`crate::ExchangeDeadline`].
    pub(crate) async fn round_trip_until(
        &self,
        packet: Packet,
        deadline: Option<crate::ExchangeDeadline>,
    ) -> anyhow::Result<Packet> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.round_trip_until(packet, deadline).await,
            ClientSessionInner::Dedicated { session, .. } => match deadline {
                Some(deadline) => {
                    deadline.check().map_err(|elapsed| {
                        crate::PacketNotSent::from_source(
                            tacacsrs_logging::FaultClassified::fault_code(&elapsed),
                            elapsed,
                        )
                    })?;
                    let io = async {
                        session.send_packet(packet).await?;
                        session.receive_packet().await
                    };
                    match deadline.run(io).await {
                        Ok(result) => result,
                        Err(elapsed) => Err(elapsed.into()),
                    }
                }
                None => {
                    session.send_packet(packet).await?;
                    session.receive_packet().await
                }
            },
        }
    }

    /// Sends one request and waits for its reply.
    #[cfg(test)]
    pub(crate) async fn round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        self.round_trip_until(packet, None).await
    }

    /// Sends a request that has no reply, such as an authentication abort.
    pub(crate) async fn send_abort(&self, packet: Packet) -> anyhow::Result<()> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.send_abort(packet).await,
            ClientSessionInner::Dedicated { session, .. } => {
                session.send_abort_packet(packet).await
            }
        }
    }

    /// Records and handles a reply that the caller could not accept.
    pub(crate) async fn reject_reply(&self, operation: TacacsType) {
        if let Some(counters) = &self.counters {
            counters.invalid_reply(operation);
        }
        if let ClientSessionInner::Dedicated {
            session,
            slot_permit,
        } = &self.inner
        {
            session.reject_malformed_response().await;
            drop(
                slot_permit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            );
        }
    }

    /// Closes a dedicated connection after a reply header that does not match the request.
    pub(crate) async fn reject_reply_header(&self) {
        if let ClientSessionInner::Dedicated {
            session,
            slot_permit,
        } = &self.inner
        {
            session.reject_malformed_response().await;
            drop(
                slot_permit
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take(),
            );
        }
    }

    pub(crate) async fn complete(&self) {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.complete(),
            ClientSessionInner::Dedicated {
                session,
                slot_permit,
            } => {
                session.complete().await;
                drop(
                    slot_permit
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take(),
                );
            }
        }
    }
}
