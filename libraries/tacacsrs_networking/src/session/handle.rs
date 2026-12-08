//! Internal client session transport facade.

use tacacsrs_protocol::packet::Packet;

use super::{DedicatedSession, SharedFixedSession, SharedSession};

/// Hides whether an operation uses a dedicated or shared transport.
pub(crate) struct ClientSession {
    inner: ClientSessionInner,
    counters: Option<crate::ServerCounters>,
    counted: std::sync::atomic::AtomicBool,
}

enum ClientSessionInner {
    Shared(SharedSession),
    SharedFixed(SharedFixedSession),
    Dedicated(DedicatedSession),
}

impl ClientSession {
    pub(crate) fn transport_origin(&self) -> crate::TransportOrigin {
        match &self.inner {
            ClientSessionInner::Shared(session) => session
                .connection_owner
                .as_ref()
                .map(|owner| owner.transport_origin()),
            ClientSessionInner::SharedFixed(session) => session
                .connection_owner
                .as_ref()
                .map(|owner| owner.transport_origin()),
            ClientSessionInner::Dedicated(_) => None,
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
        Self {
            inner: ClientSessionInner::Dedicated(session),
            counters: None,
            counted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn shared_fixed(session: SharedFixedSession) -> Self {
        Self {
            inner: ClientSessionInner::SharedFixed(session),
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
            ClientSessionInner::SharedFixed(session) => session.session_id(),
            ClientSessionInner::Dedicated(session) => session.session_id(),
        }
    }

    pub(crate) fn awaiting_reply(&self, packet: &Packet) -> Option<crate::statistics::ReplyWait> {
        self.counters
            .as_ref()
            .map(|counters| counters.awaiting_reply(packet))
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
            ClientSessionInner::SharedFixed(session) => {
                if let Some(connection) = &session.connection_owner {
                    connection.record_negotiation_timeout();
                }
            }
            ClientSessionInner::Dedicated(session) => session.record_timeout(),
        }
    }

    pub(crate) async fn send_packet(&self, packet: Packet) -> anyhow::Result<()> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.send_packet(packet).await,
            ClientSessionInner::SharedFixed(_) => {
                anyhow::bail!("fixed TACACS+ sessions do not support separate packet writes")
            }
            ClientSessionInner::Dedicated(session) => session.send_packet(packet).await,
        }
    }

    pub(crate) async fn send_abort_packet(&self, packet: Packet) -> anyhow::Result<()> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.send_abort_packet(packet).await,
            ClientSessionInner::SharedFixed(_) => {
                anyhow::bail!("fixed TACACS+ sessions do not support separate packet writes")
            }
            ClientSessionInner::Dedicated(session) => session.send_abort_packet(packet).await,
        }
    }

    pub(crate) async fn receive_packet(&self) -> anyhow::Result<Packet> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.receive_packet().await,
            ClientSessionInner::SharedFixed(_) => {
                anyhow::bail!("fixed TACACS+ sessions do not support separate packet reads")
            }
            ClientSessionInner::Dedicated(session) => session.receive_packet().await,
        }
    }

    pub(crate) async fn reject_malformed_response(&self) {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.reject_malformed_response().await,
            ClientSessionInner::SharedFixed(_) => {}
            ClientSessionInner::Dedicated(session) => session.reject_malformed_response().await,
        }
    }

    pub(crate) async fn fixed_round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        match &self.inner {
            ClientSessionInner::Shared(_) => {
                anyhow::bail!("conversation TACACS+ sessions cannot execute fixed exchanges")
            }
            ClientSessionInner::SharedFixed(session) => session.round_trip(packet).await,
            ClientSessionInner::Dedicated(session) => {
                session.send_packet(packet).await?;
                session.receive_packet().await
            }
        }
    }

    pub(crate) async fn complete(&self) {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.complete(),
            ClientSessionInner::SharedFixed(session) => session.complete(),
            ClientSessionInner::Dedicated(session) => session.complete().await,
        }
    }
}
