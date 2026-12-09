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
    Dedicated(Box<DedicatedSession>),
}

impl ClientSession {
    pub(crate) fn transport_origin(&self) -> crate::TransportOrigin {
        match &self.inner {
            ClientSessionInner::Shared(session) => session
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
            inner: ClientSessionInner::Dedicated(Box::new(session)),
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
            ClientSessionInner::Dedicated(session) => session.record_timeout(),
        }
    }

    /// Sends one request and waits for its reply.
    pub(crate) async fn round_trip(&self, packet: Packet) -> anyhow::Result<Packet> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.round_trip(packet).await,
            ClientSessionInner::Dedicated(session) => {
                session.send_packet(packet).await?;
                session.receive_packet().await
            }
        }
    }

    /// Sends a request that has no reply, such as an authentication abort.
    pub(crate) async fn send_abort(&self, packet: Packet) -> anyhow::Result<()> {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.send_abort(packet).await,
            ClientSessionInner::Dedicated(session) => session.send_abort_packet(packet).await,
        }
    }

    /// Records and handles a reply that the caller could not accept.
    ///
    /// The server statistics count one invalid reply for `operation`. A shared
    /// connection keeps running: the read loop already rejected any reply
    /// header that did not match the armed request, so a body that does not
    /// decode affects only this request. A dedicated connection closes because
    /// no other component validates its stream.
    pub(crate) async fn reject_reply(&self, operation: TacacsType) {
        if let Some(counters) = &self.counters {
            counters.invalid_reply(operation);
        }
        if let ClientSessionInner::Dedicated(session) = &self.inner {
            session.reject_malformed_response().await;
        }
    }

    /// Closes a dedicated connection after a reply header that does not match the request.
    ///
    /// A header mismatch is a framing fault, not an invalid reply. The
    /// statistics count it in `malformed-disconnects` and leave
    /// `invalid-replies` unchanged. A shared connection's read loop already
    /// checks every reply header, so it has nothing more to do here.
    pub(crate) async fn reject_reply_header(&self) {
        if let ClientSessionInner::Dedicated(session) = &self.inner {
            session.reject_malformed_response().await;
        }
    }

    pub(crate) async fn complete(&self) {
        match &self.inner {
            ClientSessionInner::Shared(session) => session.complete(),
            ClientSessionInner::Dedicated(session) => session.complete().await,
        }
    }
}
