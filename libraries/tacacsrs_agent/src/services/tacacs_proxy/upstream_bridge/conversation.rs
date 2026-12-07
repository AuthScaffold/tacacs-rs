//! Managed upstream conversations for the raw proxy.
//!
//! The provider adapts captured routing and admission to raw conversations.
//! Each conversation owns upstream I/O deadlines and failure observation.
//! Downstream forwarding reports protocol statuses separately.

use std::future::Future;
use std::time::Duration;

use async_trait::async_trait;
use tacacsrs_networking::{ClientConversation, InvalidConversationRequest, RequestDeadline};
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::routed::EndpointConnector;
use tacacsrs_protocol::packet::Packet;

use crate::upstream::{AdmissionError, AdmissionPermit, OperationKind, OperationRouter, RequestRouting};
use crate::upstream::manager::BoundServer;
use crate::upstream::UpstreamConnection;

/// One upstream conversation. Implementations bound each round trip.
#[async_trait]
pub(super) trait ProxyConversation: Send + Sync {
    fn session_id(&self) -> Option<u32>;
    async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet>;
    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()>;
    async fn complete(&mut self);
    fn set_deadline(&mut self, _deadline: RequestDeadline) {}
    fn note_client_wait(&mut self, _elapsed: Duration) {}
    async fn note_success(&self) {}
    async fn note_server_failure(&self) {}
}

/// Supplies captured routing, admission, and conversations.
#[async_trait]
pub(super) trait ProxyConversationProvider: Send + Sync + 'static {
    type Conversation: ProxyConversation;
    type Request: Send + Sync;
    type Reservation: Send + Sync;

    fn capture_request(&self, operation: OperationKind) -> Self::Request;
    fn deadline(&self, request: &Self::Request) -> RequestDeadline;
    fn resume_deadline(&self, request: &Self::Request, remaining: Duration) -> RequestDeadline;
    fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration;
    fn reserve(
        &self,
        request: &Self::Request,
        body_length: usize,
    ) -> Result<Self::Reservation, AdmissionError>;
    async fn open_conversation(
        &self,
        request: &Self::Request,
    ) -> anyhow::Result<Self::Conversation>;
    async fn admit(
        &self,
        request: &Self::Request,
        reservation: Self::Reservation,
    ) -> Result<Option<AdmissionPermit>, AdmissionError>;
    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError>;
    fn failover_plan(&self, request: &Self::Request) -> FailoverPlan;
    fn max_packet_body_length(&self) -> std::num::NonZeroU32;
    fn max_sessions_per_connection(&self) -> usize;
}

pub(super) struct UpstreamConversationProvider<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    router: OperationRouter<Connector>,
}

impl<Connector: EndpointConnector> UpstreamConversationProvider<Connector> {
    pub(super) const fn new(router: OperationRouter<Connector>) -> Self {
        Self { router }
    }
}

pub(super) struct ManagedProxyConversation<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    bound_server: BoundServer<Connector>,
    conversation: ClientConversation,
    deadline: RequestDeadline,
    client_wait: Duration,
}

impl<Connector: EndpointConnector> ManagedProxyConversation<Connector> {
    async fn observe_exchange<T>(
        bound_server: &BoundServer<Connector>,
        deadline: RequestDeadline,
        client_wait: Duration,
        exchange: impl Future<Output = anyhow::Result<T>> + Send,
    ) -> anyhow::Result<T> {
        let server_timeout = bound_server.timeout_duration();
        let exec_deadline = deadline.capped(server_timeout);
        let now = tokio::time::Instant::now();
        let remaining = deadline.expires_at().saturating_duration_since(now);
        let health_deadline = if remaining < server_timeout && client_wait > remaining {
            RequestDeadline::after(server_timeout).unwrap_or(exec_deadline)
        } else {
            exec_deadline
        };
        exec_deadline
            .run(async {
                let mut observation = bound_server.observe_failure(health_deadline);
                let result = exchange.await;
                if result
                    .as_ref()
                    .is_err_and(|error| !error.is::<InvalidConversationRequest>())
                {
                    observation.fail();
                } else {
                    observation.disarm();
                }
                result
            })
            .await?
    }
}

#[async_trait]
impl<Connector: EndpointConnector> ProxyConversationProvider
    for UpstreamConversationProvider<Connector>
where
    Connector::Connection: UpstreamConnection,
{
    type Conversation = ManagedProxyConversation<Connector>;
    type Request = RequestRouting<Connector>;
    type Reservation = tacacsrs_networking::admission::AdmissionReservation;

    fn reserve(
        &self,
        request: &Self::Request,
        body_length: usize,
    ) -> Result<Self::Reservation, AdmissionError> {
        request.reserve(body_length)
    }

    fn capture_request(&self, operation: OperationKind) -> Self::Request {
        self.router.capture_request(operation)
    }

    fn deadline(&self, request: &Self::Request) -> RequestDeadline {
        request.deadline()
    }

    fn resume_deadline(&self, request: &Self::Request, remaining: Duration) -> RequestDeadline {
        request.resume_deadline(remaining)
    }

    fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration {
        request.prompt_idle_timeout()
    }

    async fn open_conversation(
        &self,
        request: &Self::Request,
    ) -> anyhow::Result<Self::Conversation> {
        let bound_server = request.bind().await?;
        let deadline = request.deadline();
        let conversation = deadline
            .run(async {
                let mut observation = bound_server.observe_failure(deadline);
                let result = bound_server.connection.open_conversation().await;
                if result.is_ok() {
                    observation.disarm();
                } else {
                    observation.fail();
                }
                result
            })
            .await??;
        Ok(ManagedProxyConversation {
            bound_server,
            conversation,
            deadline,
            client_wait: Duration::ZERO,
        })
    }

    async fn admit(
        &self,
        request: &Self::Request,
        reservation: Self::Reservation,
    ) -> Result<Option<AdmissionPermit>, AdmissionError> {
        request.admit_reserved(reservation).await.map(Some)
    }

    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError> {
        request
            .admit_with_deadline(body_length, deadline)
            .await
            .map(Some)
    }

    fn failover_plan(&self, request: &Self::Request) -> FailoverPlan {
        request.failover_plan()
    }

    fn max_packet_body_length(&self) -> std::num::NonZeroU32 {
        self.router.max_packet_body_length()
    }

    fn max_sessions_per_connection(&self) -> usize {
        self.router.max_proxy_sessions_per_connection()
    }
}

#[async_trait]
impl<Connector: EndpointConnector> ProxyConversation for ManagedProxyConversation<Connector> {
    fn session_id(&self) -> Option<u32> {
        self.conversation.session_id()
    }

    async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet> {
        Self::observe_exchange(
            &self.bound_server,
            self.deadline,
            self.client_wait,
            self.conversation.round_trip(packet),
        )
        .await
    }

    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()> {
        Self::observe_exchange(
            &self.bound_server,
            self.deadline,
            self.client_wait,
            self.conversation.send_abort(packet),
        )
        .await
    }

    async fn complete(&mut self) {
        let _completed = self
            .deadline
            .capped(self.bound_server.timeout_duration())
            .run(self.conversation.complete())
            .await;
    }

    fn set_deadline(&mut self, deadline: RequestDeadline) {
        self.deadline = deadline;
    }

    fn note_client_wait(&mut self, elapsed: Duration) {
        self.client_wait = self.client_wait.saturating_add(elapsed);
    }

    async fn note_success(&self) {
        self.bound_server.note_success().await;
    }

    async fn note_server_failure(&self) {
        self.bound_server.note_server_failure().await;
    }
}
