//! Managed upstream conversations for the raw proxy.
//!
//! The provider adapts captured routing and admission to raw conversations.
//! Each conversation executes exchanges through
//! [`BoundEndpoint::run_exchange_deadlines`](tacacsrs_networking::routed::BoundEndpoint::run_exchange_deadlines)
//! so caller turn deadlines and per-server health timeouts remain decoupled.

use std::time::Duration;

use async_trait::async_trait;
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::routed::{EndpointConnector, classify_anyhow_exchange_error};
use tacacsrs_networking::{ActiveTurn, ClientConversation, ExecutionBudget, RequestDeadline};
use tacacsrs_protocol::packet::Packet;

use crate::upstream::manager::BoundServer;
use crate::upstream::{
    AdmissionError, AdmissionPermit, OperationKind, OperationRouter, RequestRouting,
    UpstreamAttempt,
};

/// One upstream conversation. Implementations bound each round trip.
#[async_trait]
pub(super) trait ProxyConversation: Send + Sync {
    fn session_id(&self) -> Option<u32>;
    async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet>;
    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()>;
    async fn complete(&mut self);
    fn set_deadlines(&mut self, _caller: RequestDeadline, _server: RequestDeadline) {}
    async fn note_success(&self) {}
    async fn note_intermediate_reply(&self) {}
    async fn note_operation_failure(&self) {}
    /// Records an invalid server reply, fails the operation, and completes the conversation.
    async fn reject_reply(&mut self, _reply: &Packet) {}
    async fn note_server_error(&self) {}
}

/// Supplies captured routing, admission, and conversations.
#[async_trait]
pub(super) trait ProxyConversationProvider: Send + Sync + 'static {
    type Conversation: ProxyConversation;
    type Request: Send + Sync;
    type Reservation: Send + Sync;

    fn capture_request(&self, operation: OperationKind) -> Self::Request;
    fn budget(&self, request: &Self::Request) -> ExecutionBudget;
    fn initial_turn(&self, request: &Self::Request) -> ActiveTurn;
    fn deadline(&self, request: &Self::Request) -> RequestDeadline {
        self.initial_turn(request).deadline()
    }
    fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration;
    fn reserve(
        &self,
        request: &Self::Request,
        body_length: usize,
    ) -> Result<Self::Reservation, AdmissionError>;
    async fn open_conversation(
        &self,
        request: &Self::Request,
        caller_deadline: RequestDeadline,
        server_deadline: RequestDeadline,
    ) -> anyhow::Result<Self::Conversation>;
    async fn admit(
        &self,
        request: &Self::Request,
        reservation: Self::Reservation,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError>;
    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError>;
    fn failover_plan(&self, request: &Self::Request) -> FailoverPlan;
    fn can_retry(&self, _request: &Self::Request) -> bool {
        true
    }
    fn exclude_operation_health(&self, _request: &Self::Request) {}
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
    caller_deadline: RequestDeadline,
    server_deadline: RequestDeadline,
}

#[async_trait]
impl<Connector: EndpointConnector> ProxyConversationProvider
    for UpstreamConversationProvider<Connector>
where
    Connector::Attempt: UpstreamAttempt,
{
    type Conversation = ManagedProxyConversation<Connector>;
    type Request = RequestRouting<Connector>;
    type Reservation = tacacsrs_networking::admission::AdmissionReservation;

    fn can_retry(&self, request: &Self::Request) -> bool {
        request.has_untried()
    }

    fn exclude_operation_health(&self, request: &Self::Request) {
        request.exclude_operation_health();
    }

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

    fn budget(&self, request: &Self::Request) -> ExecutionBudget {
        request.budget()
    }

    fn initial_turn(&self, request: &Self::Request) -> ActiveTurn {
        request.initial_turn()
    }

    fn deadline(&self, request: &Self::Request) -> RequestDeadline {
        request.deadline()
    }

    fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration {
        request.prompt_idle_timeout()
    }

    async fn open_conversation(
        &self,
        request: &Self::Request,
        caller_deadline: RequestDeadline,
        server_deadline: RequestDeadline,
    ) -> anyhow::Result<Self::Conversation> {
        let bound_server = request.bind().await?;
        let attempt_server_deadline = server_deadline.capped(bound_server.timeout_duration());
        let conversation = bound_server
            .run_exchange_deadlines(
                caller_deadline,
                attempt_server_deadline,
                classify_anyhow_exchange_error,
                |_| bound_server.attempt().open_conversation(),
            )
            .await??;
        Ok(ManagedProxyConversation {
            bound_server,
            conversation,
            caller_deadline,
            server_deadline,
        })
    }

    async fn admit(
        &self,
        request: &Self::Request,
        reservation: Self::Reservation,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError> {
        request
            .admit_reserved_at(reservation, deadline)
            .await
            .map(Some)
    }

    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<AdmissionPermit>, AdmissionError> {
        request.admit_at(body_length, deadline).await.map(Some)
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
        let round_trip_server_deadline = self
            .server_deadline
            .capped(self.bound_server.timeout_duration());
        let conversation = &mut self.conversation;
        self.bound_server
            .run_exchange_deadlines(
                self.caller_deadline,
                round_trip_server_deadline,
                classify_anyhow_exchange_error,
                |_| conversation.round_trip(packet),
            )
            .await?
    }

    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()> {
        let abort_server_deadline = self
            .server_deadline
            .capped(self.bound_server.timeout_duration());
        let conversation = &mut self.conversation;
        self.bound_server
            .run_exchange_deadlines(
                self.caller_deadline,
                abort_server_deadline,
                classify_anyhow_exchange_error,
                |_| conversation.send_abort(packet),
            )
            .await?
    }

    async fn complete(&mut self) {
        let _completed = self
            .caller_deadline
            .capped(self.bound_server.timeout_duration())
            .run(self.conversation.complete())
            .await;
    }

    fn set_deadlines(&mut self, caller: RequestDeadline, server: RequestDeadline) {
        self.caller_deadline = caller;
        self.server_deadline = server;
    }

    async fn note_success(&self) {
        self.bound_server.note_success().await;
    }

    async fn note_intermediate_reply(&self) {
        self.bound_server.note_intermediate_reply();
    }

    async fn note_operation_failure(&self) {
        self.bound_server.note_operation_failure().await;
    }

    async fn reject_reply(&mut self, reply: &Packet) {
        self.bound_server.note_operation_failure().await;
        let _rejected = self
            .caller_deadline
            .capped(self.bound_server.timeout_duration())
            .run(self.conversation.reject_reply(reply))
            .await;
    }

    async fn note_server_error(&self) {
        self.bound_server.note_server_error().await;
    }
}
