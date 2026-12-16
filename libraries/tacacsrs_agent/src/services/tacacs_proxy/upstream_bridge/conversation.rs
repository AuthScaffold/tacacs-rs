//! Managed upstream conversations for the raw proxy.
//!
//! The provider adapts captured routing and admission to raw conversations.
//! Each conversation executes exchanges through
//! [`BoundEndpoint::run_exchange_deadlines`](tacacsrs_networking::routed::BoundEndpoint::run_exchange_deadlines)
//! so caller turn deadlines and per-server health timeouts remain decoupled.

use std::time::Duration;

use async_trait::async_trait;
use tacacsrs_networking::retry::FailoverPlan;
use tacacsrs_networking::routed::{
    AttemptOutcome, EndpointAttempt as _, EndpointConnector, classify_anyhow_exchange_error,
};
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
    fn first_packet_unsent(&self) -> bool {
        false
    }
    async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet>;
    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()>;
    async fn complete(&mut self);
    fn set_deadlines(&mut self, _caller: RequestDeadline, _server: RequestDeadline) {}
    fn begin_continuation(&mut self, _caller: RequestDeadline) {}
    fn server_deadline(&self, caller: RequestDeadline) -> RequestDeadline {
        caller
    }
    fn report_outcome(&self, _outcome: AttemptOutcome) {}
    fn record_server_failure(
        &self,
        _config_gen: u64,
        _operation: OperationKind,
        _fault: tacacsrs_logging::FaultCode,
        _outcome: tacacsrs_logging::FailureOutcome,
        _detail: &dyn std::fmt::Display,
    ) {
    }
    /// Records an invalid server reply, fails the operation, and completes the conversation.
    async fn reject_reply(&mut self, _reply: &Packet) {}
}

/// Supplies captured routing, admission, and conversations.
#[async_trait]
pub(super) trait ProxyConversationProvider: Send + Sync + 'static {
    type Conversation: ProxyConversation;
    type Request: Send + Sync;
    type Reservation: Send + Sync;
    type Permit: Send;

    fn capture_request(&self, operation: OperationKind) -> Self::Request;
    fn generation(&self, _request: &Self::Request) -> u64 {
        0
    }
    fn current_generation(&self) -> u64 {
        0
    }
    fn record_local_rejection(
        &self,
        _operation: OperationKind,
        _config_gen: u64,
        _fault: tacacsrs_logging::FaultCode,
        _detail: &dyn std::fmt::Display,
    ) {
    }
    fn start_ingress(
        &self,
        _operation: OperationKind,
    ) -> Option<crate::upstream::ingress::IngressRequest> {
        None
    }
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
    ) -> anyhow::Result<Self::Conversation>;
    async fn open_conversation_attempt(
        &self,
        request: &Self::Request,
        _attempt_index: usize,
        caller_deadline: RequestDeadline,
    ) -> anyhow::Result<Self::Conversation> {
        self.open_conversation(request, caller_deadline).await
    }
    async fn admit(
        &self,
        request: &Self::Request,
        reservation: Self::Reservation,
        deadline: RequestDeadline,
    ) -> Result<Option<Self::Permit>, AdmissionError>;
    async fn scope_wire_activation<Output, Fut>(
        &self,
        permit: &Option<Self::Permit>,
        future: Fut,
    ) -> Output
    where
        Fut: std::future::Future<Output = Output> + Send,
    {
        let _ = permit;
        future.await
    }
    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<Self::Permit>, AdmissionError>;
    fn validate_abort(
        &self,
        _request: &Self::Request,
        body_length: usize,
    ) -> Result<(), AdmissionError> {
        let maximum = self.max_packet_body_length().get() as usize;
        if body_length > maximum {
            return Err(AdmissionError::BodyTooLarge {
                actual: body_length,
                maximum,
            });
        }
        Ok(())
    }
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
    type Reservation = tacacsrs_networking::admission::QueueTicket;
    type Permit = AdmissionPermit;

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

    fn generation(&self, request: &Self::Request) -> u64 {
        request.generation()
    }

    fn current_generation(&self) -> u64 {
        self.router.current_generation()
    }

    fn record_local_rejection(
        &self,
        operation: OperationKind,
        config_gen: u64,
        fault: tacacsrs_logging::FaultCode,
        detail: &dyn std::fmt::Display,
    ) {
        self.router
            .record_local_rejection(operation, config_gen, fault, detail);
    }

    fn start_ingress(
        &self,
        operation: OperationKind,
    ) -> Option<crate::upstream::ingress::IngressRequest> {
        Some(self.router.start_ingress(operation))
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
    ) -> anyhow::Result<Self::Conversation> {
        self.open_conversation_attempt(request, 0, caller_deadline)
            .await
    }

    async fn open_conversation_attempt(
        &self,
        request: &Self::Request,
        attempt_index: usize,
        caller_deadline: RequestDeadline,
    ) -> anyhow::Result<Self::Conversation> {
        use tacacsrs_networking::retry::AttemptDisposition;

        let mut rebound_after_cancel = false;
        let (bound_server, conversation, server_deadline) = loop {
            let bound_server = match request.bind().await {
                Ok(bound) => bound,
                Err(error) => {
                    let (category, fault) = crate::upstream::classify_binding_failure(&error);
                    if category != tacacsrs_protocol::failure::FailureCategory::Overloaded {
                        request.record_local_rejection(fault, &format_args!("{error:#}"));
                    }
                    return Err(error);
                }
            };
            let attempt_server_deadline = bound_server.server_deadline();
            let will_retry_not_sent = request
                .failover_plan()
                .retry_after(attempt_index + 1, AttemptDisposition::NotSent)
                && request.has_untried();
            let not_sent_outcome = if will_retry_not_sent {
                tacacsrs_logging::FailureOutcome::FailoverRescued
            } else {
                tacacsrs_logging::FailureOutcome::TerminalFailure
            };
            let operation = request.operation();
            match bound_server
                .run_exchange_deadlines(
                    caller_deadline,
                    attempt_server_deadline,
                    classify_anyhow_exchange_error,
                    |deadline| {
                        bound_server
                            .attempt()
                            .open_conversation_for(operation, deadline)
                    },
                )
                .await
            {
                Ok(Ok(conversation)) => {
                    break (bound_server, conversation, attempt_server_deadline)
                }
                Ok(Err(error))
                    if !rebound_after_cancel
                        && tacacsrs_networking::routed::is_anyhow_setup_cancelled(&error)
                        && bound_server.allow_rebind_after_setup_cancel() =>
                {
                    rebound_after_cancel = true;
                }
                Ok(Err(error)) => {
                    if error
                        .chain()
                        .any(|cause| cause.is::<tacacsrs_networking::admission::QueueFullError>())
                    {
                        if request.has_untried() {
                            continue;
                        }
                    } else {
                        bound_server.record_failure(
                            crate::config::PolicyService::TacacsProxy,
                            request.generation(),
                            request.operation(),
                            tacacsrs_networking::classify_exchange_fault(&error),
                            not_sent_outcome,
                            &format_args!("{error:#}"),
                        );
                    }
                    return Err(error);
                }
                Err(elapsed) => {
                    let fault = tacacsrs_logging::FaultClassified::fault_code(&elapsed);
                    let err = anyhow::Error::from(elapsed);
                    bound_server.record_failure(
                        crate::config::PolicyService::TacacsProxy,
                        request.generation(),
                        request.operation(),
                        fault,
                        not_sent_outcome,
                        &err,
                    );
                    return Err(err);
                }
            }
        };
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
    ) -> Result<Option<Self::Permit>, AdmissionError> {
        request
            .admit_reserved_at(reservation, deadline)
            .await
            .map(Some)
    }

    async fn scope_wire_activation<Output, Fut>(
        &self,
        permit: &Option<Self::Permit>,
        future: Fut,
    ) -> Output
    where
        Fut: std::future::Future<Output = Output> + Send,
    {
        match permit {
            Some(permit) => permit.scope_wire_activation(future).await,
            None => future.await,
        }
    }

    async fn admit_continuation(
        &self,
        request: &Self::Request,
        body_length: usize,
        deadline: RequestDeadline,
    ) -> Result<Option<Self::Permit>, AdmissionError> {
        request
            .admit_continuation_at(body_length, deadline)
            .await
            .map(Some)
    }

    fn validate_abort(
        &self,
        request: &Self::Request,
        body_length: usize,
    ) -> Result<(), AdmissionError> {
        request.validate_body_length(body_length)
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

    fn first_packet_unsent(&self) -> bool {
        use tacacsrs_networking::TransportPhase;

        self.bound_server
            .attempt()
            .observed_transport()
            .is_some_and(|observed| {
                matches!(observed.phase, TransportPhase::Connected | TransportPhase::Unsent)
            })
    }

    async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet> {
        let conversation = &mut self.conversation;
        self.bound_server
            .run_exchange_deadlines(
                self.caller_deadline,
                self.server_deadline,
                classify_anyhow_exchange_error,
                |deadline| conversation.round_trip_until(packet, deadline),
            )
            .await?
    }

    async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()> {
        let conversation = &mut self.conversation;
        self.bound_server
            .run_exchange_deadlines(
                self.caller_deadline,
                self.server_deadline,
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

    fn server_deadline(&self, _caller: RequestDeadline) -> RequestDeadline {
        self.server_deadline
    }

    fn begin_continuation(&mut self, caller: RequestDeadline) {
        self.set_deadlines(caller, self.bound_server.server_deadline());
    }

    fn report_outcome(&self, outcome: AttemptOutcome) {
        self.bound_server.report_outcome(outcome);
    }

    fn record_server_failure(
        &self,
        config_gen: u64,
        operation: OperationKind,
        fault: tacacsrs_logging::FaultCode,
        outcome: tacacsrs_logging::FailureOutcome,
        detail: &dyn std::fmt::Display,
    ) {
        self.bound_server.record_failure(
            crate::config::PolicyService::TacacsProxy,
            config_gen,
            operation,
            fault,
            outcome,
            detail,
        );
    }

    async fn reject_reply(&mut self, reply: &Packet) {
        self.report_outcome(AttemptOutcome::OperationFailure);
        let _rejected = self
            .caller_deadline
            .capped(self.bound_server.timeout_duration())
            .run(self.conversation.reject_reply(reply))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::AsyncReadExt;

    use super::*;
    use crate::config::{EnabledServices, PolicyService};
    use crate::runtime::{ProxyLoopGuard, REQUIRED_SERVER_TYPES, RuntimeHealthPublisher};
    use crate::upstream::NetworkUpstreamConnector;
    use crate::upstream::manager::UpstreamManager;

    #[tokio::test]
    async fn proxy_setup_counts_server_expiry_but_not_earlier_caller_expiry() {
        for server_first in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = listener.local_addr().unwrap();
            let server = tacacsrs_config::TacacsPlusServerBuilder::new(
                "stalled-peer",
                REQUIRED_SERVER_TYPES,
                endpoint.ip().to_string(),
                endpoint.port(),
            )
            .with_single_connection(true)
            .with_timeout(if server_first {
                10
            } else {
                20
            })
            .with_tls13_epsk_psk_only("test-client", vec![7; 32])
            .build();
            let manager = Arc::new(UpstreamManager::new(
                vec![server],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(60),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            let provider = UpstreamConversationProvider::new(OperationRouter::new(
                Arc::clone(&manager),
                PolicyService::TacacsProxy,
            ));
            let request = provider.capture_request(OperationKind::Accounting);
            let early = RequestDeadline::after(Duration::from_secs(10)).unwrap();
            let late = RequestDeadline::after(Duration::from_secs(20)).unwrap();
            let caller_deadline = if server_first {
                late
            } else {
                early
            };
            let opening = provider.open_conversation(&request, caller_deadline);
            tokio::pin!(opening);
            let mut peer = tokio::select! {
                result = &mut opening => panic!("unexpected setup result: {}", result.is_ok()),
                result = async {
                    tokio::time::timeout(Duration::from_secs(5), async {
                        let (mut peer, _) = listener.accept().await.unwrap();
                        assert!(peer.read(&mut [0; 1]).await.unwrap() > 0);
                        peer
                    }).await.unwrap()
                } => result,
            };

            tokio::time::pause();
            tokio::time::advance(early.remaining() + Duration::from_secs(1)).await;
            let error = opening
                .await
                .err()
                .expect("stalled upstream setup must expire");
            assert!(error.is::<tacacsrs_networking::DeadlineElapsed>());
            tokio::time::resume();
            tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut Vec::new()))
                .await
                .unwrap()
                .unwrap();
            let snapshot = manager.statistics();
            let counters = &snapshot.servers[0].statistics;
            assert_eq!(counters.connection_opens, 1);
            assert_eq!(counters.connection_failures, 1);
            assert_eq!(counters.connection_timeouts, u64::from(server_first));
            assert_eq!(counters.messages_sent, 0);
        }
    }
}
