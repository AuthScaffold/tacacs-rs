//! Per-session admission, routing, retry, and pinning.
//!
//! [`ProxySessionState`] owns RFC 8907 packet validation and sequence
//! transitions without heap allocation. Each packet gets one caller deadline.
//! [`PromptIdleWindow`] bounds the wait for input between turns.

use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_networking::routed::AttemptOutcome;
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};
use tacacsrs_networking::{
    DeadlineElapsed, ExchangeDeadline, InvalidConversationRequest, PacketNotSent, RequestDeadline,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::operations::OperationOutcome;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::{ProxySessionState, ReplyClassification};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::GENERIC_ADMISSION_ERROR;
use super::client_turn::{ClientTurnReceiver, Continuation};
use super::conversation::{ProxyConversation, ProxyConversationProvider};
use super::downstream_writer::{ReplyDelivery, SessionReply, TrackedReplyKind};
use super::error::ProxyConnectionError;
use super::error_reply::local_error_reply;
use super::packet_io;
use super::session_mapping::{prepare_upstream_packet, rewrite_session_id};
use crate::upstream::OperationKind;

const GENERIC_UPSTREAM_ERROR: &str = "No TACACS+ server completed the request";
const GENERIC_VALIDATION_ERROR: &str = "Invalid TACACS+ proxy request";

pub(super) struct SessionPacket {
    pub(super) packet: Packet,
    pub(super) reply_obfuscation: packet_io::DownstreamObfuscation,
    pub(super) advertise_single_connect: bool,
}

impl SessionPacket {
    pub(super) fn is_abort(&self) -> bool {
        use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
        AuthenticationContinue::is_abort(self.packet.header(), self.packet.body())
    }
}

enum PreparedReply {
    Forwarded(Packet, ReplyClassification),
    LocalError(&'static str),
}

impl PreparedReply {
    const fn opens_turn(&self) -> bool {
        matches!(self, Self::Forwarded(_, ReplyClassification::Challenge))
    }
}

/// Bounds downstream idle wait at an authentication prompt and tracks when the
/// upstream server's own prompt-idle timer could have started.
#[derive(Clone, Copy)]
struct PromptIdleWindow {
    timeout: Duration,
    turn_sent_at: Instant,
}

impl PromptIdleWindow {
    const fn new(timeout: Duration, turn_sent_at: Instant) -> Self {
        Self {
            timeout,
            turn_sent_at,
        }
    }

    /// Bounds the wait for the client's next `CONTINUE` independently of either turn.
    async fn recv_continue(&self, turn: &mut ClientTurnReceiver) -> Option<Continuation> {
        match tokio::time::timeout(self.timeout, turn.next()).await {
            Ok(packet) => packet,
            Err(_) => {
                turn.end();
                tracing::debug!(
                    timeout_ms = u64::try_from(self.timeout.as_millis()).unwrap_or(u64::MAX),
                    "Ended idle TACACS+ proxy authentication session waiting for client input"
                );
                None
            }
        }
    }

    /// Returns `true` when elapsed time since the previous upstream turn reached `timeout`,
    /// meaning an upstream `ERROR` reply may reflect idle-session expiry rather than a server fault.
    fn upstream_may_have_expired(&self) -> bool {
        self.turn_sent_at.elapsed() >= self.timeout
    }
}

/// Downstream I/O channel and pending-reply tracker for one proxy session.
pub(super) struct SessionChannel {
    turn: ClientTurnReceiver,
    replies: mpsc::Sender<SessionReply>,
    pending: Option<PendingRequest>,
}

struct PendingRequest {
    header: Header,
    obfuscation: packet_io::DownstreamObfuscation,
    advertise_single_connect: bool,
}

impl SessionChannel {
    /// Creates the downstream side of a session from its client turn and the connection reply queue.
    pub(super) const fn new(turn: ClientTurnReceiver, replies: mpsc::Sender<SessionReply>) -> Self {
        Self {
            turn,
            replies,
            pending: None,
        }
    }

    pub(super) fn observe(
        mut self,
        ingress: Option<crate::upstream::ingress::IngressRequest>,
    ) -> Self {
        self.turn.set_ingress(ingress);
        self
    }

    fn mark_pending(&mut self, packet: &SessionPacket) {
        self.pending = Some(PendingRequest {
            header: packet.packet.header().clone(),
            obfuscation: packet.reply_obfuscation,
            advertise_single_connect: packet.advertise_single_connect,
        });
    }

    async fn deliver(
        &mut self,
        reply: PreparedReply,
        deadline: RequestDeadline,
    ) -> Result<bool, ProxyConnectionError> {
        let pending = self
            .pending
            .as_ref()
            .expect("a reply has a pending client request");
        let classification = match &reply {
            PreparedReply::Forwarded(_, classification) => Some(*classification),
            PreparedReply::LocalError(_) => None,
        };
        let packet = match reply {
            PreparedReply::Forwarded(packet, _) => {
                rewrite_session_id(packet, pending.header.session_id)
            }
            PreparedReply::LocalError(message) => {
                let Some(packet) = build_local_error_reply(&pending.header, message) else {
                    self.pending = None;
                    self.turn.fail_ingress(false, false);
                    return Ok(false);
                };
                packet
            }
        };
        let opener = matches!(classification, Some(ReplyClassification::Challenge))
            .then(|| self.turn.prepare(packet.header().seq_no));
        let (reply, receipt) = pending
            .reply(packet, deadline)
            .observe_tracked(
                self.turn.ingress_observer(),
                TrackedReplyKind::Primary(classification),
            )
            .track(opener);
        deadline
            .run(self.replies.send(reply))
            .await
            .map_err(session_expired)?
            .map_err(|_| {
                self.turn.fail_ingress(false, true);
                ProxyConnectionError::Downstream(anyhow::anyhow!(
                    "The downstream TACACS+ reply writer stopped"
                ))
            })?;
        // Only the receipt can confirm that a queued or claimed reply did not start.
        match receipt.wait().await {
            Ok(ReplyDelivery::Written) => {
                self.pending = None;
                Ok(true)
            }
            Ok(ReplyDelivery::ExpiredBeforeWrite) => {
                Err(session_expired(DeadlineElapsed::caller()))
            }
            Ok(ReplyDelivery::EncodingFailed) => {
                self.pending = None;
                Ok(false)
            }
            Err(error) => {
                self.turn.fail_ingress(false, true);
                Err(error)
            }
        }
    }

    async fn fallback_error(&mut self, timeout: Duration) -> Result<(), ProxyConnectionError> {
        self.turn.end();
        let Some(pending) = self.pending.take() else {
            return Ok(());
        };
        let Some(packet) = build_local_error_reply(&pending.header, GENERIC_UPSTREAM_ERROR) else {
            self.turn.fail_ingress(false, false);
            return Ok(());
        };
        let deadline = match RequestDeadline::after(timeout) {
            Ok(deadline) => deadline,
            Err(error) => {
                self.turn.fail_ingress(false, false);
                return Err(ProxyConnectionError::Upstream(error));
            }
        };
        let (reply, receipt) = pending
            .reply(packet, deadline)
            .observe_tracked(self.turn.ingress_observer(), TrackedReplyKind::FallbackError)
            .track(None);
        if self.replies.try_send(reply).is_err() {
            self.turn.fail_ingress(false, true);
            return Ok(());
        }
        match receipt.wait().await {
            Ok(ReplyDelivery::Written) => Ok(()),
            Ok(ReplyDelivery::ExpiredBeforeWrite | ReplyDelivery::EncodingFailed) => {
                self.turn.fail_ingress(false, true);
                Ok(())
            }
            Err(error) => {
                self.turn.fail_ingress(false, true);
                Err(error)
            }
        }
    }
}

impl PendingRequest {
    fn reply(&self, packet: Packet, deadline: RequestDeadline) -> SessionReply {
        let mut flags = packet.header().flags;
        flags.set(
            tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            self.advertise_single_connect,
        );
        SessionReply::new(packet.with_flags(flags), self.obfuscation, deadline)
    }
}

pub(super) fn build_local_error_reply(request: &Header, message: &str) -> Option<Packet> {
    if request.seq_no == u8::MAX {
        return None;
    }
    match local_error_reply(request, message) {
        Ok(packet) => Some(packet),
        Err(error) => {
            tracing::warn!(
                event = "proxy.reply.build_failed",
                code = tacacsrs_logging::FaultCode::InternalError.as_str(),
                error = %format_args!("{error:#}"),
                "Could not build local TACACS+ error reply"
            );
            None
        }
    }
}

fn session_expired(elapsed: DeadlineElapsed) -> ProxyConnectionError {
    ProxyConnectionError::Upstream(elapsed.into())
}

async fn complete_conversation<Conversation: ProxyConversation>(
    conversation: &mut Conversation,
    caller_deadline: RequestDeadline,
) {
    let server_deadline = conversation.server_deadline(caller_deadline);
    let cleanup_deadline = ExchangeDeadline::earliest(caller_deadline, server_deadline);
    let _completed = cleanup_deadline.run(conversation.complete()).await;
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn cleanup_never_extends_caller_or_server_deadline() {
    for caller_first in [false, true] {
        let mut conversation =
            super::tests::FakeProxySession::new(1, vec![]).with_stalled_complete();
        let start = Instant::now();
        let short = RequestDeadline::after(Duration::from_millis(5)).unwrap();
        let long = RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let (caller, server) = if caller_first {
            (short, long)
        } else {
            (long, short)
        };
        conversation.server_deadline = Some(server);
        complete_conversation(&mut conversation, caller).await;
        assert!(
            start.elapsed() <= Duration::from_millis(5),
            "cleanup renewed the shorter deadline"
        );
    }
}

struct FirstReply<Conversation> {
    packet: Packet,
    kind: FirstReplyKind<Conversation>,
}

enum FirstReplyKind<Conversation> {
    Challenge {
        upstream: Conversation,
        sent_at: Instant,
    },
    Decision(Conversation, OperationOutcome),
    Error(Option<Conversation>),
}

impl<Conversation> FirstReplyKind<Conversation> {
    const fn classification(&self) -> ReplyClassification {
        match self {
            Self::Challenge { .. } => ReplyClassification::Challenge,
            Self::Decision(_, outcome) => ReplyClassification::Terminal(*outcome),
            Self::Error(_) => ReplyClassification::Terminal(OperationOutcome::ProtocolError),
        }
    }
}

/// The first proxy packet, which is the only packet failover can replay.
struct ProxyAttempt<'session, Provider: ProxyConversationProvider> {
    provider: &'session Provider,
    routing: &'session Provider::Request,
    plan: tacacsrs_networking::retry::FailoverPlan,
    deadline: RequestDeadline,
    operation: OperationKind,
    state: &'session mut ProxySessionState,
    request: Option<Packet>,
}

impl<Provider: ProxyConversationProvider> ProxyAttempt<'_, Provider> {
    fn classify_failure_outcome(
        &self,
        attempt_index: usize,
        disposition: AttemptDisposition,
    ) -> tacacsrs_logging::FailureOutcome {
        if self.plan.retry_after(attempt_index + 1, disposition) && self.can_retry() {
            tacacsrs_logging::FailureOutcome::FailoverRescued
        } else {
            tacacsrs_logging::FailureOutcome::TerminalFailure
        }
    }
}

#[async_trait]
impl<Provider> FailoverAttempt for ProxyAttempt<'_, Provider>
where
    Provider: ProxyConversationProvider,
{
    type Value = FirstReply<Provider::Conversation>;
    type Error = anyhow::Error;

    fn can_retry(&self) -> bool {
        self.provider.can_retry(self.routing)
    }

    async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error> {
        self.state.reset_for_first_packet_retry();
        // Use the framing-validated flags, not a strict typed body decoder:
        // WATCHDOG telemetry must not impose text validation on opaque proxy data.
        let is_watchdog = self.state.is_accounting_watchdog();
        if is_watchdog {
            self.provider.exclude_operation_health(self.routing);
        }
        let config_gen = self.provider.generation(self.routing);
        let caller_deadline = self.deadline;
        let mut conversation = match self
            .provider
            .open_conversation_attempt(self.routing, attempt_index, caller_deadline)
            .await
        {
            Ok(conversation) => conversation,
            Err(error) => {
                let (category, _) = crate::upstream::classify_binding_failure(&error);
                if category == tacacsrs_protocol::failure::FailureCategory::Overloaded {
                    return Attempt::NoCapacity(error);
                }
                if category == tacacsrs_protocol::failure::FailureCategory::Cancelled {
                    return Attempt::Aborted(error);
                }
                return Attempt::Failed {
                    error: error.context("Failed to open a TACACS+ server session"),
                    disposition: AttemptDisposition::NotSent,
                };
            }
        };

        let Some(upstream_session_id) = conversation.session_id() else {
            conversation.report_outcome(AttemptOutcome::OperationFailure);
            if !is_watchdog {
                let outcome =
                    self.classify_failure_outcome(attempt_index, AttemptDisposition::NotSent);
                conversation.record_server_failure(
                    config_gen,
                    self.operation,
                    tacacsrs_logging::FaultCode::ConnClosedMidFlight,
                    outcome,
                    &"The TACACS+ server session completed before the proxy session started",
                );
            }
            complete_conversation(&mut conversation, caller_deadline).await;
            return Attempt::Failed {
                error: anyhow::anyhow!(
                    "The TACACS+ server session completed before the proxy session started"
                ),
                disposition: AttemptDisposition::NotSent,
            };
        };

        let upstream_packet = if attempt_index + 1 >= self.plan.max_attempts() {
            self.request
                .take()
                .expect("the proxy request is available for each attempt")
        } else {
            self.request
                .clone()
                .expect("the proxy request is available for each attempt")
        };
        let upstream_packet = prepare_upstream_packet(upstream_packet, upstream_session_id);
        let turn_sent_at = Instant::now();
        let reply = match conversation
            .round_trip(upstream_packet)
            .await
            .context("Failed to complete a TACACS+ server round trip")
        {
            Ok(reply) => reply,
            Err(error) => {
                let is_invalid_req = error.is::<InvalidConversationRequest>();
                let disposition = if error.is::<PacketNotSent>()
                    || (error.is::<DeadlineElapsed>() && conversation.first_packet_unsent())
                {
                    AttemptDisposition::NotSent
                } else {
                    AttemptDisposition::OutcomeUnknown
                };
                if !is_watchdog {
                    if is_invalid_req {
                        self.provider.record_local_rejection(
                            self.operation,
                            config_gen,
                            tacacsrs_logging::FaultCode::InvalidClientRequest,
                            &format_args!("{error:#}"),
                        );
                    } else {
                        let outcome = self.classify_failure_outcome(attempt_index, disposition);
                        conversation.record_server_failure(
                            config_gen,
                            self.operation,
                            tacacsrs_networking::classify_exchange_fault(&error),
                            outcome,
                            &format_args!("{error:#}"),
                        );
                    }
                }
                complete_conversation(&mut conversation, caller_deadline).await;
                if is_invalid_req {
                    return Attempt::Aborted(error);
                }
                return Attempt::Failed { error, disposition };
            }
        };

        let kind = match self.state.on_reply(&reply) {
            Ok(ReplyClassification::Terminal(OperationOutcome::ProtocolError)) => {
                conversation.report_outcome(AttemptOutcome::ServerError);
                if !is_watchdog {
                    let outcome = self
                        .classify_failure_outcome(attempt_index, AttemptDisposition::ServerError);
                    conversation.record_server_failure(
                        config_gen,
                        self.operation,
                        tacacsrs_logging::FaultCode::ServerReplyError,
                        outcome,
                        &"TACACS+ server returned ERROR status",
                    );
                }
                FirstReplyKind::Error(Some(conversation))
            }
            Ok(ReplyClassification::Terminal(outcome)) => {
                conversation.report_outcome(AttemptOutcome::Completed);
                FirstReplyKind::Decision(conversation, outcome)
            }
            Ok(ReplyClassification::Challenge) => FirstReplyKind::Challenge {
                upstream: conversation,
                sent_at: turn_sent_at,
            },
            Err(error) => {
                if !is_watchdog {
                    conversation.record_server_failure(
                        config_gen,
                        self.operation,
                        tacacsrs_logging::FaultCode::ProtocolReplyInvalid,
                        tacacsrs_logging::FailureOutcome::TerminalFailure,
                        &format_args!("{error:#}"),
                    );
                }
                conversation.reject_reply(&reply).await;
                complete_conversation(&mut conversation, caller_deadline).await;
                return Attempt::Failed {
                    error,
                    disposition: AttemptDisposition::OutcomeUnknown,
                };
            }
        };
        let classification = kind.classification();
        let reply = FirstReply {
            packet: reply,
            kind,
        };
        if classification.is_error() {
            Attempt::Rejected(reply)
        } else {
            Attempt::Accepted(reply)
        }
    }

    async fn prepare_retry(&mut self, value: &mut Self::Value) {
        if let FirstReplyKind::Error(upstream) = &mut value.kind {
            if let Some(mut upstream) = upstream.take() {
                complete_conversation(&mut upstream, self.deadline).await;
            }
        }
    }
}

pub(super) async fn run_proxy_session<Provider>(
    timeout: Duration,
    provider: &Provider,
    routing: Provider::Request,
    reservation: Provider::Reservation,
    first_request: SessionPacket,
    mut channel: SessionChannel,
) -> Result<(), ProxyConnectionError>
where
    Provider: ProxyConversationProvider,
{
    let config_gen = provider.generation(&routing);
    let result =
        run_captured_proxy_session(provider, routing, reservation, first_request, &mut channel)
            .await;
    let elapsed = match result {
        Err(ProxyConnectionError::Upstream(error)) if error.is::<DeadlineElapsed>() => {
            DeadlineElapsed::caller()
        }
        result => return result,
    };
    if channel.pending.is_none() {
        channel.turn.fail_ingress(false, false);
        tracing::debug!("Ended TACACS+ proxy session while waiting for client: {elapsed}");
        return Ok(());
    }
    let operation = channel
        .pending
        .as_ref()
        .and_then(|pending| OperationKind::try_from(pending.header.tacacs_type).ok())
        .unwrap_or(OperationKind::Authentication);
    provider.record_local_rejection(
        operation,
        config_gen,
        tacacsrs_logging::FaultCode::RequestDeadlineElapsed,
        &elapsed,
    );
    channel.fallback_error(timeout).await
}

async fn run_captured_proxy_session<Provider: ProxyConversationProvider>(
    provider: &Provider,
    routing: Provider::Request,
    reservation: Provider::Reservation,
    first_request: SessionPacket,
    channel: &mut SessionChannel,
) -> Result<(), ProxyConnectionError> {
    let deadline = provider.deadline(&routing);
    deadline.check().map_err(session_expired)?;
    channel.mark_pending(&first_request);
    let operation = OperationKind::try_from(first_request.packet.header().tacacs_type)
        .expect("each TACACS+ packet type maps to an operation");
    let config_gen = provider.generation(&routing);
    let mut state = match ProxySessionState::start(&first_request.packet) {
        Ok(state) => state,
        Err(error) => {
            provider.record_local_rejection(
                operation,
                config_gen,
                tacacsrs_logging::FaultCode::InvalidClientRequest,
                &format_args!("{error:#}"),
            );
            drop(reservation);
            let _delivered = channel
                .deliver(PreparedReply::LocalError(GENERIC_VALIDATION_ERROR), deadline)
                .await?;
            return Ok(());
        }
    };

    let admission_permit = match provider.admit(&routing, reservation, deadline).await {
        Ok(permit) => permit,
        Err(error) => {
            provider.record_local_rejection(
                operation,
                config_gen,
                crate::upstream::telemetry::classify_admission_fault(&error),
                &error,
            );
            if deadline.check().is_err() {
                return Err(session_expired(DeadlineElapsed::caller()));
            }
            let _delivered = channel
                .deliver(PreparedReply::LocalError(GENERIC_ADMISSION_ERROR), deadline)
                .await?;
            return Ok(());
        }
    };

    let (reply, initial) = deadline
        .run(provider.scope_wire_activation(&admission_permit, async {
            let plan = provider.failover_plan(&routing);
            let mut attempt = ProxyAttempt {
                provider,
                routing: &routing,
                plan,
                deadline,
                operation,
                state: &mut state,
                request: Some(first_request.packet),
            };
            let outcome = match run_with_failover(plan, &mut attempt).await {
                FailoverOutcome::Accepted(value) | FailoverOutcome::Rejected(value) => Ok(value),
                FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => Err(error),
                FailoverOutcome::NoAttempt => {
                    provider.record_local_rejection(
                        operation,
                        config_gen,
                        tacacsrs_logging::FaultCode::NoEligibleServer,
                        &"No TACACS+ server was eligible",
                    );
                    Err(anyhow::anyhow!("No TACACS+ server was eligible"))
                }
            };
            let FirstReply { packet, kind } = match outcome {
                Ok(value) => value,
                Err(error) => {
                    let (category, fault) = crate::upstream::classify_binding_failure(&error);
                    let msg = if category == tacacsrs_protocol::failure::FailureCategory::Overloaded
                    {
                        provider.record_local_rejection(
                            operation,
                            config_gen,
                            fault,
                            &format_args!("{error:#}"),
                        );
                        GENERIC_ADMISSION_ERROR
                    } else {
                        GENERIC_UPSTREAM_ERROR
                    };
                    return (PreparedReply::LocalError(msg), None);
                }
            };

            if let FirstReplyKind::Challenge { upstream, .. } = &kind {
                upstream.report_outcome(AttemptOutcome::Challenge);
            }
            (PreparedReply::Forwarded(packet, kind.classification()), Some((kind, state)))
        }))
        .await
        .map_err(session_expired)?;
    // Release the upstream active slot before awaiting downstream socket delivery.
    drop(admission_permit);
    let delivered = channel.deliver(reply, deadline).await;
    if !delivered? {
        return Ok(());
    }

    let Some((kind, mut state)) = initial else {
        return Ok(());
    };
    match kind {
        FirstReplyKind::Decision(mut upstream, _) | FirstReplyKind::Error(Some(mut upstream)) => {
            complete_conversation(&mut upstream, deadline).await;
            Ok(())
        }
        FirstReplyKind::Error(None) => Ok(()),
        FirstReplyKind::Challenge {
            mut upstream,
            sent_at,
        } => {
            let idle_window =
                PromptIdleWindow::new(provider.prompt_idle_timeout(&routing), sent_at);
            let mut cleanup_deadline =
                ExchangeDeadline::earliest(deadline, upstream.server_deadline(deadline));
            let result = run_pinned_proxy_session(
                &routing,
                provider,
                &mut upstream,
                channel,
                &mut cleanup_deadline,
                &mut state,
                idle_window,
            )
            .await;
            let _completed = cleanup_deadline.run(upstream.complete()).await;
            result
        }
    }
}

async fn run_pinned_proxy_session<Conversation, Provider>(
    routing: &Provider::Request,
    provider: &Provider,
    conversation: &mut Conversation,
    channel: &mut SessionChannel,
    cleanup_deadline: &mut ExchangeDeadline,
    state: &mut ProxySessionState,
    mut idle_window: PromptIdleWindow,
) -> Result<(), ProxyConnectionError>
where
    Conversation: ProxyConversation,
    Provider: ProxyConversationProvider,
{
    let upstream_session_id = conversation.session_id().ok_or_else(|| {
        ProxyConnectionError::Upstream(anyhow::anyhow!(
            "The TACACS+ server session completed before the proxy session continued"
        ))
    })?;

    let budget = provider.budget(routing);
    loop {
        let Some(Continuation {
            packet: request,
            received_at,
        }) = idle_window.recv_continue(&mut channel.turn).await
        else {
            // No upstream attempt is active while the client sits at a prompt.
            *cleanup_deadline = budget.start_turn().into();
            return Ok(());
        };
        let deadline = budget.start_turn_at(received_at);
        *cleanup_deadline = deadline.into();

        let config_gen = provider.generation(routing);
        channel.mark_pending(&request);
        let continuation = match state.on_continue(&request.packet) {
            Ok(continuation) => continuation,
            Err(error) => {
                provider.record_local_rejection(
                    OperationKind::Authentication,
                    config_gen,
                    tacacsrs_logging::FaultCode::InvalidClientRequest,
                    &format_args!("{error:#}"),
                );
                channel
                    .deliver(PreparedReply::LocalError(GENERIC_VALIDATION_ERROR), deadline)
                    .await?;
                return Ok(());
            }
        };

        let request_packet = request.packet;
        let admission = if continuation.is_abort {
            channel.pending = None;
            provider
                .validate_abort(routing, request_packet.body().len())
                .map(|()| None)
        } else {
            provider
                .admit_continuation(routing, request_packet.body().len(), deadline)
                .await
        };
        let continuation_permit = match admission {
            Ok(permit) => permit,
            Err(error) => {
                provider.record_local_rejection(
                    OperationKind::Authentication,
                    config_gen,
                    crate::upstream::telemetry::classify_admission_fault(&error),
                    &error,
                );
                if continuation.is_abort {
                    return Ok(());
                }
                if deadline.check().is_err() {
                    return Err(session_expired(DeadlineElapsed::caller()));
                }
                channel
                    .deliver(PreparedReply::LocalError(GENERIC_ADMISSION_ERROR), deadline)
                    .await?;
                return Ok(());
            }
        };

        conversation.begin_continuation(deadline);
        *cleanup_deadline =
            ExchangeDeadline::earliest(deadline, conversation.server_deadline(deadline));
        let turn_result = deadline
            .run(async {
                let upstream_packet = prepare_upstream_packet(request_packet, upstream_session_id);
                if continuation.is_abort {
                    if let Err(error) = conversation.send_abort(upstream_packet).await {
                        conversation.record_server_failure(
                            config_gen,
                            OperationKind::Authentication,
                            tacacsrs_networking::classify_exchange_fault(&error),
                            tacacsrs_logging::FailureOutcome::TerminalFailure,
                            &format_args!(
                                "{:#}",
                                error.context("Failed to send TACACS+ abort packet")
                            ),
                        );
                    }
                    return None;
                }

                let current_turn_sent_at = Instant::now();
                let reply_packet = match conversation
                    .round_trip(upstream_packet)
                    .await
                    .context("Failed to complete a TACACS+ server round trip")
                {
                    Ok(reply) => reply,
                    Err(error) => {
                        conversation.record_server_failure(
                            config_gen,
                            OperationKind::Authentication,
                            tacacsrs_networking::classify_exchange_fault(&error),
                            tacacsrs_logging::FailureOutcome::TerminalFailure,
                            &format_args!("{error:#}"),
                        );
                        return Some(PreparedReply::LocalError(GENERIC_UPSTREAM_ERROR));
                    }
                };

                let outcome = match state.on_reply(&reply_packet) {
                    Ok(outcome) => {
                        match outcome {
                            ReplyClassification::Terminal(OperationOutcome::ProtocolError) => {
                                if !idle_window.upstream_may_have_expired() {
                                    conversation.report_outcome(AttemptOutcome::ServerError);
                                    conversation.record_server_failure(
                                        config_gen,
                                        OperationKind::Authentication,
                                        tacacsrs_logging::FaultCode::ServerReplyError,
                                        tacacsrs_logging::FailureOutcome::TerminalFailure,
                                        &"Continuing TACACS+ authentication returned ERROR status",
                                    );
                                }
                            }
                            ReplyClassification::Terminal(_) => {
                                conversation.report_outcome(AttemptOutcome::Completed);
                            }
                            ReplyClassification::Challenge => {
                                conversation.report_outcome(AttemptOutcome::Challenge);
                            }
                        }
                        outcome
                    }
                    Err(error) => {
                        conversation.record_server_failure(
                            config_gen,
                            OperationKind::Authentication,
                            tacacsrs_logging::FaultCode::ProtocolReplyInvalid,
                            tacacsrs_logging::FailureOutcome::TerminalFailure,
                            &format_args!("{error:#}"),
                        );
                        conversation.reject_reply(&reply_packet).await;
                        return Some(PreparedReply::LocalError(GENERIC_UPSTREAM_ERROR));
                    }
                };

                if outcome == ReplyClassification::Challenge {
                    idle_window.turn_sent_at = current_turn_sent_at;
                }
                Some(PreparedReply::Forwarded(reply_packet, outcome))
            })
            .await;

        drop(continuation_permit);
        let Some(reply) = turn_result.map_err(session_expired)? else {
            return Ok(());
        };
        let opens_turn = reply.opens_turn();
        let delivered = channel.deliver(reply, deadline).await?;
        if !delivered || !opens_turn {
            return Ok(());
        }
    }
}
