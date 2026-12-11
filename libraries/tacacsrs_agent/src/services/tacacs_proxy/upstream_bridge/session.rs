//! Per-session admission, routing, retry, and pinning.
//!
//! [`ProxySessionState`] owns RFC 8907 packet validation and sequence
//! transitions without heap allocation, while [`ExecutionBudget`] and
//! [`PromptIdleWindow`] separate active upstream execution budgets from
//! downstream client prompt wait times.

use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_networking::routed::AttemptOutcome;
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};
use tacacsrs_networking::{
    ActiveTurn, DeadlineElapsed, ExecutionBudget, InvalidConversationRequest, PacketNotSent,
    RequestDeadline,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::operations::OperationOutcome;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::{ProxySessionState, ReplyClassification};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::GENERIC_ADMISSION_ERROR;
use super::client_turn::ClientTurnReceiver;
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

    /// Waits for the client's next `CONTINUE` packet while the active request budget is paused.
    async fn recv_continue(
        &self,
        downstream_session_id: u32,
        turn: &mut ClientTurnReceiver,
    ) -> Option<SessionPacket> {
        match tokio::time::timeout(self.timeout, turn.next()).await {
            Ok(packet) => packet,
            Err(_) => {
                turn.end();
                let correlation =
                    tacacsrs_protocol::header::wire_correlation(downstream_session_id);
                log::info!(
                    "Ended TACACS+ proxy session {correlation} after {:?} without client input",
                    self.timeout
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
            .then(|| self.turn.prepare());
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
            Ok(ReplyDelivery::ExpiredBeforeWrite) => Err(session_expired(DeadlineElapsed)),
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
            let correlation = tacacsrs_protocol::header::wire_correlation(request.session_id);
            log::warn!(
                "Could not build a local TACACS+ reply for session {correlation}: {error:#}"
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
    server_deadline: RequestDeadline,
) {
    conversation.set_deadlines(caller_deadline, server_deadline);
    let _completed = caller_deadline.run(conversation.complete()).await;
}

struct FirstReply<Conversation> {
    packet: Packet,
    kind: FirstReplyKind<Conversation>,
}

enum FirstReplyKind<Conversation> {
    Challenge {
        upstream: FirstUpstreamTurn<Conversation>,
        sent_at: Instant,
    },
    Decision(FirstUpstreamTurn<Conversation>, OperationOutcome),
    Error(Option<FirstUpstreamTurn<Conversation>>),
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

struct FirstUpstreamTurn<Conversation> {
    conversation: Conversation,
    budget: ExecutionBudget,
    turn: ActiveTurn,
}

/// The first proxy packet, which is the only packet failover can replay.
struct ProxyAttempt<'session, Provider: ProxyConversationProvider> {
    provider: &'session Provider,
    routing: &'session Provider::Request,
    initial_turn: ActiveTurn,
    request_timeout: Duration,
    operation: OperationKind,
    state: &'session mut ProxySessionState,
    request: Option<Packet>,
    max_attempts: usize,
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
        log::debug!(
            "Sending the first proxy {} packet upstream (attempt {})",
            self.operation.name(),
            attempt_index + 1,
        );
        self.state.reset_for_first_packet_retry();
        // Use the framing-validated flags, not a strict typed body decoder:
        // WATCHDOG telemetry must not impose text validation on opaque proxy data.
        if self.state.is_accounting_watchdog() {
            self.provider.exclude_operation_health(self.routing);
        }
        let caller_deadline = self.initial_turn.deadline();
        let server_budget = ExecutionBudget::new(self.request_timeout, None);
        let server_turn = if attempt_index == 0 {
            server_budget.start_turn_at(self.initial_turn.started_at())
        } else {
            server_budget.start_turn()
        };
        let server_deadline = server_turn.deadline();
        let mut conversation = match self
            .provider
            .open_conversation(self.routing, caller_deadline, server_deadline)
            .await
        {
            Ok(conversation) => conversation,
            Err(error) => {
                return Attempt::Failed {
                    error: error.context("Failed to open a TACACS+ server session"),
                    disposition: AttemptDisposition::NotSent,
                };
            }
        };

        let Some(upstream_session_id) = conversation.session_id() else {
            conversation.report_outcome(AttemptOutcome::OperationFailure);
            complete_conversation(&mut conversation, caller_deadline, server_deadline).await;
            return Attempt::Failed {
                error: anyhow::anyhow!(
                    "The TACACS+ server session completed before the proxy session started"
                ),
                disposition: AttemptDisposition::NotSent,
            };
        };

        let upstream_packet = if attempt_index + 1 >= self.max_attempts {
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
                complete_conversation(&mut conversation, caller_deadline, server_deadline).await;
                if error.is::<InvalidConversationRequest>() {
                    return Attempt::Aborted(error);
                }
                let disposition = if error.is::<PacketNotSent>() {
                    AttemptDisposition::NotSent
                } else {
                    AttemptDisposition::OutcomeUnknown
                };
                return Attempt::Failed { error, disposition };
            }
        };

        let mut upstream = FirstUpstreamTurn {
            conversation,
            budget: server_budget,
            turn: server_turn,
        };
        let kind = match self.state.on_reply(&reply) {
            Ok(ReplyClassification::Terminal(OperationOutcome::ProtocolError)) => {
                upstream
                    .conversation
                    .report_outcome(AttemptOutcome::ServerError);
                FirstReplyKind::Error(Some(upstream))
            }
            Ok(ReplyClassification::Terminal(outcome)) => {
                upstream
                    .conversation
                    .report_outcome(AttemptOutcome::Completed);
                FirstReplyKind::Decision(upstream, outcome)
            }
            Ok(ReplyClassification::Challenge) => FirstReplyKind::Challenge {
                upstream,
                sent_at: turn_sent_at,
            },
            Err(error) => {
                upstream.conversation.reject_reply(&reply).await;
                complete_conversation(&mut upstream.conversation, caller_deadline, server_deadline)
                    .await;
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
                complete_conversation(
                    &mut upstream.conversation,
                    self.initial_turn.deadline(),
                    upstream.turn.deadline(),
                )
                .await;
            }
        }
    }
}

pub(super) async fn run_proxy_session<Provider>(
    downstream_session_id: u32,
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
    let result = run_captured_proxy_session(
        downstream_session_id,
        provider,
        routing,
        reservation,
        first_request,
        &mut channel,
    )
    .await;
    let elapsed = match result {
        Err(ProxyConnectionError::Upstream(error)) if error.is::<DeadlineElapsed>() => {
            DeadlineElapsed
        }
        result => return result,
    };
    let correlation = tacacsrs_protocol::header::wire_correlation(downstream_session_id);
    if channel.pending.is_none() {
        channel.turn.fail_ingress(false, false);
        log::info!(
            "Ended TACACS+ proxy session {correlation} while it waited for the client: {elapsed}"
        );
        return Ok(());
    }
    log::warn!("TACACS+ proxy session {correlation} did not complete a request: {elapsed}");
    channel.fallback_error(timeout).await
}

async fn run_captured_proxy_session<Provider: ProxyConversationProvider>(
    downstream_session_id: u32,
    provider: &Provider,
    routing: Provider::Request,
    reservation: Provider::Reservation,
    first_request: SessionPacket,
    channel: &mut SessionChannel,
) -> Result<(), ProxyConnectionError> {
    let mut budget = provider.budget(&routing);
    let request_timeout = budget.total();
    let initial_turn = provider.initial_turn(&routing);
    let deadline = initial_turn.deadline();
    deadline.check().map_err(session_expired)?;
    channel.mark_pending(&first_request);
    let operation = OperationKind::try_from(first_request.packet.header().tacacs_type)
        .expect("each TACACS+ packet type maps to an operation");
    let mut state = match ProxySessionState::start(&first_request.packet) {
        Ok(state) => state,
        Err(error) => {
            log::warn!(
                "Rejected an invalid local proxy {} request before upstream routing: {error:#}",
                operation.name()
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
            log::warn!(
                "Rejected a local proxy {} request before upstream routing: {error}",
                operation.name()
            );
            if deadline.check().is_err() {
                return Err(session_expired(DeadlineElapsed));
            }
            let _delivered = channel
                .deliver(PreparedReply::LocalError(GENERIC_ADMISSION_ERROR), deadline)
                .await?;
            return Ok(());
        }
    };

    let (reply, initial) = deadline
        .run(async {
            let plan = provider.failover_plan(&routing);
            let max_attempts = plan.max_attempts();
            let mut attempt = ProxyAttempt {
                provider,
                routing: &routing,
                initial_turn,
                request_timeout,
                operation,
                state: &mut state,
                request: Some(first_request.packet),
                max_attempts,
            };
            let outcome = match run_with_failover(plan, &mut attempt).await {
                FailoverOutcome::Accepted(value) | FailoverOutcome::Rejected(value) => Ok(value),
                FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => Err(error),
                FailoverOutcome::NoAttempt => {
                    Err(anyhow::anyhow!("No TACACS+ server was eligible"))
                }
            };
            let FirstReply { packet, kind } = match outcome {
                Ok(value) => value,
                Err(error) => {
                    if error.is::<InvalidConversationRequest>() {
                        log::warn!(
                            "Rejected a local proxy {} request: {error:#}",
                            operation.name()
                        );
                    } else {
                        log::warn!(
                            "No TACACS+ server completed the proxy {} request: {error:#}",
                            operation.name()
                        );
                    }
                    return (PreparedReply::LocalError(GENERIC_UPSTREAM_ERROR), None);
                }
            };

            if let FirstReplyKind::Challenge { upstream, .. } = &kind {
                upstream
                    .conversation
                    .report_outcome(AttemptOutcome::Challenge);
            }
            (PreparedReply::Forwarded(packet, kind.classification()), Some((kind, state)))
        })
        .await
        .map_err(session_expired)?;
    let delivered = channel.deliver(reply, deadline).await;
    drop(admission_permit);
    if !delivered? {
        return Ok(());
    }

    let Some((kind, mut state)) = initial else {
        return Ok(());
    };
    let paused_at = Instant::now();
    budget.finish_turn_at(initial_turn, paused_at);

    match kind {
        FirstReplyKind::Decision(mut upstream, _) | FirstReplyKind::Error(Some(mut upstream)) => {
            upstream.budget.finish_turn_at(upstream.turn, paused_at);
            let cleanup_server = upstream.budget.start_turn().deadline();
            complete_conversation(&mut upstream.conversation, deadline, cleanup_server).await;
            Ok(())
        }
        FirstReplyKind::Error(None) => Ok(()),
        FirstReplyKind::Challenge {
            mut upstream,
            sent_at,
        } => {
            upstream.budget.finish_turn_at(upstream.turn, paused_at);
            let idle_window =
                PromptIdleWindow::new(provider.prompt_idle_timeout(&routing), sent_at);
            let result = run_pinned_proxy_session(
                downstream_session_id,
                &routing,
                provider,
                &mut upstream.conversation,
                channel,
                &mut budget,
                &mut upstream.budget,
                &mut state,
                idle_window,
            )
            .await;
            let cleanup_caller = budget.start_turn().deadline();
            let cleanup_server = upstream.budget.start_turn().deadline();
            complete_conversation(&mut upstream.conversation, cleanup_caller, cleanup_server).await;
            result
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "Keep pinned session state explicit without introducing an extra wrapper struct."
)]
async fn run_pinned_proxy_session<Conversation, Provider>(
    downstream_session_id: u32,
    routing: &Provider::Request,
    provider: &Provider,
    conversation: &mut Conversation,
    channel: &mut SessionChannel,
    budget: &mut ExecutionBudget,
    server_budget: &mut ExecutionBudget,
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

    while let Some(request) = idle_window
        .recv_continue(downstream_session_id, &mut channel.turn)
        .await
    {
        let resumed_at = Instant::now();
        let turn = budget.start_turn_at(resumed_at);
        let server_turn = server_budget.start_turn_at(resumed_at);
        let deadline = turn.deadline();
        conversation.set_deadlines(deadline, server_turn.deadline());

        channel.mark_pending(&request);
        let continuation = match state.on_continue(&request.packet) {
            Ok(continuation) => continuation,
            Err(error) => {
                log::warn!(
                    "Rejected an invalid continuing proxy request before upstream transmission: {error:#}"
                );
                let delivery = channel
                    .deliver(PreparedReply::LocalError(GENERIC_VALIDATION_ERROR), deadline)
                    .await;
                let paused_at = Instant::now();
                budget.finish_turn_at(turn, paused_at);
                server_budget.finish_turn_at(server_turn, paused_at);
                delivery?;
                return Ok(());
            }
        };

        let request_packet = request.packet;
        let continuation_permit = match provider
            .admit_continuation(routing, request_packet.body().len(), deadline)
            .await
        {
            Ok(permit) => permit,
            Err(error) => {
                log::warn!(
                    "Rejected a continuing proxy request before upstream transmission: {error}"
                );
                if deadline.check().is_err() {
                    budget.exhaust();
                    server_budget.exhaust();
                    return Err(session_expired(DeadlineElapsed));
                }
                let delivery = channel
                    .deliver(PreparedReply::LocalError(GENERIC_ADMISSION_ERROR), deadline)
                    .await;
                let paused_at = Instant::now();
                budget.finish_turn_at(turn, paused_at);
                server_budget.finish_turn_at(server_turn, paused_at);
                delivery?;
                return Ok(());
            }
        };

        let turn_result = deadline
            .run(async {
                let upstream_packet = prepare_upstream_packet(request_packet, upstream_session_id);
                if continuation.is_abort {
                    channel.pending = None;
                    if let Err(error) = conversation.send_abort(upstream_packet).await {
                        log::warn!(
                            "Failed to forward TACACS+ authentication CONTINUE abort upstream: {:#}",
                            error.context("Failed to send TACACS+ abort packet")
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
                        log::warn!("A continuing TACACS+ proxy round trip failed: {error:#}");
                        return Some(PreparedReply::LocalError(GENERIC_UPSTREAM_ERROR));
                    }
                };

                let outcome = match state.on_reply(&reply_packet) {
                    Ok(outcome) => {
                        match outcome {
                            ReplyClassification::Terminal(OperationOutcome::ProtocolError) => {
                                if !idle_window.upstream_may_have_expired() {
                                    conversation.report_outcome(AttemptOutcome::ServerError);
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
                        conversation.reject_reply(&reply_packet).await;
                        log::warn!("A continuing TACACS+ proxy reply was invalid: {error:#}");
                        return Some(PreparedReply::LocalError(GENERIC_UPSTREAM_ERROR));
                    }
                };

                if outcome == ReplyClassification::Challenge {
                    idle_window.turn_sent_at = current_turn_sent_at;
                }
                Some(PreparedReply::Forwarded(reply_packet, outcome))
            })
            .await;

        let reply = match turn_result {
            Ok(result) => result,
            Err(elapsed) => {
                drop(continuation_permit);
                budget.exhaust();
                server_budget.exhaust();
                return Err(session_expired(elapsed));
            }
        };
        let (opens_turn, delivery) = if let Some(reply) = reply {
            (reply.opens_turn(), channel.deliver(reply, deadline).await)
        } else {
            (false, Ok(false))
        };
        let paused_at = Instant::now();
        budget.finish_turn_at(turn, paused_at);
        server_budget.finish_turn_at(server_turn, paused_at);
        drop(continuation_permit);
        if !delivery? || !opens_turn {
            return Ok(());
        }
    }
    Ok(())
}
