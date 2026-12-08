//! Per-session admission, routing, retry, and pinning.
//!
//! [`ProxySessionState`] owns RFC 8907 packet validation and sequence
//! transitions without heap allocation, while [`ExecutionBudget`] and
//! [`PromptIdleWindow`] separate active upstream execution budgets from
//! downstream client prompt wait times.

use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};
use tacacsrs_networking::{
    DeadlineElapsed, ExecutionBudget, InvalidConversationRequest, RequestDeadline,
};
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_protocol::proxy_session::{ProxyReplyOutcome, ProxySessionState};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::client_turn::ClientTurnReceiver;
use super::conversation::{ProxyConversation, ProxyConversationProvider};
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

pub(super) struct SessionReply {
    pub(super) packet: Packet,
    pub(super) obfuscation: packet_io::DownstreamObfuscation,
    pub(super) deadline: RequestDeadline,
    pub(super) delivered: Option<oneshot::Sender<()>>,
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

    fn mark_pending(&mut self, packet: &SessionPacket) {
        self.pending = Some(PendingRequest {
            header: packet.packet.header().clone(),
            obfuscation: packet.reply_obfuscation,
            advertise_single_connect: packet.advertise_single_connect,
        });
    }

    /// Queues an upstream reply for the client.
    ///
    /// If `outcome` asks the client for more input, the next client turn opens
    /// before the reply is queued.
    async fn deliver_upstream_reply(
        &mut self,
        obfuscation: packet_io::DownstreamObfuscation,
        advertise_single_connect: bool,
        reply: Packet,
        outcome: ProxyReplyOutcome,
        downstream_session_id: u32,
        deadline: RequestDeadline,
    ) -> Result<(), ProxyConnectionError> {
        self.pending = None;
        if matches!(outcome, ProxyReplyOutcome::Challenge) {
            self.turn.open();
        }
        send_proxy_reply(
            &self.replies,
            obfuscation,
            advertise_single_connect,
            reply,
            downstream_session_id,
            true,
            deadline,
        )
        .await
    }

    async fn deliver_local_error(
        &mut self,
        request: &Header,
        obfuscation: packet_io::DownstreamObfuscation,
        advertise_single_connect: bool,
        message: &str,
        deadline: RequestDeadline,
    ) -> Result<(), ProxyConnectionError> {
        self.pending = None;
        if request.seq_no == u8::MAX {
            return Ok(());
        }
        let reply =
            local_error_reply(request, message).map_err(ProxyConnectionError::Downstream)?;
        send_proxy_reply(
            &self.replies,
            obfuscation,
            advertise_single_connect,
            reply,
            request.session_id,
            false,
            deadline,
        )
        .await
    }

    async fn deliver_validation_error(
        &mut self,
        request: &Header,
        obfuscation: packet_io::DownstreamObfuscation,
        advertise_single_connect: bool,
        deadline: RequestDeadline,
    ) -> Result<(), ProxyConnectionError> {
        self.deliver_local_error(
            request,
            obfuscation,
            advertise_single_connect,
            GENERIC_VALIDATION_ERROR,
            deadline,
        )
        .await
    }
}

async fn complete_conversation<Conversation: ProxyConversation>(
    conversation: &mut Conversation,
    caller_deadline: RequestDeadline,
    server_deadline: RequestDeadline,
) {
    conversation.set_deadlines(caller_deadline, server_deadline);
    let _completed = caller_deadline.run(conversation.complete()).await;
}

/// The first proxy packet, which is the only packet failover can replay.
struct ProxyAttempt<'session, Provider: ProxyConversationProvider> {
    provider: &'session Provider,
    routing: &'session Provider::Request,
    initial_turn: tacacsrs_networking::ActiveTurn,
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
    type Value = (
        Provider::Conversation,
        Packet,
        ProxyReplyOutcome,
        ExecutionBudget,
        tacacsrs_networking::ActiveTurn,
        Instant,
    );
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
        if self.operation == OperationKind::Accounting {
            if let Some(packet) = &self.request {
                match tacacsrs_protocol::accounting::request::AccountingRequest::validate_wire(
                    packet.body(),
                ) {
                    Ok(record)
                        if record.flags.contains(
                            tacacsrs_protocol::enumerations::TacacsAccountingFlags::WATCHDOG,
                        ) =>
                    {
                        self.provider.exclude_operation_health(self.routing);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        return Attempt::Aborted(
                            error.context("Invalid accounting request before upstream selection"),
                        )
                    }
                }
            }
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
            conversation.note_server_failure().await;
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
                return Attempt::Failed {
                    error,
                    disposition: AttemptDisposition::OutcomeUnknown,
                };
            }
        };

        match self.state.on_reply(&reply) {
            Ok(outcome @ ProxyReplyOutcome::TerminalError) => {
                conversation.note_server_error().await;
                Attempt::Rejected((
                    conversation,
                    reply,
                    outcome,
                    server_budget,
                    server_turn,
                    turn_sent_at,
                ))
            }
            Ok(outcome) => {
                if outcome == ProxyReplyOutcome::TerminalDecision {
                    conversation.note_success().await;
                }
                Attempt::Accepted((
                    conversation,
                    reply,
                    outcome,
                    server_budget,
                    server_turn,
                    turn_sent_at,
                ))
            }
            Err(error) => {
                conversation.note_server_failure().await;
                complete_conversation(&mut conversation, caller_deadline, server_deadline).await;
                Attempt::Failed {
                    error,
                    disposition: AttemptDisposition::OutcomeUnknown,
                }
            }
        }
    }

    async fn discard(&mut self, value: Self::Value) {
        let (mut conversation, _reply, _outcome, _budget, server_turn, _sent_at) = value;
        complete_conversation(
            &mut conversation,
            self.initial_turn.deadline(),
            server_turn.deadline(),
        )
        .await;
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
    let Some(request) = channel.pending.take() else {
        log::info!(
            "Ended TACACS+ proxy session {correlation} while it waited for the client: {elapsed}"
        );
        return Ok(());
    };
    log::warn!("TACACS+ proxy session {correlation} did not complete a request: {elapsed}");
    let write_deadline =
        RequestDeadline::after(timeout).map_err(ProxyConnectionError::Downstream)?;
    channel
        .deliver_local_error(
            &request.header,
            request.obfuscation,
            request.advertise_single_connect,
            GENERIC_UPSTREAM_ERROR,
            write_deadline,
        )
        .await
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
    let initial = deadline
        .run(async {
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
                    channel
                        .deliver_validation_error(
                            first_request.packet.header(),
                            first_request.reply_obfuscation,
                            first_request.advertise_single_connect,
                            deadline,
                        )
                        .await?;
                    return Ok(None);
                }
            };

            channel.mark_pending(&first_request);
            let admission_permit = match provider.admit(&routing, reservation, deadline).await {
                Ok(permit) => permit,
                Err(error) => {
                    log::warn!(
                        "Rejected a local proxy {} request before upstream routing: {error}",
                        operation.name()
                    );
                    channel
                        .deliver_local_error(
                            first_request.packet.header(),
                            first_request.reply_obfuscation,
                            first_request.advertise_single_connect,
                            &error.to_string(),
                            deadline,
                        )
                        .await?;
                    return Ok(None);
                }
            };

            let plan = provider.failover_plan(&routing);
            let max_attempts = plan.max_attempts();
            let first_header = first_request.packet.header().clone();
            let SessionPacket {
                packet: first_packet,
                reply_obfuscation,
                advertise_single_connect,
            } = first_request;
            let mut attempt = ProxyAttempt {
                provider,
                routing: &routing,
                initial_turn,
                request_timeout,
                operation,
                state: &mut state,
                request: Some(first_packet),
                max_attempts,
            };
            let outcome = match run_with_failover(plan, &mut attempt).await {
                FailoverOutcome::Accepted(value) | FailoverOutcome::Rejected(value) => Ok(value),
                FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => Err(error),
                FailoverOutcome::NoAttempt => Err(anyhow::anyhow!("No TACACS+ server was eligible")),
            };
            let (
                conversation,
                first_reply,
                reply_outcome,
                server_budget,
                server_turn,
                turn_sent_at,
            ) = match outcome {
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
                        deadline
                            .check()
                            .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                        channel
                            .deliver_local_error(
                                &first_header,
                                reply_obfuscation,
                                advertise_single_connect,
                                GENERIC_UPSTREAM_ERROR,
                                deadline,
                            )
                            .await?;
                        return Ok(None);
                    }
                };

            if reply_outcome == ProxyReplyOutcome::Challenge {
                conversation.note_intermediate_reply().await;
            }
            channel
                .deliver_upstream_reply(
                    reply_obfuscation,
                    advertise_single_connect,
                    first_reply,
                    reply_outcome,
                    downstream_session_id,
                    deadline,
                )
                .await?;
            Ok(Some((
                conversation,
                admission_permit,
                state,
                reply_outcome,
                server_budget,
                server_turn,
                turn_sent_at,
            )))
        })
        .await
        .map_err(|elapsed| ProxyConnectionError::Upstream(elapsed.into()))??;

    let Some((
        mut conversation,
        admission_permit,
        mut state,
        reply_outcome,
        mut server_budget,
        server_turn,
        turn_sent_at,
    )) = initial
    else {
        return Ok(());
    };
    let paused_at = Instant::now();
    budget.finish_turn_at(initial_turn, paused_at);
    server_budget.finish_turn_at(server_turn, paused_at);

    match reply_outcome {
        ProxyReplyOutcome::TerminalDecision | ProxyReplyOutcome::TerminalError => {
            drop(admission_permit);
            let cleanup_server = server_budget.start_turn().deadline();
            complete_conversation(&mut conversation, deadline, cleanup_server).await;
            Ok(())
        }
        ProxyReplyOutcome::Unsupported(status) => {
            drop(admission_permit);
            let _noted = deadline.run(conversation.note_server_failure()).await;
            let cleanup_server = server_budget.start_turn().deadline();
            complete_conversation(&mut conversation, deadline, cleanup_server).await;
            log::warn!(
                "Closing the TACACS+ proxy session because reply status {status} is not supported"
            );
            Ok(())
        }
        ProxyReplyOutcome::Challenge => {
            drop(admission_permit);
            let idle_window =
                PromptIdleWindow::new(provider.prompt_idle_timeout(&routing), turn_sent_at);
            let result = run_pinned_proxy_session(
                downstream_session_id,
                &routing,
                provider,
                &mut conversation,
                channel,
                &mut budget,
                &mut server_budget,
                &mut state,
                idle_window,
            )
            .await;
            let cleanup_caller = budget.start_turn().deadline();
            let cleanup_server = server_budget.start_turn().deadline();
            complete_conversation(&mut conversation, cleanup_caller, cleanup_server).await;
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

        let turn_result = deadline
            .run(async {
                let continuation = match state.on_continue(&request.packet) {
                    Ok(continuation) => continuation,
                    Err(error) => {
                        log::warn!(
                            "Rejected an invalid continuing proxy request before upstream transmission: {error:#}"
                        );
                        channel
                            .deliver_validation_error(
                                request.packet.header(),
                                request.reply_obfuscation,
                                request.advertise_single_connect,
                                deadline,
                            )
                            .await?;
                        return Ok(false);
                    }
                };

                channel.mark_pending(&request);
                let SessionPacket {
                    packet: request_packet,
                    reply_obfuscation,
                    advertise_single_connect,
                } = request;
                let continuation_permit = match provider
                    .admit_continuation(routing, request_packet.body().len(), deadline)
                    .await
                {
                    Ok(permit) => permit,
                    Err(error) => {
                        log::warn!(
                            "Rejected a continuing proxy request before upstream transmission: {error}"
                        );
                        channel
                            .deliver_local_error(
                                request_packet.header(),
                                reply_obfuscation,
                                advertise_single_connect,
                                &error.to_string(),
                                deadline,
                            )
                            .await?;
                        return Ok(false);
                    }
                };

                let request_header = request_packet.header().clone();
                let upstream_packet = prepare_upstream_packet(request_packet, upstream_session_id);
                if continuation.is_abort {
                    channel.pending = None;
                    if let Err(error) = conversation.send_abort(upstream_packet).await {
                        log::warn!(
                            "Failed to forward TACACS+ authentication CONTINUE abort upstream: {:#}",
                            error.context("Failed to send TACACS+ abort packet")
                        );
                        deadline
                            .check()
                            .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                    }
                    drop(continuation_permit);
                    return Ok(false);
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
                        deadline
                            .check()
                            .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                        channel
                            .deliver_local_error(
                                &request_header,
                                reply_obfuscation,
                                advertise_single_connect,
                                GENERIC_UPSTREAM_ERROR,
                                deadline,
                            )
                            .await?;
                        return Ok(false);
                    }
                };

                let outcome = match state.on_reply(&reply_packet) {
                    Ok(outcome) => {
                        match outcome {
                            ProxyReplyOutcome::TerminalError => {
                                if !idle_window.upstream_may_have_expired() {
                                    conversation.note_server_error().await;
                                }
                            }
                            ProxyReplyOutcome::TerminalDecision => {
                                conversation.note_success().await;
                            }
                            ProxyReplyOutcome::Challenge => {
                                conversation.note_intermediate_reply().await;
                            }
                            ProxyReplyOutcome::Unsupported(_) => {}
                        }
                        outcome
                    }
                    Err(error) => {
                        conversation.note_server_failure().await;
                        log::warn!("A continuing TACACS+ proxy reply was invalid: {error:#}");
                        deadline
                            .check()
                            .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                        channel
                            .deliver_local_error(
                                &request_header,
                                reply_obfuscation,
                                advertise_single_connect,
                                GENERIC_UPSTREAM_ERROR,
                                deadline,
                            )
                            .await?;
                        return Ok(false);
                    }
                };

                channel
                    .deliver_upstream_reply(
                        reply_obfuscation,
                        advertise_single_connect,
                        reply_packet,
                        outcome,
                        downstream_session_id,
                        deadline,
                    )
                    .await?;
                drop(continuation_permit);

                match outcome {
                    ProxyReplyOutcome::Challenge => {
                        idle_window.turn_sent_at = current_turn_sent_at;
                        Ok(true)
                    }
                    ProxyReplyOutcome::TerminalDecision | ProxyReplyOutcome::TerminalError => {
                        Ok(false)
                    }
                    ProxyReplyOutcome::Unsupported(status) => {
                        conversation.note_server_failure().await;
                        log::warn!(
                            "Closing the TACACS+ proxy session because reply status {status} is not supported"
                        );
                        Ok(false)
                    }
                }
            })
            .await;

        let keep_continuing = match turn_result {
            Ok(result) => {
                let paused_at = Instant::now();
                budget.finish_turn_at(turn, paused_at);
                server_budget.finish_turn_at(server_turn, paused_at);
                result?
            }
            Err(elapsed) => {
                budget.exhaust();
                server_budget.exhaust();
                return Err(ProxyConnectionError::Upstream(elapsed.into()));
            }
        };
        if !keep_continuing {
            return Ok(());
        }
    }
    Ok(())
}

async fn send_proxy_reply(
    replies: &mpsc::Sender<SessionReply>,
    obfuscation: packet_io::DownstreamObfuscation,
    advertise_single_connect: bool,
    reply: Packet,
    downstream_session_id: u32,
    rewrite_id: bool,
    deadline: RequestDeadline,
) -> Result<(), ProxyConnectionError> {
    let mut flags = reply.header().flags;
    flags.set(
        tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        advertise_single_connect,
    );
    let reply = reply.with_flags(flags);
    let packet = if rewrite_id {
        rewrite_session_id(reply, downstream_session_id)
    } else {
        reply
    };
    let (delivered, delivery) = oneshot::channel();
    replies
        .send(SessionReply {
            packet,
            obfuscation,
            deadline,
            delivered: Some(delivered),
        })
        .await
        .map_err(|_| {
            ProxyConnectionError::Downstream(anyhow::anyhow!(
                "The downstream TACACS+ reply writer stopped"
            ))
        })?;
    delivery.await.map_err(|_| {
        ProxyConnectionError::Downstream(anyhow::anyhow!(
            "The downstream TACACS+ reply was not delivered"
        ))
    })
}
