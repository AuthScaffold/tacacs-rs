//! Per-session admission, routing, retry, and pinning.
//!
//! The proxy retries only its first packet. Once a server returns a valid
//! reply, the session pins that conversation. A multi-packet authentication
//! exchange cannot move to another server without losing protocol state.
//!
//! This module does not read the failover strategy. It builds one
//! [`tacacsrs_networking::retry::FailoverPlan`] and gives one [`ProxyAttempt`] to the
//! shared failover executor.

use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};
use tacacsrs_networking::{InvalidConversationRequest, RequestDeadline};
use tacacsrs_networking::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, run_with_failover,
};
use tokio::sync::{mpsc, oneshot};

use super::error::ProxyConnectionError;
use super::conversation::{ProxyConversation, ProxyConversationProvider};
use super::error_reply::local_error_reply;
use super::packet_io;
use super::reply_action::{ReplyAction, is_error_reply, reply_action};
use super::request_validation::{validate_continuation_request, validate_initial_request};
use super::session_mapping::{prepare_upstream_packet, rewrite_session_id};
use crate::upstream::OperationKind;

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

/// The first proxy packet, which is the only packet failover can replay.
struct ProxyAttempt<'session, Provider: ProxyConversationProvider> {
    provider: &'session Provider,
    routing: &'session Provider::Request,
    operation: OperationKind,
    deadline: RequestDeadline,
    /// Held only while another attempt can still replay this packet.
    request: Option<Packet>,
    max_attempts: usize,
}

#[async_trait]
impl<Provider> FailoverAttempt for ProxyAttempt<'_, Provider>
where
    Provider: ProxyConversationProvider,
{
    type Value = (Provider::Conversation, Packet, tokio::time::Instant);
    type Error = anyhow::Error;

    async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error> {
        log::debug!(
            "Sending the first proxy {} packet upstream (attempt {})",
            self.operation.name(),
            attempt_index + 1,
        );
        let mut conversation = match self.provider.open_conversation(self.routing).await {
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
            complete_conversation(&mut conversation, self.deadline).await;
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
        let turn_sent_at = tokio::time::Instant::now();
        let (reply, rejected) = match proxy_round_trip(&mut conversation, upstream_packet).await {
            Ok(result) => result,
            Err(error) => {
                complete_conversation(&mut conversation, self.deadline).await;
                if error.is::<InvalidConversationRequest>() {
                    return Attempt::Aborted(error);
                }
                return Attempt::Failed {
                    error,
                    disposition: AttemptDisposition::OutcomeUnknown,
                };
            }
        };

        if rejected {
            Attempt::Rejected((conversation, reply, turn_sent_at))
        } else {
            Attempt::Accepted((conversation, reply, turn_sent_at))
        }
    }

    async fn discard(&mut self, value: Self::Value) {
        let (mut conversation, _reply, _turn_sent_at) = value;
        complete_conversation(&mut conversation, self.deadline).await;
    }
}

async fn complete_conversation<Conversation: ProxyConversation>(
    conversation: &mut Conversation,
    deadline: RequestDeadline,
) {
    conversation.set_deadline(deadline);
    let _completed = deadline.run(conversation.complete()).await;
}

async fn proxy_round_trip(
    conversation: &mut impl ProxyConversation,
    packet: Packet,
) -> anyhow::Result<(Packet, bool)> {
    let reply = conversation
        .round_trip(packet)
        .await
        .context("Failed to complete a TACACS+ server round trip")?;
    let rejected = is_error_reply(&reply).context("Invalid TACACS+ upstream ERROR reply");
    if matches!(rejected, Ok(false)) {
        conversation.note_success().await;
    } else {
        conversation.note_server_failure().await;
    }
    Ok((reply, rejected?))
}

async fn continuation_round_trip(
    conversation: &mut impl ProxyConversation,
    packet: Packet,
    previous_turn_sent_at: tokio::time::Instant,
    prompt_idle_timeout: Duration,
) -> anyhow::Result<Packet> {
    let reply = conversation
        .round_trip(packet)
        .await
        .context("Failed to complete a TACACS+ server round trip")?;
    match is_error_reply(&reply).context("Invalid TACACS+ upstream ERROR reply") {
        Ok(false) => {
            conversation.note_success().await;
            Ok(reply)
        }
        Ok(true) => {
            if previous_turn_sent_at.elapsed() < prompt_idle_timeout {
                conversation.note_server_failure().await;
            }
            Ok(reply)
        }
        Err(error) => {
            conversation.note_server_failure().await;
            Err(error)
        }
    }
}

pub(super) async fn run_proxy_session<Provider>(
    downstream_session_id: u32,
    timeout: Duration,
    provider: &Provider,
    routing: Provider::Request,
    reservation: Provider::Reservation,
    packets: mpsc::Receiver<SessionPacket>,
    replies: mpsc::Sender<SessionReply>,
) -> Result<(), ProxyConnectionError>
where
    Provider: ProxyConversationProvider,
{
    let mut channel = SessionChannel {
        packets,
        replies,
        pending: None,
    };
    let result = run_captured_proxy_session(
        downstream_session_id,
        provider,
        routing,
        reservation,
        &mut channel,
    )
    .await;
    let elapsed = match result {
        Err(ProxyConnectionError::Upstream(error))
            if error.is::<tacacsrs_networking::DeadlineElapsed>() =>
        {
            tacacsrs_networking::DeadlineElapsed
        }
        result => return result,
    };
    let correlation = tacacsrs_protocol::header::wire_correlation(downstream_session_id);
    let Some(request) = channel.pending else {
        log::info!(
            "Ended TACACS+ proxy session {correlation} while it waited for the client: {elapsed}"
        );
        return Ok(());
    };
    log::warn!("TACACS+ proxy session {correlation} did not complete a request: {elapsed}");
    // The request deadline has expired, so the reply uses the downstream
    // write budget instead.
    let write_deadline =
        RequestDeadline::after(timeout).map_err(ProxyConnectionError::Downstream)?;
    send_local_error(
        &channel.replies,
        &request.header,
        request.obfuscation,
        request.advertise_single_connect,
        write_deadline,
    )
    .await
}

/// The downstream side of one proxy session.
struct SessionChannel {
    packets: mpsc::Receiver<SessionPacket>,
    replies: mpsc::Sender<SessionReply>,
    /// The request that does not have a reply yet.
    pending: Option<PendingRequest>,
}

/// A downstream request that does not have a reply yet.
struct PendingRequest {
    header: Header,
    obfuscation: packet_io::DownstreamObfuscation,
    advertise_single_connect: bool,
}

impl PendingRequest {
    fn new(packet: &SessionPacket) -> Self {
        Self {
            header: packet.packet.header().clone(),
            obfuscation: packet.reply_obfuscation,
            advertise_single_connect: packet.advertise_single_connect,
        }
    }
}

async fn run_captured_proxy_session<Provider: ProxyConversationProvider>(
    downstream_session_id: u32,
    provider: &Provider,
    routing: Provider::Request,
    reservation: Provider::Reservation,
    channel: &mut SessionChannel,
) -> Result<(), ProxyConnectionError> {
    let initial_deadline = provider.deadline(&routing);
    let initial_turn = initial_deadline
        .run(async {
            let Some(first_request) = channel.packets.recv().await else {
                return Ok(None);
            };
            let operation = OperationKind::try_from(first_request.packet.header().tacacs_type)
                .expect("each TACACS+ packet type maps to an operation");
            if let Err(error) = validate_initial_request(&first_request.packet) {
                log::warn!(
                    "Rejected an invalid local proxy {} request before upstream routing: {error:#}",
                    operation.name()
                );
                drop(reservation);
                send_local_validation_error(
                    &channel.replies,
                    first_request.packet.header(),
                    first_request.reply_obfuscation,
                    first_request.advertise_single_connect,
                    initial_deadline,
                )
                .await?;
                return Ok(None);
            }
            channel.pending = Some(PendingRequest::new(&first_request));
            let admission_permit = match provider.admit(&routing, reservation).await {
                Ok(permit) => permit,
                Err(error) => {
                    log::warn!(
                        "Rejected a local proxy {} request before upstream routing: {error}",
                        operation.name()
                    );
                    channel.pending = None;
                    let reply =
                        local_error_reply(first_request.packet.header(), &error.to_string())
                            .map_err(ProxyConnectionError::Downstream)?;
                    send_proxy_reply(
                        &channel.replies,
                        first_request.reply_obfuscation,
                        first_request.advertise_single_connect,
                        reply,
                        downstream_session_id,
                        false,
                        initial_deadline,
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
                operation,
                deadline: initial_deadline,
                request: Some(first_packet),
                max_attempts,
            };
            let failure = match run_with_failover(plan, &mut attempt).await {
                FailoverOutcome::Accepted(value) | FailoverOutcome::Rejected(value) => Ok(value),
                FailoverOutcome::Failed(error) | FailoverOutcome::Aborted(error) => Err(error),
                FailoverOutcome::NoAttempt => {
                    Err(anyhow::anyhow!("No TACACS+ server was eligible"))
                }
            };
            let (conversation, first_reply, turn_sent_at) = match failure {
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
                    initial_deadline
                        .check()
                        .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                    channel.pending = None;
                    send_local_error(
                        &channel.replies,
                        &first_header,
                        reply_obfuscation,
                        advertise_single_connect,
                        initial_deadline,
                    )
                    .await?;
                    return Ok(None);
                }
            };

            let action = reply_action(&first_reply);
            channel.pending = None;
            send_proxy_reply(
                &channel.replies,
                reply_obfuscation,
                advertise_single_connect,
                first_reply,
                downstream_session_id,
                true,
                initial_deadline,
            )
            .await?;
            Ok(Some((conversation, admission_permit, action, turn_sent_at)))
        })
        .await
        .map_err(|elapsed| ProxyConnectionError::Upstream(elapsed.into()))??;

    let Some((mut conversation, admission_permit, action, turn_sent_at)) = initial_turn else {
        return Ok(());
    };

    match action {
        ReplyAction::Complete => {
            drop(admission_permit);
            complete_conversation(&mut conversation, initial_deadline).await;
            Ok(())
        }
        ReplyAction::Unsupported(status) => {
            drop(admission_permit);
            let _noted = initial_deadline
                .run(conversation.note_server_failure())
                .await;
            complete_conversation(&mut conversation, initial_deadline).await;
            log::warn!(
                "Closing the TACACS+ proxy session because reply status {status} is not supported"
            );
            Ok(())
        }
        ReplyAction::Continue => {
            let mut remaining_active = initial_deadline.remaining();
            // Release upstream admission and pause the active request budget
            // while waiting on downstream client input.
            drop(admission_permit);
            let result = run_pinned_proxy_session(
                downstream_session_id,
                &routing,
                provider,
                &mut conversation,
                channel,
                &mut remaining_active,
                turn_sent_at,
            )
            .await;
            let cleanup_deadline = provider.resume_deadline(&routing, remaining_active);
            complete_conversation(&mut conversation, cleanup_deadline).await;
            result
        }
    }
}

async fn run_pinned_proxy_session<Conversation, Provider>(
    downstream_session_id: u32,
    routing: &Provider::Request,
    provider: &Provider,
    conversation: &mut Conversation,
    channel: &mut SessionChannel,
    remaining_active: &mut Duration,
    mut last_turn_sent_at: tokio::time::Instant,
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
    let prompt_idle_timeout = provider.prompt_idle_timeout(routing);
    let mut expected_seq_no = Some(3_u8);
    loop {
        let wait_started = tokio::time::Instant::now();
        let request = match tokio::time::timeout(prompt_idle_timeout, channel.packets.recv()).await
        {
            Ok(Some(request)) => request,
            Ok(None) => return Ok(()),
            Err(_) => {
                let correlation =
                    tacacsrs_protocol::header::wire_correlation(downstream_session_id);
                log::info!(
                    "Ended TACACS+ proxy session {correlation} after {prompt_idle_timeout:?} without client input"
                );
                return Ok(());
            }
        };
        conversation.note_client_wait(wait_started.elapsed());
        let active_deadline = provider.resume_deadline(routing, *remaining_active);
        conversation.set_deadline(active_deadline);
        let SessionPacket {
            packet: request_packet,
            reply_obfuscation,
            advertise_single_connect,
        } = request;

        let turn_result = active_deadline
            .run(async {
                let continuation = match validate_continuation_request(
                    &request_packet,
                    expected_seq_no,
                ) {
                    Ok(continuation) => continuation,
                    Err(error) => {
                        log::warn!(
                            "Rejected an invalid continuing proxy request before upstream transmission: {error:#}"
                        );
                        send_local_validation_error(
                            &channel.replies,
                            request_packet.header(),
                            reply_obfuscation,
                            advertise_single_connect,
                            active_deadline,
                        )
                        .await?;
                        return Ok(false);
                    }
                };
                channel.pending = Some(PendingRequest {
                    header: request_packet.header().clone(),
                    obfuscation: reply_obfuscation,
                    advertise_single_connect,
                });
                let continuation_permit = match provider
                    .admit_continuation(routing, request_packet.body().len(), active_deadline)
                    .await
                {
                    Ok(permit) => permit,
                    Err(error) => {
                        log::warn!(
                            "Rejected a continuing proxy request before upstream transmission: {error}"
                        );
                        channel.pending = None;
                        if request_packet.header().seq_no != u8::MAX {
                            let reply =
                                local_error_reply(request_packet.header(), &error.to_string())
                                    .map_err(ProxyConnectionError::Downstream)?;
                            send_proxy_reply(
                                &channel.replies,
                                reply_obfuscation,
                                advertise_single_connect,
                                reply,
                                downstream_session_id,
                                false,
                                active_deadline,
                            )
                            .await?;
                        }
                        return Ok(false);
                    }
                };
                let request_header = request_packet.header().clone();
                let is_abort = continuation
                    .flags
                    .contains(TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT);
                let upstream_packet = prepare_upstream_packet(request_packet, upstream_session_id);
                if is_abort {
                    channel.pending = None;
                    match conversation.send_abort(upstream_packet).await {
                        Ok(()) => conversation.note_success().await,
                        Err(error) => {
                            log::warn!(
                                "Failed to forward TACACS+ authentication CONTINUE abort upstream: {:#}",
                                error.context("Failed to send TACACS+ abort packet")
                            );
                            active_deadline
                                .check()
                                .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                        }
                    }
                    drop(continuation_permit);
                    return Ok(false);
                }
                let current_turn_sent_at = tokio::time::Instant::now();
                let upstream_reply = match continuation_round_trip(
                    conversation,
                    upstream_packet,
                    last_turn_sent_at,
                    prompt_idle_timeout,
                )
                .await
                {
                    Ok(reply) => reply,
                    Err(error) => {
                        log::warn!("A continuing TACACS+ proxy round trip failed: {error:#}");
                        active_deadline
                            .check()
                            .map_err(|error| ProxyConnectionError::Upstream(error.into()))?;
                        channel.pending = None;
                        send_local_error(
                            &channel.replies,
                            &request_header,
                            reply_obfuscation,
                            advertise_single_connect,
                            active_deadline,
                        )
                        .await?;
                        return Ok(false);
                    }
                };
                let action = reply_action(&upstream_reply);
                channel.pending = None;
                send_proxy_reply(
                    &channel.replies,
                    reply_obfuscation,
                    advertise_single_connect,
                    upstream_reply,
                    downstream_session_id,
                    true,
                    active_deadline,
                )
                .await?;
                drop(continuation_permit);

                match action {
                    ReplyAction::Continue => {
                        last_turn_sent_at = current_turn_sent_at;
                        expected_seq_no = expected_seq_no
                            .and_then(|seq| seq.checked_add(2))
                            .filter(|seq| *seq < u8::MAX);
                        Ok(true)
                    }
                    ReplyAction::Complete => Ok(false),
                    ReplyAction::Unsupported(status) => {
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
                *remaining_active = active_deadline.remaining();
                result?
            }
            Err(elapsed) => {
                *remaining_active = Duration::ZERO;
                return Err(ProxyConnectionError::Upstream(elapsed.into()));
            }
        };

        if !keep_continuing {
            return Ok(());
        }
    }
}

async fn send_local_validation_error(
    replies: &mpsc::Sender<SessionReply>,
    request: &Header,
    obfuscation: packet_io::DownstreamObfuscation,
    advertise_single_connect: bool,
    deadline: RequestDeadline,
) -> Result<(), ProxyConnectionError> {
    if request.seq_no == u8::MAX {
        return Ok(());
    }
    let reply = local_error_reply(request, "Invalid TACACS+ proxy request")
        .map_err(ProxyConnectionError::Downstream)?;
    send_proxy_reply(
        replies,
        obfuscation,
        advertise_single_connect,
        reply,
        request.session_id,
        false,
        deadline,
    )
    .await
}

/// Sends a local `ERROR` reply when no server completed a request.
///
/// RFC 8907 section 4.4 directs the client to treat this reply as if it could
/// not reach the server, and to try its backup servers. The message is generic
/// so that it does not disclose upstream details. The failure is logged.
async fn send_local_error(
    replies: &mpsc::Sender<SessionReply>,
    request: &Header,
    obfuscation: packet_io::DownstreamObfuscation,
    advertise_single_connect: bool,
    deadline: RequestDeadline,
) -> Result<(), ProxyConnectionError> {
    if request.seq_no == u8::MAX {
        return Ok(());
    }
    let reply = local_error_reply(request, "No TACACS+ server completed the request")
        .map_err(ProxyConnectionError::Downstream)?;
    send_proxy_reply(
        replies,
        obfuscation,
        advertise_single_connect,
        reply,
        request.session_id,
        false,
        deadline,
    )
    .await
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
