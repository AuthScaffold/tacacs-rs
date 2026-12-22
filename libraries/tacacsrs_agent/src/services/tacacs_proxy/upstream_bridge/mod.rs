//! Server bridge for raw TACACS+ proxy connections.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use tacacsrs_networking::routed::EndpointConnector;
use tacacsrs_networking::FrameBodyLengthExceeded;
use tacacsrs_protocol::packet::PacketTrait;
use tacacsrs_secrets::SecretBytes;

use self::client_turn::{ClientTurnSender, TurnError, client_turn};
use self::conversation::{ProxyConversationProvider, UpstreamConversationProvider};
use self::downstream_writer::{SessionReply, run_downstream_writer};
use self::error::ProxyConnectionError;
use self::packet_io::DownstreamReader;
use self::session::{SessionChannel, SessionPacket, build_local_error_reply, run_proxy_session};
use crate::config::{PolicyService, PreparedProxyPolicy};
use crate::upstream::{OperationRouter, UpstreamAttempt};
use crate::upstream::manager::UpstreamManager;

mod client_turn;
mod conversation;
mod downstream_writer;
mod error;
mod error_reply;
mod packet_io;
mod session;
mod session_mapping;

const GENERIC_ADMISSION_ERROR: &str = "The TACACS+ proxy could not admit the request";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownstreamConnectionMode {
    Negotiating,
    Dedicated(u32),
    SingleConnect,
}

impl DownstreamConnectionMode {
    fn validate_session_id(self, session_id: u32) -> Result<(), ProxyConnectionError> {
        if let Self::Dedicated(expected_id) = self {
            if session_id != expected_id {
                return Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                    "TACACS+ proxy connection used session ID {session_id:#x} after it started session {expected_id:#x}"
                )));
            }
        }
        Ok(())
    }
}

/// Maps raw TACACS+ proxy streams to managed server sessions.
pub(super) struct UpstreamBridge<
    Connector: EndpointConnector = crate::upstream::NetworkUpstreamConnector,
> {
    upstream_manager: Arc<UpstreamManager<Connector>>,
}

impl<Connector: EndpointConnector> Clone for UpstreamBridge<Connector> {
    fn clone(&self) -> Self {
        Self {
            upstream_manager: self.upstream_manager.clone(),
        }
    }
}

impl<Connector: EndpointConnector> UpstreamBridge<Connector>
where
    Connector::Attempt: UpstreamAttempt,
{
    /// Creates a raw proxy bridge for the shared upstream manager.
    pub(super) fn new(upstream_manager: Arc<UpstreamManager<Connector>>) -> Self {
        Self { upstream_manager }
    }

    pub(super) async fn handle_connection<Stream>(
        &self,
        stream: Stream,
        peer_label: String,
        idle_timeout: Duration,
    ) -> anyhow::Result<()>
    where
        Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let transport = self.upstream_manager.proxy_transport_settings();
        let router =
            OperationRouter::new(Arc::clone(&self.upstream_manager), PolicyService::TacacsProxy);
        tracing::debug!(downstream.peer = %peer_label, "Accepted TACACS+ proxy client");
        match proxy_multiplexed_connection(
            stream,
            transport.read_timeout(),
            idle_timeout,
            downstream_obfuscation_key(transport.downstream_obfuscation())?,
            Arc::new(UpstreamConversationProvider::new(router)),
        )
        .await
        {
            Ok(()) => Ok(()),
            // Client resets, malformed frames, and idle timeouts are normal
            // client behavior. They are not agent faults.
            Err(ProxyConnectionError::Downstream(error)) => {
                tracing::debug!(
                    downstream.peer = %peer_label,
                    error = %format_args!("{error:#}"),
                    "Closed downstream TACACS+ proxy client connection"
                );
                Ok(())
            }
            Err(ProxyConnectionError::Upstream(error)) => Err(error),
        }
    }
}

fn downstream_obfuscation_key(
    downstream_obfuscation: &PreparedProxyPolicy,
) -> anyhow::Result<Option<SecretBytes>> {
    Ok(downstream_obfuscation
        .shared_secret()?
        .map(|secret| SecretBytes::new(secret.expose_secret().as_bytes().to_vec())))
}

async fn proxy_multiplexed_connection<Stream, Provider>(
    stream: Stream,
    timeout: Duration,
    idle_timeout: Duration,
    obfuscation_key: Option<SecretBytes>,
    provider: Arc<Provider>,
) -> Result<(), ProxyConnectionError>
where
    Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Provider: ProxyConversationProvider,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut downstream =
        DownstreamReader::new(reader, timeout, idle_timeout, obfuscation_key.clone());
    let (reply_sender, reply_receiver) = mpsc::channel(crate::config::default_proxy_reply_buffer());
    let writer_task = run_downstream_writer(writer, obfuscation_key, reply_receiver);
    tokio::pin!(writer_task);
    let mut writer_finished = false;
    let mut mode = DownstreamConnectionMode::Negotiating;
    let mut session_turns = HashMap::<u32, (ClientTurnSender, tokio::task::AbortHandle)>::new();
    let mut session_tasks = JoinSet::new();
    let mut drain_siblings = false;
    // The writer is FIFO, so completion of the newest local reply covers all earlier ones.
    let mut pending_local_write = None;

    let mut result = loop {
        let connection_active = !session_tasks.is_empty() || pending_local_write.is_some();
        tokio::select! {
            biased;
            writer_result = &mut writer_task => {
                writer_finished = true;
                break writer_result;
            }
            _ = futures_util::future::OptionFuture::from(pending_local_write.as_mut()), if pending_local_write.is_some() => {
                pending_local_write = None;
            }
            session_result = session_tasks.join_next(), if !session_tasks.is_empty() => {
                let Some(session_result) = session_result else { continue };
                match session_result {
                    Ok((session_id, Ok(()))) => {
                        session_turns.remove(&session_id);
                        if matches!(mode, DownstreamConnectionMode::Dedicated(_)) {
                            break Ok(());
                        }
                    }
                    Ok((session_id, Err(ProxyConnectionError::Upstream(error)))) => {
                        // One failed session must not end the other sessions
                        // that share a single-connect connection.
                        session_turns.remove(&session_id);
                        tracing::debug!(
                            error = %format_args!("{error:#}"),
                            "Ended TACACS+ proxy session without a reply"
                        );
                        if matches!(mode, DownstreamConnectionMode::Dedicated(_)) {
                            break Ok(());
                        }
                    }
                    Ok((session_id, Err(error))) => {
                        session_turns.remove(&session_id);
                        break Err(error);
                    }
                    Err(error) => {
                        break Err(ProxyConnectionError::Upstream(
                            anyhow::Error::new(error).context("The server TACACS+ session task failed"),
                        ));
                    }
                }
            }
            packet_result = downstream.next_packet(connection_active, || provider.max_packet_body_length()) => {
                let received = match packet_result {
                    Ok(Some(packet)) => packet,
                    Ok(None) => {
                        tracing::debug!(
                            in_flight_sessions = session_tasks.len(),
                            "Downstream TACACS+ proxy client closed connection"
                        );
                        break Ok(());
                    }
                    Err(ProxyConnectionError::Downstream(error)) => {
                        let oversized = match error.downcast::<FrameBodyLengthExceeded>() {
                            Ok(oversized) => oversized,
                            Err(error) => break Err(ProxyConnectionError::Downstream(error)),
                        };
                        let session_id = oversized.header.session_id;
                        if let Err(error) = mode.validate_session_id(session_id) {
                            break Err(error);
                        }
                        drain_siblings = session_turns.keys().any(|id| *id != session_id);
                        // Size rejection cannot bypass session ownership or
                        // generate a second reply while a client turn is closed.
                        let operation = crate::upstream::OperationKind::try_from(
                            oversized.header.tacacs_type,
                        ).expect("each packet type maps to an operation");
                        provider.record_local_rejection(
                            operation,
                            provider.current_generation(),
                            tacacsrs_logging::FaultCode::AdmissionBodyTooLarge,
                            &oversized,
                        );
                        let (ingress, possible_abort) = if let Some((turn, task)) = session_turns.get(&session_id) {
                            let claim = turn.claim_open_for_error(oversized.header.seq_no);
                            task.abort();
                            match claim {
                                Ok(claim) => claim,
                                Err(error) => {
                                    break Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                                        "Downstream TACACS+ session {session_id:#x} {error}"
                                    )));
                                }
                            }
                        } else {
                            (None, true)
                        };
                        // No more complete requests can arrive. End parked prompts
                        // now, including any that open while the prefix is pending.
                        session_turns.clear();
                        let abort = if possible_abort {
                            tokio::select! {
                                result = &mut writer_task => {
                                    writer_finished = true;
                                    break result;
                                }
                                abort = downstream.oversized_is_abort(&oversized.header) => abort,
                            }
                        } else {
                            Ok(false)
                        };
                        match abort {
                            Ok(true) => {
                                drop(ingress);
                                break Ok(());
                            }
                            Ok(false) => {}
                            Err(error) => {
                                if let Some(ingress) = ingress {
                                    ingress.fail(false, false);
                                }
                                break Err(ProxyConnectionError::Downstream(error));
                            }
                        }
                        let ingress = ingress.or_else(|| provider.start_ingress(operation));
                        let flags = oversized.header.flags;
                        let obfuscation = if flags.contains(
                            tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                        ) {
                            packet_io::DownstreamObfuscation::Unobfuscated
                        } else {
                            packet_io::DownstreamObfuscation::Obfuscated
                        };
                        let reply_deadline = match tacacsrs_networking::RequestDeadline::after(timeout) {
                            Ok(deadline) => deadline,
                            Err(error) => {
                                if let Some(ingress) = ingress {
                                    ingress.fail(false, false);
                                }
                                break Err(ProxyConnectionError::Upstream(error));
                            }
                        };
                        if let Err(error) = queue_local_error_reply(
                            &reply_sender,
                            &mut pending_local_write,
                            &oversized.header,
                            obfuscation,
                            "TACACS+ request body exceeds the configured maximum",
                            reply_deadline,
                            ingress,
                        ) {
                            break Err(error);
                        }
                        // The oversized body remains unread, so the connection cannot be reused.
                        break Ok(());
                    }
                    Err(error) => break Err(error),
                };
                let session_id = received.packet.header().session_id;
                let packet = SessionPacket {
                    advertise_single_connect: received.packet.header().flags.contains(
                        tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    ),
                    packet: received.packet,
                    reply_obfuscation: received.reply_obfuscation,
                };

                if let Err(error) = mode.validate_session_id(session_id) {
                    break Err(error);
                }
                match mode {
                    DownstreamConnectionMode::Negotiating => {
                        mode = if packet.advertise_single_connect {
                            DownstreamConnectionMode::SingleConnect
                        } else {
                            DownstreamConnectionMode::Dedicated(session_id)
                        };
                    }
                    DownstreamConnectionMode::Dedicated(_) | DownstreamConnectionMode::SingleConnect => {}
                }

                if let Some((turn, _)) = session_turns.get(&session_id) {
                    match turn.deliver(packet) {
                        Ok(()) => {}
                        Err(error @ TurnError::OutOfTurn) => {
                            break Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                                "Downstream TACACS+ session {session_id:#x} {error}",
                            )));
                        }
                        Err(TurnError::SessionEnded) => {
                            if tracing::enabled!(tracing::Level::DEBUG) {
                                tracing::debug!(
                                    session_id = %tacacsrs_protocol::header::wire_correlation(session_id),
                                    "Discarded late packet for ended TACACS+ proxy session"
                                );
                            }
                        }
                    }
                    continue;
                }

                let operation = crate::upstream::OperationKind::try_from(packet.packet.header().tacacs_type)
                    .expect("each packet type maps to an operation");
                if packet.is_abort() {
                    provider.record_local_rejection(
                        operation,
                        provider.current_generation(),
                        tacacsrs_logging::FaultCode::InvalidClientRequest,
                        &"ABORT did not match a live TACACS+ proxy session",
                    );
                    if matches!(mode, DownstreamConnectionMode::Dedicated(_)) {
                        break Ok(());
                    }
                    continue;
                }
                let ingress = provider.start_ingress(operation);
                if session_turns.len() >= provider.max_sessions_per_connection() {
                    tracing::debug!("TACACS+ proxy connection reached its concurrent session limit");
                    let reply_deadline = match tacacsrs_networking::RequestDeadline::after(timeout) {
                        Ok(deadline) => deadline,
                        Err(error) => {
                            if let Some(ingress) = ingress {
                                ingress.fail(false, false);
                            }
                            break Err(ProxyConnectionError::Upstream(error));
                        }
                    };
                    if let Err(error) = queue_local_error_reply(
                        &reply_sender,
                        &mut pending_local_write,
                        packet.packet.header(),
                        packet.reply_obfuscation,
                        "The TACACS+ proxy connection reached its concurrent session limit",
                        reply_deadline,
                        ingress,
                    ) {
                        break Err(error);
                    }
                    continue;
                }
                let routing = provider.capture_request(operation);
                let reservation = match provider.reserve(&routing, packet.packet.body().len()) {
                    Ok(reservation) => reservation,
                    Err(error) => {
                        provider.record_local_rejection(
                            operation,
                            provider.generation(&routing),
                            crate::upstream::telemetry::classify_admission_fault(&error),
                            &error,
                        );
                        let reply_deadline = tacacsrs_networking::RequestDeadline::after(timeout)
                            .unwrap_or_else(|_| provider.deadline(&routing));
                        if let Err(error) = queue_local_error_reply(
                            &reply_sender,
                            &mut pending_local_write,
                            packet.packet.header(),
                            packet.reply_obfuscation,
                            GENERIC_ADMISSION_ERROR,
                            reply_deadline,
                            ingress,
                        ) {
                            break Err(error);
                        }
                        if matches!(mode, DownstreamConnectionMode::Dedicated(_)) {
                            break Ok(());
                        }
                        continue;
                    }
                };
                let (turn_sender, turn_receiver) = client_turn(provider.prompt_idle_timeout(&routing));
                let provider = Arc::clone(&provider);
                let reply_sender = reply_sender.clone();
                let task = session_tasks.spawn(async move {
                    let result = run_proxy_session(
                        timeout,
                        provider.as_ref(),
                        routing,
                        reservation,
                        packet,
                        SessionChannel::new(turn_receiver, reply_sender).observe(ingress),
                    )
                    .await;
                    (session_id, result)
                });
                session_turns.insert(session_id, (turn_sender, task));
            }
        }
    };

    drop(session_turns);
    if drain_siblings && !writer_finished {
        while !session_tasks.is_empty() {
            tokio::select! {
                write = &mut writer_task => {
                    writer_finished = true;
                    result = result.and(write);
                    break;
                }
                joined = session_tasks.join_next() => match joined {
                    Some(Err(error)) if !error.is_cancelled() => {
                        result = result.and(Err(ProxyConnectionError::Upstream(error.into())));
                    }
                    Some(Ok((_, Err(error @ ProxyConnectionError::Downstream(_))))) => {
                        result = result.and(Err(error));
                    }
                    _ => {}
                }
            }
        }
    }
    session_tasks.shutdown().await;
    drop(reply_sender);
    if !writer_finished {
        // A failed read must not truncate a sibling reply already being written.
        let write_result = writer_task.await;
        if result.is_ok() {
            result = write_result;
        }
    }
    result
}

fn queue_local_error_reply(
    reply_sender: &mpsc::Sender<SessionReply>,
    pending: &mut Option<oneshot::Receiver<()>>,
    header: &tacacsrs_protocol::header::Header,
    obfuscation: packet_io::DownstreamObfuscation,
    message: &str,
    deadline: tacacsrs_networking::RequestDeadline,
    ingress: Option<crate::upstream::ingress::IngressRequest>,
) -> Result<(), ProxyConnectionError> {
    let Some(mut reply) = build_local_error_reply(header, message) else {
        if let Some(ingress) = ingress {
            ingress.fail(false, false);
        }
        return Ok(());
    };
    if header
        .flags
        .contains(tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG)
    {
        let mut flags = reply.header().flags;
        flags.insert(tacacsrs_protocol::enumerations::TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG);
        reply = reply.with_flags(flags);
    }
    let (done, completion) = oneshot::channel();
    reply_sender
        .try_send(
            SessionReply::new(reply, obfuscation, deadline).with_untracked_error(ingress, done),
        )
        .map_err(|rejected| {
            rejected.into_inner().fail_rejected();
            ProxyConnectionError::Downstream(anyhow::anyhow!(
                "The downstream TACACS+ reply queue is full"
            ))
        })?;
    *pending = Some(completion);
    Ok(())
}

#[cfg(test)]
mod tests;
