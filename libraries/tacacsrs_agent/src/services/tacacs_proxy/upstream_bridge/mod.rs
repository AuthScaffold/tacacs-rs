//! Server bridge for raw TACACS+ proxy connections.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

#[cfg(test)]
use tacacsrs_networking::PacketWriter;
use tacacsrs_networking::routed::EndpointConnector;
use tacacsrs_networking::FrameBodyLengthExceeded;
use tacacsrs_protocol::packet::PacketTrait;
use tacacsrs_secrets::SecretBytes;

use self::client_turn::{ClientTurnSender, TurnError, client_turn};
#[cfg(test)]
use self::conversation::ProxyConversation;
use self::conversation::{ProxyConversationProvider, UpstreamConversationProvider};
use self::downstream_writer::{SessionReply, run_downstream_writer};
use self::error::ProxyConnectionError;
use self::packet_io::DownstreamReader;
#[cfg(test)]
use self::packet_io::write_downstream_packet;
use self::session::{SessionChannel, SessionPacket, build_local_error_reply, run_proxy_session};
#[cfg(test)]
use self::session_mapping::{prepare_upstream_packet, rewrite_session_id};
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
    obfuscation_key: Option<SecretBytes>,
    provider: Arc<Provider>,
) -> Result<(), ProxyConnectionError>
where
    Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    Provider: ProxyConversationProvider,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut downstream = DownstreamReader::new(reader, timeout, obfuscation_key.clone());
    let (reply_sender, reply_receiver) = mpsc::channel(crate::config::default_proxy_reply_buffer());
    let writer_task = run_downstream_writer(writer, obfuscation_key, reply_receiver);
    tokio::pin!(writer_task);
    let mut writer_finished = false;
    let mut mode = DownstreamConnectionMode::Negotiating;
    let mut session_turns = HashMap::<u32, (ClientTurnSender, tokio::task::AbortHandle)>::new();
    let mut session_tasks = JoinSet::new();
    let mut drain_siblings = false;

    let mut result = loop {
        let sessions_in_flight = !session_tasks.is_empty();
        tokio::select! {
            biased;
            writer_result = &mut writer_task => {
                writer_finished = true;
                break writer_result;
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
            packet_result = downstream.next_packet(sessions_in_flight, || provider.max_packet_body_length()) => {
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
                let (turn_sender, turn_receiver) = client_turn();
                let provider = Arc::clone(&provider);
                let reply_sender = reply_sender.clone();
                let task = session_tasks.spawn(async move {
                    let result = run_proxy_session(
                        session_id,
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
    reply_sender
        .try_send(SessionReply::new(reply, obfuscation, deadline).with_untracked_error(ingress))
        .map_err(|rejected| {
            rejected.into_inner().fail_rejected();
            ProxyConnectionError::Downstream(anyhow::anyhow!(
                "The downstream TACACS+ reply queue is full"
            ))
        })
}

#[cfg(test)]
async fn proxy_connection_with_conversation<Stream, Conversation>(
    stream: Stream,
    timeout: Duration,
    obfuscation_key: Option<SecretBytes>,
    upstream_conversation: &mut Conversation,
) -> Result<(), ProxyConnectionError>
where
    Stream: AsyncRead + AsyncWrite + Unpin + Send,
    Conversation: ProxyConversation + ?Sized,
{
    let writer = PacketWriter::new(obfuscation_key.clone());
    let (reader, mut write_half) = tokio::io::split(stream);
    let mut downstream = DownstreamReader::new(reader, timeout, obfuscation_key);
    let result = proxy_connection_loop(
        &mut downstream,
        &mut write_half,
        timeout,
        &writer,
        upstream_conversation,
    )
    .await;

    upstream_conversation.complete().await;
    result
}

#[cfg(test)]
async fn proxy_connection_loop<Reader, Writer, Conversation>(
    downstream: &mut DownstreamReader<Reader>,
    stream: &mut Writer,
    timeout: Duration,
    writer: &PacketWriter,
    upstream_conversation: &mut Conversation,
) -> Result<(), ProxyConnectionError>
where
    Reader: AsyncRead + Unpin + Send,
    Writer: AsyncWrite + Unpin + Send,
    Conversation: ProxyConversation + ?Sized,
{
    let mut downstream_session_id = None;
    let upstream_session_id = upstream_conversation.session_id().ok_or_else(|| {
        ProxyConnectionError::Upstream(anyhow::anyhow!(
            "The TACACS+ server session completed before the proxy session started"
        ))
    })?;

    loop {
        let max_body_length = crate::RuntimePolicy::default().max_packet_body_length();
        let downstream_packet = match downstream.next_packet(false, || max_body_length).await {
            Ok(Some(packet)) => packet,
            Ok(None) => return Ok(()),
            Err(error) => return Err(error),
        };
        let downstream_reply_obfuscation = downstream_packet.reply_obfuscation;
        let downstream_packet = downstream_packet.packet;

        let packet_session_id = downstream_packet.header().session_id;
        match downstream_session_id {
            Some(expected) if expected != packet_session_id => {
                return Err(ProxyConnectionError::Downstream(anyhow::anyhow!(
                    "TACACS+ proxy connection used session ID {packet_session_id:#x} after it started session {expected:#x}"
                )));
            }
            Some(_) => {}
            None => {
                downstream_session_id = Some(packet_session_id);
            }
        }

        let downstream_session_id =
            downstream_session_id.expect("the downstream session ID must be set");
        let upstream_packet = prepare_upstream_packet(downstream_packet, upstream_session_id);

        let upstream_reply =
            tokio::time::timeout(timeout, upstream_conversation.round_trip(upstream_packet))
                .await
                .map_err(|_| {
                    ProxyConnectionError::Upstream(anyhow::anyhow!(
                        "The TACACS+ server did not complete a round trip within {timeout:?}"
                    ))
                })?
                .map_err(|error| {
                    ProxyConnectionError::Upstream(
                        error.context("Failed to complete a TACACS+ server round trip"),
                    )
                })?;

        let action = tacacsrs_protocol::proxy_session::classify_reply_packet(&upstream_reply);
        let downstream_reply = rewrite_session_id(upstream_reply, downstream_session_id);
        write_downstream_packet(writer, stream, downstream_reply, downstream_reply_obfuscation)
            .await?;

        match action {
            Some(tacacsrs_protocol::proxy_session::ReplyClassification::Challenge) => {}
            Some(tacacsrs_protocol::proxy_session::ReplyClassification::Terminal(_)) => {
                return Ok(());
            }
            None => {
                tracing::warn!(
                    event = "proxy.reply.invalid",
                    code = tacacsrs_logging::FaultCode::ProtocolReplyInvalid.as_str(),
                    "Closing TACACS+ proxy session because reply classification is invalid"
                );
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    mod abort_admission;

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::authentication::reply::AuthenticationReply;
    use tacacsrs_protocol::enumerations::{
        TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_networking::{FrameDecoder, FramePolicy};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Mutex;

    use super::*;
    use crate::config::{FailoverStrategy, OperationPolicies, PolicyService, RuntimePolicy};
    use crate::upstream::{AdmissionError, AdmissionPermit, OperationKind};
    use tacacsrs_networking::retry::FailoverPlan;

    #[derive(Default)]
    pub(super) struct FakeProxySession {
        complete: AtomicBool,
        received_packets: Arc<Mutex<Vec<Packet>>>,
        replies: Mutex<VecDeque<Packet>>,
        session_id: u32,
        reply_delay: Duration,
        stall_after_replies: bool,
        stall_complete: bool,
        completing: Option<Arc<tokio::sync::Notify>>,
        completions: Option<Arc<AtomicUsize>>,
        intermediate_replies: Option<Arc<AtomicUsize>>,
        rejected_replies: Option<Arc<AtomicUsize>>,
    }

    impl FakeProxySession {
        pub(super) fn new(session_id: u32, replies: Vec<Packet>) -> Self {
            Self {
                complete: AtomicBool::new(false),
                received_packets: Arc::default(),
                replies: Mutex::new(replies.into()),
                session_id,
                reply_delay: Duration::ZERO,
                stall_after_replies: false,
                stall_complete: false,
                completing: None,
                completions: None,
                intermediate_replies: None,
                rejected_replies: None,
            }
        }

        fn with_reply_delay(mut self, reply_delay: Duration) -> Self {
            self.reply_delay = reply_delay;
            self
        }

        fn with_stall_after_replies(mut self) -> Self {
            self.stall_after_replies = true;
            self
        }

        pub(super) fn with_stalled_complete(mut self) -> Self {
            self.stall_complete = true;
            self
        }

        /// Counts every `complete` call so a test can observe session cleanup.
        fn with_completion_counter(mut self, completions: Arc<AtomicUsize>) -> Self {
            self.completions = Some(completions);
            self
        }

        fn with_intermediate_reply_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
            self.intermediate_replies = Some(counter);
            self
        }

        fn with_rejected_reply_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
            self.rejected_replies = Some(counter);
            self
        }

        fn is_complete(&self) -> bool {
            self.complete.load(Ordering::Acquire)
        }

        /// Shares the packets this session receives after a provider takes ownership of it.
        fn received_packets_handle(&self) -> Arc<Mutex<Vec<Packet>>> {
            Arc::clone(&self.received_packets)
        }
    }

    #[async_trait]
    impl ProxyConversation for FakeProxySession {
        fn session_id(&self) -> Option<u32> {
            (!self.is_complete()).then_some(self.session_id)
        }

        async fn round_trip(&mut self, packet: Packet) -> anyhow::Result<Packet> {
            let expected_sequence = packet.header().seq_no.checked_add(1).unwrap();
            let minor_version = packet.header().minor_version;
            self.received_packets.lock().await.push(packet);
            if !self.reply_delay.is_zero() {
                tokio::time::sleep(self.reply_delay).await;
            }
            if let Some(reply) = self.replies.lock().await.pop_front() {
                let mut header = reply.header().clone();
                header.seq_no = expected_sequence;
                header.minor_version = minor_version;
                Packet::new(header, reply.body().to_vec())
            } else if self.stall_after_replies {
                std::future::pending::<anyhow::Result<Packet>>().await
            } else {
                Err(anyhow::anyhow!("The fake proxy reply is missing"))
            }
        }

        async fn send_abort(&mut self, packet: Packet) -> anyhow::Result<()> {
            self.received_packets.lock().await.push(packet);
            self.complete().await;
            Ok(())
        }

        async fn complete(&mut self) {
            if let Some(completing) = &self.completing {
                completing.notify_one();
            }
            if self.stall_complete {
                std::future::pending::<()>().await;
            }
            if !self.complete.swap(true, Ordering::AcqRel) {
                if let Some(completions) = &self.completions {
                    completions.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        fn report_outcome(&self, outcome: tacacsrs_networking::routed::AttemptOutcome) {
            if outcome == tacacsrs_networking::routed::AttemptOutcome::Challenge {
                if let Some(counter) = &self.intermediate_replies {
                    counter.fetch_add(1, Ordering::AcqRel);
                }
            }
        }

        async fn reject_reply(&mut self, _reply: &Packet) {
            if let Some(counter) = &self.rejected_replies {
                counter.fetch_add(1, Ordering::AcqRel);
            }
            self.complete().await;
        }
    }

    struct FakeConversationProvider {
        captured_generation: u64,
        current_generation: u64,
        rejections: std::sync::Mutex<Vec<(u64, tacacsrs_logging::FaultCode)>>,
        ingress: Arc<crate::upstream::ingress::IngressStatistics>,
        conversations: Mutex<VecDeque<FakeProxySession>>,
        strategy: FailoverStrategy,
        eligible_server_count: usize,
        opened: AtomicUsize,
        admission: tacacsrs_networking::admission::AdmissionPool,
        forced_admission_timeout: Option<Duration>,
        max_packet_body_length: AtomicUsize,
        max_sessions_per_connection: AtomicUsize,
    }

    impl FakeConversationProvider {
        fn new(conversations: Vec<FakeProxySession>) -> Self {
            let defaults = RuntimePolicy::default();
            Self {
                captured_generation: 0,
                current_generation: 0,
                rejections: std::sync::Mutex::new(Vec::new()),
                ingress: crate::upstream::ingress::IngressStatistics::new(),
                conversations: Mutex::new(conversations.into()),
                strategy: FailoverStrategy::DeferredFailover,
                eligible_server_count: 1,
                opened: AtomicUsize::new(0),
                admission: tacacsrs_networking::admission::AdmissionPool::new(64, 64),
                forced_admission_timeout: None,
                max_packet_body_length: AtomicUsize::new(
                    defaults.max_packet_body_length().get() as usize
                ),
                max_sessions_per_connection: AtomicUsize::new(
                    defaults.max_proxy_sessions_per_connection(),
                ),
            }
        }

        fn ordered(conversations: Vec<FakeProxySession>) -> Self {
            let defaults = RuntimePolicy::default();
            Self {
                captured_generation: 0,
                current_generation: 0,
                rejections: std::sync::Mutex::new(Vec::new()),
                ingress: crate::upstream::ingress::IngressStatistics::new(),
                conversations: Mutex::new(conversations.into()),
                strategy: FailoverStrategy::OrderedSafeRetry,
                eligible_server_count: 2,
                opened: AtomicUsize::new(0),
                admission: tacacsrs_networking::admission::AdmissionPool::new(64, 64),
                forced_admission_timeout: None,
                max_packet_body_length: AtomicUsize::new(
                    defaults.max_packet_body_length().get() as usize
                ),
                max_sessions_per_connection: AtomicUsize::new(
                    defaults.max_proxy_sessions_per_connection(),
                ),
            }
        }

        fn opened(&self) -> usize {
            self.opened.load(Ordering::Acquire)
        }
    }

    #[async_trait]
    impl ProxyConversationProvider for FakeConversationProvider {
        type Conversation = FakeProxySession;
        type Request =
            (FailoverPlan, tacacsrs_networking::ExecutionBudget, tacacsrs_networking::ActiveTurn);
        type Reservation = tacacsrs_networking::admission::AdmissionReservation;
        type Permit = tacacsrs_networking::admission::AdmissionPermit;

        fn generation(&self, _: &Self::Request) -> u64 {
            self.captured_generation
        }

        fn current_generation(&self) -> u64 {
            self.current_generation
        }

        fn record_local_rejection(
            &self,
            _: OperationKind,
            generation: u64,
            fault: tacacsrs_logging::FaultCode,
            _: &dyn std::fmt::Display,
        ) {
            self.rejections.lock().unwrap().push((generation, fault));
        }

        fn start_ingress(
            &self,
            operation: OperationKind,
        ) -> Option<crate::upstream::ingress::IngressRequest> {
            Some(self.ingress.start(PolicyService::TacacsProxy, operation))
        }

        fn reserve(
            &self,
            request: &Self::Request,
            _body_length: usize,
        ) -> Result<Self::Reservation, AdmissionError> {
            self.admission
                .reserve(request.2.deadline())
                .map_err(|_| AdmissionError::Full)
        }

        fn capture_request(&self, _operation: OperationKind) -> Self::Request {
            let policy = RuntimePolicy::new(
                FailoverStrategy::default(),
                self.strategy,
                OperationPolicies::default(),
                Duration::from_secs(30),
            )
            .expect("test policy");
            let budget = tacacsrs_networking::ExecutionBudget::new(Duration::from_secs(30), None);
            let initial_turn = budget.start_turn();
            (
                policy.failover_plan(PolicyService::TacacsProxy, self.eligible_server_count),
                budget,
                initial_turn,
            )
        }

        fn budget(&self, request: &Self::Request) -> tacacsrs_networking::ExecutionBudget {
            request.1
        }

        fn initial_turn(&self, request: &Self::Request) -> tacacsrs_networking::ActiveTurn {
            request.2
        }

        fn prompt_idle_timeout(&self, _request: &Self::Request) -> Duration {
            Duration::from_secs(120)
        }

        async fn open_conversation(
            &self,
            _request: &Self::Request,
            _caller_deadline: tacacsrs_networking::RequestDeadline,
            _server_deadline: tacacsrs_networking::RequestDeadline,
        ) -> anyhow::Result<Self::Conversation> {
            self.opened.fetch_add(1, Ordering::AcqRel);
            self.conversations
                .lock()
                .await
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("The fake proxy session is missing"))
        }

        async fn admit(
            &self,
            _request: &Self::Request,
            reservation: Self::Reservation,
            deadline: tacacsrs_networking::RequestDeadline,
        ) -> Result<Option<Self::Permit>, AdmissionError> {
            if let Some(wait_timeout) = self.forced_admission_timeout {
                return Err(AdmissionError::CapacityTimeout { wait_timeout });
            }
            reservation
                .wait_until(deadline)
                .await
                .map(Some)
                .map_err(|_| AdmissionError::CapacityTimeout {
                    wait_timeout: Duration::from_secs(30),
                })
        }

        async fn admit_continuation(
            &self,
            request: &Self::Request,
            _body_length: usize,
            deadline: tacacsrs_networking::RequestDeadline,
        ) -> Result<Option<Self::Permit>, AdmissionError> {
            let reservation = self
                .admission
                .reserve(deadline)
                .map_err(|_| AdmissionError::Full)?;
            self.admit(request, reservation, deadline).await
        }

        fn failover_plan(&self, request: &Self::Request) -> FailoverPlan {
            request.0
        }

        fn max_packet_body_length(&self) -> std::num::NonZeroU32 {
            std::num::NonZeroU32::new(
                u32::try_from(self.max_packet_body_length.load(Ordering::Acquire)).unwrap(),
            )
            .unwrap()
        }

        fn max_sessions_per_connection(&self) -> usize {
            self.max_sessions_per_connection.load(Ordering::Acquire)
        }
    }

    async fn write_packet(stream: &mut (impl AsyncWrite + Unpin), packet: &Packet) {
        stream
            .write_all(&packet.to_bytes())
            .await
            .expect("the packet write must succeed");
    }

    async fn read_packet(stream: &mut (impl AsyncRead + Unpin)) -> Packet {
        FrameDecoder::new(FramePolicy::Raw)
            .read_frame(stream, || {
                std::num::NonZeroU32::new(tacacsrs_protocol::constants::TACACS_MAX_BODY_LENGTH)
                    .unwrap()
            })
            .await
            .expect("the frame read must succeed")
            .expect("the peer must send a frame")
            .packet
    }

    #[tokio::test(start_paused = true)]
    async fn review_round9_expired_request_logs_its_captured_generation() {
        let mut provider =
            FakeConversationProvider::new(vec![
                FakeProxySession::new(100, Vec::new()).with_stall_after_replies()
            ]);
        provider.captured_generation = 17;
        provider.current_generation = 23;
        let provider = Arc::new(provider);
        let (mut client, stream) = tokio::io::duplex(4096);
        let task = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            None,
            provider.clone(),
        ));
        write_packet(
            &mut client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        read_packet(&mut client).await;
        task.await.unwrap().unwrap();
        assert_eq!(
            provider.rejections.lock().unwrap().last().unwrap().0,
            17,
            "captured request rejection used an unrelated generation"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn review_round9_uncaptured_rejections_log_the_current_generation() {
        use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
        use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;

        for oversized in [false, true] {
            let mut provider = FakeConversationProvider::new(Vec::new());
            provider.captured_generation = 17;
            provider.current_generation = 23;
            provider.max_packet_body_length.store(32, Ordering::Release);
            let provider = Arc::new(provider);
            let (mut client, stream) = tokio::io::duplex(4096);
            let task = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(5),
                None,
                provider.clone(),
            ));
            if oversized {
                let header = Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: TacacsType::TacPlusAuthorisation,
                    seq_no: 1,
                    flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    session_id: 1,
                    length: u32::MAX,
                };
                client.write_all(&header.to_bytes()).await.unwrap();
                read_packet(&mut client).await;
            } else {
                let body = AuthenticationContinue {
                    user_msg: String::new(),
                    data: Vec::new(),
                    flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
                }
                .to_bytes()
                .unwrap();
                write_packet(
                    &mut client,
                    &test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        1,
                        3,
                        TacacsFlags::empty(),
                        body,
                    ),
                )
                .await;
            }
            task.await.unwrap().unwrap();
            assert_eq!(
                provider.rejections.lock().unwrap().last().unwrap().0,
                23,
                "uncaptured frame rejection reported generation zero"
            );
        }
    }

    fn test_packet(tacacs_type: TacacsType, session_id: u32, body: Vec<u8>) -> Packet {
        test_packet_with_sequence(tacacs_type, session_id, 2, TacacsFlags::empty(), body)
    }

    fn raw_packet(
        tacacs_type: TacacsType,
        minor_version: TacacsMinorVersion,
        session_id: u32,
        seq_no: u8,
        flags: TacacsFlags,
        body: Vec<u8>,
    ) -> Packet {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version,
                tacacs_type,
                seq_no,
                flags,
                session_id,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap()
    }

    fn valid_test_request_body(tacacs_type: TacacsType, seq_no: u8, seed: Vec<u8>) -> Vec<u8> {
        use tacacsrs_protocol::accounting::request::AccountingRequest;
        use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
        use tacacsrs_protocol::authentication::start::AuthenticationStart;
        use tacacsrs_protocol::authorization::request::AuthorizationRequest;
        use tacacsrs_protocol::enumerations::{
            TacacsAccountingFlags, TacacsAuthenticationAction, TacacsAuthenticationContinueFlags,
            TacacsAuthenticationMethod, TacacsAuthenticationService, TacacsAuthenticationType,
        };

        if seq_no.is_multiple_of(2) {
            return seed;
        }
        let candidate = raw_packet(
            tacacs_type,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            1,
            seq_no,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            seed.clone(),
        );
        let already_valid = if seq_no == 1 {
            tacacsrs_protocol::proxy_session::ProxySessionState::start(&candidate).is_ok()
        } else {
            candidate.header().tacacs_type == TacacsType::TacPlusAuthentication
                && AuthenticationContinue::validate_wire(candidate.body()).is_ok()
        };
        if already_valid {
            return seed;
        }
        match tacacs_type {
            TacacsType::TacPlusAuthentication if seq_no == 1 => AuthenticationStart {
                action: TacacsAuthenticationAction::TacPlusAuthenLogin,
                priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                data: seed[..seed.len().min(255)].to_vec(),
            }
            .to_bytes()
            .unwrap(),
            TacacsType::TacPlusAuthentication => AuthenticationContinue {
                user_msg: String::new(),
                data: if seed.len() >= 5 {
                    vec![1; seed.len() - 5]
                } else {
                    seed
                },
                flags: TacacsAuthenticationContinueFlags::empty(),
            }
            .to_bytes()
            .unwrap(),
            TacacsType::TacPlusAuthorisation => AuthorizationRequest {
                authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
                priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
                authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                user: "alice".to_owned(),
                port: "tty0".to_owned(),
                rem_address: "192.0.2.1".to_owned(),
                args: vec!["service=shell".to_owned(), "cmd=show".to_owned()],
            }
            .to_bytes()
            .unwrap(),
            TacacsType::TacPlusAccounting => {
                let mut args = vec!["service=shell".to_owned()];
                let mut current_len =
                    9 + 1 + "alice".len() + "tty0".len() + "192.0.2.1".len() + args[0].len();
                let mut user = "alice".to_owned();
                let mut port = "tty0".to_owned();
                if seed.len() > 65_000 {
                    user = "u".repeat(255);
                    port = "p".repeat(255);
                    current_len += 510 - "alice".len() - "tty0".len();
                }
                while current_len < seed.len() && args.len() < 255 {
                    let needed = (seed.len() - current_len).saturating_sub(1);
                    let value_len = needed.saturating_sub("cmd-arg=".len()).clamp(1, 247);
                    let arg = format!("cmd-arg={}", "x".repeat(value_len));
                    current_len += 1 + arg.len();
                    args.push(arg);
                }
                AccountingRequest {
                    flags: TacacsAccountingFlags::STOP,
                    authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
                    priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
                    authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
                    authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
                    user,
                    port,
                    rem_address: "192.0.2.1".to_owned(),
                    args,
                }
                .to_bytes()
                .unwrap()
            }
        }
    }

    fn test_packet_with_sequence(
        tacacs_type: TacacsType,
        session_id: u32,
        seq_no: u8,
        flags: TacacsFlags,
        body: Vec<u8>,
    ) -> Packet {
        let body = valid_test_request_body(tacacs_type, seq_no, body);
        raw_packet(
            tacacs_type,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            session_id,
            seq_no,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | flags,
            body,
        )
    }

    fn accounting_reply_body(status: TacacsAccountingStatus) -> Vec<u8> {
        AccountingReply {
            status,
            server_msg: "ok".to_owned(),
            data: "display".to_owned(),
        }
        .to_bytes()
        .unwrap()
    }

    fn authentication_reply_body(status: TacacsAuthenticationStatus) -> Vec<u8> {
        AuthenticationReply {
            status,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "ok".to_owned(),
            data: b"log".to_vec(),
        }
        .to_bytes()
        .unwrap()
    }

    fn native_server(listener: &tokio::net::TcpListener) -> tacacsrs_config::TacacsPlusServer {
        let address = listener.local_addr().unwrap();
        tacacsrs_config::TacacsPlusServer {
            name: address.to_string(),
            server_type: crate::runtime::REQUIRED_SERVER_TYPES,
            address: address.ip().to_string(),
            port: address.port(),
            timeout: 5,
            single_connection: false,
            max_connections: 4,
            max_in_flight_per_connection: 56,
            congestion_control: tacacsrs_config::tacacsrs::CongestionControlMode::Adaptive,
            shared_secret: None,
            domain_name: None,
            sni_enabled: None,
            client_identity: None,
            server_authentication: None,
            source_ip: None,
            source_interface: None,
            vrf_instance: None,
            egress_interface: None,
            binding_policy: tacacsrs_config::tacacsrs::BindingPolicy::BestEffort,
        }
    }

    async fn write_authentication_reply(
        stream: &mut (impl AsyncWrite + Unpin),
        request: &Packet,
        status: TacacsAuthenticationStatus,
    ) {
        write_packet(
            stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                request.header().session_id,
                request.header().seq_no + 1,
                TacacsFlags::empty(),
                authentication_reply_body(status),
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn local_conversation_rejection_preserves_upstream_route_and_connection() {
        use tacacsrs_networking::InvalidConversationRequest;

        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let manager = Arc::new(UpstreamManager::new(
            vec![native_server(&primary), native_server(&backup)],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let provider = UpstreamConversationProvider::new(OperationRouter::new(
            manager,
            PolicyService::TacacsProxy,
        ));
        let operation = OperationKind::Authentication;
        let original = provider.capture_request(operation).bind().await.unwrap();

        for abort in [false, true] {
            let routing = provider.capture_request(operation);
            let mut conversation = provider
                .open_conversation(
                    &routing,
                    provider.deadline(&routing),
                    provider.deadline(&routing),
                )
                .await
                .unwrap();
            let request = test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                conversation.session_id().unwrap(),
                1,
                TacacsFlags::empty(),
                Vec::new(),
            );
            conversation.complete().await;
            let error = if abort {
                conversation.send_abort(request).await.unwrap_err()
            } else {
                conversation.round_trip(request).await.unwrap_err()
            };
            assert!(error.is::<InvalidConversationRequest>());
            let next = provider.capture_request(operation).bind().await.unwrap();
            assert_eq!(next.index, original.index);
            assert_eq!(next.connection_generation(), original.connection_generation());
        }
    }

    #[test]
    fn downstream_obfuscation_uses_no_key_for_unobfuscated_clients() {
        assert_eq!(downstream_obfuscation_key(&PreparedProxyPolicy::unobfuscated()).unwrap(), None);
        assert!(downstream_obfuscation_key(&PreparedProxyPolicy::unavailable()).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn session_flood_is_rejected_before_task_admission_and_cancel_releases_reservations() {
        let mut provider = FakeConversationProvider::new(vec![
            FakeProxySession::new(100, vec![]).with_reply_delay(Duration::from_secs(20))
        ]);
        provider.admission = tacacsrs_networking::admission::AdmissionPool::new(1, 1);
        let provider = Arc::new(provider);
        let (mut peer, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(30),
            None,
            provider.clone(),
        ));
        for session_id in 1..=3 {
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    session_id,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![1],
                ),
            )
            .await;
        }
        let reply = read_packet(&mut peer).await;
        assert_eq!(reply.header().session_id, 3);
        assert_eq!(
            AccountingReply::from_packet(&reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusError
        );
        assert!(provider.opened() <= 1);
        assert!(provider
            .admission
            .reserve(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .is_err());
        drop(peer);
        proxy.await.unwrap().unwrap();
        provider
            .admission
            .acquire(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn packet_sent_out_of_turn_closes_the_client_connection() {
        let provider =
            Arc::new(FakeConversationProvider::new(vec![
                FakeProxySession::new(100, vec![]).with_reply_delay(Duration::from_secs(20))
            ]));
        let (mut peer, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(30),
            None,
            provider,
        ));
        for sequence in [1, 3] {
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    1,
                    sequence,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![1],
                ),
            )
            .await;
        }
        let result = tokio::time::timeout(Duration::from_secs(1), proxy)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn review_round13_drain_does_not_offer_an_unanswerable_prompt() {
        let session = FakeProxySession::new(
            100,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                100,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_reply_delay(Duration::from_millis(100));
        let observed = session.received_packets_handle();
        let provider = Arc::new(FakeConversationProvider::new(vec![session]));
        provider.max_packet_body_length.store(64, Ordering::Release);
        let (mut peer, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(30),
            None,
            provider,
        ));
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"start".to_vec(),
            ),
        )
        .await;
        while observed.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut header = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            2,
            1,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![1],
        )
        .header()
        .clone();
        header.length = 100;
        peer.write_all(&header.to_bytes()).await.unwrap();
        assert_eq!(read_packet(&mut peer).await.header().session_id, 2);
        let reply = read_packet(&mut peer).await;
        assert_eq!(reply.header().session_id, 1);
        assert_eq!(
            AuthenticationReply::from_packet(&reply).unwrap().status,
            TacacsAuthenticationStatus::TacPlusAuthenStatusError
        );
        proxy.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn review_round12_oversized_frame_drains_pending_sibling() {
        check_sibling_drain(false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn review_round12_pending_prefix_does_not_stall_sibling_writer() {
        check_sibling_drain(true).await;
    }

    async fn check_sibling_drain(slow_prefix: bool) {
        let session = FakeProxySession::new(
            100,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                100,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        )
        .with_reply_delay(Duration::from_millis(100));
        let observed = session.received_packets_handle();
        let provider = Arc::new(FakeConversationProvider::new(vec![session]));
        provider.max_packet_body_length.store(64, Ordering::Release);
        let (mut peer, stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(30),
            None,
            provider,
        ));
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
        while observed.lock().await.is_empty() {
            tokio::task::yield_now().await;
        }
        let mut oversized = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            2,
            3,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![],
        )
        .header()
        .clone();
        oversized.length = 100;
        peer.write_all(&oversized.to_bytes()).await.unwrap();
        if !slow_prefix {
            peer.write_all(&[0, 0, 0, 95, 0]).await.unwrap();
            assert_eq!(read_packet(&mut peer).await.header().session_id, 2);
        }
        let sibling = tokio::time::timeout(Duration::from_secs(1), read_packet(&mut peer))
            .await
            .expect("prefix read stopped the sibling writer");
        assert_eq!(sibling.header().session_id, 1);
        assert_eq!(
            AccountingReply::from_packet(&sibling).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        );
        if slow_prefix {
            peer.write_all(&[0, 0, 0, 95, 1]).await.unwrap();
        }
        proxy.await.unwrap().unwrap();
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn review_round9_failed_oversized_prefix_preserves_started_sibling_reply() {
        let body = AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            server_msg: "x".repeat(1024),
            data: String::new(),
        }
        .to_bytes()
        .unwrap();
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            100,
            vec![test_packet(TacacsType::TacPlusAccounting, 100, body)],
        )]));
        provider.max_packet_body_length.store(64, Ordering::Release);
        let (mut peer, stream) = tokio::io::duplex(32);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(30),
            None,
            provider.clone(),
        ));
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
        )
        .await;
        let mut received = vec![peer.read_u8().await.unwrap()];
        let mut oversized = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            2,
            3,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![],
        )
        .header()
        .clone();
        oversized.length = 100;
        peer.write_all(&oversized.to_bytes()).await.unwrap();
        peer.shutdown().await.unwrap();
        peer.read_to_end(&mut received).await.unwrap();
        assert!(proxy.await.unwrap().is_err());
        let reply = Packet::from_bytes(&received).expect("the started sibling reply must finish");
        assert_eq!(reply.header().session_id, 1);
        assert_eq!(
            AccountingReply::from_packet(&reply)
                .unwrap()
                .server_msg
                .len(),
            1024
        );
        assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_downstream_write_closes_at_the_request_deadline() {
        let (writer, mut peer) = tokio::io::duplex(1);
        let (sender, receiver) = mpsc::channel(1);
        let deadline = tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let packet = test_packet(TacacsType::TacPlusAccounting, 1, vec![1; 64]);
        let (reply, receipt) = SessionReply::new(
            packet.clone(),
            packet_io::DownstreamObfuscation::Unobfuscated,
            deadline,
        )
        .track(None);
        sender.send(reply).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            run_downstream_writer(writer, None, receiver),
        )
        .await;
        assert!(result.is_ok(), "the writer must stop before the outer test bound");
        assert!(result.unwrap().is_err());
        assert!(receipt.wait().await.is_err());
        assert_eq!(peer.read_u8().await.unwrap(), packet.to_bytes()[0]);
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn final_reply_holds_admission_until_physical_delivery() {
        let mut provider = FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                10,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        )]);
        provider.admission = tacacsrs_networking::admission::AdmissionPool::new(1, 1);
        let routing = provider.capture_request(OperationKind::Accounting);
        let reservation = provider.reserve(&routing, 1).unwrap();
        let (_turn, turn_receiver) = client_turn();
        let (replies, delivered) = mpsc::channel(1);
        let session = run_proxy_session(
            1,
            Duration::from_secs(30),
            &provider,
            routing,
            reservation,
            SessionPacket {
                packet: test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    1,
                    1,
                    TacacsFlags::empty(),
                    vec![1],
                ),
                reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
                advertise_single_connect: false,
            },
            SessionChannel::new(turn_receiver, replies)
                .observe(provider.start_ingress(OperationKind::Accounting)),
        );
        tokio::pin!(session);
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(delivered.len(), 1);
        assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 0);
        assert_eq!(provider.ingress.snapshot().service_operations[5].in_flight, 1);
        let deadline = tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        // Upstream admission releases as soon as the server round-trip completes, so slow
        // downstream readers cannot hoard upstream capacity while local ingress stays in-flight.
        let _next = provider.admission.acquire(deadline).await.unwrap();
        let (writer, _peer) = tokio::io::duplex(256);
        let (session_result, writer_result) =
            tokio::join!(session, run_downstream_writer(writer, None, delivered));
        session_result.unwrap();
        writer_result.unwrap();
        assert_eq!(provider.ingress.snapshot().service_operations[5].successes, 1);
        assert_eq!(provider.ingress.snapshot().service_operations[5].in_flight, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_reply_emits_no_bytes_and_keeps_the_writer_available() {
        use super::downstream_writer::ReplyDelivery;
        let (writer, mut peer) = tokio::io::duplex(256);
        let (sender, receiver) = mpsc::channel(2);
        let deadline = tacacsrs_networking::RequestDeadline::after(Duration::ZERO).unwrap();
        let (expired, receipt) = SessionReply::new(
            test_packet(TacacsType::TacPlusAccounting, 1, vec![1; 64]),
            packet_io::DownstreamObfuscation::Unobfuscated,
            deadline,
        )
        .track(None);
        sender.send(expired).await.unwrap();
        let follow_up = test_packet(TacacsType::TacPlusAccounting, 2, vec![2; 64]);
        sender
            .send(SessionReply::new(
                follow_up.clone(),
                packet_io::DownstreamObfuscation::Unobfuscated,
                tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap(),
            ))
            .await
            .unwrap();
        drop(sender);
        run_downstream_writer(writer, None, receiver).await.unwrap();
        assert_eq!(receipt.wait().await.unwrap(), ReplyDelivery::ExpiredBeforeWrite);
        assert_eq!(read_packet(&mut peer).await.to_bytes(), follow_up.to_bytes());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_prompt_expiry_sends_one_error_and_preserves_the_writer() {
        use tacacsrs_networking::{ExecutionBudget, RequestDeadline};

        let provider = FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                10,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )]);
        let (plan, _, _) = provider.capture_request(OperationKind::Authentication);
        let budget = ExecutionBudget::new(Duration::from_secs(1), None);
        let routing = (plan, budget, budget.start_turn());
        let reservation = provider.reserve(&routing, 1).unwrap();
        let (turn, turn_receiver) = client_turn();
        let (replies, queue) = mpsc::channel(4);
        let request = |seq_no| SessionPacket {
            packet: test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                seq_no,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![1],
            ),
            reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
            advertise_single_connect: true,
        };
        let accounting = |id| {
            test_packet(
                TacacsType::TacPlusAccounting,
                id,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )
        };
        let queue_accounting = |id| {
            replies
                .try_send(SessionReply::new(
                    accounting(id),
                    packet_io::DownstreamObfuscation::Unobfuscated,
                    RequestDeadline::after(Duration::from_secs(10)).unwrap(),
                ))
                .unwrap()
        };
        let (writer, mut peer) = tokio::io::duplex(1);
        queue_accounting(2);
        let session = run_proxy_session(
            1,
            Duration::from_secs(5),
            &provider,
            routing,
            reservation,
            request(1),
            SessionChannel::new(turn_receiver, replies.clone()),
        );
        tokio::pin!(session);
        // The prompt is queued, but the read loop must not accept a continuation yet.
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(turn.deliver(request(3)), Err(TurnError::OutOfTurn));
        let writer = tokio::spawn(run_downstream_writer(writer, None, queue));
        tokio::time::advance(Duration::from_secs(2)).await;
        std::future::poll_fn(|context| {
            assert!(std::future::Future::poll(session.as_mut(), context).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(turn.deliver(request(3)), Err(TurnError::SessionEnded));
        queue_accounting(3);
        drop(replies);
        let (result, ()) = tokio::join!(session, async {
            assert_eq!(read_packet(&mut peer).await.to_bytes(), accounting(2).to_bytes());
            let error = read_packet(&mut peer).await;
            assert_eq!(error.header().session_id, 1);
            assert_eq!(error.header().seq_no, 2);
            assert_eq!(
                AuthenticationReply::from_packet(&error).unwrap().status,
                TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            );
            assert_eq!(read_packet(&mut peer).await.to_bytes(), accounting(3).to_bytes());
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        });
        result.unwrap();
        writer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn submillisecond_admission_timeout_sends_fixed_ascii_error() {
        let mut provider = FakeConversationProvider::new(Vec::new());
        provider.forced_admission_timeout = Some(Duration::from_micros(500));
        let statistics = Arc::clone(&provider.ingress);
        let (mut peer, stream) = tokio::io::duplex(256);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            None,
            Arc::new(provider),
        ));
        write_packet(
            &mut peer,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                1,
                1,
                TacacsFlags::empty(),
                Vec::new(),
            ),
        )
        .await;
        let reply = AuthenticationReply::from_packet(&read_packet(&mut peer).await).unwrap();
        assert_eq!(reply.status, TacacsAuthenticationStatus::TacPlusAuthenStatusError);
        assert_eq!(reply.server_msg, GENERIC_ADMISSION_ERROR);
        proxy.await.unwrap().unwrap();
        let row = &statistics.snapshot().service_operations[3];
        assert_eq!(row.requests, 1);
        assert_eq!(row.execution_failures, 1);
        assert_eq!(row.local_error_replies, Some(1));
        assert_eq!(row.protocol_errors, 0);
        assert_eq!(row.in_flight, 0);
    }

    #[tokio::test]
    async fn prompt_accepts_an_immediate_continuation_in_each_obfuscation_mode() {
        for key in [None, Some(SecretBytes::new(b"proxy test key".to_vec()))] {
            let (mut peer, stream) = tokio::io::duplex(256);
            let provider = FakeConversationProvider::new(vec![FakeProxySession::new(
                10,
                [
                    TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
                ]
                .into_iter()
                .map(|status| {
                    test_packet(
                        TacacsType::TacPlusAuthentication,
                        10,
                        authentication_reply_body(status),
                    )
                })
                .collect(),
            )]);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(5),
                key.clone(),
                Arc::new(provider),
            ));
            for (seq_no, status) in [
                (1, TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
                (3, TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
            ] {
                let mut request = test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    seq_no,
                    TacacsFlags::empty(),
                    Vec::new(),
                );
                if let Some(key) = &key {
                    request = request.to_obfuscated(key.expose_secret());
                }
                write_packet(&mut peer, &request).await;
                let mut reply = read_packet(&mut peer).await;
                assert_eq!(reply.header().seq_no, seq_no + 1);
                if let Some(key) = &key {
                    assert!(!reply
                        .header()
                        .flags
                        .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
                    reply = reply.to_deobfuscated(key.expose_secret());
                }
                assert_eq!(AuthenticationReply::from_packet(&reply).unwrap().status, status);
            }
            proxy.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn proxy_continuation_deadline_survives_reload_and_releases_capacity() {
        use tokio::io::AsyncReadExt;
        use crate::config::RequestLimits;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;
        use crate::EnabledServices;

        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let manager = Arc::new(UpstreamManager::new(
                vec![native_server(&listener)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            let policy = |duration| {
                let limits = RequestLimits::new(1024, 1)
                    .unwrap()
                    .with_request_timeout(duration)
                    .unwrap();
                RuntimePolicy::new(
                    FailoverStrategy::default(),
                    FailoverStrategy::default(),
                    OperationPolicies::new(limits, limits, limits),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_authentication_prompt_idle_timeout(duration)
                .unwrap()
            };
            manager.reload_runtime_policy(policy(Duration::from_millis(500)));
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                manager.clone(),
                PolicyService::TacacsProxy,
            )));
            let (mut downstream, stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(10),
                None,
                provider.clone(),
            ));
            write_packet(
                &mut downstream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![1],
                ),
            )
            .await;
            let (mut upstream, _) = listener.accept().await.unwrap();
            let request = read_packet(&mut upstream).await;
            write_authentication_reply(
                &mut upstream,
                &request,
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
            )
            .await;
            read_packet(&mut downstream).await;
            manager.reload_runtime_policy(policy(Duration::from_secs(10)));
            assert_eq!(
                upstream.read(&mut [0; 1]).await.unwrap(),
                0,
                "waiting for a continuation must consume the captured budget"
            );
            assert!(!proxy.is_finished(), "one expired session must not close the connection");
            drop(downstream);
            proxy.await.unwrap().unwrap();
            let next = provider.capture_request(OperationKind::Authentication);
            provider
                .admit(&next, provider.reserve(&next, 1).unwrap(), provider.deadline(&next))
                .await
                .unwrap();
            assert_eq!(
                next.bind().await.unwrap().index,
                0,
                "downstream waiting must not open the upstream circuit"
            );
        })
        .await
        .expect("expired proxy conversation must release its transport and capacity");
    }

    #[tokio::test]
    async fn proxy_retry_and_continuation_keep_captured_generation() {
        use crate::config::RequestLimits;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;
        use crate::EnabledServices;

        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let replacement = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let policy = |strategy, maximum| {
                let limits = RequestLimits::new(maximum, 2).unwrap();
                RuntimePolicy::new(
                    FailoverStrategy::default(),
                    strategy,
                    OperationPolicies::new(limits, limits, limits),
                    Duration::from_secs(30),
                )
                .unwrap()
            };
            let manager = Arc::new(UpstreamManager::new(
                vec![native_server(&primary), native_server(&backup)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            manager.reload_runtime_policy(policy(FailoverStrategy::OrderedSafeRetry, 1024));
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                Arc::clone(&manager),
                PolicyService::TacacsProxy,
            )));
            let (mut client, downstream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                downstream,
                Duration::from_secs(5),
                None,
                provider,
            ));
            let packet_type = TacacsType::TacPlusAuthentication;
            write_packet(
                &mut client,
                &test_packet_with_sequence(
                    packet_type,
                    1,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![1],
                ),
            )
            .await;
            let (mut primary_peer, _) = primary.accept().await.unwrap();
            let first = read_packet(&mut primary_peer).await;

            manager
                .reload_servers(vec![native_server(&replacement)])
                .await
                .unwrap();
            manager.reload_runtime_policy(policy(FailoverStrategy::DeferredFailover, 128));
            write_authentication_reply(
                &mut primary_peer,
                &first,
                TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            )
            .await;

            let (mut backup_peer, _) = backup.accept().await.unwrap();
            let retried = read_packet(&mut backup_peer).await;
            assert_eq!(retried.body(), first.body());
            write_authentication_reply(
                &mut backup_peer,
                &retried,
                TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
            )
            .await;
            let challenge = read_packet(&mut client).await;
            assert_eq!(challenge.header().session_id, 1);
            write_packet(
                &mut client,
                &test_packet_with_sequence(packet_type, 1, 3, TacacsFlags::empty(), vec![1; 512]),
            )
            .await;
            let continued = read_packet(&mut backup_peer).await;
            assert_eq!(continued.header().session_id, retried.header().session_id);
            assert_eq!(continued.body().len(), 512);
            write_authentication_reply(
                &mut backup_peer,
                &continued,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            )
            .await;
            assert_eq!(read_packet(&mut client).await.header().seq_no, 4);

            write_packet(
                &mut client,
                &test_packet_with_sequence(packet_type, 2, 1, TacacsFlags::empty(), vec![1]),
            )
            .await;
            let (mut replacement_peer, _) = replacement.accept().await.unwrap();
            let next = read_packet(&mut replacement_peer).await;
            write_authentication_reply(
                &mut replacement_peer,
                &next,
                TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            )
            .await;
            assert_eq!(read_packet(&mut client).await.header().session_id, 2);
            drop(client);
            let _closed = proxy.await.unwrap();
        })
        .await
        .expect("proxy reload scenario must finish");
    }

    #[tokio::test]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep both native timeout scenarios and their cleanup in one test."
    )]
    async fn review_round20_only_endpoint_expiry_routes_the_next_request_to_backup() {
        use crate::config::RequestLimits;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;
        use crate::EnabledServices;

        for (continuation, request_timeout) in [
            (false, Duration::from_millis(200)),
            (true, Duration::from_millis(200)),
            (false, Duration::from_secs(2)),
            (true, Duration::from_secs(2)),
        ] {
            tokio::time::timeout(Duration::from_secs(3), async {
                let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let mut primary_server = native_server(&primary);
                primary_server.timeout = 1;
                let manager = Arc::new(UpstreamManager::new(
                    vec![primary_server, native_server(&backup)],
                    NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                        .erased(),
                    Duration::from_secs(30),
                    RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
                ));
                let limits = RequestLimits::new(1024, 2)
                    .unwrap()
                    .with_request_timeout(request_timeout)
                    .unwrap();
                manager.reload_runtime_policy(
                    RuntimePolicy::new(
                        FailoverStrategy::default(),
                        FailoverStrategy::default(),
                        OperationPolicies::new(limits, limits, limits),
                        Duration::from_secs(30),
                    )
                    .unwrap(),
                );
                let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                    manager,
                    PolicyService::TacacsProxy,
                )));
                let (mut client, downstream) = tokio::io::duplex(4096);
                let proxy = tokio::spawn(proxy_multiplexed_connection(
                    downstream,
                    Duration::from_secs(5),
                    None,
                    provider.clone(),
                ));
                write_packet(
                    &mut client,
                    &test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        1,
                        1,
                        TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                        vec![1],
                    ),
                )
                .await;
                let (mut upstream, _) = primary.accept().await.unwrap();
                let request = read_packet(&mut upstream).await;
                if continuation {
                    write_authentication_reply(
                        &mut upstream,
                        &request,
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
                    )
                    .await;
                    read_packet(&mut client).await;
                    write_packet(
                        &mut client,
                        &test_packet_with_sequence(
                            TacacsType::TacPlusAuthentication,
                            1,
                            3,
                            TacacsFlags::empty(),
                            vec![1],
                        ),
                    )
                    .await;
                    read_packet(&mut upstream).await;
                }
                let expired = read_packet(&mut client).await;
                assert_eq!(expired.header().session_id, 1);
                assert_eq!(
                    AuthenticationReply::from_packet(&expired).unwrap().status,
                    TacacsAuthenticationStatus::TacPlusAuthenStatusError,
                    "an expired request must receive a local ERROR reply"
                );
                assert!(!proxy.is_finished(), "one expired session must not close the connection");
                drop(client);
                proxy.await.unwrap().unwrap();
                let unexpected_backup = backup.accept();
                tokio::pin!(unexpected_backup);
                std::future::poll_fn(|context| {
                    assert!(
                        std::future::Future::poll(unexpected_backup.as_mut(), context).is_pending(),
                        "expired request must not be replayed"
                    );
                    std::task::Poll::Ready(())
                })
                .await;
                let (mut next_client, downstream) = tokio::io::duplex(4096);
                let next_proxy = tokio::spawn(proxy_multiplexed_connection(
                    downstream,
                    Duration::from_secs(5),
                    None,
                    provider,
                ));
                write_packet(
                    &mut next_client,
                    &test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        2,
                        1,
                        TacacsFlags::empty(),
                        vec![1],
                    ),
                )
                .await;
                let (mut peer, _) = tokio::select! {
                    accepted = backup.accept() => {
                        assert!(request_timeout > Duration::from_secs(1), "shorter caller budget opened a healthy server circuit");
                        accepted.unwrap()
                    }
                    accepted = primary.accept() => {
                        assert!(request_timeout < Duration::from_secs(1), "endpoint expiry failed to shift traffic");
                        accepted.unwrap()
                    }
                };
                let request = read_packet(&mut peer).await;
                write_authentication_reply(
                    &mut peer,
                    &request,
                    TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
                )
                .await;
                assert_eq!(read_packet(&mut next_client).await.header().session_id, 2);
                drop(next_client);
                next_proxy.await.unwrap().unwrap();
            })
            .await
            .expect("proxy timeout and failover must finish");
        }
    }

    #[test]
    fn downstream_obfuscation_uses_configured_proxy_secret() {
        let policy = tacacsrs_config::proxy_policy::prepare_proxy_policy(
            &tacacsrs_config::tacacsrs::LocalServices {
                tacacs_proxy_enabled: true,
                proxy_credential_source: tacacsrs_config::tacacsrs::ProxyCredentialSource::Inline,
                proxy_shared_secret: Some(tacacsrs_secrets::SecretString::new(
                    "local-proxy-secret".to_owned(),
                )),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let key = downstream_obfuscation_key(&policy).unwrap().unwrap();
        assert!(key.expose_secret() == b"local-proxy-secret");
    }

    #[test]
    fn downstream_key_capture_and_clone_debug_is_redacted() {
        let sentinel = "proxy-downstream-key-debug-sentinel";
        let policy = tacacsrs_config::proxy_policy::prepare_proxy_policy(
            &tacacsrs_config::tacacsrs::LocalServices {
                tacacs_proxy_enabled: true,
                proxy_credential_source: tacacsrs_config::tacacsrs::ProxyCredentialSource::Inline,
                proxy_shared_secret: Some(tacacsrs_secrets::SecretString::new(sentinel.to_owned())),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let captured = downstream_obfuscation_key(&policy).unwrap();
        let cloned = captured.clone();
        drop(captured);
        drop(policy);
        let protected: &SecretBytes = cloned.as_ref().unwrap();
        assert!(protected.expose_secret() == sentinel.as_bytes());
        for output in [
            format!("{cloned:?}"),
            format!("{cloned:#?}"),
            format!("{:?}", vec![&cloned]),
            format!("{:#?}", vec![&cloned]),
        ] {
            assert!(!output.contains(sentinel), "Debug exposed a downstream key");
            assert!(
                !output.contains(&format!("{:?}", sentinel.as_bytes())),
                "Debug exposed downstream key bytes"
            );
            assert!(
                !output.contains(&format!("{:#?}", sentinel.as_bytes())),
                "Debug exposed downstream key bytes"
            );
        }
    }

    #[tokio::test]
    async fn multiplexed_proxy_routes_out_of_order_session_replies() {
        let first_downstream_id = 0x1111_2222;
        let second_downstream_id = 0x3333_4444;
        let first_upstream_id = 0x5555_6666;
        let second_upstream_id = 0x7777_8888;
        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let provider = Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(
                first_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    first_upstream_id,
                    reply_body.clone(),
                )],
            )
            .with_reply_delay(Duration::from_millis(50)),
            FakeProxySession::new(
                second_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    second_upstream_id,
                    reply_body,
                )],
            ),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        for session_id in [first_downstream_id, second_downstream_id] {
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    session_id,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    b"request".to_vec(),
                ),
            )
            .await;
        }

        let first_reply = read_packet(&mut client_stream).await;
        let second_reply = read_packet(&mut client_stream).await;
        assert_eq!(first_reply.header().session_id, second_downstream_id);
        assert_eq!(second_reply.header().session_id, first_downstream_id);
        assert!(first_reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
        assert!(second_reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));

        proxy_task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn multiplexed_proxy_waits_past_read_timeout_for_in_flight_replies() {
        let upstream_id = 0x5555_6666;
        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                upstream_id,
                reply_body,
            )],
        )
        .with_reply_delay(Duration::from_secs(3))]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));
        let request = |session_id| {
            test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                session_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"request".to_vec(),
            )
        };

        write_packet(&mut client_stream, &request(0x1111_2222)).await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, 0x1111_2222);

        // With no session in flight, the read timeout limits idle time again.
        let started = tokio::time::Instant::now();
        let result = proxy_task.await.unwrap();
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
        assert!(started.elapsed() <= Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn multiplexed_proxy_bounds_a_partial_frame_while_sessions_are_in_flight() {
        let upstream_id = 0x5555_6666;
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            upstream_id,
            vec![],
        )
        .with_reply_delay(Duration::from_secs(20))]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));
        let request = |session_id| {
            test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                session_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"request".to_vec(),
            )
            .to_bytes()
        };

        client_stream
            .write_all(&request(0x1111_2222))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let started = tokio::time::Instant::now();
        client_stream
            .write_all(&request(0x3333_4444)[..6])
            .await
            .unwrap();

        let result = proxy_task.await.unwrap();
        let Err(ProxyConnectionError::Downstream(error)) = result else {
            panic!("a stalled partial frame must close the connection");
        };
        assert!(error
            .to_string()
            .contains("No downstream TACACS+ packet arrived"));
        assert!(started.elapsed() <= Duration::from_secs(1));
    }

    #[tokio::test]
    async fn multiplexed_proxy_keeps_framing_when_a_session_ends_mid_header() {
        let first_downstream_id = 0x1111_2222;
        let second_downstream_id = 0x3333_4444;
        let first_upstream_id = 0x5555_6666;
        let second_upstream_id = 0x7777_8888;
        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let provider = Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(
                first_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    first_upstream_id,
                    reply_body.clone(),
                )],
            )
            .with_reply_delay(Duration::from_millis(150)),
            FakeProxySession::new(
                second_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    second_upstream_id,
                    reply_body,
                )],
            ),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                first_downstream_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"first".to_vec(),
            ),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Park the downstream read mid-header, then let the first session end.
        let second_request = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            second_downstream_id,
            1,
            TacacsFlags::empty(),
            b"second".to_vec(),
        )
        .to_bytes();
        client_stream
            .write_all(&second_request[..6])
            .await
            .expect("the partial header write must succeed");
        tokio::time::sleep(Duration::from_millis(250)).await;
        client_stream
            .write_all(&second_request[6..])
            .await
            .expect("the remaining request write must succeed");

        let first_reply = read_packet(&mut client_stream).await;
        let second_reply = read_packet(&mut client_stream).await;
        assert_eq!(first_reply.header().session_id, first_downstream_id);
        assert_eq!(second_reply.header().session_id, second_downstream_id);

        proxy_task.abort();
    }

    #[tokio::test]
    async fn multiplexed_proxy_preserves_multi_turn_ascii_conversation() {
        let downstream_id = 0x1111_2222;
        let upstream_id = 0x3333_4444;
        let intermediate_replies = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            upstream_id,
            vec![
                test_packet(
                    TacacsType::TacPlusAuthentication,
                    upstream_id,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                ),
                test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    upstream_id,
                    4,
                    TacacsFlags::empty(),
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata,
                    ),
                ),
                test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    upstream_id,
                    6,
                    TacacsFlags::empty(),
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                ),
            ],
        )
        .with_intermediate_reply_counter(Arc::clone(&intermediate_replies))]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                downstream_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
        );
        assert_eq!(intermediate_replies.load(Ordering::Acquire), 1);

        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                downstream_id,
                3,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![0, 3, 0, 2, 0, 0xff, 0, b'\r', 0xff, 0],
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(prompt.header().seq_no, 4);
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetdata as u8)
        );
        assert_eq!(intermediate_replies.load(Ordering::Acquire), 2);

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                downstream_id,
                5,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"otp".to_vec(),
            ),
        )
        .await;
        let terminal = read_packet(&mut client_stream).await;
        assert_eq!(terminal.header().seq_no, 6);
        assert_eq!(
            AuthenticationReply::status_from_packet(&terminal),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
        );
        assert_eq!(provider.opened(), 1);

        proxy_task.abort();
    }

    #[tokio::test]
    async fn ordered_proxy_retry_uses_the_next_server_after_authentication_error() {
        let downstream_id = 0x1111_2222;
        let first_upstream_id = 0x3333_4444;
        let second_upstream_id = 0x5555_6666;
        let provider = Arc::new(FakeConversationProvider::ordered(vec![
            FakeProxySession::new(
                first_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    first_upstream_id,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                )],
            ),
            FakeProxySession::new(
                second_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    second_upstream_id,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                )],
            ),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                downstream_id,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;

        assert_eq!(
            AuthenticationReply::status_from_packet(&reply),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
        );
        assert_eq!(provider.opened(), 2);
        proxy_task.await.unwrap().unwrap();
        let row = &provider.ingress.snapshot().service_operations[3];
        assert_eq!(row.requests, 1);
        assert_eq!(row.successes, 1);
        assert_eq!(row.protocol_errors, 0, "discarded attempt errors are not final outcomes");
        assert_eq!(row.in_flight, 0);
    }

    #[tokio::test]
    async fn accounting_ingress_distinguishes_upstream_error_from_synthesized_error() {
        for status in [
            Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            Some(TacacsAccountingStatus::TacPlusAcctStatusError),
            None,
        ] {
            let sessions = status
                .map(|status| {
                    FakeProxySession::new(
                        10,
                        vec![test_packet(
                            TacacsType::TacPlusAccounting,
                            10,
                            accounting_reply_body(status),
                        )],
                    )
                })
                .into_iter()
                .collect();
            let provider = Arc::new(FakeConversationProvider::new(sessions));
            let (mut peer, stream) = tokio::io::duplex(256);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    1,
                    1,
                    TacacsFlags::empty(),
                    Vec::new(),
                ),
            )
            .await;
            let reply = read_packet(&mut peer).await;
            proxy.await.unwrap().unwrap();
            assert_eq!(
                AccountingReply::status_from_packet(&reply),
                Some(status.unwrap_or(TacacsAccountingStatus::TacPlusAcctStatusError) as u8)
            );
            let row = &provider.ingress.snapshot().service_operations[5];
            assert_eq!(row.requests, 1);
            assert_eq!(row.in_flight, 0);
            assert_eq!(
                row.successes,
                u64::from(status == Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess))
            );
            assert_eq!(
                row.protocol_errors,
                u64::from(status == Some(TacacsAccountingStatus::TacPlusAcctStatusError))
            );
            assert_eq!(row.execution_failures, u64::from(status.is_none()));
            assert_eq!(row.local_error_replies, Some(u64::from(status.is_none())));
        }
    }

    #[tokio::test]
    async fn native_proxy_statistics_do_not_count_local_errors_as_upstream_replies() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for eligible in [true, false] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let mut server = tacacsrs_config::TacacsPlusServerBuilder::new(
                    "fixture",
                    crate::runtime::REQUIRED_SERVER_TYPES,
                    address.ip().to_string(),
                    address.port(),
                )
                .build();
                if !eligible {
                    server.server_type = tacacsrs_config::TacacsPlusServerType::AUTHENTICATION;
                }
                let manager = Arc::new(UpstreamManager::new(
                    vec![server],
                    crate::upstream::NetworkUpstreamConnector::new(
                        crate::runtime::ProxyLoopGuard::new(None),
                        Default::default(),
                    )
                    .erased(),
                    Duration::from_secs(30),
                    crate::runtime::RuntimeHealthPublisher::new(
                        crate::EnabledServices::TACACS_PROXY,
                    ),
                ));
                let bridge = UpstreamBridge::new(Arc::clone(&manager));
                let (mut client, stream) = tokio::io::duplex(1024);
                let upstream = async {
                    if eligible {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let request = read_packet(&mut stream).await;
                        write_packet(
                            &mut stream,
                            &test_packet(
                                TacacsType::TacPlusAccounting,
                                request.header().session_id,
                                accounting_reply_body(
                                    TacacsAccountingStatus::TacPlusAcctStatusError,
                                ),
                            ),
                        )
                        .await;
                    }
                };
                let caller = async {
                    write_packet(
                        &mut client,
                        &test_packet_with_sequence(
                            TacacsType::TacPlusAccounting,
                            1,
                            1,
                            TacacsFlags::empty(),
                            Vec::new(),
                        ),
                    )
                    .await;
                    let reply = read_packet(&mut client).await;
                    assert_eq!(
                        AccountingReply::status_from_packet(&reply),
                        Some(TacacsAccountingStatus::TacPlusAcctStatusError as u8)
                    );
                };
                let (result, (), ()) = tokio::join!(
                    bridge.handle_connection(stream, "isolated-test".into()),
                    upstream,
                    caller,
                );
                result.unwrap();
                let statistics = manager.statistics();
                assert_eq!(statistics.servers[0].statistics.errors_received, u64::from(eligible));
                let row = &statistics.local_ingress.unwrap().service_operations[5];
                assert_eq!(row.requests, 1);
                assert_eq!(row.protocol_errors, u64::from(eligible));
                assert_eq!(row.execution_failures, u64::from(!eligible));
                assert_eq!(row.local_error_replies, Some(u64::from(!eligible)));
                assert_eq!(row.in_flight, 0);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn proxy_request_deadline_records_one_failed_logical_request() {
        let provider =
            Arc::new(FakeConversationProvider::new(vec![
                FakeProxySession::new(10, Vec::new()).with_stall_after_replies()
            ]));
        let (mut client, stream) = tokio::io::duplex(1024);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(60),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::empty(),
                Vec::new(),
            ),
        )
        .await;
        let reply = read_packet(&mut client).await;
        proxy.await.unwrap().unwrap();
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
        let row = &provider.ingress.snapshot().service_operations[5];
        assert_eq!(row.requests, 1);
        assert_eq!(row.execution_failures, 1);
        assert_eq!(row.local_error_replies, Some(1));
        assert_eq!(row.protocol_errors, 0);
        assert_eq!(row.in_flight, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn downstream_write_failures_record_execution_failures_including_challenges() {
        for challenge in [false, true] {
            let reply_packet = if challenge {
                let body = AuthenticationReply {
                    status: TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    flags: TacacsAuthenticationReplyFlags::empty(),
                    server_msg: "p".repeat(64),
                    data: Vec::new(),
                }
                .to_bytes()
                .unwrap();
                test_packet(TacacsType::TacPlusAuthentication, 10, body)
            } else {
                let body = AccountingReply {
                    status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                    server_msg: "o".repeat(64),
                    data: String::new(),
                }
                .to_bytes()
                .unwrap();
                test_packet(TacacsType::TacPlusAccounting, 10, body)
            };
            let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
                10,
                vec![reply_packet],
            )]));
            let (mut client, stream) = tokio::io::duplex(48);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(60),
                None,
                Arc::clone(&provider),
            ));
            let kind = if challenge {
                TacacsType::TacPlusAuthentication
            } else {
                TacacsType::TacPlusAccounting
            };
            write_packet(
                &mut client,
                &test_packet_with_sequence(kind, 1, 1, TacacsFlags::empty(), Vec::new()),
            )
            .await;
            let _first_byte = client.read_u8().await.unwrap();
            let result = proxy.await.unwrap();
            assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
            let index = if challenge {
                3
            } else {
                5
            };
            let row = &provider.ingress.snapshot().service_operations[index];
            assert_eq!(row.requests, 1);
            assert_eq!(row.successes, 0);
            assert_eq!(row.cancelled, 0);
            assert_eq!(row.execution_failures, 1);
            assert_eq!(row.downstream_write_failures, Some(1));
            assert_eq!(row.in_flight, 0);
        }
    }

    #[tokio::test]
    async fn claimed_terminal_write_completes_on_downstream_half_close() {
        let body = AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            server_msg: "s".repeat(96),
            data: String::new(),
        }
        .to_bytes()
        .unwrap();
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            vec![test_packet(TacacsType::TacPlusAccounting, 10, body)],
        )]));
        let (mut client, stream) = tokio::io::duplex(48);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            stream,
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::empty(),
                Vec::new(),
            ),
        )
        .await;
        // Wait until the writer claims the reply and begins writing into the bounded duplex pipe.
        let first_byte = client.read_u8().await.unwrap();
        // Half-close the client write side so the proxy read loop sees EOF and aborts session_tasks
        // before the blocked writer finishes flushing the remaining reply bytes.
        client.shutdown().await.unwrap();
        let mut remainder = Vec::new();
        client.read_to_end(&mut remainder).await.unwrap();
        let mut full_reply = vec![first_byte];
        full_reply.extend_from_slice(&remainder);
        assert_eq!(full_reply[0], 0xc0);
        proxy.await.unwrap().unwrap();
        let row = &provider.ingress.snapshot().service_operations[5];
        assert_eq!(row.requests, 1);
        assert_eq!(row.successes, 1);
        assert_eq!(row.cancelled, 0);
        assert_eq!(row.in_flight, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn continuation_error_delivery_expiry_triggers_fallback_error_and_records_failure() {
        for admission_failure in [false, true] {
            let prompt = test_packet(
                TacacsType::TacPlusAuthentication,
                10,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            );
            let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
                10,
                vec![prompt],
            )]));
            let (turn_sender, turn_receiver) = client_turn();
            let (reply_tx, mut reply_rx) = mpsc::channel(4);
            let routing = provider.capture_request(OperationKind::Authentication);
            let reservation = provider.reserve(&routing, 0).unwrap();
            let ingress = provider.start_ingress(OperationKind::Authentication);
            let session = tokio::spawn({
                let provider = Arc::clone(&provider);
                let reply_tx = reply_tx.clone();
                async move {
                    run_proxy_session(
                        1,
                        Duration::from_secs(5),
                        provider.as_ref(),
                        routing,
                        reservation,
                        SessionPacket {
                            packet: test_packet_with_sequence(
                                TacacsType::TacPlusAuthentication,
                                1,
                                1,
                                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                                Vec::new(),
                            ),
                            reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
                            advertise_single_connect: true,
                        },
                        SessionChannel::new(turn_receiver, reply_tx).observe(ingress),
                    )
                    .await
                }
            });

            // Deliver the initial GETPASS prompt through a single-packet writer run so the client
            // turn opens, then hold `reply_rx` idle while the continuation ERROR expires in queue.
            let first_reply = reply_rx.recv().await.unwrap();
            let (single_tx, single_rx) = mpsc::channel(1);
            single_tx.send(first_reply).await.unwrap();
            drop(single_tx);
            let (writer_stream, mut peer_prompt) = tokio::io::duplex(256);
            run_downstream_writer(writer_stream, None, single_rx)
                .await
                .unwrap();
            let _prompt = read_packet(&mut peer_prompt).await;

            if admission_failure {
                provider.admission.update(0, 0);
            }
            let bad_or_valid_seq = if admission_failure {
                3
            } else {
                5
            };
            let continuation = raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                bad_or_valid_seq,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![0, 0, 0, 0, 0],
            );
            turn_sender
                .deliver(SessionPacket {
                    packet: continuation,
                    reply_obfuscation: packet_io::DownstreamObfuscation::Unobfuscated,
                    advertise_single_connect: true,
                })
                .unwrap();
            tokio::task::yield_now().await;
            // Let the 30s turn budget expire before the writer drains the queued LocalError.
            tokio::time::advance(Duration::from_secs(30)).await;
            tokio::task::yield_now().await;

            let (writer_stream, mut peer_fallback) = tokio::io::duplex(256);
            let writer = tokio::spawn(run_downstream_writer(writer_stream, None, reply_rx));
            session.await.unwrap().unwrap();
            drop(reply_tx);
            writer.await.unwrap().unwrap();
            let fallback = read_packet(&mut peer_fallback).await;
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&fallback).unwrap());

            let row = &provider.ingress.snapshot().service_operations[3];
            assert_eq!(row.requests, 1);
            assert_eq!(row.execution_failures, 1);
            assert_eq!(row.local_error_replies, Some(1));
            assert_eq!(row.cancelled, 0);
            assert_eq!(row.in_flight, 0);
        }
    }

    #[tokio::test]
    async fn ordered_proxy_returns_the_last_error_when_no_alternate_can_open() {
        let upstream_id = 0x2222;
        let rejection = AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusError,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: "primary error".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let completed = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(FakeConversationProvider::ordered(vec![FakeProxySession::new(
            upstream_id,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                upstream_id,
                rejection.clone(),
            )],
        )
        .with_completion_counter(Arc::clone(&completed))]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        assert_eq!(read_packet(&mut client_stream).await.body(), rejection);
        assert_eq!(provider.opened(), 2);
        assert_eq!(completed.load(Ordering::Acquire), 1);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn opaque_proxy_fields_and_empty_arguments_are_forwarded_byte_for_byte() {
        let downstream_id = 0x1111_2222;
        let upstream_id = 0x3333_4444;
        for (kind, minor, request_body, reply_body) in [
            (
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                vec![1, 1, 2, 1, 1, 0, 0, 3, 0xff, 0, b'\r', 0xff],
                vec![1, 0, 0, 1, 0, 1, b'\r', 0xff],
            ),
            (
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                vec![6, 1, 1, 1, 1, 0, 0, 3, 0, 1, 3, 0xff, b'\r', 0xff, 0, b'\n'],
                vec![1, 2, 0, 1, 0, 1, 0, 1, b'\r', 0xff, 0],
            ),
            (
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                vec![
                    8, 6, 1, 1, 1, 1, 0, 0, 3, 0, 1, 3, 0xff, b'\r', 0xff, 0, b'\n',
                ],
                vec![0, 1, 0, 1, 1, b'\r', 0xff],
            ),
        ] {
            let session = FakeProxySession::new(
                upstream_id,
                vec![raw_packet(
                    kind,
                    minor,
                    upstream_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    reply_body.clone(),
                )],
            );
            let received = Arc::clone(&session.received_packets);
            let provider = Arc::new(FakeConversationProvider::ordered(vec![
                session,
                FakeProxySession::new(0x5555_6666, Vec::new()),
            ]));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(
                &mut client_stream,
                &raw_packet(
                    kind,
                    minor,
                    downstream_id,
                    1,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    request_body.clone(),
                ),
            )
            .await;
            let reply = read_packet(&mut client_stream).await;
            assert_eq!(reply.header().session_id, downstream_id);
            assert_eq!(reply.body(), &reply_body);
            tokio::time::timeout(Duration::from_secs(2), proxy)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
            let received = received.lock().await;
            assert_eq!(received.len(), 1);
            assert_eq!(received[0].header().session_id, upstream_id);
            assert_eq!(received[0].body(), &request_body);
            assert_eq!(provider.opened(), 1);
        }
    }

    #[tokio::test]
    async fn oversized_frame_returns_error_before_body_read_or_upstream_selection() {
        check_header_only_oversize(TacacsType::TacPlusAuthorisation, 1, u32::MAX).await;
    }

    #[tokio::test(start_paused = true)]
    async fn review_round9_impossible_abort_length_rejects_without_a_prefix_read() {
        for length in [131_076, u32::MAX] {
            check_header_only_oversize(TacacsType::TacPlusAuthentication, 3, length).await;
        }
    }

    async fn check_header_only_oversize(kind: TacacsType, sequence: u8, length: u32) {
        for obfuscated in [false, true] {
            for single_connect in [false, true] {
                let provider = Arc::new(FakeConversationProvider::ordered(Vec::new()));
                provider.max_packet_body_length.store(32, Ordering::Release);
                let key = obfuscated.then(|| SecretBytes::new(b"test key".to_vec()));
                let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
                let proxy = tokio::spawn(proxy_multiplexed_connection(
                    proxy_stream,
                    Duration::from_secs(5),
                    key.clone(),
                    Arc::clone(&provider),
                ));
                let mut flags = TacacsFlags::empty();
                flags.set(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG, !obfuscated);
                flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
                let header = Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: kind,
                    seq_no: sequence,
                    flags,
                    session_id: 17,
                    length,
                };
                client_stream.write_all(&header.to_bytes()).await.unwrap();
                let reply = tacacsrs_networking::PacketReader::new(key)
                    .read_packet(&mut client_stream)
                    .await;
                let tacacsrs_networking::PacketReadResult::Success(reply) = reply else {
                    panic!("expected an encoded local error reply, got {reply:?}");
                };
                assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
                assert_eq!(reply.header().session_id, header.session_id);
                assert_eq!(reply.header().seq_no, sequence + 1);
                tokio::time::timeout(Duration::from_secs(2), proxy)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(provider.opened(), 0, "oversize frames must never try an upstream");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_headers_respect_prompt_session_ownership_and_expiry() {
        for (single_connect, foreign_session, expired) in [
            (false, true, false),
            (false, false, false),
            (true, false, false),
            (true, false, true),
        ] {
            let completing = Arc::new(tokio::sync::Notify::new());
            let mut session = FakeProxySession::new(
                100,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    100,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                )],
            )
            .with_stalled_complete();
            session.completing = Some(Arc::clone(&completing));
            let received = session.received_packets_handle();
            let provider = Arc::new(FakeConversationProvider::ordered(vec![session]));
            provider
                .max_packet_body_length
                .store(1024, Ordering::Release);
            let (mut peer, stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                stream,
                Duration::from_secs(180),
                None,
                Arc::clone(&provider),
            ));
            let mut flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
            flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
            write_packet(
                &mut peer,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    1,
                    flags,
                    b"start".to_vec(),
                ),
            )
            .await;
            let prompt = read_packet(&mut peer).await;
            assert_eq!(
                AuthenticationReply::status_from_packet(&prompt),
                Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8),
            );
            if expired {
                tokio::time::advance(Duration::from_secs(120)).await;
                completing.notified().await;
            }
            let mut header = prompt.header().clone();
            header.seq_no = 3;
            header.length = 1025;
            if foreign_session {
                header.session_id = 2;
                header
                    .flags
                    .insert(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG);
            }
            peer.write_all(&header.to_bytes()).await.unwrap();
            let should_reply = !foreign_session && !expired;
            if should_reply {
                peer.write_all(&[0, 0, 3, 252, 0]).await.unwrap();
                let error = read_packet(&mut peer).await;
                assert_eq!(error.header().session_id, 1);
                assert_eq!(error.header().seq_no, 4);
                assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&error).unwrap());
            }
            let result = tokio::time::timeout(Duration::from_secs(1), proxy)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.is_ok(), should_reply);
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0, "no additional reply is allowed");
            assert_eq!(provider.opened(), 1);
            assert_eq!(received.lock().await.len(), 1, "oversize packets must not reach upstream");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn oversized_out_of_turn_headers_never_queue_an_extra_reply() {
        for single_connect in [false, true] {
            for terminal_sent in [false, true] {
                let completing = Arc::new(tokio::sync::Notify::new());
                let replies = if terminal_sent {
                    vec![test_packet(
                        TacacsType::TacPlusAccounting,
                        100,
                        accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                    )]
                } else {
                    Vec::new()
                };
                let mut session = FakeProxySession::new(100, replies)
                    .with_stall_after_replies()
                    .with_stalled_complete();
                session.completing = Some(Arc::clone(&completing));
                let provider = Arc::new(FakeConversationProvider::ordered(vec![session]));
                provider
                    .max_packet_body_length
                    .store(1024, Ordering::Release);
                let (mut peer, stream) = tokio::io::duplex(4096);
                let proxy = tokio::spawn(proxy_multiplexed_connection(
                    stream,
                    Duration::from_secs(60),
                    None,
                    Arc::clone(&provider),
                ));
                let mut flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
                flags.set(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG, single_connect);
                let request = test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    1,
                    1,
                    flags,
                    b"acct".to_vec(),
                );
                write_packet(&mut peer, &request).await;
                if terminal_sent {
                    let reply = read_packet(&mut peer).await;
                    assert_eq!(
                        AccountingReply::status_from_packet(&reply),
                        Some(TacacsAccountingStatus::TacPlusAcctStatusSuccess as u8),
                    );
                    completing.notified().await;
                }
                let mut header = request.header().clone();
                header.length = 1025;
                peer.write_all(&header.to_bytes()).await.unwrap();
                let result = tokio::time::timeout(Duration::from_secs(1), proxy)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
                assert_eq!(peer.read(&mut [0]).await.unwrap(), 0, "no duplicate sequence-2 reply");
                assert!(provider.opened() <= 1);
            }
        }
    }

    #[tokio::test]
    async fn malformed_non_error_reply_is_rejected_locally_without_replay() {
        let first_upstream_id = 0x3333_4444;
        let mut truncated_pass =
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass);
        truncated_pass.pop();
        let mut trailing_success =
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        trailing_success.push(0);
        let truncated_argument = b"\x01\x01\x00\x00\x00\x00\x08role=\xc3\xa9";
        for (packet_type, body) in [
            (TacacsType::TacPlusAuthentication, truncated_pass),
            (TacacsType::TacPlusAccounting, trailing_success),
            (TacacsType::TacPlusAuthorisation, truncated_argument.to_vec()),
        ] {
            let downstream_id = 0x1111_2222;
            let rejected = Arc::new(AtomicUsize::new(0));
            let provider = Arc::new(FakeConversationProvider::ordered(vec![
                FakeProxySession::new(
                    first_upstream_id,
                    vec![test_packet(packet_type, first_upstream_id, body)],
                )
                .with_rejected_reply_counter(Arc::clone(&rejected)),
                FakeProxySession::new(0x5555_6666, Vec::new()),
            ]));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy_task = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(1),
                None,
                Arc::clone(&provider),
            ));

            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    packet_type,
                    downstream_id,
                    1,
                    TacacsFlags::empty(),
                    b"request".to_vec(),
                ),
            )
            .await;

            let reply = read_packet(&mut client_stream).await;
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
            assert_eq!(rejected.load(Ordering::Acquire), 1);
            assert_eq!(provider.opened(), 1, "an invalid reply must not be replayed");
            proxy_task.abort();
        }
    }

    #[tokio::test]
    async fn ordered_proxy_retry_closes_the_abandoned_upstream_session() {
        let downstream_id = 0x1111_2222;
        let first_upstream_id = 0x3333_4444;
        let second_upstream_id = 0x5555_6666;
        let completions = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(FakeConversationProvider::ordered(vec![
            FakeProxySession::new(
                first_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    first_upstream_id,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                )],
            )
            .with_completion_counter(Arc::clone(&completions)),
            FakeProxySession::new(
                second_upstream_id,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    second_upstream_id,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                )],
            ),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(1),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                downstream_id,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let _reply = read_packet(&mut client_stream).await;

        assert_eq!(
            completions.load(Ordering::Acquire),
            1,
            "the failover executor must close the rejected upstream session"
        );
        proxy_task.abort();
    }

    #[tokio::test]
    async fn ordered_proxy_does_not_replay_uncertain_requests() {
        let first_upstream_id = 0x3333_4444;
        let mut incomplete_reply =
            accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusError);
        incomplete_reply.pop();
        for (packet_type, replies) in [
            (TacacsType::TacPlusAuthentication, vec![]),
            (TacacsType::TacPlusAuthorisation, vec![]),
            (TacacsType::TacPlusAccounting, vec![]),
            (
                TacacsType::TacPlusAccounting,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    first_upstream_id,
                    incomplete_reply,
                )],
            ),
        ] {
            let downstream_id = 0x1111_2222;
            let second_upstream_id = 0x5555_6666;
            let provider = Arc::new(FakeConversationProvider::ordered(vec![
                FakeProxySession::new(first_upstream_id, replies),
                FakeProxySession::new(second_upstream_id, Vec::new()),
            ]));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy_task = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(1),
                None,
                Arc::clone(&provider),
            ));

            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    packet_type,
                    downstream_id,
                    1,
                    TacacsFlags::empty(),
                    b"record".to_vec(),
                ),
            )
            .await;

            let reply = read_packet(&mut client_stream).await;
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
            tokio::time::timeout(Duration::from_secs(2), proxy_task)
                .await
                .unwrap()
                .expect("proxy task joins")
                .expect("non-single-connect session closes cleanly after the error reply");
            assert_eq!(provider.opened(), 1);
        }
    }

    #[tokio::test]
    async fn proxy_connection_maps_session_id_and_preserves_body() {
        let downstream_session_id = 0x1111_2222;
        let upstream_session_id = 0x3333_4444;
        let request = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            downstream_session_id,
            1,
            TacacsFlags::empty(),
            b"request-body".to_vec(),
        );
        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let upstream_reply =
            test_packet(TacacsType::TacPlusAccounting, upstream_session_id, reply_body.clone());
        let mut fake_session = FakeProxySession::new(upstream_session_id, vec![upstream_reply]);
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

        write_packet(&mut client_stream, &request).await;

        proxy_connection_with_conversation(
            proxy_stream,
            Duration::from_secs(1),
            None,
            &mut fake_session,
        )
        .await
        .expect("the proxy connection must complete");

        let (received_len, received_session_id, received_body) = {
            let received_packets = fake_session.received_packets.lock().await;
            (
                received_packets.len(),
                received_packets[0].header().session_id,
                received_packets[0].body().to_vec(),
            )
        };
        assert_eq!(received_len, 1);
        assert_eq!(received_session_id, upstream_session_id);
        assert_eq!(received_body.as_slice(), request.body());
        assert!(fake_session.is_complete());

        let downstream_reply = read_packet(&mut client_stream).await;
        assert_eq!(downstream_reply.header().session_id, downstream_session_id);
        assert_eq!(downstream_reply.body(), &reply_body);
    }

    #[tokio::test]
    async fn proxy_connection_rejects_cleartext_with_configured_key_without_forwarding() {
        let downstream_session_id = 0x1111_2222;
        let upstream_session_id = 0x3333_4444;
        let secret = "proxy-secret";
        let request = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            downstream_session_id,
            1,
            TacacsFlags::empty(),
            b"request-body".to_vec(),
        );
        let mut fake_session = FakeProxySession::new(upstream_session_id, Vec::new());
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

        write_packet(&mut client_stream, &request).await;

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            proxy_connection_with_conversation(
                proxy_stream,
                Duration::from_secs(30),
                Some(SecretBytes::new(secret.as_bytes().to_vec())),
                &mut fake_session,
            ),
        )
        .await
        .expect("cleartext rejection must finish promptly");

        assert!(matches!(
            result,
            Err(ProxyConnectionError::Downstream(error))
                if error.to_string().contains("requires body obfuscation")
        ));
        assert!(fake_session.received_packets.lock().await.is_empty());
        assert!(fake_session.is_complete());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                .await
                .expect("the rejected client must close without a reply")
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn multiplexed_proxy_rejects_cleartext_header_before_opening_upstream() {
        for flags in [
            TacacsFlags::empty(),
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
        ] {
            let provider = Arc::new(FakeConversationProvider::new(Vec::new()));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let request = test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                0x1111_2222,
                1,
                flags,
                b"request-body".to_vec(),
            );
            client_stream
                .write_all(&request.header().to_bytes())
                .await
                .unwrap();

            let result = tokio::time::timeout(
                Duration::from_secs(1),
                proxy_multiplexed_connection(
                    proxy_stream,
                    Duration::from_secs(30),
                    Some(SecretBytes::new(b"proxy-secret".to_vec())),
                    Arc::clone(&provider),
                ),
            )
            .await
            .expect("cleartext header rejection must not wait for body bytes");
            assert!(matches!(
                result,
                Err(ProxyConnectionError::Downstream(error))
                    if error.to_string().contains("requires body obfuscation")
            ));
            assert_eq!(provider.opened(), 0);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                    .await
                    .expect("the rejected client must close without a reply")
                    .unwrap(),
                0
            );
        }
    }

    #[tokio::test]
    async fn proxy_rejects_cleartext_continuation_after_obfuscated_authentication_prompt() {
        let secret = b"proxy-secret";
        let downstream_id = 0x1111_2222;
        let upstream_id = 0x3333_4444;
        let start = raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            downstream_id,
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            b"start".to_vec(),
        )
        .to_obfuscated(secret);
        let continuation = raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            downstream_id,
            3,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            b"continue".to_vec(),
        );
        let prompt_body =
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass);
        let prompt =
            test_packet(TacacsType::TacPlusAuthentication, upstream_id, prompt_body.clone());
        let mut fake_session = FakeProxySession::new(upstream_id, vec![prompt]);
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        write_packet(&mut client_stream, &start).await;
        client_stream
            .write_all(&continuation.header().to_bytes())
            .await
            .unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            proxy_connection_with_conversation(
                proxy_stream,
                Duration::from_secs(30),
                Some(SecretBytes::new(secret.to_vec())),
                &mut fake_session,
            ),
        )
        .await
        .expect("cleartext continuation rejection must not wait for its body");
        assert!(matches!(
            result,
            Err(ProxyConnectionError::Downstream(error))
                if error.to_string().contains("requires body obfuscation")
        ));
        let received = fake_session.received_packets.lock().await;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].body(), b"start");
        assert_eq!(received[0].header().seq_no, 1);
        assert!(fake_session.is_complete());

        let reply = read_packet(&mut client_stream).await;
        assert!(!reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_eq!(reply.to_deobfuscated(secret).body(), &prompt_body);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                .await
                .expect("no reply may follow the rejected continuation")
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn proxy_connection_preserves_obfuscated_downstream_reply() {
        let downstream_session_id = 0x1111_2222;
        let upstream_session_id = 0x3333_4444;
        let secret = "proxy-secret";
        let cleartext_request = test_packet_with_sequence(
            TacacsType::TacPlusAccounting,
            downstream_session_id,
            1,
            TacacsFlags::empty(),
            b"request-body".to_vec(),
        );
        let request = cleartext_request.clone().to_obfuscated(secret.as_bytes());
        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let upstream_reply =
            test_packet(TacacsType::TacPlusAccounting, upstream_session_id, reply_body.clone());
        let mut fake_session = FakeProxySession::new(upstream_session_id, vec![upstream_reply]);
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

        write_packet(&mut client_stream, &request).await;

        proxy_connection_with_conversation(
            proxy_stream,
            Duration::from_secs(1),
            Some(SecretBytes::new(secret.as_bytes().to_vec())),
            &mut fake_session,
        )
        .await
        .expect("the proxy connection must complete");

        let (received_len, received_session_id, received_flags, received_body) = {
            let received_packets = fake_session.received_packets.lock().await;
            (
                received_packets.len(),
                received_packets[0].header().session_id,
                received_packets[0].header().flags,
                received_packets[0].body().to_vec(),
            )
        };
        assert_eq!(received_len, 1);
        assert_eq!(received_session_id, upstream_session_id);
        assert!(received_flags.contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_eq!(received_body, cleartext_request.body());

        let raw_downstream_reply = read_packet(&mut client_stream).await;
        assert!(!raw_downstream_reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG));
        assert_eq!(raw_downstream_reply.header().session_id, downstream_session_id);

        let downstream_reply = raw_downstream_reply.to_deobfuscated(secret.as_bytes());
        assert_eq!(downstream_reply.body(), &reply_body);
    }

    #[tokio::test]
    async fn proxy_connection_rejects_second_downstream_session_id() {
        let downstream_session_id = 0x1111_2222;
        let upstream_session_id = 0x3333_4444;
        let first_request = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            downstream_session_id,
            1,
            TacacsFlags::empty(),
            b"first".to_vec(),
        );
        let second_request = test_packet_with_sequence(
            TacacsType::TacPlusAuthentication,
            0x5555_6666,
            1,
            TacacsFlags::empty(),
            b"second".to_vec(),
        );
        let continue_reply = test_packet(
            TacacsType::TacPlusAuthentication,
            upstream_session_id,
            authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
        );
        let mut fake_session = FakeProxySession::new(upstream_session_id, vec![continue_reply]);
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);

        write_packet(&mut client_stream, &first_request).await;
        write_packet(&mut client_stream, &second_request).await;

        let result = proxy_connection_with_conversation(
            proxy_stream,
            Duration::from_secs(1),
            None,
            &mut fake_session,
        )
        .await;

        match result {
            Err(ProxyConnectionError::Downstream(error)) => {
                assert!(error.to_string().contains("used session ID"));
            }
            _ => panic!("the proxy must reject the downstream session ID"),
        }

        let (received_len, received_session_id) = {
            let received_packets = fake_session.received_packets.lock().await;
            (received_packets.len(), received_packets[0].header().session_id)
        };
        assert_eq!(received_len, 1);
        assert_eq!(received_session_id, upstream_session_id);
        assert!(fake_session.is_complete());
    }

    #[tokio::test(start_paused = true)]
    async fn non_single_connect_connection_closes_immediately_and_rejects_second_session_id() {
        use tokio::io::AsyncReadExt;

        let reply_body = accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            10,
            vec![test_packet(TacacsType::TacPlusAccounting, 10, reply_body)],
        )]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let started = tokio::time::Instant::now();
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));

        // Client keeps its write half open after sending a non-single-connect session.
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                1,
                1,
                TacacsFlags::empty(),
                b"acct".to_vec(),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, 1);
        assert!(!reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
        proxy_task.await.unwrap().unwrap();
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "non-single-connect streams must close immediately without waiting for idle read timeout"
        );
        assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);

        // Sending a second session ID while an interactive non-single-connect session is open fails.
        let provider = Arc::new(FakeConversationProvider::new(vec![FakeProxySession::new(
            20,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                20,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            provider,
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream).await;
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x2222,
                1,
                TacacsFlags::empty(),
                b"second".to_vec(),
            ),
        )
        .await;
        let Err(ProxyConnectionError::Downstream(error)) = proxy_task.await.unwrap() else {
            panic!("non-single-connect stream must reject a second session ID");
        };
        assert!(error.to_string().contains("used session ID"));
    }

    #[tokio::test(start_paused = true)]
    async fn single_connect_connection_enforces_runtime_session_and_body_limits() {
        let session_cap = 4_usize;
        let raised_cap = 6_usize;
        let large_body = vec![0x5a_u8; 65_700];
        let mut sessions: Vec<_> = (0..session_cap)
            .map(|index| {
                FakeProxySession::new(u32::try_from(index + 1000).unwrap(), Vec::new())
                    .with_reply_delay(Duration::from_secs(20))
            })
            .collect();
        sessions.push(FakeProxySession::new(
            2000,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                2000,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        ));
        let mut provider = FakeConversationProvider::new(sessions);
        provider.admission = tacacsrs_networking::admission::AdmissionPool::new(128, 128);
        provider
            .max_sessions_per_connection
            .store(session_cap, Ordering::Release);
        let provider = Arc::new(provider);
        let (proxy_stream, mut client_stream) = tokio::io::duplex(256 * 1024);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));

        for session_id in 1..=u32::try_from(session_cap).unwrap() {
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAccounting,
                    session_id,
                    1,
                    TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    vec![0x42_u8; 4096],
                ),
            )
            .await;
        }
        let excess_id = u32::try_from(session_cap + 1).unwrap();
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                excess_id,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"excess".to_vec(),
            ),
        )
        .await;

        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, excess_id);
        assert!(reply
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
        assert_eq!(
            AccountingReply::from_packet(&reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusError
        );
        tokio::task::yield_now().await;
        assert_eq!(provider.opened(), session_cap);

        // Raising the runtime session and packet body limits takes effect on the open connection.
        provider
            .max_sessions_per_connection
            .store(raised_cap + 1, Ordering::Release);
        provider
            .max_packet_body_length
            .store(128 * 1024, Ordering::Release);
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                99,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                large_body,
            ),
        )
        .await;
        let large_reply = read_packet(&mut client_stream).await;
        assert_eq!(large_reply.header().session_id, 99);
        assert_eq!(
            AccountingReply::from_packet(&large_reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        );
        drop(client_stream);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the 64-session ASCII stall, 65th login, accounting, and continuation pacing proof together."
    )]
    async fn stalled_ascii_prompts_release_permits_and_continuations_are_rate_limited() {
        use crate::config::RequestLimits;
        use crate::runtime::RuntimeHealthPublisher;
        use crate::test_support::{FakeConnection, FakeConnector};

        struct RoutedFakeProvider {
            router: OperationRouter<crate::upstream::manager::ServiceConnector>,
            sessions: Mutex<VecDeque<FakeProxySession>>,
        }

        #[async_trait]
        impl ProxyConversationProvider for RoutedFakeProvider {
            type Conversation = FakeProxySession;
            type Request =
                crate::upstream::RequestRouting<crate::upstream::manager::ServiceConnector>;
            type Reservation = tacacsrs_networking::admission::QueueTicket;
            type Permit = crate::upstream::AdmissionPermit;

            fn capture_request(&self, operation: OperationKind) -> Self::Request {
                self.router.capture_request(operation)
            }

            fn budget(&self, request: &Self::Request) -> tacacsrs_networking::ExecutionBudget {
                request.budget()
            }

            fn initial_turn(&self, request: &Self::Request) -> tacacsrs_networking::ActiveTurn {
                request.initial_turn()
            }

            fn deadline(&self, request: &Self::Request) -> tacacsrs_networking::RequestDeadline {
                request.deadline()
            }

            fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration {
                request.prompt_idle_timeout()
            }

            fn reserve(
                &self,
                request: &Self::Request,
                body_length: usize,
            ) -> Result<Self::Reservation, AdmissionError> {
                request.reserve(body_length)
            }

            async fn open_conversation(
                &self,
                _request: &Self::Request,
                _caller_deadline: tacacsrs_networking::RequestDeadline,
                _server_deadline: tacacsrs_networking::RequestDeadline,
            ) -> anyhow::Result<Self::Conversation> {
                self.sessions
                    .lock()
                    .await
                    .pop_front()
                    .ok_or_else(|| anyhow::anyhow!("missing scripted session"))
            }

            async fn admit(
                &self,
                request: &Self::Request,
                reservation: Self::Reservation,
                deadline: tacacsrs_networking::RequestDeadline,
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
                deadline: tacacsrs_networking::RequestDeadline,
            ) -> Result<Option<AdmissionPermit>, AdmissionError> {
                request
                    .admit_continuation_at(body_length, deadline)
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

        let connection = Arc::new(FakeConnection {
            address: "server:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector =
            Arc::new(FakeConnector::new(HashMap::from([("server:49".to_owned(), connection)])));
        let mut server = tacacsrs_config::TacacsPlusServerBuilder::new(
            "server",
            tacacsrs_config::TacacsPlusServerType::all(),
            "127.0.0.1",
            49,
        )
        .with_timeout(5)
        .build();
        server.name = "server:49".to_owned();
        server.address = "server".to_owned();
        let manager = Arc::new(UpstreamManager::new(
            vec![server],
            connector as Arc<crate::upstream::UpstreamConnector>,
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(crate::EnabledServices::TACACS_PROXY),
        ));
        let initial_auth = RequestLimits::new(4096, 64)
            .unwrap()
            .with_max_packets_per_second(64)
            .unwrap();
        let acct = RequestLimits::new(16384, 64)
            .unwrap()
            .with_max_packets_per_second(256)
            .unwrap();
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(initial_auth, acct, acct),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_max_upstream_packets_per_second(300)
            .unwrap(),
        );

        let mut scripted = VecDeque::new();
        for index in 0..65_u32 {
            let id = 10_000 + index;
            scripted.push_back(FakeProxySession::new(
                id,
                vec![
                    test_packet(
                        TacacsType::TacPlusAuthentication,
                        id,
                        authentication_reply_body(
                            TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                        ),
                    ),
                    test_packet_with_sequence(
                        TacacsType::TacPlusAuthentication,
                        id,
                        4,
                        TacacsFlags::empty(),
                        authentication_reply_body(
                            TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
                        ),
                    ),
                ],
            ));
        }
        scripted.push_back(FakeProxySession::new(
            20_000,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                20_000,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        ));

        let provider = Arc::new(RoutedFakeProvider {
            router: OperationRouter::new(Arc::clone(&manager), PolicyService::TacacsProxy),
            sessions: Mutex::new(scripted),
        });

        // Open 64 non-single-connect ASCII login connections and stall all 64 at GETPASS.
        let mut stalled_clients = Vec::with_capacity(64);
        let mut stalled_tasks = Vec::with_capacity(64);
        for session_id in 1..=64_u32 {
            let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
            stalled_tasks.push(tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(30),
                None,
                Arc::clone(&provider),
            )));
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    session_id,
                    1,
                    TacacsFlags::empty(),
                    b"start".to_vec(),
                ),
            )
            .await;
            let prompt = read_packet(&mut client_stream).await;
            assert_eq!(
                AuthenticationReply::status_from_packet(&prompt),
                Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
            );
            stalled_clients.push((session_id, client_stream));
        }

        // Advance 1s to refill the burst window while all 64 ASCII logins remain stalled.
        tokio::time::advance(Duration::from_secs(1)).await;

        // A 65th ASCII login AND an auditd accounting request both complete immediately.
        let (login65_proxy, mut login65_client) = tokio::io::duplex(2048);
        let login65_task = tokio::spawn(proxy_multiplexed_connection(
            login65_proxy,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut login65_client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                65,
                1,
                TacacsFlags::empty(),
                b"start-65".to_vec(),
            ),
        )
        .await;
        let _prompt = read_packet(&mut login65_client).await;
        write_packet(
            &mut login65_client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                65,
                3,
                TacacsFlags::empty(),
                b"password-65".to_vec(),
            ),
        )
        .await;
        let pass = read_packet(&mut login65_client).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&pass),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
        );
        login65_task.await.unwrap().unwrap();

        let (acct_proxy, mut acct_client) = tokio::io::duplex(2048);
        let acct_task = tokio::spawn(proxy_multiplexed_connection(
            acct_proxy,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut acct_client,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                999,
                1,
                TacacsFlags::empty(),
                b"audit-record".to_vec(),
            ),
        )
        .await;
        let acct_reply = read_packet(&mut acct_client).await;
        assert_eq!(
            AccountingReply::from_packet(&acct_reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        );
        acct_task.await.unwrap().unwrap();

        // Tighten authentication rate to 2 pkt/s and verify CONTINUE packets are paced.
        tokio::time::advance(Duration::from_secs(1)).await;
        let throttled_auth = RequestLimits::new(4096, 64)
            .unwrap()
            .with_max_packets_per_second(2)
            .unwrap();
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(throttled_auth, acct, acct),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_max_upstream_packets_per_second(300)
            .unwrap(),
        );

        let continue_start = tokio::time::Instant::now();
        let mut continue_readers = Vec::new();
        for (session_id, mut stream) in stalled_clients.drain(..4) {
            write_packet(
                &mut stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    session_id,
                    3,
                    TacacsFlags::empty(),
                    b"password".to_vec(),
                ),
            )
            .await;
            continue_readers.push(tokio::spawn(async move {
                let reply = read_packet(&mut stream).await;
                assert_eq!(
                    AuthenticationReply::status_from_packet(&reply),
                    Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
                );
                continue_start.elapsed()
            }));
        }
        let mut completion_times = Vec::new();
        for reader in continue_readers {
            completion_times.push(reader.await.unwrap());
        }
        completion_times.sort();
        assert_eq!(
            completion_times,
            vec![
                Duration::ZERO,
                Duration::ZERO,
                Duration::from_millis(500),
                Duration::from_millis(1000),
            ]
        );

        drop(stalled_clients);
        for task in stalled_tasks {
            let _ = task.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn authentication_continue_abort_completes_without_awaiting_reply() {
        check_abort_without_reply(false, 3).await;
    }

    #[tokio::test(start_paused = true)]
    async fn review_round6_abort_bypasses_continuation_admission_and_never_replies() {
        check_abort_without_reply(true, 3).await;
    }

    #[tokio::test(start_paused = true)]
    async fn review_round10_invalid_abort_sequence_receives_validation_error() {
        check_abort_without_reply(false, 5).await;
    }

    async fn check_abort_without_reply(block_continuation_admission: bool, sequence: u8) {
        use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
        use tacacsrs_protocol::enumerations::TacacsAuthenticationContinueFlags;
        use tokio::io::AsyncReadExt;

        let completions = Arc::new(AtomicUsize::new(0));
        let session = FakeProxySession::new(
            0x2222,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x2222,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_completion_counter(Arc::clone(&completions));
        let received = session.received_packets_handle();
        let provider = Arc::new(FakeConversationProvider::new(vec![session]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
        let started = tokio::time::Instant::now();
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
        );
        if block_continuation_admission {
            provider.admission.update(0, 0);
        }

        let abort_body = AuthenticationContinue {
            user_msg: String::new(),
            data: b"cancelled".to_vec(),
            flags: TacacsAuthenticationContinueFlags::TAC_PLUS_CONTINUE_FLAG_ABORT,
        }
        .to_bytes()
        .unwrap();
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                sequence,
                TacacsFlags::empty(),
                abort_body,
            ),
        )
        .await;

        proxy_task.await.unwrap().unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
        if sequence != 3 {
            let reply = read_packet(&mut client_stream).await;
            assert_eq!(
                AuthenticationReply::status_from_packet(&reply),
                Some(TacacsAuthenticationStatus::TacPlusAuthenStatusError as u8)
            );
        }
        assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(completions.load(Ordering::Acquire), 1);
        assert_eq!(
            received.lock().await.len(),
            if sequence == 3 {
                2
            } else {
                1
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn late_prompt_answers_during_cleanup_leave_other_sessions_usable() {
        let completing = Arc::new(tokio::sync::Notify::new());
        let mut login = FakeProxySession::new(
            0x2222,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x2222,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        )
        .with_stalled_complete();
        login.completing = Some(Arc::clone(&completing));
        let accounting = FakeProxySession::new(
            0x3333,
            vec![test_packet(
                TacacsType::TacPlusAccounting,
                0x3333,
                accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
            )],
        );
        let provider = Arc::new(FakeConversationProvider::new(vec![login, accounting]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(180),
            None,
            provider,
        ));
        let flags =
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG | TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                1,
                flags,
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        completing.notified().await;

        for _ in 0..2 {
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    0x1111,
                    3,
                    flags,
                    b"late".to_vec(),
                ),
            )
            .await;
        }
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(TacacsType::TacPlusAccounting, 0x4444, 1, flags, Vec::new()),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, 0x4444);
        assert_eq!(
            AccountingReply::from_bytes(reply.body()).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        );
        drop(client_stream);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn proxy_preserves_padded_usernames_upstream() {
        use tacacsrs_protocol::authentication::continue_packet::AuthenticationContinue;
        use tacacsrs_protocol::authentication::start::AuthenticationStart;
        use tacacsrs_protocol::enumerations::{
            TacacsAuthenticationAction, TacacsAuthenticationContinueFlags,
            TacacsAuthenticationService, TacacsAuthenticationType,
        };

        let padded_start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "  Alice  Smith ".to_owned(),
            port: "tty0".to_owned(),
            rem_address: String::new(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let padded_answer = AuthenticationContinue {
            user_msg: "  Bob  Jones ".to_owned(),
            data: vec![0xff],
            flags: TacacsAuthenticationContinueFlags::empty(),
        }
        .to_bytes()
        .unwrap();
        let session = FakeProxySession::new(
            0x2222,
            vec![
                test_packet(
                    TacacsType::TacPlusAuthentication,
                    0x2222,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetuser,
                    ),
                ),
                test_packet(
                    TacacsType::TacPlusAuthentication,
                    0x2222,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                ),
            ],
        );
        let received = session.received_packets_handle();
        let provider = Arc::new(FakeConversationProvider::new(vec![session]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(2048);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            provider,
        ));

        for (seq_no, body) in [(1, &padded_start), (3, &padded_answer)] {
            write_packet(
                &mut client_stream,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    0x1111,
                    seq_no,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    body.clone(),
                ),
            )
            .await;
            read_packet(&mut client_stream).await;
        }
        proxy_task.await.unwrap().unwrap();

        let received = received.lock().await;
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].body(), padded_start);
        assert_eq!(received[1].body(), padded_answer);
    }

    #[tokio::test]
    async fn multiplexed_proxy_rejects_obfuscated_header_when_unobfuscated_and_strips_downstream_flags(
    ) {
        use tokio::io::AsyncReadExt;

        for flags in [
            TacacsFlags::empty(),
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_CUSTOM_FLAG_1,
        ] {
            let provider = Arc::new(FakeConversationProvider::new(Vec::new()));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let request = raw_packet(
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x1111_2222,
                1,
                flags,
                vec![0; 16],
            );
            client_stream
                .write_all(&request.header().to_bytes())
                .await
                .unwrap();

            let result = tokio::time::timeout(
                Duration::from_secs(1),
                proxy_multiplexed_connection(
                    proxy_stream,
                    Duration::from_secs(30),
                    None,
                    Arc::clone(&provider),
                ),
            )
            .await
            .expect("header rejection must not wait for body bytes");
            assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
            assert_eq!(provider.opened(), 0);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                    .await
                    .expect("rejected client must close without a reply")
                    .unwrap(),
                0
            );
        }

        // Also verify obfuscated CONTINUE after unobfuscated START is rejected on header alone,
        // and that downstream SINGLE_CONNECT is stripped before reaching the upstream conversation.
        let session = FakeProxySession::new(
            0x2222,
            vec![test_packet(
                TacacsType::TacPlusAuthentication,
                0x2222,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            )],
        );
        let provider = Arc::new(FakeConversationProvider::new(vec![session]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1111,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert!(prompt
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
        let bad_continue = raw_packet(
            TacacsType::TacPlusAuthentication,
            TacacsMinorVersion::TacacsPlusMinorVerDefault,
            0x1111,
            3,
            TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
            vec![0; 16],
        );
        client_stream
            .write_all(&bad_continue.header().to_bytes())
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), proxy_task)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(ProxyConnectionError::Downstream(_))));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), client_stream.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn ordered_proxy_rejects_invalid_requests_locally_without_opening_circuits_or_replaying()
    {
        use tacacsrs_protocol::accounting::request::AccountingRequest;
        use tacacsrs_protocol::authentication::start::AuthenticationStart;
        use tacacsrs_protocol::authorization::request::AuthorizationRequest;
        use tacacsrs_protocol::enumerations::{
            TacacsAccountingFlags, TacacsAuthenticationAction, TacacsAuthenticationMethod,
            TacacsAuthenticationService, TacacsAuthenticationType,
        };
        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut primary_cfg = native_server(&primary);
        primary_cfg.single_connection = true;
        let mut backup_cfg = native_server(&backup);
        backup_cfg.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![primary_cfg, backup_cfg],
            NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default()).erased(),
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::default(),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
            Arc::clone(&manager),
            PolicyService::TacacsProxy,
        )));

        let ascii_start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        let pap_start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            data: b"secret".to_vec(),
        }
        .to_bytes()
        .unwrap();
        let mut trailing_author = AuthorizationRequest {
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["service=shell".to_owned()],
        }
        .to_bytes()
        .unwrap();
        trailing_author.push(0xff);
        let mut wrapped_password = vec![1, 1, 2, 1, 1, 0, 0, 0, b'u'];
        wrapped_password.extend_from_slice(&[b'x'; 256]);
        let bad_flags_acct = AccountingRequest {
            flags: TacacsAccountingFlags::START | TacacsAccountingFlags::STOP,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::USER,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "alice".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["service=shell".to_owned()],
        }
        .to_bytes()
        .unwrap();

        let invalid_packets = [
            raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                1,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                vec![0xff],
            ),
            raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                2,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                ascii_start.clone(),
            ),
            raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                3,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                pap_start,
            ),
            raw_packet(
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                4,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                trailing_author,
            ),
            raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerOne,
                5,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                wrapped_password,
            ),
            raw_packet(
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                6,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                bad_flags_acct,
            ),
            raw_packet(
                TacacsType::TacPlusAccounting,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                7,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                valid_test_request_body(TacacsType::TacPlusAccounting, 1, vec![b'x'; 17_000]),
            ),
        ];

        for packet in invalid_packets {
            let expected_id = packet.header().session_id;
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(&mut client_stream, &packet).await;
            let reply = read_packet(&mut client_stream).await;
            assert_eq!(reply.header().session_id, expected_id);
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&reply).unwrap());
            proxy.await.unwrap().unwrap();
            assert_eq!(client_stream.read(&mut [0]).await.unwrap(), 0);
        }

        // Neither primary nor backup received any connection or had its circuit opened.
        for listener in [&primary, &backup] {
            let accept = listener.accept();
            tokio::pin!(accept);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(accept.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        for op in [
            OperationKind::Authentication,
            OperationKind::Authorization,
            OperationKind::Accounting,
        ] {
            assert_eq!(provider.capture_request(op).bind().await.unwrap().index, 0);
        }

        // Also verify a malformed AuthenticationContinue on a pinned session does not break
        // the shared upstream connection or open primary's circuit.
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(5),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x99,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                ascii_start,
            ),
        )
        .await;
        let (mut primary_peer, _) = primary.accept().await.unwrap();
        let first_req = read_packet(&mut primary_peer).await;
        assert_eq!(
            first_req.header().flags,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG
        );
        write_packet(
            &mut primary_peer,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                first_req.header().session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream).await;

        // Send a truncated 1-byte CONTINUE body.
        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x99,
                3,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                vec![0xaa],
            ),
        )
        .await;
        let err_reply = read_packet(&mut client_stream).await;
        assert_eq!(err_reply.header().session_id, 0x99);
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&err_reply).unwrap());
        proxy.await.unwrap().unwrap();
        assert_eq!(
            provider
                .capture_request(OperationKind::Authentication)
                .bind()
                .await
                .unwrap()
                .index,
            0
        );
    }

    #[tokio::test]
    async fn client_stalled_continuation_expiry_preserves_healthy_upstream_circuit() {
        use crate::config::RequestLimits;
        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tertiary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut primary_cfg = native_server(&primary);
            primary_cfg.timeout = 5;
            primary_cfg.single_connection = true;
            let mut backup_cfg = native_server(&backup);
            backup_cfg.timeout = 5;
            backup_cfg.single_connection = true;
            let manager = Arc::new(UpstreamManager::new(
                vec![primary_cfg, backup_cfg, native_server(&tertiary)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            let limits = RequestLimits::new(1024, 4)
                .unwrap()
                .with_request_timeout(Duration::from_millis(800))
                .unwrap();
            manager.reload_runtime_policy(
                RuntimePolicy::new(
                    FailoverStrategy::OrderedSafeRetry,
                    FailoverStrategy::OrderedSafeRetry,
                    OperationPolicies::new(limits, limits, limits),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_authentication_prompt_idle_timeout(Duration::from_secs(5))
                .unwrap(),
            );
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                manager,
                PolicyService::TacacsProxy,
            )));

            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    1,
                    TacacsFlags::empty(),
                    b"start".to_vec(),
                ),
            )
            .await;
            let (mut primary_peer, _) = primary.accept().await.unwrap();
            let first = read_packet(&mut primary_peer).await;
            // Failing primary consumes ~450 ms of the 800 ms caller budget before returning ERROR,
            // leaving ~350 ms on the caller budget when ordered-safe-retry reaches healthy backup.
            tokio::time::sleep(Duration::from_millis(450)).await;
            write_packet(
                &mut primary_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    first.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                ),
            )
            .await;

            let (mut backup_peer, _) = backup.accept().await.unwrap();
            let retried = read_packet(&mut backup_peer).await;
            write_packet(
                &mut backup_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    retried.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                ),
            )
            .await;
            let _prompt = read_packet(&mut client_stream).await;

            // Wait 500 ms at GETPASS (450 ms + 500 ms = 950 ms > 800 ms active budget),
            // proving prompt idle wait pauses ExecutionBudget instead of consuming it.
            tokio::time::sleep(Duration::from_millis(500)).await;
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    3,
                    TacacsFlags::empty(),
                    b"password".to_vec(),
                ),
            )
            .await;
            let _continued = read_packet(&mut backup_peer).await;

            // Caller's ~350 ms remaining budget expires before backup's 800 ms server budget.
            let expired = read_packet(&mut client_stream).await;
            assert_eq!(expired.header().session_id, 1);
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&expired).unwrap());
            proxy.await.unwrap().unwrap();

            // A challenge is not completed execution, so the primary remains preferred.
            assert_eq!(
                provider
                    .capture_request(OperationKind::Authentication)
                    .bind()
                    .await
                    .unwrap()
                    .index,
                0,
                "caller budget exhaustion must not commit an unfinished fallback"
            );
            let tertiary_accept = tertiary.accept();
            tokio::pin!(tertiary_accept);
            std::future::poll_fn(|cx| {
                assert!(std::future::Future::poll(tertiary_accept.as_mut(), cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        })
        .await
        .expect("stalled continuation scenario must complete");
    }

    #[tokio::test]
    async fn split_header_and_body_frame_survives_preemption_past_server_timeout() {
        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut primary_cfg = native_server(&primary);
            primary_cfg.timeout = 1;
            primary_cfg.single_connection = true;
            let manager = Arc::new(UpstreamManager::new(
                vec![primary_cfg],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            assert_eq!(
                manager.proxy_transport_settings().read_timeout(),
                Duration::from_secs(15),
                "default proxy frame read timeout must allow 15 s header/body preemption"
            );
            manager.reload_runtime_policy(
                RuntimePolicy::default()
                    .with_proxy_frame_read_timeout(Duration::from_secs(3))
                    .unwrap(),
            );
            assert_eq!(manager.proxy_transport_settings().read_timeout(), Duration::from_secs(3));

            let bridge = UpstreamBridge::new(Arc::clone(&manager));
            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let bridge_task =
                tokio::spawn(
                    async move { bridge.handle_connection(proxy_stream, "peer".into()).await },
                );

            let start_bytes = test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x42,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            )
            .to_bytes();
            // Send 12-byte header, pause 1.2 s (> 1 s server timeout, < 3 s frame timeout), then body.
            client_stream.write_all(&start_bytes[..12]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1200)).await;
            client_stream.write_all(&start_bytes[12..]).await.unwrap();

            let (mut primary_peer, _) = primary.accept().await.unwrap();
            let first = read_packet(&mut primary_peer).await;
            write_packet(
                &mut primary_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    first.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusPass),
                ),
            )
            .await;
            let reply = read_packet(&mut client_stream).await;
            assert_eq!(reply.header().session_id, 0x42);
            assert_eq!(
                AuthenticationReply::status_from_packet(&reply),
                Some(TacacsAuthenticationStatus::TacPlusAuthenStatusPass as u8)
            );
            bridge_task.await.unwrap().unwrap();
        })
        .await
        .expect("split header/body frame must survive scheduler preemption");
    }

    #[tokio::test]
    async fn continuation_error_at_prompt_idle_boundary_preserves_healthy_upstream_circuit() {
        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut primary_cfg = native_server(&primary);
            primary_cfg.timeout = 5;
            primary_cfg.single_connection = true;
            let manager = Arc::new(UpstreamManager::new(
                vec![primary_cfg, native_server(&backup)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            manager.reload_runtime_policy(
                RuntimePolicy::new(
                    FailoverStrategy::OrderedSafeRetry,
                    FailoverStrategy::OrderedSafeRetry,
                    OperationPolicies::default(),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_authentication_prompt_idle_timeout(Duration::from_millis(600))
                .unwrap(),
            );
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                manager,
                PolicyService::TacacsProxy,
            )));

            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    0x77,
                    1,
                    TacacsFlags::empty(),
                    b"start".to_vec(),
                ),
            )
            .await;
            let (mut primary_peer, _) = primary.accept().await.unwrap();
            let first = read_packet(&mut primary_peer).await;
            // Upstream replies after 350 ms; proxy starts its 600 ms prompt timer upon delivery (~950 ms).
            tokio::time::sleep(Duration::from_millis(350)).await;
            write_packet(
                &mut primary_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    first.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                ),
            )
            .await;
            let _prompt = read_packet(&mut client_stream).await;

            // Client waits 300 ms (still 300 ms before proxy's 600 ms prompt deadline,
            // while >= 600 ms since START was sent so upstream's own 600 ms idle timer expired).
            tokio::time::sleep(Duration::from_millis(300)).await;
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    0x77,
                    3,
                    TacacsFlags::empty(),
                    b"token".to_vec(),
                ),
            )
            .await;
            let continued = read_packet(&mut primary_peer).await;
            write_packet(
                &mut primary_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    continued.header().session_id,
                    4,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                ),
            )
            .await;
            let terminal = read_packet(&mut client_stream).await;
            assert_eq!(terminal.header().session_id, 0x77);
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&terminal).unwrap());
            proxy.await.unwrap().unwrap();

            assert_eq!(
                provider
                    .capture_request(OperationKind::Authentication)
                    .bind()
                    .await
                    .unwrap()
                    .index,
                0,
                "upstream idle-session ERROR at prompt boundary must not open the primary circuit"
            );
        })
        .await
        .expect("prompt idle boundary scenario must complete");
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_conversation_cleanup_is_bounded_and_releases_admission_immediately() {
        let mut provider = FakeConversationProvider::new(vec![
            FakeProxySession::new(
                0x10,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    0x10,
                    accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                )],
            )
            .with_stalled_complete(),
            FakeProxySession::new(
                0x20,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    0x20,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                )],
            )
            .with_stalled_complete(),
        ]);
        provider.admission = tacacsrs_networking::admission::AdmissionPool::new(1, 1);
        let provider = Arc::new(provider);

        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(60),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                0x1111,
                1,
                TacacsFlags::empty(),
                b"acct".to_vec(),
            ),
        )
        .await;
        let reply = read_packet(&mut client_stream).await;
        assert_eq!(reply.header().session_id, 0x1111);

        let permit = provider
            .admission
            .acquire(tacacsrs_networking::RequestDeadline::after(Duration::from_secs(1)).unwrap())
            .await
            .expect("terminal reply delivery must release admission before cleanup");
        drop(permit);

        tokio::time::advance(Duration::from_secs(30)).await;
        proxy_task.await.unwrap().unwrap();
        assert_eq!(client_stream.read(&mut [0; 1]).await.unwrap(), 0);

        let (proxy_stream2, mut client_stream2) = tokio::io::duplex(4096);
        let proxy_task2 = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream2,
            Duration::from_secs(300),
            None,
            Arc::clone(&provider),
        ));
        write_packet(
            &mut client_stream2,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x2222,
                1,
                TacacsFlags::empty(),
                b"start".to_vec(),
            ),
        )
        .await;
        let _prompt = read_packet(&mut client_stream2).await;
        tokio::time::advance(Duration::from_secs(150)).await;
        proxy_task2.await.unwrap().unwrap();
        assert_eq!(client_stream2.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn continuation_error_after_fallback_does_not_commit_a_preference() {
        use crate::EnabledServices;
        use crate::runtime::{ProxyLoopGuard, RuntimeHealthPublisher};
        use crate::upstream::NetworkUpstreamConnector;

        tokio::time::timeout(Duration::from_secs(5), async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let backup = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tertiary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut primary_cfg = native_server(&primary);
            primary_cfg.single_connection = true;
            let mut backup_cfg = native_server(&backup);
            backup_cfg.single_connection = true;
            let manager = Arc::new(UpstreamManager::new(
                vec![primary_cfg, backup_cfg, native_server(&tertiary)],
                NetworkUpstreamConnector::new(ProxyLoopGuard::new(None), Default::default())
                    .erased(),
                Duration::from_secs(30),
                RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
            ));
            manager.reload_runtime_policy(
                RuntimePolicy::new(
                    FailoverStrategy::OrderedSafeRetry,
                    FailoverStrategy::OrderedSafeRetry,
                    OperationPolicies::default(),
                    Duration::from_secs(30),
                )
                .unwrap()
                .with_authentication_prompt_idle_timeout(Duration::from_millis(600))
                .unwrap(),
            );
            let provider = Arc::new(UpstreamConversationProvider::new(OperationRouter::new(
                manager,
                PolicyService::TacacsProxy,
            )));

            let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
            let proxy = tokio::spawn(proxy_multiplexed_connection(
                proxy_stream,
                Duration::from_secs(5),
                None,
                Arc::clone(&provider),
            ));
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    0x88,
                    1,
                    TacacsFlags::empty(),
                    b"start".to_vec(),
                ),
            )
            .await;

            let (mut primary_peer, _) = primary.accept().await.unwrap();
            let first = read_packet(&mut primary_peer).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
            write_packet(
                &mut primary_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    first.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                ),
            )
            .await;

            let (mut backup_peer, _) = backup.accept().await.unwrap();
            let retried = read_packet(&mut backup_peer).await;
            write_packet(
                &mut backup_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    retried.header().session_id,
                    2,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                ),
            )
            .await;
            let _prompt = read_packet(&mut client_stream).await;

            tokio::time::sleep(Duration::from_millis(150)).await;
            write_packet(
                &mut client_stream,
                &test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    0x88,
                    3,
                    TacacsFlags::empty(),
                    b"token".to_vec(),
                ),
            )
            .await;
            let continued = read_packet(&mut backup_peer).await;
            write_packet(
                &mut backup_peer,
                &raw_packet(
                    TacacsType::TacPlusAuthentication,
                    TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    continued.header().session_id,
                    4,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                        | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                    authentication_reply_body(TacacsAuthenticationStatus::TacPlusAuthenStatusError),
                ),
            )
            .await;
            let terminal = read_packet(&mut client_stream).await;
            assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&terminal).unwrap());
            proxy.await.unwrap().unwrap();

            assert_eq!(
                provider
                    .capture_request(OperationKind::Authentication)
                    .bind()
                    .await
                    .unwrap()
                    .index,
                0,
                "a later ERROR must not promote an unfinished fallback or skip the primary"
            );
        })
        .await
        .expect("failover continuation timestamp scenario must complete");
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_sequence_255_ends_only_offending_session_on_single_connect_stream() {
        let provider = Arc::new(FakeConversationProvider::new(vec![
            FakeProxySession::new(
                0x11,
                vec![test_packet(
                    TacacsType::TacPlusAccounting,
                    0x11,
                    accounting_reply_body(TacacsAccountingStatus::TacPlusAcctStatusSuccess),
                )],
            )
            .with_reply_delay(Duration::from_secs(2)),
            FakeProxySession::new(
                0x22,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    0x22,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                )],
            ),
        ]));
        let (proxy_stream, mut client_stream) = tokio::io::duplex(4096);
        let proxy_task = tokio::spawn(proxy_multiplexed_connection(
            proxy_stream,
            Duration::from_secs(30),
            None,
            Arc::clone(&provider),
        ));

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAccounting,
                0x1001,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"acct".to_vec(),
            ),
        )
        .await;

        write_packet(
            &mut client_stream,
            &test_packet_with_sequence(
                TacacsType::TacPlusAuthentication,
                0x1002,
                1,
                TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"start".to_vec(),
            ),
        )
        .await;
        let prompt = read_packet(&mut client_stream).await;
        assert_eq!(prompt.header().session_id, 0x1002);
        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthentication,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x1002,
                u8::MAX,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![0; 8],
            ),
        )
        .await;

        write_packet(
            &mut client_stream,
            &raw_packet(
                TacacsType::TacPlusAuthorisation,
                TacacsMinorVersion::TacacsPlusMinorVerDefault,
                0x1003,
                u8::MAX,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                vec![0; 8],
            ),
        )
        .await;

        let acct_reply = read_packet(&mut client_stream).await;
        assert_eq!(acct_reply.header().session_id, 0x1001);
        assert_eq!(
            AccountingReply::from_packet(&acct_reply).unwrap().status,
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        );

        drop(client_stream);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_proxy_session_poll_preserves_captured_deadline_and_deducts_delay_before_prompt(
    ) {
        use std::collections::HashMap;
        use crate::EnabledServices;
        use crate::config::RequestLimits;
        use crate::runtime::RuntimeHealthPublisher;
        use crate::test_support::{FakeConnection, FakeConnector};
        use super::packet_io::DownstreamObfuscation;
        use super::session::{SessionPacket, run_proxy_session};

        struct RoutedScriptedProvider {
            router: OperationRouter<crate::upstream::manager::ServiceConnector>,
            sessions: Mutex<VecDeque<FakeProxySession>>,
        }

        #[async_trait]
        impl ProxyConversationProvider for RoutedScriptedProvider {
            type Conversation = FakeProxySession;
            type Request =
                crate::upstream::RequestRouting<crate::upstream::manager::ServiceConnector>;
            type Reservation = tacacsrs_networking::admission::QueueTicket;
            type Permit = crate::upstream::AdmissionPermit;

            fn capture_request(&self, operation: OperationKind) -> Self::Request {
                self.router.capture_request(operation)
            }

            fn budget(&self, request: &Self::Request) -> tacacsrs_networking::ExecutionBudget {
                request.budget()
            }

            fn initial_turn(&self, request: &Self::Request) -> tacacsrs_networking::ActiveTurn {
                request.initial_turn()
            }

            fn deadline(&self, request: &Self::Request) -> tacacsrs_networking::RequestDeadline {
                request.deadline()
            }

            fn prompt_idle_timeout(&self, request: &Self::Request) -> Duration {
                request.prompt_idle_timeout()
            }

            fn reserve(
                &self,
                request: &Self::Request,
                body_length: usize,
            ) -> Result<Self::Reservation, AdmissionError> {
                request.reserve(body_length)
            }

            async fn open_conversation(
                &self,
                _request: &Self::Request,
                _caller_deadline: tacacsrs_networking::RequestDeadline,
                _server_deadline: tacacsrs_networking::RequestDeadline,
            ) -> anyhow::Result<Self::Conversation> {
                self.sessions
                    .lock()
                    .await
                    .pop_front()
                    .ok_or_else(|| anyhow::anyhow!("missing scripted session"))
            }

            async fn admit(
                &self,
                request: &Self::Request,
                reservation: Self::Reservation,
                deadline: tacacsrs_networking::RequestDeadline,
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
                deadline: tacacsrs_networking::RequestDeadline,
            ) -> Result<Option<AdmissionPermit>, AdmissionError> {
                request
                    .admit_continuation_at(body_length, deadline)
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

        let connection = Arc::new(FakeConnection {
            address: "server:49".to_owned(),
            usable: AtomicBool::new(true),
            fail_next_request: AtomicBool::new(false),
        });
        let connector =
            Arc::new(FakeConnector::new(HashMap::from([("server:49".to_owned(), connection)])));
        let mut server = tacacsrs_config::TacacsPlusServerBuilder::new(
            "server",
            tacacsrs_config::TacacsPlusServerType::all(),
            "127.0.0.1",
            49,
        )
        .with_timeout(5)
        .build();
        server.name = "server:49".to_owned();
        server.address = "server".to_owned();
        server.single_connection = true;
        let manager = Arc::new(UpstreamManager::new(
            vec![server],
            connector as Arc<crate::upstream::UpstreamConnector>,
            Duration::from_secs(30),
            RuntimeHealthPublisher::new(EnabledServices::TACACS_PROXY),
        ));
        let limits = RequestLimits::new(4096, 8)
            .unwrap()
            .with_request_timeout(Duration::from_secs(1))
            .unwrap();
        manager.reload_runtime_policy(
            RuntimePolicy::new(
                FailoverStrategy::OrderedSafeRetry,
                FailoverStrategy::OrderedSafeRetry,
                OperationPolicies::new(limits, limits, limits),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_authentication_prompt_idle_timeout(Duration::from_secs(10))
            .unwrap(),
        );

        let provider = Arc::new(RoutedScriptedProvider {
            router: OperationRouter::new(manager, PolicyService::TacacsProxy),
            sessions: Mutex::new(VecDeque::from([FakeProxySession::new(
                0x4444,
                vec![test_packet(
                    TacacsType::TacPlusAuthentication,
                    0x4444,
                    authentication_reply_body(
                        TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass,
                    ),
                )],
            )
            .with_stall_after_replies()])),
        });

        // 1. If scheduling delays first poll past captured 1s deadline, session expires immediately
        // without opening any upstream conversation or delivering past deadline.
        let expired_routing = provider.capture_request(OperationKind::Authentication);
        let expired_reservation = provider.reserve(&expired_routing, 5).unwrap();
        tokio::time::advance(Duration::from_millis(1100)).await;
        let (_turn1, turn_receiver1) = client_turn();
        let (out_tx1, mut out_rx1) = tokio::sync::mpsc::channel(4);
        let immediate = tokio::time::Instant::now();
        run_proxy_session(
            1,
            Duration::from_secs(5),
            provider.as_ref(),
            expired_routing,
            expired_reservation,
            SessionPacket {
                packet: test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    1,
                    1,
                    TacacsFlags::empty(),
                    b"start".to_vec(),
                ),
                reply_obfuscation: DownstreamObfuscation::Unobfuscated,
                advertise_single_connect: false,
            },
            SessionChannel::new(turn_receiver1, out_tx1),
        )
        .await
        .unwrap();
        assert_eq!(immediate.elapsed(), Duration::ZERO);
        assert!(out_rx1.try_recv().is_err());
        assert_eq!(
            provider.sessions.lock().await.len(),
            1,
            "expired captured turn must not open an upstream session when polled late"
        );

        // 2. If scheduling delays first poll by 600ms (< 1000ms), that 600ms is deducted from the
        // 1000ms budget before pausing at GETPASS, leaving only 400ms for CONTINUE.
        let delayed_routing = provider.capture_request(OperationKind::Authentication);
        let delayed_reservation = provider.reserve(&delayed_routing, 5).unwrap();
        tokio::time::advance(Duration::from_millis(600)).await;

        let (turn2, turn_receiver2) = client_turn();
        let (out_tx2, out_rx2) = tokio::sync::mpsc::channel(4);
        let (writer, mut peer) = tokio::io::duplex(256);
        let writer = tokio::spawn(run_downstream_writer(writer, None, out_rx2));
        let session_task = tokio::spawn({
            let provider = Arc::clone(&provider);
            async move {
                run_proxy_session(
                    2,
                    Duration::from_secs(5),
                    provider.as_ref(),
                    delayed_routing,
                    delayed_reservation,
                    SessionPacket {
                        packet: test_packet_with_sequence(
                            TacacsType::TacPlusAuthentication,
                            2,
                            1,
                            TacacsFlags::empty(),
                            b"start".to_vec(),
                        ),
                        reply_obfuscation: DownstreamObfuscation::Unobfuscated,
                        advertise_single_connect: false,
                    },
                    SessionChannel::new(turn_receiver2, out_tx2),
                )
                .await
            }
        });

        let prompt = read_packet(&mut peer).await;
        assert_eq!(
            AuthenticationReply::status_from_packet(&prompt),
            Some(TacacsAuthenticationStatus::TacPlusAuthenStatusGetpass as u8)
        );
        tokio::task::yield_now().await;
        // Pause 2s at prompt (does not consume ExecutionBudget).
        tokio::time::advance(Duration::from_secs(2)).await;
        let cont_started = tokio::time::Instant::now();
        turn2
            .deliver(SessionPacket {
                packet: test_packet_with_sequence(
                    TacacsType::TacPlusAuthentication,
                    2,
                    3,
                    TacacsFlags::empty(),
                    b"password".to_vec(),
                ),
                reply_obfuscation: DownstreamObfuscation::Unobfuscated,
                advertise_single_connect: false,
            })
            .unwrap();
        let timeout_reply = read_packet(&mut peer).await;
        assert_eq!(
            cont_started.elapsed(),
            Duration::from_millis(400),
            "600ms pre-poll delay must be deducted from 1000ms budget before pausing at prompt"
        );
        assert!(tacacsrs_protocol::proxy_session::is_validated_error_reply(&timeout_reply).unwrap());
        session_task.await.unwrap().unwrap();
        writer.await.unwrap().unwrap();
    }
}
