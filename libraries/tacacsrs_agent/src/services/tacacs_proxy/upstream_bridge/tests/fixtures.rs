//! Shared fakes, packet builders, and native server settings for the raw proxy bridge tests.
//!
//! `FakeConversationProvider` replaces the upstream manager with scripted `FakeProxySession`
//! conversations. The packet builders create valid TACACS+ requests and replies, and
//! `proxy_connection_with_conversation` drives one dedicated downstream connection against one
//! fake conversation.

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use tacacsrs_networking::admission::{OperationQueueBudget, QueueTicket};
use tacacsrs_networking::RequestDeadline;

use super::*;

pub(super) async fn proxy_connection_with_conversation<Stream, Conversation>(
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
    let mut downstream = DownstreamReader::new(reader, timeout, timeout, obfuscation_key);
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

pub(super) async fn proxy_connection_loop<Reader, Writer, Conversation>(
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

#[derive(Default)]
pub(in super::super) struct FakeProxySession {
    complete: AtomicBool,
    pub(super) received_packets: Arc<Mutex<Vec<Packet>>>,
    replies: Mutex<VecDeque<Packet>>,
    session_id: u32,
    reply_delay: Duration,
    stall_after_replies: bool,
    stall_complete: bool,
    pub(in super::super) server_deadline: Option<RequestDeadline>,
    pub(super) completing: Option<Arc<tokio::sync::Notify>>,
    completions: Option<Arc<AtomicUsize>>,
    intermediate_replies: Option<Arc<AtomicUsize>>,
    rejected_replies: Option<Arc<AtomicUsize>>,
}

impl FakeProxySession {
    pub(in super::super) fn new(session_id: u32, replies: Vec<Packet>) -> Self {
        Self {
            complete: AtomicBool::new(false),
            received_packets: Arc::default(),
            replies: Mutex::new(replies.into()),
            session_id,
            reply_delay: Duration::ZERO,
            stall_after_replies: false,
            stall_complete: false,
            server_deadline: None,
            completing: None,
            completions: None,
            intermediate_replies: None,
            rejected_replies: None,
        }
    }

    pub(super) fn with_reply_delay(mut self, reply_delay: Duration) -> Self {
        self.reply_delay = reply_delay;
        self
    }

    pub(super) fn with_stall_after_replies(mut self) -> Self {
        self.stall_after_replies = true;
        self
    }

    pub(in super::super) fn with_stalled_complete(mut self) -> Self {
        self.stall_complete = true;
        self
    }

    /// Counts every `complete` call so a test can observe session cleanup.
    pub(super) fn with_completion_counter(mut self, completions: Arc<AtomicUsize>) -> Self {
        self.completions = Some(completions);
        self
    }

    pub(super) fn with_intermediate_reply_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.intermediate_replies = Some(counter);
        self
    }

    pub(super) fn with_rejected_reply_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.rejected_replies = Some(counter);
        self
    }

    pub(super) fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    /// Shares the packets this session receives after a provider takes ownership of it.
    pub(super) fn received_packets_handle(&self) -> Arc<Mutex<Vec<Packet>>> {
        Arc::clone(&self.received_packets)
    }
}

#[async_trait]
impl ProxyConversation for FakeProxySession {
    fn server_deadline(&self, caller: RequestDeadline) -> RequestDeadline {
        self.server_deadline.unwrap_or(caller)
    }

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

pub(super) struct FakeAdmission {
    active: Arc<Semaphore>,
    queue: OperationQueueBudget,
}

pub(super) struct FakeReservation {
    deadline: RequestDeadline,
    slot: FakeSlot,
}

enum FakeSlot {
    Active(OwnedSemaphorePermit),
    Queued(QueueTicket),
}

impl FakeAdmission {
    pub(super) fn new(active: usize, queued: usize) -> Self {
        Self {
            active: Arc::new(Semaphore::new(active)),
            queue: OperationQueueBudget::new(queued),
        }
    }

    pub(super) fn close(&self) {
        self.active.close();
        self.queue.close();
    }

    pub(super) fn reserve(
        &self,
        deadline: RequestDeadline,
    ) -> Result<FakeReservation, AdmissionError> {
        deadline.check().map_err(|_| AdmissionError::Full)?;
        // A free permit belongs to an earlier reservation even if its task has not run yet.
        let permit = self
            .active
            .clone()
            .try_acquire_owned()
            .ok()
            .filter(|_| self.queue.snapshot().queued == 0);
        let slot = match permit {
            Some(permit) => FakeSlot::Active(permit),
            None => FakeSlot::Queued(
                self.queue
                    .reserve_queued(deadline)
                    .map_err(|_| AdmissionError::Full)?,
            ),
        };
        Ok(FakeReservation { deadline, slot })
    }

    async fn wait_until(
        &self,
        reservation: FakeReservation,
        deadline: RequestDeadline,
    ) -> Result<OwnedSemaphorePermit, AdmissionError> {
        let timeout = || AdmissionError::CapacityTimeout {
            wait_timeout: Duration::from_secs(30),
        };
        let deadline =
            RequestDeadline::at(deadline.expires_at().min(reservation.deadline.expires_at()));
        deadline.check().map_err(|_| timeout())?;
        match reservation.slot {
            FakeSlot::Active(permit) => Ok(permit),
            FakeSlot::Queued(ticket) => {
                ticket
                    .wait_for_front(deadline)
                    .await
                    .map_err(|_| timeout())?;
                let permit = deadline
                    .run(self.active.clone().acquire_owned())
                    .await
                    .map_err(|_| timeout())?;
                deadline.check().map_err(|_| timeout())?;
                permit.map_err(|_| timeout())
            }
        }
    }

    pub(super) async fn acquire(
        &self,
        deadline: RequestDeadline,
    ) -> Result<OwnedSemaphorePermit, AdmissionError> {
        self.wait_until(self.reserve(deadline)?, deadline).await
    }
}

pub(super) struct FakeConversationProvider {
    pub(super) captured_generation: u64,
    pub(super) current_generation: u64,
    pub(super) rejections: std::sync::Mutex<Vec<(u64, tacacsrs_logging::FaultCode)>>,
    pub(super) ingress: Arc<crate::upstream::ingress::IngressStatistics>,
    conversations: Mutex<VecDeque<FakeProxySession>>,
    strategy: FailoverStrategy,
    eligible_server_count: usize,
    opened: AtomicUsize,
    pub(super) admission: FakeAdmission,
    pub(super) forced_admission_timeout: Option<Duration>,
    pub(super) max_packet_body_length: AtomicUsize,
    pub(super) max_sessions_per_connection: AtomicUsize,
}

impl FakeConversationProvider {
    pub(super) fn new(conversations: Vec<FakeProxySession>) -> Self {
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
            admission: FakeAdmission::new(64, 64),
            forced_admission_timeout: None,
            max_packet_body_length: AtomicUsize::new(
                defaults.max_packet_body_length().get() as usize
            ),
            max_sessions_per_connection: AtomicUsize::new(
                defaults.max_proxy_sessions_per_connection(),
            ),
        }
    }

    pub(super) fn ordered(conversations: Vec<FakeProxySession>) -> Self {
        Self {
            strategy: FailoverStrategy::OrderedSafeRetry,
            eligible_server_count: 2,
            ..Self::new(conversations)
        }
    }

    pub(super) fn opened(&self) -> usize {
        self.opened.load(Ordering::Acquire)
    }
}

#[async_trait]
impl ProxyConversationProvider for FakeConversationProvider {
    type Conversation = FakeProxySession;
    type Request = (FailoverPlan, tacacsrs_networking::ExecutionBudget, RequestDeadline);
    type Reservation = FakeReservation;
    type Permit = OwnedSemaphorePermit;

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
        self.admission.reserve(request.2)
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

    fn deadline(&self, request: &Self::Request) -> RequestDeadline {
        request.2
    }

    fn prompt_idle_timeout(&self, _request: &Self::Request) -> Duration {
        Duration::from_secs(120)
    }

    async fn open_conversation(
        &self,
        _request: &Self::Request,
        _caller_deadline: tacacsrs_networking::RequestDeadline,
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
        self.admission
            .wait_until(reservation, deadline)
            .await
            .map(Some)
    }

    async fn admit_continuation(
        &self,
        request: &Self::Request,
        _body_length: usize,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> Result<Option<Self::Permit>, AdmissionError> {
        let reservation = self.admission.reserve(deadline)?;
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

pub(super) async fn write_packet(stream: &mut (impl AsyncWrite + Unpin), packet: &Packet) {
    stream
        .write_all(&packet.to_bytes())
        .await
        .expect("the packet write must succeed");
}

pub(super) async fn read_packet(stream: &mut (impl AsyncRead + Unpin)) -> Packet {
    FrameDecoder::new(FramePolicy::Raw)
        .read_frame(stream, || {
            std::num::NonZeroU32::new(tacacsrs_protocol::constants::TACACS_MAX_BODY_LENGTH).unwrap()
        })
        .await
        .expect("the frame read must succeed")
        .expect("the peer must send a frame")
        .packet
}

pub(super) fn test_packet(tacacs_type: TacacsType, session_id: u32, body: Vec<u8>) -> Packet {
    test_packet_with_sequence(tacacs_type, session_id, 2, TacacsFlags::empty(), body)
}

pub(super) fn raw_packet(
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

pub(super) fn valid_test_request_body(
    tacacs_type: TacacsType,
    seq_no: u8,
    seed: Vec<u8>,
) -> Vec<u8> {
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

pub(super) fn test_packet_with_sequence(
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

pub(super) fn accounting_reply_body(status: TacacsAccountingStatus) -> Vec<u8> {
    AccountingReply {
        status,
        server_msg: "ok".to_owned(),
        data: "display".to_owned(),
    }
    .to_bytes()
    .unwrap()
}

pub(super) fn authentication_reply_body(status: TacacsAuthenticationStatus) -> Vec<u8> {
    AuthenticationReply {
        status,
        flags: TacacsAuthenticationReplyFlags::empty(),
        server_msg: "ok".to_owned(),
        data: b"log".to_vec(),
    }
    .to_bytes()
    .unwrap()
}

pub(super) fn native_server(
    listener: &tokio::net::TcpListener,
) -> tacacsrs_config::TacacsPlusServer {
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
        connection_selection: tacacsrs_config::tacacsrs::ConnectionSelectionMode::LatencyPreferred,
        congestion_control: tacacsrs_config::tacacsrs::CongestionControlMode::ActiveProbing,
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

pub(super) async fn write_authentication_reply(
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
