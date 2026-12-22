//! Client sessions over dedicated connections.
//!
//! Dedicated sessions run one TACACS+ exchange or sequential conversation over
//! a single unshared transport when single-connection mode is disabled or the
//! server previously declined single-connection capability.

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use tokio::sync::Mutex;

use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::connection::{BoxedDedicatedConnection, DedicatedConnection};
use crate::exchange_error::{ProtocolFailure, protocol_reply_failure};
use crate::session::random_nonzero_session_id;
use crate::transport::{BoxedTransport, Transport};

/// Cancellation-safe teardown guard that completes bounded TLS `close_notify`
/// and retains the dedicated connection until the socket closes, even if
/// an enclosing exchange deadline cancels `complete().await` mid-poll.
struct DedicatedTeardownGuard {
    conn: Option<BoxedDedicatedConnection>,
}

impl DedicatedTeardownGuard {
    async fn finish(mut self) {
        if let Some(conn) = self.conn.as_mut() {
            conn.shutdown().await;
        }
        drop(self.conn.take());
    }
}

impl Drop for DedicatedTeardownGuard {
    fn drop(&mut self) {
        if let Some(mut conn) = self.conn.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    conn.shutdown().await;
                    drop(conn);
                });
            }
        }
    }
}

pub(crate) struct DedicatedSession {
    pub(super) observation: Option<crate::TransportObservation>,
    connection: Mutex<Option<BoxedDedicatedConnection>>,
    session_id: u32,
    expected_response_sequence: Mutex<Option<u8>>,
    complete: AtomicBool,
    malformed_discarded: AtomicBool,
    counters: Option<crate::ServerCounters>,
}

impl DedicatedSession {
    #[cfg(test)]
    pub(crate) fn new(transport: BoxedTransport, obfuscation_key: Option<&[u8]>) -> Self {
        Self::new_with_limit(transport, obfuscation_key, crate::PacketBodyLimit::default(), None)
    }

    pub(crate) fn new_with_limit(
        transport: BoxedTransport,
        obfuscation_key: Option<&[u8]>,
        max_body_length: crate::PacketBodyLimit,
        endpoint_identity: Option<std::sync::Arc<tacacsrs_logging::EndpointLogIdentity>>,
    ) -> Self {
        Self {
            observation: None,
            counters: transport.counters(),
            connection: Mutex::new(Some(DedicatedConnection::new_with_limit(
                transport,
                obfuscation_key,
                max_body_length,
                endpoint_identity,
            ))),
            session_id: random_nonzero_session_id(),
            expected_response_sequence: Mutex::new(None),
            complete: AtomicBool::new(false),
            malformed_discarded: AtomicBool::new(false),
        }
    }

    pub(crate) const fn session_id(&self) -> u32 {
        self.session_id
    }

    pub(crate) async fn send_packet(&self, packet: Packet) -> anyhow::Result<()> {
        if packet.header().session_id != self.session_id {
            anyhow::bail!(
                "dedicated session {} cannot send packet for session {}",
                self.session_id,
                packet.header().session_id,
            );
        }

        let response_sequence = packet.header().seq_no.wrapping_add(1);

        {
            let mut expected_response_sequence = self.expected_response_sequence.lock().await;
            if expected_response_sequence.is_some() {
                anyhow::bail!(
                    "dedicated TACACS+ session {} already has a request awaiting response",
                    self.session_id,
                );
            }
            *expected_response_sequence = Some(response_sequence);
        }

        let write_result = {
            let mut connection = self.connection.lock().await;
            match connection.as_mut() {
                Some(connection) => {
                    if let Some(observation) = &self.observation {
                        observation.submitted();
                    }
                    connection.write_packet(packet).await
                }
                None => Err(anyhow::anyhow!("dedicated TACACS+ session is already complete")),
            }
        };

        if let Err(error) = write_result {
            *self.expected_response_sequence.lock().await = None;
            return Err(error);
        }
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(1, 0, None);
        }

        Ok(())
    }

    pub(crate) async fn send_abort_packet(&self, packet: Packet) -> anyhow::Result<()> {
        if packet.header().session_id != self.session_id {
            anyhow::bail!(
                "dedicated session {} cannot send packet for session {}",
                self.session_id,
                packet.header().session_id,
            );
        }
        if self.expected_response_sequence.lock().await.is_some() {
            anyhow::bail!(
                "dedicated TACACS+ session {} already has a request awaiting response",
                self.session_id,
            );
        }
        let mut connection = self.connection.lock().await;
        match connection.as_mut() {
            Some(connection) => connection.write_packet(packet).await,
            None => Err(anyhow::anyhow!("dedicated TACACS+ session is already complete")),
        }
    }

    pub(crate) async fn receive_packet(&self) -> anyhow::Result<Packet> {
        let mut connection = self.connection.lock().await;
        let packet = match connection
            .as_mut()
            .context("dedicated TACACS+ session is already complete")?
            .read_packet()
            .await
        {
            Ok(packet) => packet,
            Err(error) => {
                if error.is::<ProtocolFailure>() {
                    self.record_malformed_response();
                    connection.take();
                }
                return Err(error);
            }
        };

        if let Err(error) = self.validate_response_header(&packet).await {
            self.record_malformed_response();
            connection.take();
            return Err(error);
        }
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(0, 0, None);
        }
        Ok(packet)
    }

    pub(crate) async fn reject_malformed_response(&self) {
        self.malformed_discarded.store(true, Ordering::Release);
        self.record_malformed_response();
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(0, 0, None);
        }
        self.connection.lock().await.take();
    }

    fn record_malformed_response(&self) {
        self.malformed_discarded.store(true, Ordering::Release);
        if let Some(counters) = &self.counters {
            counters.disconnect_reason(crate::DisconnectReason::MalformedPacket);
        }
    }

    async fn validate_response_header(&self, packet: &Packet) -> anyhow::Result<()> {
        let expected_sequence = self
            .expected_response_sequence
            .lock()
            .await
            .take()
            .context("no TACACS+ request is awaiting a response")?;
        let header = packet.header();

        if header.session_id != self.session_id || header.seq_no != expected_sequence {
            return Err(protocol_reply_failure(anyhow::anyhow!(
                "unexpected TACACS+ response header: session_id={:#x}, seq_no={}, expected_session_id={:#x}, expected_seq_no={}",
                header.session_id,
                header.seq_no,
                self.session_id,
                expected_sequence,
            )));
        }

        Ok(())
    }

    pub(crate) async fn complete(&self) {
        if self.complete.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ref counters) = self.counters {
            counters.update_connection_wire_state(0, 0, None);
        }

        let conn = self.connection.lock().await.take();
        DedicatedTeardownGuard { conn }.finish().await;
    }

    pub(crate) fn record_timeout(&self) {
        if let Some(counters) = &self.counters {
            counters.disconnect_reason(crate::DisconnectReason::NoResponse);
        }
    }
}

impl Drop for DedicatedSession {
    fn drop(&mut self) {
        if self.malformed_discarded.load(Ordering::Acquire) {
            return;
        }
        let conn = self.connection.get_mut().take();
        if conn.is_some() {
            if let Some(ref counters) = self.counters {
                counters.update_connection_wire_state(0, 0, None);
            }
            drop(DedicatedTeardownGuard { conn });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tacacsrs_protocol::enumerations::{
        TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType,
    };
    use tacacsrs_protocol::header::Header;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    use super::DedicatedSession;
    use crate::exchange_error::ProtocolFailure;
    use crate::transport::BoxedTransport;
    use crate::transport::mock::MockTransport;

    struct PendingShutdown {
        entered: Arc<std::sync::atomic::AtomicBool>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl crate::transport::Transport for PendingShutdown {
        type ReadHalf = tokio::io::Empty;
        type WriteHalf = Self;

        fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
            (tokio::io::empty(), self)
        }
    }

    impl tokio::io::AsyncWrite for PendingShutdown {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.entered
                .store(true, std::sync::atomic::Ordering::Release);
            std::task::Poll::Pending
        }
    }

    impl Drop for PendingShutdown {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    #[tokio::test]
    async fn expired_dedicated_turn_does_not_wait_for_shutdown() {
        let counters = crate::ServerCounters::default();
        let session = DedicatedSession::new(
            BoxedTransport::new(PendingShutdown {
                entered: Arc::default(),
                dropped: Arc::default(),
            }),
            None,
        );
        let request = test_packet(
            session.session_id(),
            1,
            TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            b"request",
        );
        let mut conversation = crate::ClientConversation::new(
            crate::session::ClientSession::dedicated(session).with_counters(counters.clone()),
        );
        let deadline = crate::RequestDeadline::after(std::time::Duration::ZERO).unwrap();
        let mut send = Box::pin(conversation.round_trip_until(request, deadline));
        assert!(
            matches!(futures::poll!(&mut send), std::task::Poll::Ready(Err(error)) if error.is::<crate::PacketNotSent>()),
            "pending teardown masked a proven unsent request"
        );
        drop(send);
        assert_eq!(counters.snapshot().diagnostics.accounting.requests, 0);
        assert!(conversation.session_id().is_none());
    }

    #[tokio::test]
    async fn malformed_response_discards_pending_shutdown_without_polling_it() {
        let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let session = DedicatedSession::new(
            BoxedTransport::new(PendingShutdown {
                entered: entered.clone(),
                dropped: dropped.clone(),
            }),
            None,
        );

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            session.reject_malformed_response(),
        )
        .await
        .unwrap();

        assert!(!entered.load(std::sync::atomic::Ordering::Acquire));
        assert!(dropped.load(std::sync::atomic::Ordering::Acquire));
        assert!(session.connection.lock().await.is_none());
        session.complete().await;
    }

    fn test_packet(session_id: u32, seq_no: u8, flags: TacacsFlags, body: &[u8]) -> Packet {
        Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAccounting,
                seq_no,
                flags,
                session_id,
                length: u32::try_from(body.len()).unwrap(),
            },
            body.to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn invalid_reply_header_releases_transport_without_deadlocking() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use crate::{PacketReader, PacketReadResult};

        for (session_delta, sequence) in [(0, 4), (1, 2)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (transport, peer) = tokio::join!(
                tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            );
            let mut peer = peer.unwrap().0;
            let session = DedicatedSession::new(BoxedTransport::new(transport.unwrap()), None);
            let session_id = session.session_id();
            session
                .send_packet(test_packet(
                    session_id,
                    1,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    b"request",
                ))
                .await
                .unwrap();
            assert!(matches!(
                PacketReader::new(None).read_packet(&mut peer).await,
                PacketReadResult::Success(_)
            ));
            peer.write_all(
                &test_packet(
                    session_id.wrapping_add(session_delta),
                    sequence,
                    TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    b"invalid header",
                )
                .to_bytes(),
            )
            .await
            .unwrap();
            let error = tokio::time::timeout(Duration::from_secs(1), session.receive_packet())
                .await
                .expect("invalid headers must not deadlock the connection lock")
                .unwrap_err();
            assert!(error.is::<ProtocolFailure>(), "unexpected error: {error:#}");
            assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            session.complete().await;
        }
    }

    #[tokio::test]
    async fn cleartext_response_with_configured_key_closes_dedicated_connection() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use crate::{PacketReader, PacketReadResult};

        let key = b"shared-secret";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (transport, peer) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut peer = peer.unwrap().0;
        let session = DedicatedSession::new(BoxedTransport::new(transport.unwrap()), Some(key));
        let session_id = session.session_id();
        session
            .send_packet(test_packet(
                session_id,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                b"request",
            ))
            .await
            .unwrap();
        assert!(matches!(
            PacketReader::new(Some(tacacsrs_secrets::SecretBytes::new(key.to_vec())))
                .read_packet(&mut peer)
                .await,
            PacketReadResult::Success(_)
        ));
        let cleartext =
            test_packet(session_id, 2, TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG, b"reply");
        peer.write_all(&cleartext.header().to_bytes())
            .await
            .unwrap();

        let error = tokio::time::timeout(Duration::from_secs(1), session.receive_packet())
            .await
            .expect("cleartext rejection must not wait for the response body")
            .unwrap_err();
        assert!(error.is::<ProtocolFailure>(), "unexpected error: {error:#}");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0; 1]))
                .await
                .expect("the rejected connection must close")
                .unwrap(),
            0
        );
        assert!(session.receive_packet().await.is_err());
        session.complete().await;
    }

    #[tokio::test]
    async fn feedback_dedicated_late_ready_reply_cannot_outrun_expiry() {
        use std::time::Duration;

        tokio::time::pause();
        let mock = MockTransport::new();
        let peer = mock.coordinator();
        let session = DedicatedSession::new(BoxedTransport::new(mock), None);
        let id = session.session_id();
        let flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
        peer.add_reply(test_packet(id, 2, flags, b"reply"))
            .await
            .unwrap();
        let session = crate::session::ClientSession::dedicated(session);
        let deadline = crate::RequestDeadline::after(Duration::from_secs(1)).unwrap();
        let mut exchange = Box::pin(
            session.round_trip_until(test_packet(id, 1, flags, b"request"), Some(deadline.into())),
        );
        assert!(futures::poll!(&mut exchange).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(peer
            .get_requests_for_session(id)
            .await
            .unwrap()
            .contains_key(&1));
        assert!(exchange.await.unwrap_err().is::<crate::DeadlineElapsed>());
    }

    #[tokio::test]
    async fn dedicated_session_respects_disabled_single_connection_config() {
        let mock = MockTransport::new();
        let coordinator = mock.coordinator();
        let session = DedicatedSession::new(BoxedTransport::new(mock), None);
        let session_id = session.session_id();
        coordinator
            .add_reply(test_packet(
                session_id,
                2,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG,
                b"reply",
            ))
            .await
            .unwrap();

        session
            .send_packet(test_packet(
                session_id,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                b"request",
            ))
            .await
            .unwrap();
        let _response = session.receive_packet().await.unwrap();
        session.complete().await;

        let requests = coordinator
            .get_requests_for_session(session_id)
            .await
            .unwrap();
        assert!(!requests[&1]
            .header()
            .flags
            .contains(TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG));
    }

    #[tokio::test]
    async fn dedicated_session_rejects_send_while_response_is_pending() {
        let mock = MockTransport::new();
        let session = DedicatedSession::new(BoxedTransport::new(mock), None);
        let session_id = session.session_id();

        session
            .send_packet(test_packet(
                session_id,
                1,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                b"request",
            ))
            .await
            .unwrap();

        let error = session
            .send_packet(test_packet(
                session_id,
                3,
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                b"next request",
            ))
            .await
            .unwrap_err();

        assert!(error
            .to_string()
            .contains("already has a request awaiting response"));
    }

    #[tokio::test]
    async fn cancelled_complete_finishes_async_shutdown() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use tokio::sync::Notify;

        struct DelayedCleanShutdown {
            polls: Arc<std::sync::atomic::AtomicUsize>,
            second_poll_entered: Arc<Notify>,
            completed: Arc<AtomicBool>,
            clean_finished: Arc<AtomicBool>,
            waker: Arc<std::sync::Mutex<Option<std::task::Waker>>>,
        }

        impl crate::transport::Transport for DelayedCleanShutdown {
            type ReadHalf = tokio::io::Empty;
            type WriteHalf = Self;

            fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
                (tokio::io::empty(), self)
            }
        }

        impl tokio::io::AsyncWrite for DelayedCleanShutdown {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                bytes: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Ok(bytes.len()))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.completed.load(Ordering::Acquire) {
                    self.clean_finished.store(true, Ordering::Release);
                    return std::task::Poll::Ready(Ok(()));
                }
                let n = self.polls.fetch_add(1, Ordering::AcqRel) + 1;
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                if n >= 2 {
                    self.second_poll_entered.notify_one();
                }
                std::task::Poll::Pending
            }
        }

        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let second_poll_entered = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let clean_finished = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(std::sync::Mutex::new(None));
        let transport = DelayedCleanShutdown {
            polls: Arc::clone(&polls),
            second_poll_entered: Arc::clone(&second_poll_entered),
            completed: Arc::clone(&completed),
            clean_finished: Arc::clone(&clean_finished),
            waker: Arc::clone(&waker),
        };
        let session = DedicatedSession::new(BoxedTransport::new(transport), None);

        {
            let mut complete_fut = Box::pin(session.complete());
            // Poll once to enter `conn.shutdown().await` (`Poll::Pending`), then drop mid-flight!
            assert!(futures::poll!(&mut complete_fut).is_pending());
        }
        drop(session);

        second_poll_entered.notified().await;
        assert!(!clean_finished.load(Ordering::Acquire));

        completed.store(true, Ordering::Release);
        if let Some(w) = waker.lock().unwrap().take() {
            w.wake();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while !clean_finished.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("background teardown must finish the clean shutdown");
        assert!(clean_finished.load(Ordering::Acquire));
    }
}
