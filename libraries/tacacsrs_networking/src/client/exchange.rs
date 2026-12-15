//! Fixed TACACS+ request/reply execution and reply-header validation.
//!
//! These [`TacacsClient`] methods run one typed [`FixedExchange`] over a freshly
//! selected session. Networking assigns the session identifier and sequence
//! numbers, validates the complete reply header, and completes the session on
//! every success or error path.

use tacacsrs_protocol::enumerations::{TacacsFlags, TacacsMajorVersion};
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::header::Header;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::exchange_error::FixedExchangeError;
use crate::session::ClientSession;

use super::TacacsClient;

impl TacacsClient {
    /// Executes one fixed TACACS+ request/reply exchange.
    ///
    /// Networking assigns the session identifier and request sequence number,
    /// validates the complete reply header, and completes the underlying
    /// session on every success or error path.
    ///
    /// # Errors
    ///
    /// Returns an error when session creation, packet I/O, response
    /// validation, or reply parsing fails.
    pub async fn execute<Exchange>(&self, exchange: &Exchange) -> anyhow::Result<Exchange::Reply>
    where
        Exchange: FixedExchange,
    {
        self.execute_classified(exchange)
            .await
            .map_err(FixedExchangeError::into_error)
    }

    /// Executes one fixed exchange and reports whether transmission started.
    ///
    /// # Errors
    ///
    /// Returns a classified error for session creation, packet I/O, response
    /// validation, or reply parsing.
    pub async fn execute_classified<Exchange>(
        &self,
        exchange: &Exchange,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        let operation = crate::routed::OperationKind::try_from(exchange.packet_type())
            .unwrap_or(crate::routed::OperationKind::Authentication);
        let first = self.execute_classified_once(operation, exchange).await;
        match first {
            Err(err)
                if err.transmission_state() == crate::TransmissionState::NotSent
                    && !err.is_timeout()
                    && !err.is_queue_full()
                    && self.shared_connection.live_pooled_count() > 0 =>
            {
                self.execute_classified_once(operation, exchange).await
            }
            other => other,
        }
    }

    async fn execute_classified_once<Exchange>(
        &self,
        operation: crate::routed::OperationKind,
        exchange: &Exchange,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        let session = self
            .create_session_for_kind(operation)
            .await
            .map_err(FixedExchangeError::not_sent)?;
        let result = execute_on_session(&session, exchange, None).await;
        drop(session);
        result
    }

    /// Executes a fixed exchange within one absolute request deadline.
    ///
    /// # Errors
    /// Returns a classified expiry before transmission or an unknown outcome
    /// after the exchange starts. The deadline includes session establishment.
    pub async fn execute_classified_until<Exchange>(
        &self,
        exchange: &Exchange,
        deadline: crate::RequestDeadline,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        self.execute_classified_until_inner(exchange, deadline.into(), None)
            .await
    }

    /// Executes one fixed exchange while capturing its immutable transport origin.
    ///
    /// # Errors
    /// Returns classified setup, I/O, deadline, or response validation failures.
    pub(crate) async fn execute_classified_observed_until<Exchange>(
        &self,
        exchange: &Exchange,
        deadline: crate::ExchangeDeadline,
        observation: &crate::TransportObservation,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        self.execute_classified_until_inner(exchange, deadline, Some(observation))
            .await
    }

    pub(super) async fn execute_classified_until_inner<Exchange>(
        &self,
        exchange: &Exchange,
        deadline: crate::ExchangeDeadline,
        observation: Option<&crate::TransportObservation>,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        let operation = crate::routed::OperationKind::try_from(exchange.packet_type())
            .unwrap_or(crate::routed::OperationKind::Authentication);
        let first = self
            .execute_classified_until_once(operation, exchange, deadline, observation)
            .await;
        match first {
            Err(err)
                if err.transmission_state() == crate::TransmissionState::NotSent
                    && !err.is_timeout()
                    && !err.is_queue_full()
                    && self.shared_connection.live_pooled_count() > 0 =>
            {
                if let Some(observation) = observation {
                    observation.retry_not_sent(&err);
                }
                self.execute_classified_until_once(operation, exchange, deadline, observation)
                    .await
            }
            other => other,
        }
    }

    async fn execute_classified_until_once<Exchange>(
        &self,
        operation: crate::routed::OperationKind,
        exchange: &Exchange,
        deadline: crate::ExchangeDeadline,
        observation: Option<&crate::TransportObservation>,
    ) -> Result<Exchange::Reply, FixedExchangeError>
    where
        Exchange: FixedExchange,
    {
        let create = async {
            match observation {
                Some(observation) => {
                    self.create_session_observed_until(operation, deadline, observation)
                        .await
                }
                None => {
                    self.create_session_for_operation(operation, Some(deadline), None)
                        .await
                }
            }
        };
        let session = deadline
            .run(create)
            .await
            .map_err(FixedExchangeError::not_sent)?
            .map_err(FixedExchangeError::not_sent)?;
        execute_session_until(session, exchange, deadline).await
    }
}

async fn execute_session_until<Exchange: FixedExchange>(
    session: ClientSession,
    exchange: &Exchange,
    deadline: crate::ExchangeDeadline,
) -> Result<Exchange::Reply, FixedExchangeError> {
    deadline.check().map_err(FixedExchangeError::not_sent)?;
    let result = execute_on_session(&session, exchange, Some(deadline)).await;
    if let Err(ref err) = result {
        if err.transmission_state() != crate::TransmissionState::NotSent
            && err.is_timeout()
            && deadline.server_deadline().is_some()
        {
            session.record_timeout();
        }
    }
    // DedicatedSession's drop guard owns bounded shutdown; cleanup must not
    // let an enclosing deadline replace an already classified exchange result.
    drop(session);
    result
}

async fn execute_on_session<Exchange>(
    session: &ClientSession,
    exchange: &Exchange,
    deadline: Option<crate::ExchangeDeadline>,
) -> Result<Exchange::Reply, FixedExchangeError>
where
    Exchange: FixedExchange,
{
    const REQUEST_SEQUENCE_NUMBER: u8 = 1;
    const RESPONSE_SEQUENCE_NUMBER: u8 = 2;

    let session_id = session.session_id();
    let packet_type = exchange.packet_type();
    let minor_version = exchange.minor_version();
    let body = exchange.request_body();
    let length = body.wire_length();
    let request = Packet::new(
        Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version,
            tacacs_type: packet_type,
            seq_no: REQUEST_SEQUENCE_NUMBER,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length,
        },
        body.as_bytes().to_vec(),
    )
    .map_err(FixedExchangeError::not_sent)?;

    session.record_request(&request);
    let response = session
        .round_trip_until(request, deadline)
        .await
        .map_err(FixedExchangeError::from_round_trip)?;
    let header = response.header();

    if header.session_id != session_id
        || header.seq_no != RESPONSE_SEQUENCE_NUMBER
        || header.tacacs_type != packet_type
        || header.major_version != TacacsMajorVersion::TacacsPlusMajor1
        || header.minor_version != minor_version
    {
        session.reject_reply_header().await;
        return Err(FixedExchangeError::protocol_outcome_unknown(anyhow::anyhow!(
            "unexpected fixed TACACS+ response header: session_id={:#x}, seq_no={}, type={}, version={:?}.{:?}; expected session_id={:#x}, seq_no={}, type={}, version={:?}.{:?}",
            header.session_id,
            header.seq_no,
            header.tacacs_type,
            header.major_version,
            header.minor_version,
            session_id,
            RESPONSE_SEQUENCE_NUMBER,
            packet_type,
            TacacsMajorVersion::TacacsPlusMajor1,
            minor_version,
        )));
    }

    let reply = match exchange.decode_reply(response.body()) {
        Ok(reply) => reply,
        Err(error) => {
            session.reject_reply(packet_type).await;
            return Err(FixedExchangeError::invalid_reply(error));
        }
    };
    session.record_terminal_reply(&response);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncWrite, DuplexStream, ReadHalf, WriteHalf};
    use tacacsrs_protocol::accounting::reply::AccountingReply;
    use tacacsrs_protocol::body::TacacsBodyTrait;
    use tacacsrs_protocol::enumerations::{TacacsAccountingStatus, TacacsFlags};
    use tacacsrs_protocol::operations::AccountingOperation;
    use tacacsrs_protocol::packet::{Packet, PacketTrait};

    use super::execute_session_until;
    use crate::session::{ClientSession, DedicatedSession};
    use crate::transport::{BoxedTransport, Transport};
    use crate::{PacketReadResult, PacketReader, PacketWriter, RequestDeadline};

    struct PendingCloseTransport(DuplexStream);
    struct PendingCloseWriter(WriteHalf<DuplexStream>);

    impl Transport for PendingCloseTransport {
        type ReadHalf = ReadHalf<DuplexStream>;
        type WriteHalf = PendingCloseWriter;

        fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
            let (reader, writer) = tokio::io::split(self.0);
            (reader, PendingCloseWriter(writer))
        }
    }

    impl AsyncWrite for PendingCloseWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn review_round19_dedicated_abort_result_precedes_shutdown() {
        use tacacsrs_protocol::enumerations::{TacacsMajorVersion, TacacsMinorVersion, TacacsType};
        use tacacsrs_protocol::header::Header;
        let (stream, mut peer) = tokio::io::duplex(1024);
        let session = ClientSession::dedicated(DedicatedSession::new(
            BoxedTransport::new(PendingCloseTransport(stream)),
            None,
        ));
        let mut conversation = crate::ClientConversation::new(session);
        let id = conversation.session_id().unwrap();
        let packet = |seq_no, body: Vec<u8>| {
            Packet::new(
                Header {
                    major_version: TacacsMajorVersion::TacacsPlusMajor1,
                    minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                    tacacs_type: TacacsType::TacPlusAuthentication,
                    seq_no,
                    flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                    session_id: id,
                    length: body.len().try_into().unwrap(),
                },
                body,
            )
            .unwrap()
        };
        let abort = packet(3, vec![0, 0, 0, 0, 1]);
        let prompt = packet(2, vec![5, 0, 0, 0, 0, 0]);
        let expected = abort.to_bytes();
        let server = tokio::spawn(async move {
            let reader = PacketReader::new(None);
            assert!(matches!(reader.read_packet(&mut peer).await, PacketReadResult::Success(_)));
            PacketWriter::new(None)
                .write_packet(&mut peer, prompt)
                .await;
            let PacketReadResult::Success(received) = reader.read_packet(&mut peer).await else {
                panic!("missing ABORT")
            };
            assert_eq!(received.to_bytes(), expected);
        });
        conversation
            .round_trip(packet(1, vec![1, 1, 1, 1, 0, 0, 0, 0]))
            .await
            .unwrap();
        let deadline = RequestDeadline::after(Duration::from_millis(10)).unwrap();
        let result = deadline.run(conversation.send_abort(abort)).await;
        server.await.unwrap();
        assert!(matches!(result, Ok(Ok(()))), "shutdown masked the delivered ABORT: {result:?}");
        assert!(conversation.session_id().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn review_followup_dedicated_shutdown_cannot_replace_completed_reply() {
        let (stream, mut peer) = tokio::io::duplex(1024);
        let session = ClientSession::dedicated(DedicatedSession::new(
            BoxedTransport::new(PendingCloseTransport(stream)),
            None,
        ));
        let server = tokio::spawn(async move {
            let PacketReadResult::Success(request) =
                PacketReader::new(None).read_packet(&mut peer).await
            else {
                panic!("expected accounting request");
            };
            let body = AccountingReply {
                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                server_msg: String::new(),
                data: String::new(),
            }
            .to_bytes()
            .unwrap();
            let mut header = request.header().clone();
            header.seq_no += 1;
            header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
            header.length = u32::try_from(body.len()).unwrap();
            PacketWriter::new(None)
                .write_packet(&mut peer, Packet::new(header, body).unwrap())
                .await;
        });
        let exchange = AccountingOperation {
            user: "test".into(),
            port: "tty0".into(),
            remote_address: String::new(),
            command: "show".into(),
            command_arguments: Vec::new(),
        }
        .exchange()
        .unwrap();
        let deadline = RequestDeadline::after(Duration::from_millis(10)).unwrap();
        let result = deadline
            .run(execute_session_until(session, &exchange, deadline.into()))
            .await;
        assert!(matches!(result, Ok(Ok(_))), "cleanup replaced the completed reply: {result:?}");
        server.await.unwrap();
        tokio::time::advance(Duration::from_millis(251)).await;
        tokio::task::yield_now().await;
    }
}
