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
        session.complete().await;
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

    async fn execute_classified_until_inner<Exchange>(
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
        deadline.check().map_err(FixedExchangeError::not_sent)?;
        let result = execute_on_session(&session, exchange, Some(deadline)).await;
        if let Err(ref err) = result {
            if err.is_timeout() && deadline.server_deadline().is_some() {
                session.record_timeout();
            }
        }
        // Always allow a bounded clean shutdown (TLS close_notify) even if `deadline` expired.
        let shutdown_budget = deadline
            .deadline()
            .remaining()
            .max(crate::connection::CLEAN_WRITER_SHUTDOWN_TIMEOUT);
        let _ = tokio::time::timeout(shutdown_budget, session.complete()).await;
        result
    }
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
