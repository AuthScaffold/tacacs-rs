//! Reusable fake upstream fixtures for routing and IPC tests.
//!
//! This module compiles only with `#[cfg(test)]`. It provides reusable fake
//! implementations of [`UpstreamConnection`] and [`UpstreamConnector`].

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::authentication::reply::AuthenticationReply;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::authorization::reply::AuthorizationReply;
use tacacsrs_protocol::exchange::authorization::AuthorizationExchange;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingStatus, TacacsAuthenticationReplyFlags, TacacsAuthenticationStatus,
    TacacsAuthorizationStatus,
};
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;
use tokio::sync::Mutex;

use crate::upstream::{OperationKind, UpstreamAttempt, UpstreamConnection, UpstreamRequestError};

#[derive(Debug)]
pub(crate) struct FakeConnection {
    pub address: String,
    pub usable: AtomicBool,
    pub fail_next_request: AtomicBool,
}

#[async_trait]
impl UpstreamConnection for FakeConnection {
    fn start_attempt(self: Arc<Self>) -> Arc<dyn UpstreamAttempt> {
        self
    }

    fn shared_transport_epoch(&self) -> Option<u64> {
        Some(0)
    }

    fn transport_failure_origin(&self) -> Option<tacacsrs_networking::TransportOrigin> {
        None
    }

    async fn stop_accepting_new_sessions(&self) {
        self.usable.store(false, Ordering::Relaxed);
    }

    fn close(&self) {
        self.usable.store(false, Ordering::Relaxed);
    }

    async fn close_and_join(
        &self,
        _deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        self.close();
        Ok(())
    }
}

impl tacacsrs_networking::routed::EndpointAttempt for FakeConnection {
    fn observed_transport(&self) -> Option<tacacsrs_networking::ObservedTransport> {
        Some(tacacsrs_networking::ObservedTransport {
            origin: tacacsrs_networking::TransportOrigin::fixed(Some(0)),
            phase: tacacsrs_networking::TransportPhase::Connected,
        })
    }
}

#[async_trait]
impl UpstreamAttempt for FakeConnection {
    fn server_address(&self) -> &str {
        &self.address
    }

    async fn open_conversation(
        &self,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> anyhow::Result<tacacsrs_networking::ClientConversation> {
        anyhow::bail!("Fake server {} does not implement raw proxy sessions", self.address)
    }

    async fn send_accounting(
        &self,
        _exchange: &AccountingExchange,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AccountingReply, UpstreamRequestError> {
        if self.fail_next_request.swap(false, Ordering::Relaxed) {
            self.usable.store(false, Ordering::Relaxed);
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "Simulated failure from {}",
                self.address
            )));
        }

        // An address with this prefix acts as a strict server that rejects the record.
        let status = if self.address.starts_with("accounting-error") {
            TacacsAccountingStatus::TacPlusAcctStatusError
        } else {
            TacacsAccountingStatus::TacPlusAcctStatusSuccess
        };
        Ok(AccountingReply {
            status,
            server_msg: format!("handled by {}", self.address),
            data: String::new(),
        })
    }

    async fn authenticate_pap(
        &self,
        _exchange: &PapAuthenticationExchange,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AuthenticationReply, UpstreamRequestError> {
        if self.fail_next_request.swap(false, Ordering::Relaxed) {
            self.usable.store(false, Ordering::Relaxed);
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "Simulated failure from {}",
                self.address
            )));
        }
        Ok(AuthenticationReply {
            status: TacacsAuthenticationStatus::TacPlusAuthenStatusPass,
            flags: TacacsAuthenticationReplyFlags::empty(),
            server_msg: format!("authenticated by {}", self.address),
            data: Vec::new(),
        })
    }

    async fn send_authorization(
        &self,
        _exchange: &AuthorizationExchange,
        _deadline: tacacsrs_networking::ExchangeDeadline,
    ) -> Result<AuthorizationReply, UpstreamRequestError> {
        if self.fail_next_request.swap(false, Ordering::Relaxed) {
            self.usable.store(false, Ordering::Relaxed);
            return Err(UpstreamRequestError::outcome_unknown(anyhow::anyhow!(
                "Simulated failure from {}",
                self.address
            )));
        }

        Ok(AuthorizationReply {
            status: TacacsAuthorizationStatus::TacPlusPassAdd,
            server_msg: format!("authorized by {}", self.address),
            args: Vec::new(),
            data: String::new(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct FakeConnector {
    pub connections: HashMap<String, Arc<FakeConnection>>,
    connect_attempts: Mutex<HashMap<String, usize>>,
    connect_delay: Duration,
    in_flight_connects: AtomicUsize,
    max_in_flight_connects: AtomicUsize,
}

impl FakeConnector {
    pub(crate) fn new(connections: HashMap<String, Arc<FakeConnection>>) -> Self {
        Self {
            connections,
            connect_attempts: Mutex::new(HashMap::new()),
            connect_delay: Duration::ZERO,
            in_flight_connects: AtomicUsize::new(0),
            max_in_flight_connects: AtomicUsize::new(0),
        }
    }

    pub(crate) fn with_connect_delay(mut self, connect_delay: Duration) -> Self {
        self.connect_delay = connect_delay;
        self
    }

    pub(crate) async fn connect_attempts_for(&self, address: &str) -> usize {
        *self
            .connect_attempts
            .lock()
            .await
            .get(address)
            .unwrap_or(&0)
    }

    pub(crate) fn max_in_flight_connects(&self) -> usize {
        self.max_in_flight_connects.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl tacacsrs_networking::routed::EndpointConnector for FakeConnector {
    type Connection = dyn UpstreamConnection;
    type Attempt = dyn UpstreamAttempt;

    fn start_attempt(&self, connection: &Arc<Self::Connection>) -> Arc<Self::Attempt> {
        Arc::clone(connection).start_attempt()
    }
    fn shared_transport_epoch(&self, connection: &Self::Connection) -> Option<u64> {
        connection.shared_transport_epoch()
    }
    fn transport_failure_origin(
        &self,
        connection: &Self::Connection,
    ) -> Option<tacacsrs_networking::TransportOrigin> {
        connection.transport_failure_origin()
    }

    async fn retire(&self, connection: &Self::Connection) {
        connection.stop_accepting_new_sessions().await;
    }
    fn close(&self, connection: &Self::Connection) {
        connection.close();
    }
    async fn close_and_join(
        &self,
        connection: &Self::Connection,
        deadline: tacacsrs_networking::RequestDeadline,
    ) -> anyhow::Result<()> {
        connection.close_and_join(deadline).await
    }

    async fn connect(
        &self,
        endpoint: tacacsrs_networking::PreparedEndpoint,
        _operation: OperationKind,
    ) -> anyhow::Result<Arc<dyn UpstreamConnection>> {
        let address = endpoint.address().to_string();
        {
            let mut attempts = self.connect_attempts.lock().await;
            *attempts.entry(address.clone()).or_default() += 1;
        }

        let in_flight = self.in_flight_connects.fetch_add(1, Ordering::Relaxed) + 1;
        self.max_in_flight_connects
            .fetch_max(in_flight, Ordering::Relaxed);
        if !self.connect_delay.is_zero() {
            tokio::time::sleep(self.connect_delay).await;
        }

        let connection = self
            .connections
            .get(&address)
            .with_context(|| format!("No fake connection exists for {address}"))?;

        let result = if connection.usable.load(Ordering::Relaxed) {
            Ok(Arc::clone(connection) as Arc<dyn UpstreamConnection>)
        } else {
            Err(anyhow::anyhow!("{address} is unavailable"))
        };

        self.in_flight_connects.fetch_sub(1, Ordering::Relaxed);
        result
    }
}
