//! Session selection and the TACACS+ single-connection state machine.
//!
//! These [`TacacsClient`] methods choose a dedicated or shared session for each
//! operation and drive the single-connection capability state. The client holds
//! the shared-connection cache as a capability; the
//! [`single_connect`](crate::single_connect) module owns the cache slot, epoch,
//! closed flag, and the publication fence.

use std::sync::{Arc, PoisonError};

use crate::ExchangeDeadline;
use crate::connection::MultiplexedConnection;
use crate::session::{ClientConversation, ClientSession, DedicatedSession};
use crate::single_connect::{FirstReplyPublication, SingleConnectionState};
use crate::transport::{BoxedTransport, Transport};
use crate::transport_observation::SetupProgress;

use super::TacacsClient;

struct ConnectAttemptGuard<'client> {
    client: &'client TacacsClient,
    attempt: Arc<SetupProgress>,
}

impl Drop for ConnectAttemptGuard<'_> {
    fn drop(&mut self) {
        self.attempt
            .release(self.client.lifecycle.ensure_open().is_ok());
    }
}

impl TacacsClient {
    /// Creates a client session suitable for running TACACS+ flows.
    ///
    /// When `single_connection` is enabled, the first session opens a
    /// negotiating [`MultiplexedConnection`] and sends `TAC_PLUS_SINGLE_CONNECT_FLAG`
    /// on its first packet. Concurrent callers wait for the first reply on that
    /// connection:
    ///
    /// - If the first reply echoes `TAC_PLUS_SINGLE_CONNECT_FLAG`, the
    ///   connection is published into [`SharedConnectionCache`](crate::single_connect::SharedConnectionCache)
    ///   immediately on that first reply and waiting callers multiplex onto the
    ///   same connection without opening extra transports.
    /// - If the first reply omits `TAC_PLUS_SINGLE_CONNECT_FLAG`, the client
    ///   records terminal `NotSupported` and wakes waiting callers to open
    ///   dedicated connections while the initial session finishes and closes its
    ///   connection on completion.
    /// - If the initial probe fails or is cancelled before a valid first reply
    ///   arrives, negotiation resets to `Initial` and the next caller probes.
    pub(super) async fn create_session(&self) -> anyhow::Result<ClientSession> {
        self.create_session_for(None, None).await
    }

    pub(super) async fn create_session_until(
        &self,
        deadline: crate::RequestDeadline,
    ) -> anyhow::Result<ClientSession> {
        self.create_session_for(Some(deadline.into()), None).await
    }

    pub(super) async fn create_session_observed_until(
        &self,
        deadline: ExchangeDeadline,
        observation: &crate::TransportObservation,
    ) -> anyhow::Result<ClientSession> {
        self.create_session_for(Some(deadline), Some(observation))
            .await
    }

    async fn create_session_for(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<ClientSession> {
        self.lifecycle.ensure_open()?;
        let session = self.create_open_session(deadline, observation).await?;
        if let Some(observation) = observation {
            observation.session(session.transport_origin())?;
        }
        self.lifecycle.ensure_open()?;
        Ok(session.with_counters(self.endpoint.counters()))
    }

    fn check_recorded_transport_failure(
        &self,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<()> {
        if self.report_transport_failure {
            if let Some(origin) = self.shared_connection.current_transport_failure_origin() {
                if let Some(observation) = observation {
                    observation.transport(origin)?;
                }
                anyhow::bail!(
                    "The TACACS+ transport failed; routed selection must choose another endpoint"
                );
            }
        }
        Ok(())
    }

    async fn create_open_session(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<ClientSession> {
        let execution_deadline = deadline.map(ExchangeDeadline::deadline);
        if !self.endpoint.single_connection() {
            self.check_recorded_transport_failure(observation)?;
            return Ok(ClientSession::dedicated(
                self.create_fresh_dedicated_session(deadline, observation)
                    .await?,
            ));
        }

        loop {
            self.lifecycle.ensure_open()?;
            self.check_recorded_transport_failure(observation)?;
            if let Some(deadline) = execution_deadline {
                deadline.check()?;
            }

            match self.single_connection_state() {
                SingleConnectionState::NotSupported => {
                    return Ok(ClientSession::dedicated(
                        self.create_fresh_dedicated_session(deadline, observation)
                            .await?,
                    ));
                }
                SingleConnectionState::Supported => {
                    if let Some(session) = self.try_create_shared_session().await {
                        return Ok(session);
                    }
                }
                SingleConnectionState::Negotiating => {
                    let Some((id, origin)) = self.single_connection_state.active_negotiation()
                    else {
                        continue;
                    };
                    if let Some(observation) = observation {
                        observation.transport(origin)?;
                    }
                    self.single_connection_state
                        .wait_for_negotiation(
                            id,
                            || self.lifecycle.ensure_open(),
                            execution_deadline,
                        )
                        .await?;
                    continue;
                }
                SingleConnectionState::Initial => {}
            }

            let (attempt, owner) = {
                let mut pending = self
                    .pending_connect
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(attempt) = pending.as_ref() {
                    (Arc::clone(attempt), false)
                } else {
                    match self.single_connection_state() {
                        SingleConnectionState::NotSupported
                        | SingleConnectionState::Negotiating => {
                            drop(pending);
                            continue;
                        }
                        SingleConnectionState::Initial | SingleConnectionState::Supported => {
                            let attempt = Arc::new(SetupProgress::shared(
                                &self.shared_connection,
                                &self.pending_connect,
                                deadline,
                            ));
                            *pending = Some(Arc::clone(&attempt));
                            (attempt, true)
                        }
                    }
                }
            };

            if !owner {
                attempt
                    .wait(
                        || self.lifecycle.ensure_open().is_ok(),
                        deadline,
                        || match observation {
                            Some(observation) => observation.pending(Arc::clone(&attempt)),
                            None => Ok(()),
                        },
                    )
                    .await?;
                continue;
            }

            let _guard = ConnectAttemptGuard {
                client: self,
                attempt: Arc::clone(&attempt),
            };

            self.lifecycle.ensure_open()?;
            if let Some(deadline) = execution_deadline {
                deadline.check()?;
            }

            if self.single_connection_state() == SingleConnectionState::Supported {
                if let Some(session) = self.try_create_shared_session().await {
                    return Ok(session);
                }
            }

            let origin = if self.report_transport_failure {
                match self.shared_connection.begin_transport_unless_failed() {
                    Ok(origin) => origin,
                    Err(failed) => {
                        if let Some(observation) = observation {
                            observation.transport(failed)?;
                        }
                        anyhow::bail!(
                            "The shared TACACS+ transport failed; routed selection must choose another endpoint"
                        );
                    }
                }
            } else {
                self.shared_connection.begin_transport()
            };
            attempt.start(origin.clone())?;
            if let Some(observation) = observation {
                observation.pending(Arc::clone(&attempt))?;
            }
            let transport = self
                .lifecycle
                .establish(self.endpoint.clone(), attempt)
                .await;
            if let Some(deadline) = execution_deadline {
                deadline.check()?;
            }

            let session = self.start_negotiating_session_with_transport(transport?, origin)?;
            return Ok(session);
        }
    }

    /// Opens a sequential packet conversation for transparent proxying and
    /// interactive TACACS+ authentication.
    ///
    /// # Errors
    ///
    /// Returns an error when a dedicated or shared session cannot be created.
    pub async fn open_conversation(&self) -> anyhow::Result<ClientConversation> {
        self.create_session().await.map(ClientConversation::new)
    }

    /// Opens a conversation and captures its actual session or setup-attempt origin.
    ///
    /// # Errors
    /// Returns session creation failures or an observation already bound to another transport.
    pub(crate) async fn open_conversation_observed(
        &self,
        observation: &crate::TransportObservation,
        deadline: ExchangeDeadline,
    ) -> anyhow::Result<ClientConversation> {
        self.create_session_for(Some(deadline), Some(observation))
            .await
            .map(ClientConversation::new)
    }

    #[cfg(test)]
    pub(super) async fn create_single_connect_negotiation_session(
        &self,
        deadline: Option<crate::RequestDeadline>,
    ) -> anyhow::Result<ClientSession> {
        let transport = self
            .lifecycle
            .establish(
                self.endpoint.clone(),
                Arc::new(SetupProgress::dedicated(deadline.map(Into::into), None)),
            )
            .await?;
        self.start_negotiating_session_with_transport(
            transport,
            self.shared_connection.begin_transport(),
        )
    }

    fn start_negotiating_session_with_transport(
        &self,
        transport: BoxedTransport,
        origin: crate::TransportOrigin,
    ) -> anyhow::Result<ClientSession> {
        let Some(publication) = FirstReplyPublication::begin(
            Arc::clone(&self.shared_connection),
            Arc::clone(&self.single_connection_state),
            origin.clone(),
        ) else {
            return Ok(ClientSession::dedicated(
                self.create_dedicated_session_with_transport(transport),
            ));
        };

        let counters = transport.counters();
        let connection = Arc::new(MultiplexedConnection::new_negotiating(
            Some(Arc::clone(self.endpoint.log_identity())),
            self.endpoint.obfuscation_key.clone(),
            self.endpoint.packet_body_limit(),
            counters,
            publication,
            Arc::downgrade(&self.shared_connection),
            Arc::downgrade(&self.single_connection_state),
            origin,
        ));
        let session = connection.create_session().map(ClientSession::shared)?;
        let (reader, writer) = transport.split();
        connection.run_with_halves(reader, writer);
        Ok(session)
    }

    pub(super) fn single_connection_state(&self) -> SingleConnectionState {
        self.single_connection_state.snapshot()
    }

    pub(super) fn update_single_connection_state(&self, new_state: SingleConnectionState) {
        self.single_connection_state.update(new_state);
    }

    fn update_state_after_shared_connection_rejection(
        &self,
        connection: &Arc<MultiplexedConnection>,
    ) {
        match connection.single_connection_state() {
            SingleConnectionState::NotSupported => {
                self.update_single_connection_state(SingleConnectionState::NotSupported);
            }
            SingleConnectionState::Initial
            | SingleConnectionState::Negotiating
            | SingleConnectionState::Supported => {
                self.update_single_connection_state(SingleConnectionState::Initial);
            }
        }
    }

    async fn try_create_shared_session(&self) -> Option<ClientSession> {
        let connection = self.shared_connection.current().await?;

        if !connection.can_create_sessions() {
            self.clear_shared_connection(&connection).await;
            return None;
        }

        let session = connection.create_session().map(ClientSession::shared);

        match session {
            Ok(session) => Some(session),
            Err(error) => {
                tracing::debug!(
                    server.name = self.endpoint.server_name(),
                    server.addr = %self.endpoint.address(),
                    error = %format_args!("{error:#}"),
                    "Cached connection failed to create a session"
                );
                self.clear_shared_connection(&connection).await;
                None
            }
        }
    }

    async fn clear_shared_connection(&self, connection: &Arc<MultiplexedConnection>) {
        self.shared_connection
            .clear_if_same(connection, || {
                self.update_state_after_shared_connection_rejection(connection)
            })
            .await;
    }

    async fn create_fresh_dedicated_session(
        &self,
        deadline: Option<ExchangeDeadline>,
        observation: Option<&crate::TransportObservation>,
    ) -> anyhow::Result<DedicatedSession> {
        let deadline_at = deadline.map(ExchangeDeadline::deadline);
        if let Some(deadline) = deadline_at {
            deadline.check()?;
        }
        let cache = self
            .report_transport_failure
            .then_some(&self.shared_connection);
        let setup = Arc::new(SetupProgress::dedicated(deadline, cache));
        if let Some(observation) = observation {
            observation.pending(Arc::clone(&setup))?;
        }
        let transport = self
            .lifecycle
            .establish(self.endpoint.clone(), setup)
            .await?;
        if let Some(deadline) = deadline_at {
            deadline.check()?;
        }

        Ok(self.create_dedicated_session_with_transport(transport))
    }

    fn create_dedicated_session_with_transport(
        &self,
        transport: BoxedTransport,
    ) -> DedicatedSession {
        let obfuscation_key = self
            .endpoint
            .obfuscation_key
            .as_ref()
            .map(tacacsrs_secrets::SecretBytes::expose_secret);
        DedicatedSession::new_with_limit(
            transport,
            obfuscation_key,
            self.endpoint.packet_body_limit(),
            Some(Arc::clone(self.endpoint.log_identity())),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stale_transport_failure_does_not_block_a_replacement_session() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TacacsClient::connect_prepared(crate::PreparedEndpoint::new(
            listener.local_addr().unwrap().try_into().unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            crate::ConnectOptions::default(),
        ))
        .await
        .unwrap()
        .with_routed_failover();
        let first = client.open_conversation().await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        drop(peer);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while client.transport_failure_origin().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the active transport failure must be recorded");
        assert!(client.open_conversation().await.is_err());

        let _replacement_origin = client.shared_connection.begin_transport();
        let replacement = client.open_conversation().await.unwrap();
        let (_replacement_peer, _) = listener.accept().await.unwrap();
        drop(replacement);
        drop(first);
    }

    #[test]
    fn recorded_failure_blocks_replacement_transport_until_superseded() {
        let cache = crate::single_connect::SharedConnectionCache::default();
        let failed = cache.begin_transport();
        cache.record_transport_failure(&failed);

        let blocked = cache
            .begin_transport_unless_failed()
            .expect_err("a recorded failure of the current transport must block a replacement");
        assert!(blocked.same_source(&failed));

        let _superseded = cache.begin_transport();
        cache.record_transport_failure(&failed);
        assert!(
            cache.begin_transport_unless_failed().is_ok(),
            "a failure fenced out by a newer transport must not block setup"
        );
    }

    #[tokio::test]
    async fn stale_shared_rejection_preserves_replacement_and_capability() {
        let client = TacacsClient::from_prepared(crate::PreparedEndpoint::new(
            crate::ServerAddress::parse("127.0.0.1:49", 49).unwrap(),
            crate::PreparedTransport::Tcp,
            true,
            None,
            crate::ConnectOptions::default(),
        ));
        let stale = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        let replacement = Arc::new(MultiplexedConnection::new_single_connect_confirmed(None, None));
        client
            .shared_connection
            .store_for_test(replacement.clone())
            .await;
        client.update_single_connection_state(SingleConnectionState::Supported);

        for (connection, expected) in [
            (&stale, SingleConnectionState::Supported),
            (&replacement, SingleConnectionState::Initial),
        ] {
            let locked_cache = client.shared_connection.lock_for_test().await;
            let mut rejection = Box::pin(client.clear_shared_connection(connection));
            assert!(futures::poll!(&mut rejection).is_pending());
            assert_eq!(client.single_connection_state(), SingleConnectionState::Supported);
            drop(locked_cache);
            rejection.await;
            assert_eq!(client.single_connection_state(), expected);
            if expected == SingleConnectionState::Supported {
                assert!(Arc::ptr_eq(
                    &client.shared_connection.current().await.unwrap(),
                    &replacement
                ));
                assert!(replacement.can_create_sessions());
            } else {
                assert!(client.shared_connection.current().await.is_none());
            }
        }
    }
}
