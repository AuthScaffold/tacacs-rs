//! Terminal client state, setup ownership, and registered transport lifetimes.

use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, ensure};
use tokio::sync::oneshot;

use crate::{DeadlineElapsed, PreparedEndpoint, RequestDeadline};
use crate::connection::failure::record_failure;
use crate::connection::task::DriverTask;
use crate::statistics::ConnectionAttempt;
use crate::transport::{BoxedTransport, Transport as _};
use crate::transport::managed::{TransportActivity, TransportControl};
use crate::transport_observation::{SetupCancelled, SetupProgress};

#[derive(Default)]
struct State {
    closed: bool,
    setups: Vec<Arc<DriverTask>>,
    transports: Vec<Weak<TransportControl>>,
}

#[derive(Default)]
pub(super) struct ClientLifecycle {
    state: Mutex<State>,
    activity: Arc<TransportActivity>,
}

struct SetupRequest<'client> {
    task: Arc<DriverTask>,
    lifecycle: &'client ClientLifecycle,
    setup: Arc<SetupProgress>,
}

impl Drop for SetupRequest<'_> {
    fn drop(&mut self) {
        self.setup.cancel(self.lifecycle.ensure_open().is_ok());
        self.task.abort();
    }
}

impl ClientLifecycle {
    pub(super) fn ensure_open(&self) -> anyhow::Result<()> {
        ensure!(
            !self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .closed,
            SetupCancelled
        );
        Ok(())
    }

    pub(super) fn close(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.closed = true;
        for task in &state.setups {
            task.abort();
        }
    }

    fn register(
        &self,
        transport: BoxedTransport,
        permit: Option<crate::scheduler::ConnectionSlotPermit>,
    ) -> anyhow::Result<BoxedTransport> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(!state.closed, SetupCancelled);
        let (transport, control) = TransportControl::wrap(transport, self.activity.clone(), permit);
        state
            .transports
            .retain(|transport| transport.strong_count() > 0);
        state.transports.push(Arc::downgrade(&control));
        Ok(transport)
    }

    pub(super) async fn establish(
        self: &Arc<Self>,
        endpoint: PreparedEndpoint,
        setup: Arc<SetupProgress>,
        permit: Option<crate::scheduler::ConnectionSlotPermit>,
    ) -> anyhow::Result<BoxedTransport> {
        let (sender, receiver) = oneshot::channel();
        let task = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(!state.closed, SetupCancelled);
            state.setups.retain(|task| !task.is_finished());
            let lifecycle = Arc::downgrade(self);
            let setup = Arc::clone(&setup);
            let task = Arc::new(DriverTask::spawn(async move {
                let deadline = setup.deadline();
                let is_open = || {
                    lifecycle
                        .upgrade()
                        .is_some_and(|client| client.ensure_open().is_ok())
                };
                let setup_started = tokio::time::Instant::now();
                let mut stats = ConnectionAttempt::new(endpoint.counters())
                    .with_setup_origin(setup.origin().cloned());
                let result = {
                    use std::future::Future;

                    let transport =
                        crate::establish::establish_transport(&endpoint, &mut stats, deadline);
                    tokio::pin!(transport);
                    let expires = async {
                        match deadline {
                            Some(deadline) => tokio::time::sleep_until(deadline.expires_at()).await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        () = setup.wait_for_expiry() => Err(DeadlineElapsed::server().into()),
                        result = std::future::poll_fn(|cx| setup.poll(is_open, || transport.as_mut().poll(cx))) => result,
                        () = expires => {
                            let elapsed = setup
                                .exchange_deadline()
                                .map_or_else(DeadlineElapsed::caller, crate::ExchangeDeadline::elapsed);
                            setup.cancel(is_open());
                            Err(elapsed.into())
                        }
                    }
                };
                let result = match result {
                    Ok(transport) => {
                        let transport = stats.complete_transport(transport);
                        crate::telemetry::log_connection_established(
                            endpoint.log_identity(),
                            transport.counters().as_ref(),
                            transport.handshake_telemetry(),
                        );
                        lifecycle
                            .upgrade()
                            .context(SetupCancelled)
                            .and_then(|lifecycle| lifecycle.register(transport, permit))
                    }
                    Err(error) => {
                        let peer = stats.peer_addr();
                        let is_tls = stats.is_tls();
                        if !error.is::<DeadlineElapsed>() && !error.is::<SetupCancelled>() {
                            stats.failed_error(&error);
                        }
                        if !error.is::<SetupCancelled>() {
                            crate::telemetry::log_connection_failed(
                                endpoint.log_identity(),
                                peer,
                                setup_started.elapsed(),
                                is_tls,
                                &error,
                            );
                        }
                        Err(error.context(format!(
                            "Failed to connect to TACACS+ server {}",
                            endpoint.address()
                        )))
                    }
                };
                let _delivered = sender.send(result);
                Ok(())
            }));
            state.setups.push(task.clone());
            task
        };
        let _request = SetupRequest {
            task,
            lifecycle: self,
            setup,
        };
        receiver.await.context(SetupCancelled)?
    }

    pub(super) async fn join_setups(&self, deadline: RequestDeadline) -> anyhow::Result<()> {
        let setups = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .setups
            .clone();
        let mut failure = None;
        for task in setups {
            if let Err(error) = task.join_until(deadline).await {
                record_failure(&mut failure, error);
            }
        }
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .setups
            .retain(|task| !task.is_finished());
        failure.map_or(Ok(()), Err)
    }

    pub(super) async fn wait_for_transports(&self) {
        self.activity.wait_for_close().await;
    }

    pub(super) fn force_close_transports(&self) {
        let transports = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut state.transports)
        };
        for transport in transports
            .into_iter()
            .filter_map(|transport| transport.upgrade())
        {
            transport.close();
        }
    }
}

impl Drop for ClientLifecycle {
    fn drop(&mut self) {
        self.close();
        self.force_close_transports();
    }
}
