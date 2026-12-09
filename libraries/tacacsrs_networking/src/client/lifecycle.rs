//! Terminal client state, setup ownership, and registered transport lifetimes.

use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, ensure};
use tokio::sync::oneshot;

use crate::{DeadlineElapsed, PreparedEndpoint, RequestDeadline};
use crate::connection::failure::record_failure;
use crate::connection::task::DriverTask;
use crate::transport::BoxedTransport;
use crate::transport::managed::{TransportActivity, TransportControl};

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

struct SetupRequest(Arc<DriverTask>);

impl Drop for SetupRequest {
    fn drop(&mut self) {
        self.0.abort();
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
            "The TACACS+ client is closed"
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

    fn register(&self, transport: BoxedTransport) -> anyhow::Result<BoxedTransport> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure!(!state.closed, "The TACACS+ client closed during connection setup");
        let (transport, control) = TransportControl::wrap(transport, self.activity.clone());
        state
            .transports
            .retain(|transport| transport.strong_count() > 0);
        state.transports.push(Arc::downgrade(&control));
        Ok(transport)
    }

    pub(super) async fn establish(
        self: &Arc<Self>,
        endpoint: PreparedEndpoint,
        deadline: Option<RequestDeadline>,
        observe_setup: impl FnOnce(Result<(), &anyhow::Error>) + Send + 'static,
    ) -> anyhow::Result<BoxedTransport> {
        let (sender, receiver) = oneshot::channel();
        let task = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure!(!state.closed, "The TACACS+ client is closed");
            state.setups.retain(|task| !task.is_finished());
            let lifecycle = Arc::downgrade(self);
            let task = Arc::new(DriverTask::spawn(async move {
                let setup = crate::establish::establish_stream_until(&endpoint, deadline);
                let completed = match deadline {
                    Some(deadline) if deadline.check().is_err() => Err(DeadlineElapsed),
                    Some(deadline) => {
                        tokio::select! {
                            biased;
                            () = tokio::time::sleep_until(deadline.expires_at()) => Err(DeadlineElapsed),
                            result = setup => Ok(result),
                        }
                    }
                    None => Ok(setup.await),
                };
                let result = match completed {
                    Err(elapsed) => Err(elapsed.into()),
                    Ok(Ok(transport)) => {
                        observe_setup(Ok(()));
                        lifecycle
                            .upgrade()
                            .context("The TACACS+ client was dropped")
                            .and_then(|lifecycle| lifecycle.register(transport))
                    }
                    Ok(Err(error)) => {
                        let error = error.context(format!(
                            "Failed to connect to TACACS+ server {}",
                            endpoint.address()
                        ));
                        if lifecycle
                            .upgrade()
                            .is_some_and(|client| client.ensure_open().is_ok())
                        {
                            observe_setup(Err(&error));
                        }
                        Err(error)
                    }
                };
                let _delivered = sender.send(result);
                Ok(())
            }));
            state.setups.push(task.clone());
            task
        };
        let _request = SetupRequest(task);
        receiver
            .await
            .context("TACACS+ connection setup was cancelled")?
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
