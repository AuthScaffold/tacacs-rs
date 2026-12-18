//! Pool setup ownership, background task registration, and idle pruning.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use crate::connection::task::DriverTask;
use crate::scheduler::TurnScheduler;
use crate::single_connect::{NegotiationState, SharedConnectionCache};

use super::TacacsClient;

#[cfg(test)]
type Pause<T> = (tokio::sync::oneshot::Sender<T>, tokio::sync::oneshot::Receiver<()>);

/// Serializes pooled setup and owns scale-out maintenance tasks.
#[derive(Default)]
pub(super) struct PoolTasks {
    closed: bool,
    pub(super) dialling: bool,
    deferred_setup: bool,
    pub(super) pruner_running: bool,
    pub(super) tasks: Vec<Arc<DriverTask>>,
    #[cfg(test)]
    pub(super) prune_pause: Option<Pause<usize>>,
    #[cfg(test)]
    pub(super) owner_recheck_pause: Option<Pause<()>>,
    #[cfg(test)]
    pub(super) scale_out_result_pause: Option<Pause<()>>,
    #[cfg(test)]
    pub(super) registration_pause: Option<Box<dyn FnOnce() + Send>>,
}

pub(super) enum PoolTaskKind {
    ScaleOut,
    Pruner,
}

impl PoolTasks {
    #[cfg(test)]
    pub(super) async fn pause<T>(
        state: &Mutex<Self>,
        hook: impl FnOnce(&mut Self) -> Option<Pause<T>>,
        value: T,
    ) {
        let pause = hook(&mut state.lock().unwrap());
        if let Some((observed, resume)) = pause {
            let _ = observed.send(value);
            let _ = resume.await;
        }
    }

    pub(super) fn spawn(
        state: &Arc<Mutex<Self>>,
        kind: PoolTaskKind,
        future: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        #[cfg(test)]
        {
            let pause = state.lock().unwrap().registration_pause.take();
            if let Some(pause) = pause {
                pause();
            }
        }
        let mut tasks = state.lock().unwrap_or_else(PoisonError::into_inner);
        if tasks.closed || (matches!(kind, PoolTaskKind::Pruner) && tasks.pruner_running) {
            drop(tasks);
            return;
        }
        if matches!(kind, PoolTaskKind::Pruner) {
            tasks.pruner_running = true;
        }
        tasks.tasks.push(Arc::new(DriverTask::spawn(future)));
    }

    pub(super) fn close(state: &Mutex<Self>) {
        let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        for task in &state.tasks {
            task.abort();
        }
    }

    pub(super) async fn join(state: &Mutex<Self>, deadline: crate::RequestDeadline) {
        let tasks = state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tasks
            .clone();
        for task in tasks {
            let _ = task.join_until(deadline).await;
        }
        state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .tasks
            .retain(|task| !task.is_finished());
    }
}

/// Idle duration after which non-primary (`index > 0`) spillover connections retire cleanly.
const EXTRA_CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// One pooled setup owner, shared by initial/replacement and scale-out dials.
pub(crate) struct PoolSetupGuard {
    state: Arc<Mutex<PoolTasks>>,
    scheduler: Weak<TurnScheduler>,
}

impl PoolSetupGuard {
    pub(super) fn try_acquire(
        state: &Arc<Mutex<PoolTasks>>,
        scheduler: &Arc<TurnScheduler>,
        defer_setup: bool,
    ) -> Option<Self> {
        let mut tasks = state.lock().unwrap_or_else(PoisonError::into_inner);
        if tasks.closed {
            return None;
        }
        if tasks.dialling {
            tasks.deferred_setup |= defer_setup;
            return None;
        }
        tasks.tasks.retain(|task| !task.is_finished());
        tasks.dialling = true;
        Some(Self {
            state: Arc::clone(state),
            scheduler: Arc::downgrade(scheduler),
        })
    }
}

impl Drop for PoolSetupGuard {
    fn drop(&mut self) {
        let deferred = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.dialling = false;
            std::mem::take(&mut state.deferred_setup)
        };
        if deferred {
            if let Some(scheduler) = self.scheduler.upgrade() {
                scheduler.wake_selected_waiter();
            }
        }
    }
}

struct PrunerGuard(Arc<Mutex<PoolTasks>>);

impl Drop for PrunerGuard {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pruner_running = false;
    }
}

pub(super) fn ensure_pruner(
    tasks: &Arc<Mutex<PoolTasks>>,
    cache: &Arc<SharedConnectionCache>,
    state: &Arc<NegotiationState>,
    scheduler: &Arc<TurnScheduler>,
) {
    {
        let tasks = tasks.lock().unwrap_or_else(PoisonError::into_inner);
        if tasks.closed || tasks.pruner_running {
            return;
        }
    }
    let cache = Arc::downgrade(cache);
    let state = Arc::downgrade(state);
    let scheduler = Arc::downgrade(scheduler);
    let registry = Arc::clone(tasks);
    PoolTasks::spawn(tasks, PoolTaskKind::Pruner, async move {
        let _guard = PrunerGuard(registry);
        loop {
            tokio::time::sleep(EXTRA_CONNECTION_IDLE_TIMEOUT / 3).await;
            let Some(cache) = cache.upgrade() else {
                break;
            };
            let _remaining = cache
                .prune_idle_non_best_connections(EXTRA_CONNECTION_IDLE_TIMEOUT, |last| {
                    if let Some(state) = state.upgrade() {
                        state.update(TacacsClient::state_after_rejection(last));
                    }
                    if let Some(scheduler) = scheduler.upgrade() {
                        scheduler.wake_all_waiters();
                    }
                })
                .await;
            #[cfg(test)]
            PoolTasks::pause(&_guard.0, |tasks| tasks.prune_pause.take(), _remaining).await;
        }
        Ok(())
    });
}
