//! One-shot synchronization points. Release the pool lock before running test code.

use std::sync::Mutex;

use tokio::sync::oneshot;

use crate::transport::BoxedTransport;

use super::PoolTasks;

pub(super) type Dial = oneshot::Sender<anyhow::Result<BoxedTransport>>;
pub(super) type DialQueue = tokio::sync::mpsc::UnboundedSender<Dial>;

pub(super) async fn dial(queue: DialQueue) -> anyhow::Result<BoxedTransport> {
    let (send, receive) = oneshot::channel();
    queue
        .send(send)
        .map_err(|_| anyhow::anyhow!("test peer stopped"))?;
    receive.await?
}

type Pause<T> = (oneshot::Sender<T>, oneshot::Receiver<()>);

#[derive(Default)]
pub(super) struct PoolHooks {
    pub(super) prune_pause: Option<Pause<usize>>,
    pub(super) owner_recheck_pause: Option<Pause<()>>,
    pub(super) scale_out_result_pause: Option<Pause<()>>,
    pub(super) registration_pause: Option<Box<dyn FnOnce() + Send>>,
}

impl PoolHooks {
    pub(super) async fn pause<T>(
        state: &Mutex<PoolTasks>,
        take: impl FnOnce(&mut Self) -> Option<Pause<T>>,
        value: T,
    ) {
        let pause = take(&mut state.lock().unwrap().hooks);
        if let Some((observed, resume)) = pause {
            let _ = observed.send(value);
            let _ = resume.await;
        }
    }

    pub(super) fn before_registration(state: &Mutex<PoolTasks>) {
        let pause = state.lock().unwrap().hooks.registration_pause.take();
        if let Some(pause) = pause {
            pause();
        }
    }
}
