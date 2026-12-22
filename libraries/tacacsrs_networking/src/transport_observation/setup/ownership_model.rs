use std::time::Duration;

use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Release,
    Replace,
    Expire,
    Leave,
    Finish,
    DropPoll,
}

use Event::*;
const EVENTS: [Event; 6] = [Release, Replace, Expire, Leave, Finish, DropPoll];

fn replay<const EARLY_RELEASE: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let pending = Arc::new(PendingConnect::default());
        let setup = Arc::new(SetupProgress {
            pending: Arc::downgrade(&pending),
            ..SetupProgress::dedicated(None, None)
        });
        *pending.lock().unwrap() = Some(setup.clone());
        let mut poll = Some(setup.begin_poll(true).unwrap());
        let ttl = Duration::from_secs(1);
        let deadline = ExchangeDeadline::for_server(RequestDeadline::after(ttl).unwrap());
        let mut follower = Some(setup.observe_deadline(Some(deadline), || true).unwrap());
        let mut released = false;
        let mut replaced = false;
        let mut due = false;
        let mut abandoned_before_expiry = false;
        let mut waiter = std::pin::pin!(setup.wait_released());
        for &event in events {
            match event {
                Release => {
                    setup.release(true);
                    released = true;
                    if Instant::now() < deadline.deadline().expires_at() {
                        abandoned_before_expiry = true;
                    }
                    if EARLY_RELEASE {
                        *pending.lock().unwrap() = None;
                    }
                }
                Replace => {
                    *pending.lock().unwrap() = Some(Arc::new(SetupProgress::default()));
                    replaced = true;
                }
                Expire => {
                    tokio::time::advance(ttl).await;
                    due |= follower.is_some() && !abandoned_before_expiry;
                }
                Leave => drop(follower.take()),
                DropPoll => drop(poll.take()),
                Finish => {
                    if let Some(guard) = poll.take() {
                        let result = guard.finish(Poll::Ready(Ok(())), Instant::now(), true);
                        if matches!(result, Poll::Ready(Ok(()))) != (!released && !due)
                            || matches!(setup.completion(), Some(SetupCompletion::Expired)) != due
                        {
                            return false;
                        }
                    }
                }
            }
            let free = released && poll.is_none();
            if futures::poll!(&mut waiter).is_ready() != free {
                return false;
            }
            let slot = pending.lock().unwrap();
            if slot.is_some() != (replaced || !free)
                || slot
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, &setup) == replaced)
            {
                return false;
            }
            if free {
                // A completed future cannot be polled again.
                waiter.set(setup.wait_released());
            }
        }
        true
    })
}

#[test]
fn poll_owns_slot_until_return() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn setup_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..24)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
