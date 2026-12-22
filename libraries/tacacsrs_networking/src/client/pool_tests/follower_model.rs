use crate::model_check;
use crate::routed::{EndpointAttempt, NativeAttempt};
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Follow,
    Abandon,
    CancelOwner,
    Publish,
    Negotiate,
}
use Event::*;
const EVENTS: [Event; 5] = [Follow, Abandon, CancelOwner, Publish, Negotiate];

fn replay<const STALE_OWNER: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = std::sync::Arc::new(TacacsClient::from_prepared(peer::endpoint(1, 1)));
        let budget = client.endpoint.socket_budget();
        let mut dials = peer::install(&client);
        let mut owner = Some(Box::pin(client.open_conversation()));
        assert!(futures::poll!(owner.as_mut().unwrap()).is_pending());
        let mut dial = Some(dials.recv().await.unwrap());
        let mut published = None;
        let mut stream = None;
        let attempt = NativeAttempt::new(client.clone());
        let mut follower = None;
        let deadline = RequestDeadline::after(Duration::from_secs(20)).unwrap();
        for &event in events {
            match event {
                Follow if follower.is_none() => {
                    follower = Some(Box::pin(attempt.open_conversation(deadline.into())));
                }
                Abandon => {
                    drop(follower.take());
                }
                CancelOwner if owner.is_some() => {
                    if !STALE_OWNER {
                        drop(owner.take());
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    if !dial.take().unwrap().is_closed() || budget.connections_in_use() != 0 {
                        return false;
                    }
                    if let Some(next) = follower.take() {
                        let (result, mut replacement) =
                            tokio::join!(next, peer::accept(&mut dials, 256));
                        peer::exchange(&mut result.unwrap(), &mut replacement, true).await;
                    }
                    break;
                }
                Publish if owner.is_some() => {
                    stream = Some(peer::connect(dial.take().unwrap(), 256));
                    published = Some(owner.take().unwrap().await.unwrap());
                }
                Negotiate if published.is_some() => {
                    let peer = stream.as_mut().unwrap();
                    peer::exchange(&mut published.take().unwrap(), peer, true).await;
                    if let Some(next) = follower.take() {
                        let mut session = next.await.unwrap();
                        peer::exchange(&mut session, peer, false).await;
                    }
                    break;
                }
                _ => {}
            }
            if let Some(next) = &mut follower {
                if futures::poll!(next).is_ready() || attempt.observed_transport().is_none() {
                    return false;
                }
            }
            if budget.connections_in_use() != 1 || !dials.is_empty() {
                return false;
            }
        }
        drop(follower);
        drop(published);
        drop(owner);
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn follower_cannot_publish_or_bypass_an_active_owner() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn follower_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
