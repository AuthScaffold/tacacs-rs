use crate::model_check;
use crate::client::DispatchCapacity;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Queue(usize),
    Cancel(usize),
    Rescan,
    Release,
}
use Event::*;

fn replay<const LEAK_DEMAND: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let endpoint = peer::endpoint(1, 4);
        let first = TacacsClient::from_prepared(endpoint.clone());
        let second = TacacsClient::from_prepared(endpoint.clone());
        let budget = endpoint.socket_budget();
        let mut dials = peer::install(&first);
        let mut other_dials = peer::install(&second);
        let _peer = peer::warm(&first, &mut dials).await;
        let mut held = first.open_conversation().await.unwrap();
        let mut waiters = [None, None];
        let mut order = Vec::new();
        for &event in events {
            match event {
                Queue(i) if waiters[i].is_none() => {
                    let mut future = Box::pin(second.open_conversation());
                    if futures::poll!(&mut future).is_ready() {
                        return false;
                    }
                    waiters[i] = Some(future);
                    order.push(i);
                }
                Cancel(i) => {
                    if !LEAK_DEMAND || order.len() != 1 {
                        drop(waiters[i].take());
                    }
                    order.retain(|&j| i != j);
                }
                Release => break,
                _ => {}
            }
            // A promoted follower registers its own destination demand on its next poll.
            for waiter in waiters.iter_mut().flatten() {
                if futures::poll!(waiter).is_ready() {
                    return false;
                }
            }
            if budget.connections_in_use() != 1 || !other_dials.is_empty() {
                return false;
            }
            let grant = first
                .try_dispatch_session(&crate::TransportObservation::default())
                .await
                .unwrap();
            if matches!(grant, DispatchCapacity::Granted(_)) != order.is_empty() {
                return false;
            }
        }
        held.complete().await;
        if let Some(&oldest) = order.first() {
            let mut winner = waiters[oldest].take().unwrap();
            for follower in waiters.iter_mut().flatten() {
                if futures::poll!(follower).is_ready() {
                    return false;
                }
            }
            let (opened, mut stream) =
                tokio::join!(&mut winner, peer::accept(&mut other_dials, 256));
            let mut opened = opened.unwrap();
            if budget.connections_in_use() != 1 {
                return false;
            }
            peer::exchange(&mut opened, &mut stream, true).await;
            for follower in waiters.into_iter().flatten() {
                let mut session = follower.await.unwrap();
                peer::exchange(&mut session, &mut stream, true).await;
            }
            peer::shutdown(&second).await;
        }
        peer::shutdown(&first).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn destination_handoff_survives_cancelled_owners() {
    model_check::check(
        &[Queue(0), Queue(1), Cancel(0), Cancel(1), Release],
        replay::<false>,
        replay::<true>,
    );
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn contention_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Queue(0), Queue(1), Cancel(0), Cancel(1), Rescan
    ]), 1..16)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
