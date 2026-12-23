use crate::model_check;
use crate::client::DispatchCapacity;
use super::*;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum Event {
    Wait,
    Expire,
    Cancel,
    Release,
    Grow,
    Reject,
}
use Event::*;
const EVENTS: [Event; 6] = [Wait, Expire, Cancel, Release, Grow, Reject];

fn replay<const STEAL: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(2, 1));
        let mut dials = peer::install(&client);
        let mut primary = peer::warm(&client, &mut dials).await;
        let budget = client.endpoint.socket_budget();
        let mut incumbent = client.open_conversation().await.unwrap();
        client.turn_scheduler.clamp_after_capacity_failure();
        let exchange = operation().exchange().unwrap();
        let observation = crate::TransportObservation::default();
        let mut waiter = None;
        let mut completed = false;
        for &event in events {
            match event {
                Wait if waiter.is_none() => {
                    let deadline = RequestDeadline::after(Duration::from_secs(60)).unwrap();
                    waiter = Some(Box::pin(client.execute_classified_observed_until(
                        &exchange,
                        deadline.into(),
                        &observation,
                    )));
                }
                Cancel => drop(waiter.take()),
                Expire => {
                    let short = RequestDeadline::after(Duration::from_millis(10)).unwrap();
                    let failure = client
                        .execute_classified_until(&exchange, short)
                        .await
                        .unwrap_err();
                    if !failure.is_timeout()
                        || failure.transmission_state() != crate::TransmissionState::NotSent
                    {
                        return false;
                    }
                }
                Release | Grow if waiter.is_some() => {
                    let mut waiting = waiter.take().unwrap();
                    let mut sibling;
                    let stream = if event == Release {
                        incumbent.complete().await;
                        &mut primary
                    } else {
                        tokio::time::advance(Duration::from_secs(31)).await;
                        sibling = tokio::select! {
                            peer = peer::accept(&mut dials, 256) => peer,
                            result = &mut waiting => panic!("no expansion before {result:?}"),
                        };
                        &mut sibling
                    };
                    let (result, ()) = tokio::join!(waiting, async {
                        let request = peer::read(stream).await;
                        peer::respond(stream, &request, true).await;
                    });
                    if result.is_err()
                        || observation.observed().unwrap().phase != crate::TransportPhase::Session
                    {
                        return false;
                    }
                    completed = true;
                    break;
                }
                Reject => {
                    let capacity = client
                        .try_dispatch_session(&crate::TransportObservation::default())
                        .await
                        .unwrap();
                    if !matches!(capacity, DispatchCapacity::Busy(_)) {
                        return false;
                    }
                }
                _ => {}
            }
            if let Some(future) = waiter.as_mut() {
                if STEAL {
                    incumbent.complete().await;
                }
                if futures::poll!(future).is_ready() || observation.observed().is_some() {
                    return false;
                }
            }
            if !dials.is_empty() || budget.connections_in_use() != 1 {
                return false;
            }
        }
        drop(waiter);
        incumbent.complete().await;
        if !completed {
            let (result, ()) = tokio::join!(client.execute(&exchange), async {
                let request = peer::read(&mut primary).await;
                peer::respond(&mut primary, &request, false).await;
            });
            if result.is_err() {
                return false;
            }
        }
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn saturated_turn_waits_for_credit_or_cooldown() {
    model_check::check(&[Wait, Cancel, Release, Grow], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn saturation_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
