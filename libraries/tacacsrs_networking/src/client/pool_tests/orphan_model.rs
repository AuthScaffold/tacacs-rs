use crate::model_check;
use crate::routed::{Endpoint, RoutedClient, classify_anyhow_exchange_error};
use super::*;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum Event {
    Wait,
    Withdraw,
    Age,
    LateReply,
    Silence,
}
use Event::*;
const EVENTS: [Event; 5] = [Wait, Withdraw, Age, LateReply, Silence];

fn replay<const RELEASE_EARLY: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let endpoint = peer::endpoint(1, 1);
        let budget = endpoint.socket_budget();
        let routed = RoutedClient::new(vec![Endpoint::new("only", endpoint, OperationKind::ALL)]);
        let op = OperationKind::Accounting;
        let hold = Duration::from_secs(60);
        let binding = routed.bind(op, hold).await.unwrap();
        let client = binding.cached_connection();
        let mut dials = peer::install(client);
        let mut stream = peer::warm(client, &mut dials).await;
        // An answered conversation keeps a draining driver alive without
        // occupying its one reply slot. With only orphans, rotation closes it.
        let mut held = client.open_conversation().await.unwrap();
        let held_id = held.session_id().unwrap();
        let (response, ()) = tokio::join!(
            held.round_trip(accounting_packet(held_id)),
            peer::reply(&mut stream, held_id, false)
        );
        response.unwrap();
        let member = client.shared_connection.current().await.unwrap();
        let deadline = RequestDeadline::after(hold).unwrap();
        let mut session = binding
            .attempt()
            .open_conversation_for(op, deadline.into())
            .await
            .unwrap();
        let packet = accounting_packet(session.session_id().unwrap());
        let mut exchange = Box::pin(binding.run_exchange_deadlines(
            deadline,
            deadline,
            classify_anyhow_exchange_error,
            |dl| session.round_trip_until(packet, dl),
        ));
        let sent = tokio::select! {
            result = &mut exchange => panic!("unexpected completion: {result:?}"),
            packet = peer::read(&mut stream) => packet,
        };
        drop(exchange);
        if session.session_id().is_some() || member.wire_in_flight() != 1 {
            return false;
        }
        let queue = OperationQueueBudget::new(2);
        let permit = queue
            .reserve(deadline)
            .unwrap()
            .into_dispatch_permit(deadline)
            .unwrap();
        let request = routed.request(op);
        let mut waiting = None;
        let mut rotated = false;
        for &event in events {
            match event {
                Wait if waiting.is_none() => {
                    waiting = Some(Box::pin(permit.scope_wire_activation(request.bind(hold))));
                }
                Withdraw => drop(waiting.take()),
                Age if !rotated => {
                    tokio::time::advance(Duration::from_millis(1001)).await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    rotated = true;
                    if RELEASE_EARLY {
                        member
                            .pooled_permit()
                            .unwrap()
                            .upgrade()
                            .unwrap()
                            .release(false);
                    }
                }
                LateReply => {
                    peer::respond(&mut stream, &sent, true).await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    held.complete().await;
                    if rotated {
                        member.wait_driver_exited().await;
                    }
                    if member.wire_in_flight() != 0 {
                        return false;
                    }
                    if let Some(future) = waiting.take() {
                        let grant = future.await.unwrap();
                        let mut next = Box::pin(grant.attempt().open_conversation(deadline.into()));
                        if rotated {
                            let (opened, mut replacement) =
                                tokio::join!(next, peer::accept(&mut dials, 256));
                            peer::exchange(&mut opened.unwrap(), &mut replacement, true).await;
                        } else {
                            let mut opened = next.as_mut().await.unwrap();
                            peer::exchange(&mut opened, &mut stream, true).await;
                        }
                        grant.note_success().await;
                    }
                    break;
                }
                Silence => {
                    tokio::time::advance(Duration::from_secs(31)).await;
                    member.wait_driver_exited().await;
                    if budget.connections_in_use() != 0 {
                        return false;
                    }
                    break;
                }
                _ => {}
            }
            if budget.connections_in_use() != 1
                || member.can_create_sessions() == rotated
                || !dials.is_empty()
            {
                return false;
            }
            if let Some(future) = &mut waiting {
                if futures::poll!(future).is_ready() {
                    return false;
                }
            }
        }
        drop(waiting);
        drop(held);
        drop(session);
        drop(stream);
        drop(binding);
        peer::check_join(routed.close_and_join(deadline).await);
        budget.connections_in_use() == 0
    })
}

#[test]
fn rotating_an_orphan_does_not_release_the_transport() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn orphan_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
