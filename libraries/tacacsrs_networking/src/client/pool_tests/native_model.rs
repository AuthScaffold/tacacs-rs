use crate::model_check;
use crate::routed::{Endpoint, EndpointAttempt, RoutedClient};
use crate::{FixedExchangeError, TransmissionState, TransportPhase};
use super::*;

mod failover;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Confirm,
    Deny,
    FailDial,
    LoseReply,
    BeforeSend,
    Expire,
}
use Event::*;

const HOLD: Duration = Duration::from_secs(3);

fn replay<const MISCLASSIFY: bool>(events: &[Event]) -> bool {
    peer::run(async {
        if let Some(&failure) = events.iter().find(|e| matches!(e, FailDial | LoseReply)) {
            if !failover::check(failure, MISCLASSIFY).await {
                return false;
            }
        }
        let op = OperationKind::Accounting;
        let endpoint = peer::endpoint(1, 4);
        let budget = endpoint.socket_budget();
        let routed = RoutedClient::new(vec![Endpoint::new("only", endpoint, OperationKind::ALL)]);
        let mut stream = None;
        let mut dials = None;
        let mut generation = None;
        let mut dedicated = false;
        let mut recovering = false;
        let mut other_circuits = false;
        for &event in events {
            if recovering {
                tokio::time::advance(HOLD).await;
            }
            let caller = RequestDeadline::after(Duration::from_secs(10)).unwrap();
            let server = RequestDeadline::after(Duration::from_secs(1)).unwrap();
            let queue = OperationQueueBudget::new(1);
            let permit = queue
                .reserve(caller)
                .unwrap()
                .into_dispatch_permit(caller)
                .unwrap();
            let request = routed.request(op);
            let bound = permit
                .scope_wire_activation(request.bind(HOLD))
                .await
                .unwrap();
            if generation != Some(bound.connection_generation()) {
                generation = Some(bound.connection_generation());
                dials = Some(peer::install(bound.cached_connection()));
                dedicated = false;
                stream = None;
            }
            let dial = dials.as_mut().unwrap();
            let exchange = operation().exchange().unwrap();
            let attempt = bound.attempt();
            let mut run = Box::pin(bound.run_exchange_deadlines(
                caller,
                server,
                FixedExchangeError::exchange_failure,
                |dl| attempt.execute_classified_until(&exchange, dl),
            ));
            let cold = stream.is_none();
            if cold && matches!(event, FailDial | BeforeSend) {
                let sender = tokio::select! {
                    next = dial.recv() => next.unwrap(),
                    _ = &mut run => panic!("missing dial"),
                };
                if attempt.observed_transport().unwrap().phase != TransportPhase::Connecting {
                    return false;
                }
                if event == FailDial {
                    assert!(sender.send(Err(anyhow::anyhow!("dial refused"))).is_ok());
                    let failure = run.await.unwrap().unwrap_err();
                    if failure.transmission_state() != TransmissionState::NotSent {
                        return false;
                    }
                } else {
                    drop(run);
                    drop(sender);
                    drop(bound);
                    tokio::task::yield_now().await;
                    if budget.connections_in_use() != 0
                        || routed.circuit_open("only", op) != Some(recovering)
                    {
                        return false;
                    }
                    continue;
                }
            } else {
                if cold {
                    stream = Some(tokio::select! {
                        peer = peer::accept(dial, 256) => peer,
                        _ = &mut run => panic!("missing setup"),
                    });
                }
                let socket = stream.as_mut().unwrap();
                let packet = tokio::select! {
                    request = peer::read(socket) => request,
                    _ = &mut run => panic!("missing request"),
                };
                if attempt.observed_transport().unwrap().phase != TransportPhase::Session {
                    return false;
                }
                match event {
                    LoseReply => {
                        drop(stream.take());
                        let failure = run.await.unwrap().unwrap_err();
                        if failure.transmission_state() != TransmissionState::OutcomeUnknown {
                            return false;
                        }
                    }
                    Expire => {
                        match run.await {
                            Ok(Err(error))
                                if error.transmission_state()
                                    == TransmissionState::OutcomeUnknown => {}
                            Err(elapsed) if elapsed.is_server_authoritative() => {}
                            _ => return false,
                        }
                        if !dedicated {
                            peer::respond(socket, &packet, true).await;
                            tokio::task::yield_now().await;
                        }
                        if dedicated || cold {
                            stream = None;
                        }
                    }
                    _ => {
                        let shared = event != Deny;
                        peer::respond(socket, &packet, shared).await;
                        run.await.unwrap().unwrap();
                        bound.note_success().await;
                        if cold && !shared {
                            dedicated = true;
                        }
                        if dedicated {
                            stream = None;
                        }
                    }
                }
            }
            let failed = event == LoseReply || (cold && event == FailDial);
            recovering = failed || event == Expire;
            other_circuits |= failed;
            for kind in OperationKind::ALL {
                let expected = if kind == op {
                    recovering
                } else {
                    other_circuits
                };
                assert_eq!(
                    routed.circuit_open("only", kind),
                    Some(expected),
                    "{events:?} {event:?} {kind:?}"
                );
            }
            if event == LoseReply {
                tokio::time::advance(HOLD).await;
                if request.has_untried() {
                    return false;
                }
            }
            if !dial.is_empty() || budget.connections_in_use() > 1 {
                return false;
            }
        }
        peer::check_join(
            routed
                .close_and_join(RequestDeadline::after(HOLD).unwrap())
                .await,
        );
        budget.connections_in_use() == 0
    })
}

#[test]
fn recovery_does_not_replay_a_transmitted_request() {
    model_check::check(&[Confirm, LoseReply, FailDial, Deny], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn native_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Confirm, Deny, FailDial, LoseReply, BeforeSend, Expire
    ]), 1..10)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
