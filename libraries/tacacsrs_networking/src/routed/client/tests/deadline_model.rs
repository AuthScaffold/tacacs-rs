use crate::model_check;
use crate::RequestDeadline;
use crate::transport_observation::SetupProgress;
use super::*;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Event {
    Publish,
    Abandon,
    Expire,
    Replace,
    CallerFirst,
}
use Event::*;
const EVENTS: [Event; 5] = [Publish, Abandon, Expire, Replace, CallerFirst];

fn replay<const LOSE_FENCE: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let client = controlled_client(ControlledConnector::default());
        let op = OperationKind::Authorization;
        let binding = client.bind(op, HOLD).await.unwrap();
        let origin = client.connector.transport_source.current_origin();
        let setup = SetupProgress::started(origin, None, None);
        let mut publish = Some(setup.hold_ready_poll());
        let returned = tokio::time::Instant::now();
        let server = RequestDeadline::after(Duration::from_secs(2)).unwrap();
        let mut expired = false;
        let mut replaced = false;
        let mut abandoned = false;
        let mut caller_first = false;
        let mut failed = false;
        for &event in events {
            match event {
                Publish => {
                    if let Some(finish) = publish.take() {
                        finish(returned);
                    }
                }
                Abandon if publish.is_some() && !abandoned => {
                    // The transport returned before the owner abandoned its poll.
                    tokio::time::advance(Duration::from_millis(1)).await;
                    setup.cancel(true);
                    abandoned = !expired;
                }
                Replace => {
                    if !LOSE_FENCE {
                        let _ = client.connector.transport_source.advance();
                    }
                    replaced = true;
                }
                CallerFirst if !expired => caller_first = true,
                Expire if !expired => {
                    let caller = if caller_first {
                        RequestDeadline::after(Duration::from_millis(1)).unwrap()
                    } else {
                        server
                    };
                    let elapsed = binding
                        .run_exchange_deadlines(
                            caller,
                            server,
                            |_| crate::routed::ExchangeFailure::TimedOut,
                            |_| std::future::pending::<Result<(), ()>>(),
                        )
                        .await
                        .unwrap_err();
                    if elapsed.is_server_authoritative() == caller_first {
                        return false;
                    }
                    expired = true;
                }
                _ => {}
            }
            failed |= expired && !caller_first && !abandoned && !replaced && publish.is_none();
            for kind in OperationKind::ALL {
                if client.circuit_open("primary", kind) != Some(kind == op && failed) {
                    return false;
                }
            }
            let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
            if snapshot.last_retirement.is_some()
                || snapshot.operations[op.index()].recent_failure.is_some()
            {
                return false;
            }
        }
        true
    })
}

#[test]
fn publishing_after_expiry_checks_the_original_generation() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn deadline_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..16)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
