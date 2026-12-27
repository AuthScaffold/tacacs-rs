use super::*;
use crate::model_check;
use crate::routed::{ExchangeFailure, OperationFailureKind};
use crate::RequestDeadline;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Event {
    Challenge,
    Success,
    Rejection,
    Invalid,
    Disconnect,
    Timeout,
    Unsent,
    CallerExpiry,
}
use Event::*;

fn replay<const COUNT_UNSENT: bool>(events: &[Event], connecting: bool) -> bool {
    model_check::paused().block_on(async {
        let client = controlled_client(ControlledConnector {
            connecting: connecting.into(),
            ..Default::default()
        });
        let op = OperationKind::Authentication;
        let bound = client.bind(op, HOLD).await.unwrap();
        let mut terminal = None;
        for &event in events {
            let later = RequestDeadline::after(HOLD).unwrap();
            let soon = RequestDeadline::after(Duration::from_millis(1)).unwrap();
            match event {
                Challenge => bound.note_intermediate_reply(),
                Success => bound.note_success().await,
                Rejection => bound.note_server_error().await,
                Invalid => bound.note_operation_failure().await,
                Disconnect => bound.observe_failure(later).fail(),
                Timeout => {
                    drop(bound.observe_failure(RequestDeadline::at(tokio::time::Instant::now())))
                }
                CallerExpiry => {
                    let elapsed = bound
                        .run_exchange_deadlines(
                            soon,
                            later,
                            |_| ExchangeFailure::TimedOut,
                            |_| std::future::pending::<Result<(), ()>>(),
                        )
                        .await
                        .unwrap_err();
                    if elapsed.is_server_authoritative() {
                        return false;
                    }
                }
                Unsent => {
                    let result = bound
                        .run_exchange_deadlines(
                            later,
                            soon,
                            |_| {
                                if COUNT_UNSENT {
                                    ExchangeFailure::TimedOut
                                } else {
                                    ExchangeFailure::UnsentTimeout
                                }
                            },
                            |_| async {
                                tokio::time::sleep_until(soon.expires_at()).await;
                                Err::<(), _>(())
                            },
                        )
                        .await;
                    if result != Ok(Err(())) {
                        return false;
                    }
                }
            }
            if !matches!(event, Challenge | CallerExpiry) {
                terminal.get_or_insert(event);
            }
            let lost = terminal == Some(Disconnect)
                || (connecting && matches!(terminal, Some(Timeout | Unsent)));
            let isolated = matches!(terminal, Some(Invalid | Timeout | Unsent));
            let evidence = match terminal {
                Some(Rejection) => Some(OperationFailureKind::ServerError),
                Some(Timeout) if !connecting => Some(OperationFailureKind::ServerTimeout),
                _ => None,
            };
            let snapshot = client.endpoint_diagnostics(HOLD).next().unwrap();
            if snapshot.reconnect.blocked_by.is_some() != lost
                || snapshot.last_completed_result.is_some() != (terminal == Some(Success))
            {
                return false;
            }
            for kind in OperationKind::ALL {
                let status = &snapshot.operations[kind.index()];
                if status.on_hold != (lost || (kind == op && isolated))
                    || status.recent_failure.map(|f| f.kind) != evidence.filter(|_| kind == op)
                {
                    return false;
                }
            }
        }
        true
    })
}

#[test]
fn first_terminal_report_controls_health() {
    for set in [
        [Challenge, Unsent, Success, Invalid, Rejection],
        [CallerExpiry, Timeout, Disconnect, Unsent, Success],
    ] {
        model_check::check(&set, |s| replay::<false>(s, false), |s| replay::<true>(s, false));
    }
}

proptest::proptest! {
    #[test]
    fn report_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Challenge, Success, Rejection, Invalid, Disconnect, Timeout, Unsent, CallerExpiry
    ]), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events, false));
        let setup: Vec<_> = events.into_iter().filter(|e| matches!(e, CallerExpiry | Disconnect | Timeout)).collect();
        proptest::prop_assert!(replay::<false>(&setup, true));
    }
}
