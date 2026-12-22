use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Reject,
    RemoveBackup,
    Tick,
    Retry,
    OtherOperation,
}

use Event::*;
const EVENTS: [Event; 5] = [Reject, RemoveBackup, Tick, Retry, OtherOperation];

fn replay<const LOSE_CUTOFF: bool>(events: &[Event]) -> bool {
    model_check::paused().block_on(async {
        let client = distinct_pair();
        let operation = OperationKind::Authorization;
        let request = client.request(operation);
        let mut primary = Some(request.bind(HOLD).await.unwrap());
        let mut replacement = None;
        let mut expired = false;
        let mut retried = false;
        let grace = Duration::from_secs(1);
        for &event in events {
            match event {
                Reject => {
                    if let Some(binding) = primary.take() {
                        binding.note_server_error().await;
                    }
                }
                RemoveBackup if replacement.is_none() => {
                    let retained = client.catalog.endpoints[0].endpoint.clone();
                    let next = client.with_endpoints(vec![retained]).await;
                    if !LOSE_CUTOFF {
                        client.retire_replaced_until(
                            &next,
                            crate::RequestDeadline::after(grace).unwrap(),
                        );
                    }
                    replacement = Some(next);
                }
                Tick => {
                    tokio::time::advance(grace).await;
                    expired |= replacement.is_some();
                }
                Retry if primary.is_none() => {
                    let result = request.bind(HOLD).await;
                    if result.is_ok() != (!expired && !retried) {
                        return false;
                    }
                    if let Ok(backup) = result {
                        if backup.endpoint().name() != "secondary" {
                            return false;
                        }
                        backup.note_success().await;
                        retried = true;
                    }
                }
                OtherOperation => {
                    let catalog = replacement.as_ref().unwrap_or(&client);
                    let binding = catalog.bind(OperationKind::Accounting, HOLD).await.unwrap();
                    if binding.endpoint().name() != "primary" {
                        return false;
                    }
                    binding.note_success().await;
                }
                _ => {}
            }
            if request.has_untried() != (!expired && !retried) {
                return false;
            }
        }
        true
    })
}

#[test]
fn captured_request_obeys_retirement_and_operation_isolation() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #[test]
    fn ordered_retry_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..20)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
