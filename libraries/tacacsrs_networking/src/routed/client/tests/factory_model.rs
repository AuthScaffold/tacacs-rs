use std::num::NonZeroU32;

use crate::admission::DispatchScheduler;
use crate::model_check;
use super::*;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum Event {
    Probe,
    Publish,
    Cancel,
    Succeed,
    Retry,
}
use Event::*;
const EVENTS: [Event; 5] = [Probe, Publish, Cancel, Succeed, Retry];

fn replay<const MISREPORT: bool>(events: &[Event], fail: bool) -> bool {
    model_check::paused().block_on(async {
        let client = distinct_pair();
        let entries = client
            .catalog
            .endpoints
            .iter()
            .map(|s| s.endpoint.clone())
            .collect();
        let client = RoutedClient::with_connector(
            entries,
            ControlledConnector {
                block_first: true,
                fail_first: fail,
                ..Default::default()
            },
        );
        let rate = NonZeroU32::MIN;
        let scheduler = DispatchScheduler::new([rate; 3], rate);
        let op = OperationKind::Authorization;
        let deadline = crate::RequestDeadline::after(HOLD).unwrap();
        let request = client.request(op);
        let mut backup = Some(
            scheduler
                .dispatch(op, deadline, true, request.bind(HOLD))
                .await
                .unwrap()
                .unwrap(),
        );
        if backup.as_ref().unwrap().index() != 1 {
            return false;
        }
        let mut published = false;
        let mut retried = false;
        for &event in events {
            match event {
                Publish if !published => {
                    client.connector.release.notify_one();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    published = true;
                }
                Cancel => drop(backup.take()),
                Succeed => {
                    if let Some(bound) = backup.take() {
                        if MISREPORT {
                            bound.observe_failure(deadline).fail();
                        } else {
                            bound.note_success().await;
                        }
                    }
                }
                Probe => {
                    let next = client.bind(op, HOLD);
                    tokio::pin!(next);
                    if !published {
                        if futures::poll!(&mut next).is_ready() {
                            return false;
                        }
                    } else if next.await.unwrap().index() != usize::from(fail) {
                        return false;
                    }
                }
                Retry if published && !fail && backup.is_none() && !retried => {
                    let next = request.bind(HOLD).await.unwrap();
                    if next.index() != 0 {
                        return false;
                    }
                    next.note_success().await;
                    retried = true;
                }
                _ => {}
            }
            if published && !fail && request.has_untried() == retried {
                return false;
            }
            if client.connector.attempts.load(Ordering::Acquire) != 2 {
                return false;
            }
            for kind in OperationKind::ALL {
                if client.circuit_open("primary", kind) != Some(published && fail)
                    || client.circuit_open("secondary", kind) != Some(false)
                {
                    return false;
                }
            }
        }
        drop(backup);
        client.close_and_join(deadline).await.is_ok()
    })
}

#[test]
fn delayed_primary_cannot_steal_the_backup_result() {
    model_check::check(&EVENTS, |s| replay::<false>(s, true), |s| replay::<true>(s, true));
    model_check::check(&EVENTS, |s| replay::<false>(s, false), |s| replay::<true>(s, false));
}

proptest::proptest! {
    #[test]
    fn factory_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12),
        fail in proptest::bool::ANY) {
        proptest::prop_assert!(replay::<false>(&events, fail));
    }
}
