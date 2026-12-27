use crate::model_check;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Publish,
    LosePrimary,
    FinishSession,
    Expand,
}
use Event::*;
const EVENTS: [Event; 4] = [Publish, LosePrimary, FinishSession, Expand];

fn replay<const LOSE_EVICTION: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(2, 4));
        let mut dials = peer::install(&client);
        let _primary_peer = peer::warm(&client, &mut dials).await;
        let cache = &client.shared_connection;
        let primary = cache.current().await.unwrap();
        let mut held = client.open_conversation().await.unwrap();
        let budget = client.endpoint.socket_budget();
        let (observed, reached) = oneshot::channel();
        let (resume, resumed) = oneshot::channel();
        client
            .pool_tasks
            .lock()
            .unwrap()
            .hooks
            .scale_out_result_pause = Some((observed, resumed));
        client.maybe_spawn_scale_out();
        let mut sibling = peer::accept(&mut dials, 256).await;
        reached.await.unwrap();
        let mut resume = Some(resume);
        let mut lost = false;
        let mut finished = false;
        for &event in events
            .iter()
            .chain([LosePrimary, FinishSession, Publish, Expand].iter())
        {
            match event {
                Publish => {
                    if let Some(sender) = resume.take() {
                        sender.send(()).unwrap();
                        super::maintenance_model::settled(&client).await;
                    }
                }
                LosePrimary if !lost => {
                    if LOSE_EVICTION {
                        primary
                            .pooled_permit()
                            .unwrap()
                            .upgrade()
                            .unwrap()
                            .release(false);
                    }
                    cache.record_connection_failure(&primary, &primary.transport_origin());
                    lost = true;
                }
                FinishSession => {
                    held.complete().await;
                    finished = true;
                }
                Expand => {
                    client.maybe_spawn_scale_out();
                }
                _ => {}
            }
            if lost && finished {
                primary.wait_driver_exited().await;
            }
            let expected = 1 + usize::from(!lost || !finished);
            if budget.connections_in_use() != expected
                || budget.snapshot().scale_out_max
                    != if lost {
                        1
                    } else {
                        2
                    }
                || cache.live_pooled_count() != usize::from(!lost) + usize::from(resume.is_none())
                || client.transport_failure_origin().is_some()
            {
                return false;
            }
        }
        let mut session = client.open_conversation().await.unwrap();
        peer::exchange(&mut session, &mut sibling, true).await;
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0 && dials.is_empty()
    })
}

#[test]
fn sibling_publication_survives_correlated_eviction() {
    model_check::check(&EVENTS, replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn eviction_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
