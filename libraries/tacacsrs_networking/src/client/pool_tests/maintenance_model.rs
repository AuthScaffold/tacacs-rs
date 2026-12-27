use crate::model_check;
use crate::client::DispatchCapacity;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Expand,
    Publish,
    Refuse,
    Resize,
    Cooldown,
    Idle,
}
use Event::*;

pub(super) async fn settled(client: &TacacsClient) {
    while client.pool_tasks.lock().unwrap().dialling() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn replay<const IGNORE_CAP: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(2, 4));
        let mut dials = peer::install(&client);
        let primary = peer::warm(&client, &mut dials).await;
        let budget = client.endpoint.socket_budget();
        let mut cap = 2;
        let mut eligible = tokio::time::Instant::now();
        let mut pending = false;
        let mut sibling = None;
        for &event in events {
            match event {
                Expand if sibling.is_none() && !pending => {
                    // Three ordinary credits, with a packing threshold of two.
                    // Expansion must start on the last successful routed grant,
                    // without waiting for a fourth request to encounter a full pool.
                    let first = client.open_conversation().await.unwrap();
                    let second = client.open_conversation().await.unwrap();
                    if budget.connections_in_use() != 1 {
                        return false;
                    }
                    let grant = client
                        .try_dispatch_session(&crate::TransportObservation::default())
                        .await
                        .unwrap();
                    if !matches!(grant, DispatchCapacity::Granted(_)) {
                        return false;
                    }
                    drop((first, second, grant));
                    pending = tokio::time::Instant::now() >= eligible && cap == 2;
                }
                Publish if pending => {
                    let stream = peer::accept(&mut dials, 256).await;
                    settled(&client).await;
                    pending = false;
                    if cap == 2 {
                        sibling = Some(stream);
                    }
                }
                Refuse if pending => {
                    let dial = dials.recv().await.unwrap();
                    assert!(dial.send(Err(anyhow::anyhow!("peer at capacity"))).is_ok());
                    settled(&client).await;
                    pending = false;
                    eligible = tokio::time::Instant::now() + Duration::from_secs(30);
                }
                Resize => {
                    cap = 3 - cap;
                    if !IGNORE_CAP {
                        budget.set_configured_max(cap);
                    }
                }
                Cooldown | Idle if !pending => {
                    let seconds = if event == Cooldown {
                        31
                    } else {
                        16
                    };
                    tokio::time::advance(Duration::from_secs(seconds)).await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    if sibling.is_some() {
                        // The pruner retains the measured primary, not the unprobed sibling.
                        sibling = None;
                    }
                }
                _ => {}
            }
            let live = 1 + usize::from(sibling.is_some());
            if client.shared_connection.live_pooled_count() != live
                || budget.connections_in_use() != live + usize::from(pending)
            {
                return false;
            }
        }
        peer::shutdown(&client).await;
        drop(primary);
        budget.connections_in_use() == 0
    })
}

#[test]
fn publication_respects_the_current_cap() {
    model_check::check(&[Expand, Resize, Publish, Cooldown], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn maintenance_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Expand, Publish, Resize, Refuse, Cooldown, Idle
    ]), 1..20)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
