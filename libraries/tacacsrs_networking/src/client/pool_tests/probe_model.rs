use crate::model_check;
use crate::client::PreflightCapacityTimeout;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Blocked,
    Release,
    Reserve,
    Wait,
    Tick,
    Cancel,
}
use Event::*;
const EVENTS: [Event; 6] = [Blocked, Release, Reserve, Wait, Tick, Cancel];

fn replay<const BYPASS: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let endpoint = PreparedEndpoint::new(
            crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
            PreparedTransport::Tcp,
            true,
            None,
            ConnectOptions::default()
                .with_preflight(crate::ConnectPreflight::AccountingWatchdog)
                .with_timeout(Duration::from_secs(1))
                .with_pool_options(
                    crate::PoolOptions::new(1, 8, crate::CongestionControl::ActiveProbing).unwrap(),
                ),
        );
        let client = TacacsClient::from_prepared(endpoint);
        let budget = client.endpoint.socket_budget();
        let mut dials = peer::install(&client);
        let mut occupied = Some(client.turn_scheduler.claim_test_permit().unwrap());
        let mut stream = None;
        let mut holders = Vec::new();
        let mut waiter = None;
        let mut probing = false;
        for &event in events {
            match event {
                Blocked if occupied.is_some() => {
                    let error = client.run_preflight().await.unwrap_err();
                    if !error.is::<PreflightCapacityTimeout>()
                        || !dials.is_empty()
                        || client.transport_failure_origin().is_some()
                    {
                        return false;
                    }
                }
                Release if occupied.is_some() => {
                    drop(occupied.take());
                    let (result, socket) = tokio::join!(client.run_preflight(), async {
                        let mut socket = peer::accept(&mut dials, 256).await;
                        let packet = peer::read(&mut socket).await;
                        peer::respond(&mut socket, &packet, true).await;
                        socket
                    });
                    result.unwrap();
                    stream = Some(socket);
                    if !BYPASS {
                        client
                            .shared_connection
                            .current()
                            .await
                            .unwrap()
                            .start_probe_for_test();
                    }
                    probing = true;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Reserve if stream.is_some() && holders.is_empty() => {
                    holders.push(client.open_conversation().await.unwrap());
                    holders.push(client.open_conversation().await.unwrap());
                }
                Wait if stream.is_some() && holders.len() == 2 && waiter.is_none() => {
                    waiter = Some(Box::pin(client.open_conversation()));
                }
                Cancel => drop(waiter.take()),
                Tick if probing => {
                    tokio::time::advance(Duration::from_millis(251)).await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    probing = false;
                }
                _ => {}
            }
            if let Some(future) = &mut waiter {
                match futures::poll!(future) {
                    Poll::Pending if probing => {}
                    Poll::Ready(Ok(mut session)) if !probing => {
                        session.complete().await;
                        waiter = None;
                    }
                    _ => return false,
                }
            }
            if let Some(member) = client.shared_connection.current().await {
                if (member.pool_selection_metrics().window == 2) != probing {
                    return false;
                }
            }
            if budget.connections_in_use() != 1 || !dials.is_empty() {
                return false;
            }
        }
        drop(occupied);
        drop(waiter);
        drop(holders);
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn preflight_wait_and_probe_expiry_preserve_capacity() {
    model_check::check(&[Blocked, Release, Reserve, Wait, Tick], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn probe_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..20)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
