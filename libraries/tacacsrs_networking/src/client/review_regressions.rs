use std::future::Future;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{TacacsAccountingStatus, TacacsFlags};
use tacacsrs_protocol::operations::AccountingOperation;
use tacacsrs_protocol::packet::{Packet, PacketTrait};

use crate::admission::OperationQueueBudget;
use crate::routed::OperationKind;
use crate::single_connect::PooledAcquire;
use crate::{
    ConnectOptions, PacketReadResult, PacketReader, PacketWriter, PreparedEndpoint,
    PreparedTransport, RequestDeadline,
};

use super::TacacsClient;

fn operation() -> AccountingOperation {
    AccountingOperation {
        user: "review-test".into(),
        port: "tty0".into(),
        remote_address: String::new(),
        command: "show".into(),
        command_arguments: Vec::new(),
    }
}

async fn warm_client() -> (TacacsClient, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default(),
    );
    let server = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut stream, _) = accepted.unwrap();
                    connections.spawn(async move {
                        while let PacketReadResult::Success(request) =
                            PacketReader::new(None).read_packet(&mut stream).await
                        {
                            let body = AccountingReply {
                                status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
                                server_msg: String::new(), data: String::new(),
                            }.to_bytes().unwrap();
                            let mut header = request.header().clone();
                            header.seq_no += 1;
                            header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG
                                | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
                            header.length = u32::try_from(body.len()).unwrap();
                            let _ = PacketWriter::new(None).write_packet(
                                &mut stream, Packet::new(header, body).unwrap(),
                            ).await;
                        }
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    let client = TacacsClient::connect_prepared(endpoint).await.unwrap();
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    (client, server)
}

async fn wait_for_pool(client: &TacacsClient, size: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.shared_connection.live_pooled_count() != size {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn review_regression_reprepared_cap_uses_shared_budget() {
    let (client, server) = warm_client().await;
    client.turn_scheduler.clamp_dynamic_max(2);
    let replacement = TacacsClient::from_prepared(client.endpoint.clone());
    assert_eq!(
        replacement
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .effective_max_connections,
        Some(2),
        "new owner must report the retained dynamic cap"
    );
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_cap_refresh_survives_other_observer() {
    let (client, server) = warm_client().await;
    let cap = client.turn_scheduler.clamp_dynamic_max(2);
    client
        .endpoint
        .counters()
        .set_effective_max_connections(u16::try_from(cap).unwrap());
    tokio::time::advance(Duration::from_secs(31)).await;
    let _permit = client.turn_scheduler.try_acquire_connection_fast().unwrap();
    client.maybe_spawn_scale_out();
    assert_eq!(
        client
            .endpoint
            .counters()
            .snapshot()
            .diagnostics
            .effective_max_connections,
        Some(4),
        "permit acquisition must not consume the diagnostics refresh"
    );
    server.abort();
}

#[tokio::test]
async fn review_regression_fast_path_cannot_overtake_registered_turn() {
    let (client, server) = warm_client().await;
    let lock = client.shared_connection.lock_for_test().await;
    let mut fast =
        Box::pin(client.create_session_for_operation(OperationKind::Accounting, None, None));
    assert!(futures::poll!(&mut fast).is_pending());
    let older = client
        .turn_scheduler
        .enqueue(OperationKind::Authorization)
        .unwrap();
    drop(lock);
    assert!(
        futures::poll!(&mut fast).is_pending(),
        "fast caller overtook the registered authorization turn"
    );
    drop(older);
    drop(fast);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_probe_rtt_respects_zero_queue_admission() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    let _first = client.create_session().await.unwrap();
    let _second = client.create_session().await.unwrap();
    let budget = OperationQueueBudget::new(0);
    let deadline = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    let permit = budget
        .reserve(deadline)
        .unwrap()
        .finish_rate_admission(deadline)
        .unwrap();
    let result = permit
        .scope_wire_activation(client.create_session_for_operation(
            OperationKind::Accounting,
            Some(deadline.into()),
            None,
        ))
        .await;
    assert!(result.is_err(), "third request was admitted into a hidden wire queue during ProbeRtt");
    let error = result.err().unwrap();
    assert!(error
        .chain()
        .any(|cause| cause.is::<crate::admission::QueueFullError>()));
    assert_eq!(budget.snapshot().queue_full_rejections, 1);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn probe_rtt_expiry_wakes_admission_without_a_reply() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    conn.start_probe_for_test();
    let _first = client.create_session().await.unwrap();
    let _second = client.create_session().await.unwrap();
    let mut waiting = std::pin::pin!(client.create_session());
    assert!(futures::poll!(&mut waiting).is_pending());
    tokio::time::advance(Duration::from_millis(251)).await;
    let _third = tokio::time::timeout(Duration::from_millis(1), waiting)
        .await
        .expect("probe expiry must wake the waiting admission")
        .unwrap();
    server.abort();
}

#[tokio::test]
async fn review_regression_scale_out_reports_negotiated_capability() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    let snapshot = client.endpoint.counters().snapshot();
    assert_eq!(snapshot.diagnostics.connections.len(), 2);
    assert!(
        snapshot
            .diagnostics
            .connections
            .iter()
            .all(|conn| conn.single_connect == Some(true)),
        "scale-out socket omitted its negotiated capability"
    );
    server.abort();
}

#[tokio::test]
async fn review_regression_saturated_pool_ranking_does_not_allocate() {
    let (client, server) = warm_client().await;
    let conn = client.shared_connection.current().await.unwrap();
    let sessions = (0..48)
        .map(|_| conn.create_session().unwrap())
        .collect::<Vec<_>>();
    let claim = client.turn_scheduler.pool_claim(None);
    let mut acquisition = std::pin::pin!(client
        .shared_connection
        .acquire_pooled_session(&claim, |_| {}));
    let mut context = Context::from_waker(futures::task::noop_waker_ref());
    let allocations = allocation_counter::measure(|| {
        assert!(matches!(
            acquisition.as_mut().poll(&mut context),
            Poll::Ready(PooledAcquire::Busy { .. })
        ));
    });
    assert_eq!(allocations.count_total, 0, "pool ranking allocated with one warm full socket");
    drop(sessions);
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn review_regression_publication_cannot_lose_pruner_ownership() {
    let (client, server) = warm_client().await;
    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, first_tick) = oneshot::channel();
    let (resume, paused) = oneshot::channel();
    client.scale_out.lock().unwrap().prune_pause = Some((observed, paused));
    tokio::time::advance(Duration::from_secs(20)).await;
    assert_eq!(first_tick.await.unwrap(), 1);
    assert!(client.scale_out.lock().unwrap().pruner_running);

    client.maybe_spawn_scale_out();
    wait_for_pool(&client, 2).await;
    let (observed, next_tick) = oneshot::channel();
    let (finish, paused) = oneshot::channel();
    client.scale_out.lock().unwrap().prune_pause = Some((observed, paused));
    resume.send(()).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(20)).await;
    let next = tokio::time::timeout(Duration::from_secs(6), next_tick).await;
    assert!(next.is_ok(), "publication raced pruner exit and left the pool without maintenance");
    assert_eq!(next.unwrap().unwrap(), 1);
    let _ = finish.send(());
    server.abort();
}
