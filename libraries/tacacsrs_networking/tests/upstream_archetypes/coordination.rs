//! Real loopback traffic across a retiring generation and competing pool owners.

use std::num::NonZeroU32;
use std::time::Duration;

use tokio::net::TcpListener;

use tacacsrs_networking::admission::DispatchScheduler;
use tacacsrs_networking::routed::{BoundEndpoint, Endpoint, OperationKind, RoutedClient};
use tacacsrs_networking::{
    CongestionControl, ConnectionSelection, ConnectOptions, PacketReadResult, PacketReader,
    PacketWriteResult, PacketWriter, PoolOptions, PreparedEndpoint, PreparedTransport,
    RequestDeadline, TacacsClient,
};

use super::{accounting_exchange, build_reply};

const HOLD: Duration = Duration::from_secs(30);

async fn scheduled(
    scheduler: &DispatchScheduler,
    client: &RoutedClient,
    op: OperationKind,
    deadline: RequestDeadline,
) -> BoundEndpoint {
    let permit = scheduler
        .queue(op)
        .reserve(deadline)
        .unwrap()
        .into_dispatch_permit(deadline)
        .unwrap();
    let result = permit
        .scope_wire_activation(scheduler.dispatch(op, deadline, true, client.bind(op, HOLD)))
        .await
        .unwrap()
        .unwrap();
    permit.mark_wire_active();
    result
}

async fn serve_one(listener: &TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let PacketReadResult::Success(packet) = PacketReader::new(None).read_packet(&mut stream).await
    else {
        panic!("expected a request after the handoff");
    };
    assert!(matches!(
        PacketWriter::new(None)
            .write_packet(&mut stream, build_reply(&packet, true))
            .await,
        PacketWriteResult::Success
    ));
}

async fn run(selection: ConnectionSelection, mode: CongestionControl) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prepared = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_pool_options(
            PoolOptions::new(1, 56, mode)
                .unwrap()
                .with_connection_selection(selection),
        ),
    );
    let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
    let old = RoutedClient::new(vec![Endpoint::new("old", prepared.clone(), OperationKind::ALL)]);
    let owner = old.bind(OperationKind::Authentication, HOLD).await.unwrap();
    let held = owner
        .attempt()
        .open_conversation(deadline.into())
        .await
        .unwrap();
    let (old_peer, _) = listener.accept().await.unwrap();

    let first = OperationKind::Authorization;
    let second = OperationKind::Accounting;
    let new = old
        .with_endpoints(vec![
            Endpoint::new("new-authz", prepared.clone(), [first]),
            Endpoint::new("new-acct", prepared.clone(), [second]),
        ])
        .await;
    old.retire_replaced_until(&new, deadline);
    // Prepare the logical clients without reserving a socket.
    for op in [first, second] {
        drop(new.bind(op, HOLD).await.unwrap());
    }
    let direct = TacacsClient::connect_prepared(prepared).await.unwrap();
    let rate = NonZeroU32::new(10).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    let mut oldest = Box::pin(scheduled(&scheduler, &new, first, deadline));
    assert!(futures::poll!(&mut oldest).is_pending());
    let exchange = accounting_exchange("direct");
    let mut waiting = Box::pin(direct.execute(&exchange));
    assert!(futures::poll!(&mut waiting).is_pending());
    let mut later = Box::pin(scheduled(&scheduler, &new, second, deadline));
    assert!(futures::poll!(&mut later).is_pending());

    drop(held);
    drop(owner);
    drop(old_peer);
    // Cancel the winning reservation before activation. The other routed
    // operation is still waiting, but the direct client now owns the turn.
    drop(oldest.await);
    assert!(futures::poll!(&mut later).is_pending());
    let (result, ()) = tokio::join!(waiting, serve_one(&listener));
    result.unwrap();
    direct.close_and_join(deadline).await.unwrap();
    let bound = later.await;
    let exchange = accounting_exchange("routed");
    let (result, ()) = tokio::join!(
        bound
            .attempt()
            .execute_classified_until(&exchange, deadline),
        serve_one(&listener)
    );
    result.unwrap();
    drop(bound);
    new.close_and_join(deadline).await.unwrap();
    for op in [first, second] {
        assert_eq!(scheduler.queue(op).snapshot(), Default::default());
    }
}

#[tokio::test]
async fn mixed_direct_and_routed_handoff_after_reload_and_cancel() {
    for mode in [
        CongestionControl::Fixed,
        CongestionControl::ActiveProbing,
        CongestionControl::Passive,
    ] {
        for selection in [
            ConnectionSelection::LatencyPreferred,
            ConnectionSelection::LeastOutstanding,
        ] {
            tokio::time::timeout(Duration::from_secs(12), run(selection, mode))
                .await
                .unwrap();
        }
    }
}
