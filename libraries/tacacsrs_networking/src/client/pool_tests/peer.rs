//! Replace only the dial. A bounded duplex stream lets a test stop the writer
//! inside a frame, reject a setup, or close the peer before sending a reply.

use tokio::io::DuplexStream;
use tokio::sync::mpsc;

use crate::client::test_hooks::Dial;
use crate::transport::{BoxedTransport, Transport};

use super::*;

pub(super) type Dials = mpsc::UnboundedReceiver<Dial>;

struct MemoryTransport(DuplexStream);

impl Transport for MemoryTransport {
    type ReadHalf = tokio::io::ReadHalf<DuplexStream>;
    type WriteHalf = tokio::io::WriteHalf<DuplexStream>;

    fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
        tokio::io::split(self.0)
    }
}

pub(super) fn endpoint(cap: u16, window: u16) -> PreparedEndpoint {
    PreparedEndpoint::new(
        crate::ServerAddress::new("127.0.0.1", 49).unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        ConnectOptions::default().with_pool_options(
            crate::PoolOptions::new(cap, window, crate::CongestionControl::Fixed).unwrap(),
        ),
    )
    .with_connection_guard(Offline)
}

// An installed dial queue bypasses this guard. Any other dial, such as a
// background WATCHDOG or a member without a queue, fails instead of reaching
// the host.
struct Offline;

impl crate::ConnectionGuard for Offline {
    fn check_destination(&self, _: std::net::SocketAddr) -> anyhow::Result<()> {
        anyhow::bail!("model peers never dial the host")
    }

    fn check_connected(
        &self,
        _: std::net::SocketAddr,
        _: std::net::SocketAddr,
    ) -> anyhow::Result<()> {
        unreachable!("check_destination rejects every dial")
    }
}

pub(super) fn install(client: &TacacsClient) -> Dials {
    let (tx, rx) = mpsc::unbounded_channel();
    client.lifecycle.dials.set(tx).unwrap();
    rx
}

pub(super) fn run(future: impl Future<Output = bool>) -> bool {
    crate::model_check::paused().block_on(async {
        tokio::time::timeout(Duration::from_secs(600), future)
            .await
            .expect("peer schedule stalled")
    })
}

pub(super) async fn accept(dials: &mut Dials, capacity: usize) -> DuplexStream {
    let dial = dials.recv().await.unwrap();
    connect(dial, capacity)
}

pub(super) fn connect(dial: Dial, capacity: usize) -> DuplexStream {
    let (local, remote) = tokio::io::duplex(capacity);
    assert!(dial
        .send(Ok(BoxedTransport::new(MemoryTransport(local))))
        .is_ok());
    remote
}

pub(super) async fn open(
    client: &TacacsClient,
    dials: &mut Dials,
) -> (crate::ClientConversation, DuplexStream) {
    let (session, peer) = tokio::join!(client.open_conversation(), accept(dials, 256));
    (session.unwrap(), peer)
}

pub(super) async fn read(peer: &mut DuplexStream) -> Packet {
    let PacketReadResult::Success(packet) = PacketReader::new(None).read_packet(peer).await else {
        panic!("expected a request on the selected socket")
    };
    packet
}

pub(super) async fn reply(peer: &mut DuplexStream, id: u32, shared: bool) {
    let request = read(peer).await;
    assert_eq!(request.header().session_id, id);
    respond(peer, &request, shared).await;
}

pub(super) async fn respond(peer: &mut DuplexStream, request: &Packet, shared: bool) {
    let mut header = request.header().clone();
    header.seq_no += 1;
    header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
    if shared {
        header.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    }
    let body = AccountingReply {
        status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
        server_msg: String::new(),
        data: String::new(),
    }
    .to_bytes()
    .unwrap();
    header.length = body.len().try_into().unwrap();
    let packet = Packet::new(header, body).unwrap();
    assert!(matches!(
        PacketWriter::new(None).write_packet(peer, packet).await,
        crate::PacketWriteResult::Success
    ));
}

pub(super) async fn exchange(
    session: &mut crate::ClientConversation,
    peer: &mut DuplexStream,
    shared: bool,
) {
    let id = session.session_id().unwrap();
    let (result, ()) =
        tokio::join!(session.round_trip(accounting_packet(id)), reply(peer, id, shared));
    assert_eq!(result.unwrap().header().session_id, id);
    session.complete().await;
}

pub(super) async fn warm(client: &TacacsClient, dials: &mut Dials) -> DuplexStream {
    let (mut session, mut peer) = open(client, dials).await;
    exchange(&mut session, &mut peer, true).await;
    peer
}

pub(super) async fn shutdown(client: &TacacsClient) {
    let deadline = RequestDeadline::after(Duration::from_secs(1)).unwrap();
    check_join(client.close_and_join(deadline).await);
    assert!(client.open_conversation().await.is_err());
    assert!(!client.turn_scheduler.has_waiters());
}

pub(super) fn check_join(result: anyhow::Result<()>) {
    if let Err(error) = result {
        assert!(error.is::<crate::ConnectionFailure>(), "{error:#}");
    }
}
