use std::future::Future;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};

use tacacsrs_protocol::accounting::reply::AccountingReply;
use tacacsrs_protocol::body::TacacsBodyTrait;
use tacacsrs_protocol::enumerations::{TacacsAccountingStatus, TacacsFlags};
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::header::Header;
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

mod authentication_model;
mod capacity;
mod closed_loop_model;
mod contention_model;
mod conversation_model;
mod delivery;
mod eviction_model;
mod follower_model;
mod handoff;
mod maintenance_model;
mod native_model;
mod negotiation;
mod orphan_model;
mod peer;
mod pressure_model;
mod probe_model;
mod recovery;
mod saturation_model;
mod scale_out;
mod wire_model;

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
    warm_client_with_options(ConnectOptions::default()).await
}

async fn warm_client_with_options(options: ConnectOptions) -> (TacacsClient, JoinHandle<()>) {
    let (client, server) = cold_client(options, true).await;
    client
        .execute(&operation().exchange().unwrap())
        .await
        .unwrap();
    (client, server)
}

async fn cold_client(
    options: ConnectOptions,
    single_connect: bool,
) -> (TacacsClient, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = PreparedEndpoint::new(
        listener.local_addr().unwrap().try_into().unwrap(),
        PreparedTransport::Tcp,
        true,
        None,
        options,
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
                            header.flags = TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG;
                            if single_connect {
                                header.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
                            }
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
    (client, server)
}

fn accounting_packet(session_id: u32) -> Packet {
    let exchange = operation().exchange().unwrap();
    let body = exchange.request_body();
    Packet::new(
        Header {
            major_version: tacacsrs_protocol::enumerations::TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: exchange.minor_version(),
            tacacs_type: exchange.packet_type(),
            seq_no: 1,
            flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
            session_id,
            length: body.wire_length(),
        },
        body.as_bytes().to_vec(),
    )
    .unwrap()
}

fn ready_sibling(
    client: &TacacsClient,
) -> (
    std::sync::Arc<crate::connection::MultiplexedConnection>,
    tokio::io::DuplexStream,
    crate::scheduler::ConnectionSlotPermit,
) {
    let permit = client.turn_scheduler.try_acquire_scale_out_slot().unwrap();
    let connection = std::sync::Arc::new(
        crate::connection::MultiplexedConnection::new_single_connect_confirmed(None, None),
    );
    let (stream, peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(stream);
    connection.run_with_halves(reader, writer);
    (connection, peer, permit)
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
