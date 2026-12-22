use std::collections::HashSet;
use std::sync::Mutex;

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::io::DuplexStream;
use tokio::sync::{mpsc, watch};

use tacacsrs_protocol::enumerations::TacacsType;

use crate::routed::{EndpointConnector, NativeAttempt, NativeConnector};
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Service {
    pub workers: usize,
    pub delay: u64,
    pub propagation: u64,
    pub paused: bool,
    pub generation: usize,
}

#[derive(Debug)]
pub(super) struct Read {
    pub endpoint: usize,
    pub socket: usize,
    pub id: u32,
    pub seq: u8,
    pub at: Instant,
}

#[derive(Default, Debug)]
pub(super) struct Observed {
    pub reads: Vec<Read>,
    pub completed: Vec<(u32, Instant)>,
    pub service_ms: Vec<u128>,
    pub peak_busy: usize,
    pub connections: usize,
}

type Log = Arc<Mutex<Observed>>;

// One reader per socket. Keep a partial frame across worker completions and
// policy updates. A worker decrease never cancels work already in service.
async fn serve(
    stream: DuplexStream,
    endpoint: usize,
    mut config: watch::Receiver<Service>,
    log: Log,
) {
    let socket = {
        let mut state = log.lock().unwrap();
        state.connections += 1;
        state.connections
    };
    let generation = config.borrow().generation;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<(Instant, Packet)>(1);
    let mut reset = config.clone();
    let writes = async move {
        while let Some((due, packet)) = rx.recv().await {
            tokio::time::sleep_until(due).await;
            if !matches!(
                PacketWriter::new(None)
                    .write_packet(&mut writer, packet)
                    .await,
                crate::PacketWriteResult::Success
            ) {
                break;
            }
        }
    };
    let reads = async move {
        let codec = PacketReader::new(None);
        let mut jobs = FuturesUnordered::new();
        let mut prompts = HashSet::new();
        loop {
            let read = codec.read_packet(&mut reader);
            tokio::pin!(read);
            let (packet, service) = loop {
                let service = *config.borrow_and_update();
                if service.generation != generation {
                    return;
                }
                tokio::select! {
                    biased;
                    changed = config.changed() => if changed.is_err() { return; },
                    Some((packet, propagation, started)) = jobs.next(), if !jobs.is_empty() => {
                        let packet: Packet = packet;
                        let started: Instant = started;
                        {
                            let mut state = log.lock().unwrap();
                            state.completed.push((packet.header().session_id, Instant::now()));
                            state.service_ms.push(started.elapsed().as_millis());
                        }
                        if tx.send((Instant::now() + ms(propagation), packet)).await.is_err() { return; }
                    }
                    result = &mut read, if !service.paused && jobs.len() < service.workers => {
                        let PacketReadResult::Success(packet) = result else { return };
                        break (packet, service);
                    }
                }
            };
            let mut h = packet.header().clone();
            let at = Instant::now();
            model_check::wire::read(h.session_id, h.seq_no);
            {
                let mut state = log.lock().unwrap();
                state.reads.push(Read {
                    endpoint,
                    socket,
                    id: h.session_id,
                    seq: h.seq_no,
                    at,
                });
                state.peak_busy = state.peak_busy.max(jobs.len() + 1);
            }
            let body = match h.tacacs_type {
                TacacsType::TacPlusAuthentication if h.seq_no == 1 => {
                    assert!(prompts.insert(h.session_id));
                    vec![5, 0, 0, 0, 0, 0]
                }
                TacacsType::TacPlusAuthentication => {
                    assert_eq!(h.seq_no, 3);
                    assert!(prompts.remove(&h.session_id), "continuation migrated sockets");
                    vec![1, 0, 0, 0, 0, 0]
                }
                TacacsType::TacPlusAuthorisation => vec![1, 0, 0, 0, 0, 0],
                TacacsType::TacPlusAccounting => vec![0, 0, 0, 0, 1],
            };
            h.flags =
                TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG | TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
            h.seq_no += 1;
            h.length = body.len().try_into().unwrap();
            let done = Instant::now() + ms(service.delay);
            jobs.push(async move {
                tokio::time::sleep_until(done).await;
                (Packet::new(h, body).unwrap(), service.propagation, at)
            });
        }
    };
    tokio::select! {
        biased;
        _ = reset.wait_for(|s| s.generation != generation) => {}
        () = reads => {}
        () = writes => {}
    }
}

pub(super) struct Factory {
    pub services: Vec<watch::Sender<Service>>,
    pub log: Log,
    pub tasks: Arc<Mutex<JoinSet<()>>>,
    pub buffer: usize,
}

#[async_trait]
impl EndpointConnector for Factory {
    type Connection = TacacsClient;
    type Attempt = NativeAttempt;

    async fn connect(
        &self,
        endpoint: PreparedEndpoint,
        op: OperationKind,
    ) -> anyhow::Result<Arc<TacacsClient>> {
        let index = endpoint.server_name().unwrap().parse::<usize>().unwrap();
        let client = NativeConnector::new().connect(endpoint, op).await?;
        let mut dials = peer::install(&client);
        let service = self.services[index].clone();
        let log = self.log.clone();
        let buffer = self.buffer;
        self.tasks.lock().unwrap().spawn(async move {
            let mut sockets = JoinSet::new();
            while let Some(dial) = dials.recv().await {
                if dial.is_closed() {
                    continue;
                }
                let stream = peer::connect(dial, buffer);
                sockets.spawn(serve(stream, index, service.subscribe(), log.clone()));
            }
            while let Some(result) = sockets.join_next().await {
                result.unwrap();
            }
        });
        Ok(client)
    }

    fn start_attempt(&self, client: &Arc<TacacsClient>) -> Arc<NativeAttempt> {
        Arc::new(NativeAttempt::new(client.clone()))
    }
    async fn retire(&self, client: &TacacsClient) {
        NativeConnector::new().retire(client).await;
    }
    fn transport_failure_origin(&self, client: &TacacsClient) -> Option<crate::TransportOrigin> {
        client.transport_failure_origin()
    }
    fn shared_transport_epoch(&self, client: &TacacsClient) -> Option<u64> {
        client.shared_transport_epoch()
    }
    fn close(&self, client: &TacacsClient) {
        client.close();
    }
    fn close_for_bounded_drain(&self, client: &TacacsClient) {
        client.close_for_bounded_drain();
    }
    async fn close_and_join(
        &self,
        client: &TacacsClient,
        deadline: RequestDeadline,
    ) -> anyhow::Result<()> {
        client.close_and_join(deadline).await
    }
}
