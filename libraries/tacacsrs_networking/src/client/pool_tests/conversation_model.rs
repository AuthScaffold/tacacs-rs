use tacacsrs_protocol::enumerations::TacacsType;

use crate::model_check;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Challenge,
    Contend,
    Invalid,
    Abort,
    Stop,
    Drain,
}
use Event::*;
const EVENTS: [Event; 6] = [Challenge, Contend, Invalid, Abort, Stop, Drain];

pub(super) fn auth(id: u32, seq: u8, body: Vec<u8>, discovery: bool) -> Packet {
    let mut h = accounting_packet(id).header().clone();
    h.tacacs_type = TacacsType::TacPlusAuthentication;
    h.seq_no = seq;
    h.length = body.len().try_into().unwrap();
    if discovery {
        h.flags |= TacacsFlags::TAC_PLUS_SINGLE_CONNECT_FLAG;
    }
    Packet::new(h, body).unwrap()
}

fn replay<const DROP_ABORT: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(1, 4));
        let mut dials = peer::install(&client);
        let (mut login, mut stream) = peer::open(&client, &mut dials).await;
        let id = login.session_id().unwrap();
        let budget = client.endpoint.socket_budget();
        let mut seq = 1;
        let mut demand = crate::scheduler::DispatchDemands::default();
        let mut bounded = false;
        for &event in std::iter::once(&Challenge).chain(events) {
            match event {
                Challenge => {
                    let body = if seq == 1 {
                        vec![1, 1, 1, 1, 0, 0, 0, 0]
                    } else {
                        vec![0; 5]
                    };
                    let packet = auth(id, seq, body, false);
                    let (result, ()) = tokio::join!(login.round_trip(packet), async {
                        let request = peer::read(&mut stream).await;
                        assert_eq!(
                            (request.header().session_id, request.header().seq_no),
                            (id, seq)
                        );
                        let response = auth(id, seq + 1, vec![5, 0, 0, 0, 0, 0], seq == 1);
                        assert!(matches!(
                            PacketWriter::new(None)
                                .write_packet(&mut stream, response)
                                .await,
                            crate::PacketWriteResult::Success
                        ));
                    });
                    if result.is_err() {
                        return false;
                    }
                    seq += 2;
                }
                Invalid => {
                    let abort = auth(id, seq, vec![0, 0, 0, 0, 1], false);
                    let wrong = auth(id, seq, vec![0; 5], false);
                    let reserved = auth(id, seq, vec![0; 5], true);
                    if login.round_trip(reserved).await.is_ok()
                        || login.round_trip(abort).await.is_ok()
                        || login.send_abort(wrong).await.is_ok()
                        || login.session_id() != Some(id)
                    {
                        return false;
                    }
                }
                Contend => demand.refresh(std::iter::once(&budget)),
                Drain => {
                    client.close_for_bounded_drain();
                    bounded = true;
                }
                Stop => {
                    login.complete().await;
                    break;
                }
                Abort => {
                    let abort = auth(id, seq, vec![0, 0, 0, 0, 1], false);
                    if DROP_ABORT {
                        login.complete().await;
                    } else {
                        login.send_abort(abort.clone()).await.unwrap();
                    }
                    if tokio::time::timeout(Duration::from_secs(1), PacketReader::new(None).read_packet(&mut stream))
                        .await.is_ok_and(|p| matches!(p, PacketReadResult::Success(p) if p.to_bytes()==abort.to_bytes())) {
                        break;
                    }
                    return false;
                }
            }
            if budget.pinned_by_prompts() == bounded || budget.connections_in_use() != 1 {
                return false;
            }
        }
        login.complete().await;
        if login.session_id().is_some() || budget.pinned_by_prompts() {
            return false;
        }
        drop(demand);
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0 && dials.is_empty()
    })
}

#[test]
fn prompts_and_abort_keep_the_original_transport() {
    model_check::check(&[Challenge, Contend, Abort, Drain], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn conversation_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..12)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
