use tokio::io::AsyncWriteExt;

use crate::model_check;
use crate::single_connect::SingleConnectionState;
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Accept,
    Decline,
    Cancel,
    Expire,
    Reset,
    BadFrame,
    Reject,
    Timeout,
    Retire,
}
use Event::*;

fn replay<const REUSE_DENIED: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(1, 4));
        let budget = client.endpoint.socket_budget();
        let mut dials = peer::install(&client);
        let mut socket = None;
        let mut dedicated = false;
        let mut peer_failed = false;
        for &event in events {
            if event == Retire {
                if let Err(error) = client
                    .retire_shared_until(RequestDeadline::after(Duration::from_secs(1)).unwrap())
                    .await
                {
                    if !peer_failed || !error.is::<crate::ConnectionFailure>() {
                        return false;
                    }
                }
                peer_failed = false;
                socket = None;
                if budget.connections_in_use() != 0 {
                    return false;
                }
                continue;
            }
            let discovery = socket.is_none() && !dedicated;
            let mut session = if socket.is_some() {
                client.open_conversation().await.unwrap()
            } else {
                let (session, stream) = peer::open(&client, &mut dials).await;
                socket = Some(stream);
                session
            };
            let stream = socket.as_mut().unwrap();
            if discovery {
                let mut follower = Box::pin(client.open_conversation());
                if futures::poll!(&mut follower).is_ready() {
                    return false;
                }
            }
            let id = session.session_id().unwrap();
            let request = accounting_packet(id);
            match event {
                Accept | Decline => {
                    peer::exchange(&mut session, stream, event == Accept).await;
                    if discovery && event == Decline {
                        dedicated = true;
                    }
                    if dedicated && !REUSE_DENIED {
                        socket = None;
                    }
                }
                Expire => {
                    let now = RequestDeadline::at(tokio::time::Instant::now());
                    let error = session.round_trip_until(request, now).await.unwrap_err();
                    if !error.is::<crate::PacketNotSent>() {
                        return false;
                    }
                    if discovery || dedicated {
                        socket = None;
                    }
                }
                Reject => {
                    let (response, ()) =
                        tokio::join!(session.round_trip(request), peer::reply(stream, id, true));
                    session.reject_reply(&response.unwrap()).await;
                    if dedicated {
                        socket = None;
                    }
                }
                Timeout => {
                    let deadline = crate::ExchangeDeadline::for_server(
                        RequestDeadline::after(Duration::from_millis(50)).unwrap(),
                    );
                    let (result, packet) = tokio::join!(
                        session.round_trip_until(request, deadline),
                        peer::read(stream)
                    );
                    let error = result.unwrap_err();
                    if !crate::routed::is_anyhow_timeout(&error)
                        || error.is::<crate::PacketNotSent>()
                    {
                        return false;
                    }
                    if discovery || dedicated {
                        peer_failed |= discovery;
                        socket = None;
                    } else {
                        peer::respond(stream, &packet, false).await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
                Cancel | Reset | BadFrame => {
                    peer_failed |= !dedicated;
                    let mut exchange = Box::pin(session.round_trip(request));
                    tokio::select! {
                        packet = peer::read(stream) => assert_eq!(packet.header().session_id, id),
                        result = &mut exchange => panic!("exchange completed before peer action: {result:?}"),
                    }
                    if event == Cancel {
                        drop(exchange);
                    } else {
                        if event == BadFrame {
                            stream.write_all(&[0xff; 12]).await.unwrap();
                        } else {
                            stream.shutdown().await.unwrap();
                        }
                        if exchange.await.unwrap_err().is::<crate::PacketNotSent>() {
                            return false;
                        }
                    }
                    socket = None;
                }
                Retire => unreachable!(),
            }
            if session.session_id().is_some() {
                return false;
            }
            if socket.is_none() && !dedicated {
                while budget.connections_in_use() != 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            if budget.connections_in_use() != usize::from(socket.is_some())
                || (dedicated
                    && client.single_connection_state() != SingleConnectionState::NotSupported)
                || (socket.is_some() && client.shared_transport_epoch().is_none())
                || !dials.is_empty()
            {
                return false;
            }
        }
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn only_negotiated_live_members_can_be_reused() {
    model_check::check(&[Accept, Decline, Cancel, Expire], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn wire_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Accept, Decline, Cancel, Expire, Reset, BadFrame, Retire, Reject, Timeout
    ]), 1..10)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
