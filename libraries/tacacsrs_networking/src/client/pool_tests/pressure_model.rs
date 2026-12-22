use std::io;
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::model_check;
use crate::transport::{BoxedTransport, Transport};
use super::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Submit,
    Cancel,
    Stall,
    Cut,
    Release,
    WriteError,
    FlushError,
}
use Event::*;
const EVENTS: [Event; 7] = [Submit, Cancel, Stall, Cut, Release, WriteError, FlushError];

struct BrokenWriter(Event);

impl Transport for BrokenWriter {
    type ReadHalf = Self;
    type WriteHalf = Self;

    fn split(self) -> (Self::ReadHalf, Self::WriteHalf) {
        (Self(self.0), self)
    }
}

impl AsyncRead for BrokenWriter {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for BrokenWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.0 == WriteError {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(bytes.len()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn replay<const FAULT: bool>(events: &[Event]) -> bool {
    peer::run(async {
        let client = TacacsClient::from_prepared(peer::endpoint(1, 4));
        let budget = client.endpoint.socket_budget();
        let mut dials = peer::install(&client);
        let (opened, stream) = tokio::join!(client.open_conversation(), async {
            let dial = dials.recv().await.unwrap();
            if let Some(&event @ (WriteError | FlushError)) = events.first() {
                assert!(dial
                    .send(Ok(BoxedTransport::new(BrokenWriter(event))))
                    .is_ok());
                None
            } else {
                Some(peer::connect(dial, 1))
            }
        });
        let mut session = opened.unwrap();
        let driver = client.shared_connection.starting_driver().unwrap();
        let mut peer = stream;
        let request = accounting_packet(session.session_id().unwrap());
        let remaining = request.to_bytes().len() - 1;
        let mut exchange = Some(Box::pin(session.round_trip(request)));
        let mut submitted = false;
        for &event in events {
            match event {
                WriteError | FlushError if peer.is_none() => {
                    let error = exchange.take().unwrap().await.unwrap_err();
                    if error.is::<crate::PacketNotSent>() {
                        return false;
                    }
                    break;
                }
                Submit if !submitted => {
                    let stream = peer.as_mut().unwrap();
                    tokio::select! {
                        result = exchange.as_mut().unwrap() => panic!("unexpected result {result:?}"),
                        byte = stream.read_u8() => { byte.unwrap(); }
                    }
                    submitted = true;
                }
                Cancel if submitted => {
                    drop(exchange.take());
                    if budget.connections_in_use() != 1 {
                        return false;
                    }
                }
                Cut | Stall if submitted => {
                    if event == Cut {
                        drop(peer.take());
                    } else if !(FAULT && exchange.is_none()) {
                        tokio::time::advance(
                            client.orphan_wedge_timeout() + Duration::from_secs(1),
                        )
                        .await;
                    }
                    // Keep the peer open during a stall. Forced shutdown would
                    // otherwise hide a driver that never returned its permit.
                    if tokio::time::timeout(Duration::from_secs(1), driver.wait_driver_exited())
                        .await
                        .is_err()
                        || budget.connections_in_use() != 0
                    {
                        return false;
                    }
                    if let Some(future) = exchange.take() {
                        let error = future.await.unwrap_err();
                        let failure = if FAULT {
                            crate::FixedExchangeError::not_sent(error)
                        } else {
                            crate::FixedExchangeError::from_round_trip(error)
                        };
                        if crate::retry::FailoverPlan::new(2)
                            .retry_after(1, failure.transmission_state().into())
                        {
                            return false;
                        }
                    }
                    break;
                }
                Release if submitted => {
                    let mut rest = vec![0; remaining];
                    peer.as_mut().unwrap().read_exact(&mut rest).await.unwrap();
                    drop(peer.take());
                    if let Some(future) = exchange.take() {
                        if future.await.unwrap_err().is::<crate::PacketNotSent>() {
                            return false;
                        }
                    }
                    break;
                }
                _ => {}
            }
        }
        drop(exchange);
        drop(session);
        drop(peer);
        peer::shutdown(&client).await;
        budget.connections_in_use() == 0
    })
}

#[test]
fn partial_frame_never_becomes_unsent() {
    let cancelled = [Submit, Cancel, Stall];
    assert!(replay::<false>(&cancelled));
    assert!(!replay::<true>(&cancelled));
    for failure in [WriteError, FlushError] {
        assert!(replay::<false>(&[failure]));
    }
    model_check::check(&[Submit, Cancel, Stall, Cut, Release], replay::<false>, replay::<true>);
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn pressure_sequences(events in proptest::collection::vec(proptest::sample::select(EVENTS.to_vec()), 1..15)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
