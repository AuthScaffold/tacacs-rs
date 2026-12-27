//! A START must not hold the authentication queue while waiting for a socket
//! that only a CONTINUE behind it can release.

use std::num::NonZeroU32;

use tokio::io::DuplexStream;
use tokio::io::AsyncWriteExt;

use tacacsrs_protocol::enumerations::TacacsAuthenticationStatus::{
    TacPlusAuthenStatusError, TacPlusAuthenStatusGetpass, TacPlusAuthenStatusPass,
};
use tacacsrs_protocol::proxy_session::{ReplyClassification, classify_reply_packet};

use crate::admission::{ActivePermit, AdmissionError, DispatchScheduler, notify_wire_slot_acquired};
use crate::model_check;
use crate::routed::{BoundEndpoint, Endpoint, NativeConnector, RoutedClient, RoutedRequest};
use super::conversation_model::auth;
use super::*;

const AUTH: OperationKind = OperationKind::Authentication;
const HOLD: Duration = Duration::from_secs(30);
const NORMAL_QUEUE: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pools {
    Alias,
    OneSocket,
    TwoSockets,
    Preflight,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Start,
    Continue,
    CancelStart,
    RemoveBackup,
    Abort,
    Disconnect,
    Dispatch,
}
use Event::*;

fn scheduler(limit: usize) -> DispatchScheduler {
    let rate = NonZeroU32::new(128).unwrap();
    let scheduler = DispatchScheduler::new([rate; 3], rate);
    scheduler.queue(AUTH).update(limit);
    scheduler
}

async fn permit(
    scheduler: &DispatchScheduler,
    deadline: RequestDeadline,
) -> Result<ActivePermit, AdmissionError> {
    let ticket = scheduler.queue(AUTH).reserve(deadline)?;
    ticket.wait_for_front(deadline).await?;
    ticket.into_dispatch_permit(deadline)
}

async fn bind(
    scheduler: &DispatchScheduler,
    permit: &ActivePermit,
    request: &RoutedRequest<NativeConnector>,
    deadline: RequestDeadline,
) -> anyhow::Result<BoundEndpoint> {
    permit
        .scope_wire_activation(async {
            let wait = scheduler.queue(AUTH).allows_waiting();
            let grant = scheduler
                .dispatch(AUTH, deadline, wait, request.bind(HOLD))
                .await??;
            notify_wire_slot_acquired();
            Ok(grant)
        })
        .await
}

async fn turn(
    session: &mut crate::ClientConversation,
    stream: &mut DuplexStream,
    seq: u8,
    response: Vec<u8>,
) -> Packet {
    let id = session.session_id().unwrap();
    let body = if seq == 1 {
        vec![1, 1, 1, 1, 0, 0, 0, 0]
    } else {
        vec![0; 5]
    };
    let (reply, ()) = tokio::join!(session.round_trip(auth(id, seq, body, false)), async {
        let request = peer::read(stream).await;
        assert_eq!((request.header().session_id, request.header().seq_no), (id, seq));
        let packet = auth(id, seq + 1, response, seq == 1);
        assert!(matches!(
            PacketWriter::new(None).write_packet(stream, packet).await,
            crate::PacketWriteResult::Success
        ));
    });
    reply.unwrap()
}

async fn admit_continue(
    scheduler: &DispatchScheduler,
    deadline: RequestDeadline,
) -> Result<ActivePermit, AdmissionError> {
    let permit = permit(scheduler, deadline).await?;
    permit
        .scope_wire_activation(scheduler.acquire(AUTH, deadline))
        .await?;
    permit.mark_wire_active();
    Ok(permit)
}

fn endpoints(pools: Pools) -> [Endpoint; 2] {
    let cap = if pools == Pools::TwoSockets {
        2
    } else {
        1
    };
    let primary = peer::endpoint(cap, 16);
    let budget = primary.socket_budget();
    let a = Endpoint::new("A", primary, [AUTH]);
    let b = if pools == Pools::Alias {
        a.pool_alias("B", [AUTH])
    } else {
        // The peer guard stops a background WATCHDOG from reaching the host.
        let mut alternate = peer::endpoint(cap, 16).with_shared_socket_budget(budget.clone());
        if pools == Pools::Preflight {
            alternate = alternate
                .with_preflight(crate::ConnectPreflight::AccountingWatchdog)
                .with_supports_accounting(true);
        }
        Endpoint::new("B", alternate, OperationKind::ALL)
    };
    [a, b]
}

async fn park(
    client: &RoutedClient,
    scheduler: &DispatchScheduler,
    deadline: RequestDeadline,
    dials: &mut peer::Dials,
    prompts: usize,
) -> (DuplexStream, Vec<(BoundEndpoint, crate::ClientConversation)>) {
    let mut stream = None;
    let mut parked = Vec::new();
    for _ in 0..prompts {
        let slot = permit(scheduler, deadline).await.unwrap();
        let grant = bind(scheduler, &slot, &client.request(AUTH), deadline)
            .await
            .unwrap();
        let open = grant.attempt().open_conversation(deadline.into());
        let mut login = if stream.is_none() {
            let (opened, socket) = tokio::join!(open, peer::accept(dials, 256));
            stream = Some(socket);
            opened.unwrap()
        } else {
            open.await.unwrap()
        };
        let reply = turn(
            &mut login,
            stream.as_mut().unwrap(),
            1,
            vec![TacPlusAuthenStatusGetpass as u8, 0, 0, 0, 0, 0],
        )
        .await;
        assert_eq!(classify_reply_packet(&reply), Some(ReplyClassification::Challenge));
        grant.note_intermediate_reply();
        parked.push((grant, login));
    }
    (stream.unwrap(), parked)
}

// A valid ERROR keeps the original paid request and its exclusion set.
// An invalid reply opens A's circuit; the competing START is a new request.
async fn competing_request(
    client: &RoutedClient,
    scheduler: &DispatchScheduler,
    deadline: RequestDeadline,
    stream: &mut DuplexStream,
    retry: bool,
) -> (RoutedRequest<NativeConnector>, Option<ActivePermit>) {
    let request = client.request(AUTH);
    let paid = permit(scheduler, deadline).await.unwrap();
    let grant = bind(scheduler, &paid, &request, deadline).await.unwrap();
    let mut other = grant
        .attempt()
        .open_conversation(deadline.into())
        .await
        .unwrap();
    let body = if retry {
        vec![TacPlusAuthenStatusError as u8, 0, 0, 0, 0, 0]
    } else {
        vec![1]
    };
    let reply = turn(&mut other, stream, 1, body).await;
    if retry {
        assert!(classify_reply_packet(&reply).unwrap().is_error());
        grant.note_server_error().await;
    } else {
        assert!(classify_reply_packet(&reply).is_none());
        other.reject_reply(&reply).await;
        grant.note_operation_failure().await;
    }
    other.complete().await;
    if retry {
        (request, Some(paid))
    } else {
        (client.request(AUTH), None)
    }
}

async fn complete_start(
    bound: &BoundEndpoint,
    stream: &mut DuplexStream,
    deadline: RequestDeadline,
    separate: bool,
) {
    let open = bound.attempt().open_conversation(deadline.into());
    let mut second;
    let (mut session, socket) = if separate {
        let mut backup_dials = peer::install(bound.cached_connection());
        let (opened, socket) = tokio::join!(open, peer::accept(&mut backup_dials, 256));
        second = socket;
        assert_eq!(
            bound
                .endpoint()
                .prepared()
                .socket_budget()
                .connections_in_use(),
            2
        );
        (opened.unwrap(), &mut second)
    } else {
        (open.await.unwrap(), stream)
    };
    let response =
        turn(&mut session, socket, 1, vec![TacPlusAuthenStatusPass as u8, 0, 0, 0, 0, 0]).await;
    assert!(classify_reply_packet(&response).unwrap().is_terminal());
    bound.note_success().await;
    session.complete().await;
}

// Queue limits 0, 1 and 2 are configuration boundaries. A local `Full`
// rejection is allowed only where the wait room cannot hold both the START and
// the CONTINUE. A hang, a leaked slot or any other error is a failure.
fn replay<const HIDE_PROMPT: bool>(
    events: &[Event],
    pools: Pools,
    retry: bool,
    prompts: usize,
    limit: usize,
) -> bool {
    peer::run(async {
        let [a, b] = endpoints(pools);
        let budget = a.prepared().socket_budget();
        let client = RoutedClient::new(vec![a.clone(), b]);
        let scheduler = scheduler(limit);
        let deadline = RequestDeadline::after(HOLD).unwrap();
        let owner = client.bind(AUTH, HOLD).await.unwrap();
        let mut dials = peer::install(owner.cached_connection());
        let (mut stream, mut parked) =
            park(&client, &scheduler, deadline, &mut dials, prompts).await;
        let (original, mut login) = parked.pop().unwrap();
        let id = login.session_id().unwrap();
        assert_eq!(budget.pinned_by_prompts(), pools != Pools::TwoSockets);
        assert_eq!(scheduler.queue(AUTH).snapshot().active, 0);
        let (request, mut paid) =
            competing_request(&client, &scheduler, deadline, &mut stream, retry).await;
        let mut start = None;
        let mut arrived = false;
        let mut continuation = None;
        let mut admitted = None;
        let mut replacement = None;
        let mut abort = false;
        let mut disconnected = false;
        let mut rejections = 0;
        for &event in events {
            match event {
                Start if !arrived => {
                    arrived = true;
                    start = if retry {
                        paid.take()
                    } else {
                        Some(permit(&scheduler, deadline).await.unwrap())
                    };
                }
                CancelStart => drop(start.take()),
                Continue if continuation.is_none() && admitted.is_none() => {
                    let mut next = Box::pin(admit_continue(&scheduler, deadline));
                    match futures::poll!(&mut next) {
                        Poll::Ready(Err(AdmissionError::Full)) => {
                            // Only a queued START can fill a one-place wait room.
                            assert!(limit == 1 && start.is_some() && !retry, "{events:?}");
                            rejections += 1;
                        }
                        Poll::Ready(result) => {
                            assert!(start.is_none() || retry || limit == 0, "{events:?}");
                            admitted = Some(result.unwrap());
                        }
                        Poll::Pending if start.is_some() => {
                            assert!(retry || limit >= 2, "{events:?}");
                            continuation = Some(next);
                        }
                        Poll::Pending => admitted = Some(next.await.unwrap()),
                    }
                }
                RemoveBackup if replacement.is_none() => {
                    let next = client.with_endpoints(vec![a.clone()]).await;
                    client.retire_replaced_until(
                        &next,
                        RequestDeadline::at(tokio::time::Instant::now()),
                    );
                    replacement = Some(next);
                }
                Abort => {
                    abort = true;
                    break;
                }
                Disconnect => {
                    let member = owner
                        .cached_connection()
                        .shared_connection
                        .current()
                        .await
                        .unwrap();
                    stream.shutdown().await.unwrap();
                    member.wait_driver_exited().await;
                    assert_eq!(budget.connections_in_use(), 0);
                    drop(start.take());
                    disconnected = true;
                    break;
                }
                Dispatch => break,
                _ => {}
            }
        }
        drop(paid);
        if let Some(slot) = start {
            if HIDE_PROMPT && continuation.is_some() {
                // Falsely promise a forced drain. This hides the prompt from
                // both routing guards without changing the socket or the FIFO.
                owner
                    .cached_connection()
                    .turn_scheduler
                    .mark_bounded_drain();
                assert!(!budget.pinned_by_prompts());
            }
            let probe = bind(&scheduler, &slot, &request, deadline);
            let mut progress = std::pin::pin!(async {
                if let Some(next) = continuation.take() {
                    let (result, grant) = tokio::join!(biased; probe, next);
                    admitted = Some(grant.unwrap());
                    result
                } else {
                    probe.await
                }
            });
            let result = tokio::time::timeout(Duration::from_millis(50), &mut progress).await;
            let Ok(result) = result else {
                let snapshot = scheduler.queue(AUTH).snapshot();
                assert_eq!((snapshot.queued, snapshot.wait_expiries), (2, 0));
                assert_eq!(budget.connections_in_use(), 1);
                assert!(deadline.check().is_ok());
                return false;
            };
            let alternate =
                replacement.is_none() && matches!(pools, Pools::Alias | Pools::TwoSockets);
            match result {
                Ok(bound) => {
                    assert_eq!(bound.index(), usize::from(alternate));
                    assert!(!retry || alternate);
                    complete_start(
                        &bound,
                        &mut stream,
                        deadline,
                        alternate && pools == Pools::TwoSockets,
                    )
                    .await;
                }
                Err(error) => {
                    assert!(retry && !alternate, "{error:#}");
                    assert!(!error.is::<crate::DeadlineElapsed>());
                }
            }
        }
        if disconnected {
            drop(continuation);
            let error = login
                .round_trip(auth(id, 3, vec![0; 5], false))
                .await
                .unwrap_err();
            assert!(error.is::<crate::PacketNotSent>());
            assert_eq!(login.session_id(), None);
        } else if abort {
            drop(continuation);
            login
                .send_abort(auth(id, 3, vec![0, 0, 0, 0, 1], false))
                .await
                .unwrap();
            let packet = peer::read(&mut stream).await;
            assert_eq!((packet.header().session_id, packet.header().seq_no), (id, 3));
        } else if let Some(next) = continuation {
            admitted = Some(next.await.unwrap());
        }
        if admitted.is_some() && !abort && !disconnected {
            assert_eq!(login.session_id(), Some(id));
            let reply = turn(
                &mut login,
                &mut stream,
                3,
                vec![TacPlusAuthenStatusPass as u8, 0, 0, 0, 0, 0],
            )
            .await;
            assert!(classify_reply_packet(&reply).unwrap().is_terminal());
            original.note_success().await;
        }
        drop(admitted);
        login.complete().await;
        drop(parked);
        drop(original);
        drop(owner);
        let snapshot = scheduler.queue(AUTH).snapshot();
        assert_eq!((snapshot.active, snapshot.queued, snapshot.wait_expiries), (0, 0, 0));
        assert_eq!(snapshot.queue_full_rejections, rejections);
        assert_eq!(client.circuit_open("B", AUTH), Some(false));
        assert!(dials.is_empty());
        peer::check_join(client.close_and_join(deadline).await);
        assert_eq!(budget.connections_in_use(), 0);
        true
    })
}

#[test]
fn a_start_cannot_wait_for_the_prompt_behind_it() {
    model_check::check(
        &[Start, Continue, CancelStart, Dispatch],
        |s| replay::<false>(s, Pools::OneSocket, false, 1, NORMAL_QUEUE),
        |s| replay::<true>(s, Pools::OneSocket, false, 1, NORMAL_QUEUE),
    );
    model_check::check(
        &[Start, Continue, RemoveBackup, Dispatch],
        |s| replay::<false>(s, Pools::Preflight, false, 1, NORMAL_QUEUE),
        |s| replay::<true>(s, Pools::Preflight, false, 1, NORMAL_QUEUE),
    );
}

#[test]
fn local_contention_cannot_strand_a_pinned_continuation() {
    for pools in [
        Pools::OneSocket,
        Pools::TwoSockets,
        Pools::Alias,
        Pools::Preflight,
    ] {
        for retry in [false, true] {
            for limit in [0, 1, 2, NORMAL_QUEUE] {
                for events in [
                    &[Start, Continue][..],
                    &[Start, Continue, CancelStart, Continue],
                ] {
                    assert!(
                        replay::<false>(events, pools, retry, 1, limit),
                        "{pools:?} retry={retry} limit={limit} {events:?}"
                    );
                }
            }
        }
    }
    for limit in [2, NORMAL_QUEUE] {
        assert!(!replay::<true>(&[Start, Continue], Pools::OneSocket, false, 1, limit));
    }
}

#[tokio::test(start_paused = true)]
async fn no_wait_and_small_queues_reject_locally_and_recover() {
    for limit in [0, 1, 2] {
        let scheduler = scheduler(limit);
        let queue = scheduler.queue(AUTH);
        let deadline = RequestDeadline::after(HOLD).unwrap();
        let held: Vec<_> = (0..limit)
            .map(|_| queue.reserve(deadline).unwrap())
            .collect();
        if limit == 0 {
            let slot = permit(&scheduler, deadline).await.unwrap();
            let result = slot
                .scope_wire_activation(async {
                    scheduler
                        .dispatch(
                            AUTH,
                            deadline,
                            queue.allows_waiting(),
                            std::future::pending::<Result<(), ()>>(),
                        )
                        .await
                })
                .await;
            assert_eq!(result, Err(AdmissionError::Full));
        } else {
            assert!(matches!(
                admit_continue(&scheduler, deadline).await,
                Err(AdmissionError::Full)
            ));
        }
        drop(held);
        drop(admit_continue(&scheduler, deadline).await.unwrap());
        let snapshot = queue.snapshot();
        assert_eq!((snapshot.active, snapshot.queued, snapshot.wait_expiries), (0, 0, 0));
    }
}

proptest::proptest! {
    #[test]
    fn authentication_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Start, Continue, CancelStart, RemoveBackup, Abort, Disconnect
    ]), 1..10), pools in proptest::sample::select(vec![Pools::OneSocket, Pools::TwoSockets, Pools::Alias, Pools::Preflight]),
       retry in proptest::bool::ANY, prompts in 1..=2usize,
       limit in proptest::sample::select(vec![0, 1, 2, NORMAL_QUEUE])) {
        proptest::prop_assert!(replay::<false>(&events, pools, retry, prompts, limit));
    }
}
