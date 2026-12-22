use std::num::NonZeroU32;
use std::sync::Mutex;

use tokio::sync::watch;

use tacacsrs_protocol::operations::{
    AuthorizationAuthenticationContext, AuthorizationOperation, OperationOutcome,
};
use tacacsrs_protocol::proxy_session::{ReplyClassification, classify_reply_packet};

use crate::admission::{AdmissionError, DispatchScheduler, notify_wire_slot_acquired};
use crate::model_check::wire::{Ledger, Recording};
use crate::routed::{Endpoint, RoutedClient};
use super::super::conversation_model::auth;
use super::upstream::{Factory, Observed, Service};
use super::*;

#[derive(Debug)]
pub(super) struct Sample {
    pub op: OperationKind,
    pub arrival: Instant,
    pub grant: Option<Instant>,
    pub endpoint: Option<usize>,
    pub finish: Instant,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Success,
    Cancelled,
    Full,
    Interrupted,
}

pub(super) struct Report {
    pub wire: Ledger,
    pub peer: Observed,
    pub samples: Vec<Sample>,
    pub start: Instant,
    pub peak_queue: [u64; 3],
}

fn packet(op: OperationKind, id: u32) -> Packet {
    match op {
        Accounting => accounting_packet(id),
        Authentication => auth(id, 1, vec![1, 1, 1, 1, 0, 0, 0, 0], false),
        Authorization => {
            let exchange = AuthorizationOperation::builder(
                "test",
                15,
                AuthorizationAuthenticationContext::TacacsAscii,
            )
            .service("shell")
            .command("show")
            .build()
            .unwrap()
            .exchange()
            .unwrap();
            let mut h = accounting_packet(id).header().clone();
            h.tacacs_type = exchange.packet_type();
            h.minor_version = exchange.minor_version();
            h.length = exchange.request_body().wire_length();
            Packet::new(h, exchange.request_body().as_bytes().to_vec()).unwrap()
        }
    }
}

async fn execute(
    sample: &mut Sample,
    client: &RoutedClient<Factory>,
    scheduler: &DispatchScheduler,
    think: u64,
) -> anyhow::Result<()> {
    let op = sample.op;
    let deadline = RequestDeadline::after(Duration::from_secs(30)).unwrap();
    let queue = scheduler.queue(op);
    let ticket = queue.reserve(deadline)?;
    ticket.wait_for_front(deadline).await?;
    let permit = ticket.into_dispatch_permit(deadline)?;
    let request = client.request(op);
    let bound = permit
        .scope_wire_activation(async {
            let binding = scheduler
                .dispatch(op, deadline, queue.allows_waiting(), request.bind(ms(100)))
                .await??;
            notify_wire_slot_acquired();
            Ok::<_, anyhow::Error>(binding)
        })
        .await?;
    sample.grant = Some(Instant::now());
    sample.endpoint = Some(bound.index());
    let mut session = bound
        .attempt()
        .open_conversation_for(op, deadline.into())
        .await?;
    let id = session.session_id().unwrap();
    let reply = session.round_trip_until(packet(op, id), deadline).await?;
    drop(permit);
    if op == Authentication {
        assert_eq!(classify_reply_packet(&reply), Some(ReplyClassification::Challenge));
        bound.note_intermediate_reply();
        tokio::time::sleep(ms(think)).await;
        let next = RequestDeadline::after(Duration::from_secs(30)).unwrap();
        let ticket = queue.reserve(next)?;
        ticket.wait_for_front(next).await?;
        let turn = ticket.into_dispatch_permit(next)?;
        turn.scope_wire_activation(scheduler.acquire(op, next))
            .await?;
        turn.mark_wire_active();
        let terminal = session
            .round_trip_until(auth(id, 3, vec![0; 5], false), next)
            .await?;
        assert_eq!(
            classify_reply_packet(&terminal),
            Some(ReplyClassification::Terminal(OperationOutcome::Success))
        );
    } else {
        assert_eq!(
            classify_reply_packet(&reply),
            Some(ReplyClassification::Terminal(OperationOutcome::Success))
        );
    }
    bound.note_success().await;
    session.complete().await;
    Ok(())
}

pub(super) fn run(scenario: Scenario, actions: &[Action]) -> Report {
    let runtime = model_check::paused();
    let recording = Recording::start();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(180), simulate(scenario, actions, recording))
            .await
            .expect("closed-loop simulation did not settle")
    })
}

async fn simulate(s: Scenario, actions: &[Action], recording: Recording) -> Report {
    let start = Instant::now();
    let services: Vec<_> = (0..s.destinations)
        .map(|i| {
            watch::channel(Service {
                workers: s.workers,
                delay: [15, 20, 70][i],
                propagation: 0,
                paused: false,
                generation: 0,
            })
            .0
        })
        .collect();
    let endpoints: Vec<_> = (0..s.destinations)
        .map(|i| {
            let endpoint = peer::endpoint(s.sockets, s.hard)
                .with_pool_options(s.policy.options(s.sockets, s.hard));
            Endpoint::new(i.to_string(), endpoint, OperationKind::ALL)
        })
        .collect();
    let budgets: Vec<_> = endpoints
        .iter()
        .map(|e| e.prepared().socket_budget())
        .collect();
    let log = Arc::new(Mutex::new(Observed::default()));
    let tasks = Arc::new(Mutex::new(JoinSet::new()));
    let client = RoutedClient::with_connector(
        endpoints,
        Factory {
            services: services.clone(),
            log: log.clone(),
            tasks: tasks.clone(),
            buffer: s.buffer,
        },
    );
    let rate = |n| NonZeroU32::new(n).unwrap();
    let scheduler = Arc::new(DispatchScheduler::new([128, 256, 512].map(rate), rate(512)));
    for op in OperationKind::ALL {
        scheduler.queue(op).update(256);
    }
    let mut requests = Vec::new();
    let mut peak_queue = [0; 3];
    let mut due = start;
    let mut resets = Vec::new();
    for &event in actions {
        match event {
            Arrive(op) => {
                let scheduler = scheduler.clone();
                let client = client.clone();
                let (cancel, cancelled) = oneshot::channel();
                let arrival = Instant::now();
                let task = tokio::spawn(async move {
                    let mut sample = Sample {
                        op,
                        arrival,
                        grant: None,
                        endpoint: None,
                        finish: arrival,
                        outcome: Outcome::Cancelled,
                    };
                    let result = tokio::select! {
                        biased;
                        _ = cancelled => None,
                        result = execute(&mut sample, &client, &scheduler, s.think_ms) => Some(result),
                    };
                    sample.finish = Instant::now();
                    sample.outcome = match result {
                        None => Outcome::Cancelled,
                        Some(Ok(())) => Outcome::Success,
                        Some(Err(e))
                            if e.downcast_ref::<AdmissionError>()
                                == Some(&AdmissionError::Full) =>
                        {
                            Outcome::Full
                        }
                        Some(Err(e)) => {
                            assert!(
                                !crate::routed::is_anyhow_timeout(&e),
                                "unexpected timeout: {e:#}"
                            );
                            Outcome::Interrupted
                        }
                    };
                    sample
                });
                requests.push((Some(cancel), task));
            }
            Cancel(i) => {
                if let Some(tx) = requests.get_mut(i).and_then(|(tx, _)| tx.take()) {
                    let _ = tx.send(());
                }
            }
            Advance(ticks) => {
                due += ms(ticks);
                // An arrival timer is registered before yielding. Tokio advances
                // only when runnable work has drained, including earlier timers.
                tokio::time::sleep_until(due).await;
                for op in OperationKind::ALL {
                    let snapshot = scheduler.queue(op).snapshot();
                    let peak = &mut peak_queue[op.index()];
                    *peak = (*peak).max(snapshot.queued);
                    assert!(*peak <= 256);
                }
                for budget in &budgets {
                    assert!(budget.connections_in_use() <= usize::from(s.sockets));
                }
            }
            _ => {
                if event == Reset {
                    resets.push(Instant::now());
                }
                for (index, service) in services.iter().enumerate() {
                    service.send_modify(|config| match event {
                        Workers(n) => config.workers = n,
                        Delay(n) if index == 0 => config.delay = n,
                        AllSlow(n) => config.delay = n,
                        Propagation(n) => config.propagation = n,
                        Pause if index == 0 => config.paused = true,
                        Resume => {
                            config.paused = false;
                            config.delay = [15, 20, 70][index];
                        }
                        Reset if index == 0 => config.generation += 1,
                        _ => {}
                    });
                }
            }
        }
    }
    let mut samples = Vec::new();
    for (_keep_alive, task) in requests {
        samples.push(task.await.unwrap());
    }
    for op in OperationKind::ALL {
        let snapshot = scheduler.queue(op).snapshot();
        assert_eq!((snapshot.active, snapshot.queued, snapshot.wait_expiries), (0, 0, 0));
    }
    for sample in &samples {
        if sample.outcome == Outcome::Interrupted {
            assert!(
                sample.endpoint.is_none_or(|index| index == 0)
                    && resets
                        .iter()
                        .any(|&at| at <= sample.finish
                            && sample.grant.is_none_or(|grant| grant <= at)),
                "interruption outside primary reset: {sample:?}"
            );
        }
    }
    // Allow late orphan replies to settle without forcing transport closure.
    tokio::time::timeout(ms(5000), async {
        while !recording.settled() {
            tokio::time::sleep(ms(10)).await;
        }
    })
    .await
    .expect("outstanding claims did not drain");
    let wire = recording.finish();
    if resets.is_empty() {
        assert_eq!(wire.lost, wire.orphan_closures, "live request lost without reset");
    }
    let result = client
        .close_and_join(RequestDeadline::after(ms(1000)).unwrap())
        .await;
    if resets.is_empty() {
        result.unwrap();
    } else {
        peer::check_join(result);
    }
    drop(client);
    drop(services);
    let mut owners = std::mem::take(&mut *tasks.lock().unwrap());
    while let Some(result) = owners.join_next().await {
        result.unwrap();
    }
    for budget in budgets {
        assert_eq!(budget.connections_in_use(), 0);
    }
    let peer = Arc::try_unwrap(log).unwrap().into_inner().unwrap();
    assert!(peer.reads.len() <= wire.claims);
    Report {
        wire,
        peer,
        samples,
        start,
        peak_queue,
    }
}
