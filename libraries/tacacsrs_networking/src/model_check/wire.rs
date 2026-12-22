//! Independent reply ledger for a single paused, current-thread replay.
//! A claim can precede the first byte visible to the simulated peer.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use tokio::time::Instant;

use tacacsrs_protocol::packet::{Packet, PacketTrait};

#[derive(Default, Debug)]
pub(crate) struct Ledger {
    scans: Option<(Instant, usize)>,
    sockets: HashMap<usize, HashMap<u32, (u8, Instant)>>,
    orphaned: HashSet<(usize, u32)>,
    pub orphan_closures: usize,
    pub claims: usize,
    pub replies: usize,
    pub lost: usize,
    pub peak: usize,
    pub cuts: usize,
    pub overhang: usize,
    pub min_window: Option<usize>,
    pub max_window: usize,
    pub max_rtt_ms: u128,
    pub transport_ms: Vec<u128>,
    pub post_cut_claims: usize,
    pub probe_started: bool,
    pub probe_restored: bool,
    pub violation: Option<&'static str>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Ledger>> = const { RefCell::new(None) };
}

pub(crate) struct Recording;

impl Recording {
    pub(crate) fn start() -> Self {
        ACTIVE.with_borrow_mut(|slot| assert!(slot.replace(Ledger::default()).is_none()));
        Self
    }

    pub(crate) fn finish(self) -> Ledger {
        let ledger = ACTIVE.with_borrow_mut(|slot| slot.take().unwrap());
        assert!(ledger.orphaned.is_empty());
        assert_eq!(ledger.violation, None, "{ledger:?}");
        assert_eq!(ledger.claims, ledger.replies + ledger.lost, "{ledger:?}");
        ledger
    }

    pub(crate) fn settled(&self) -> bool {
        ACTIVE.with_borrow(|slot| {
            let log = slot.as_ref().unwrap();
            log.claims == log.replies + log.lost
        })
    }
}

impl Drop for Recording {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|slot| *slot = None);
    }
}

// A self-waking route scan or an expired writer timer can prevent Tokio
// from advancing time. Allow far more polls than the largest modeled burst.
pub(crate) fn step(component: &'static str) {
    ACTIVE.with_borrow_mut(|slot| {
        if let Some(log) = slot {
            let now = Instant::now();
            let (tick, count) = log.scans.get_or_insert((now, 0));
            if *tick != now {
                *tick = now;
                *count = 0;
            }
            *count += 1;
            assert!(*count <= 4096, "no virtual time progress while polling {component}");
        }
    });
}

pub(crate) fn window(probing: bool) {
    ACTIVE.with_borrow_mut(|slot| {
        if let Some(log) = slot {
            log.probe_started |= probing;
            log.probe_restored |= log.probe_started && !probing;
        }
    });
}

pub(crate) fn claim(owner: usize, packet: &Packet, ordinary: usize, hard: usize, count: usize) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(log) = slot else {
            return;
        };
        let h = packet.header();
        let pending = log.sockets.entry(owner).or_default();
        if pending
            .insert(h.session_id, (h.seq_no, Instant::now()))
            .is_some()
        {
            log.violation = Some("duplicate outstanding session");
        }
        if pending.len() != count || count > hard || (h.seq_no == 1 && count > ordinary) {
            log.violation = Some("claim outside current credit limit");
        }
        log.claims += 1;
        if log.cuts > 0 && h.seq_no == 1 {
            log.post_cut_claims += 1;
        }
        log.peak = log.peak.max(count);
    });
}

pub(crate) fn orphan(owner: usize, id: u32, count: usize) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(log) = slot else {
            return;
        };
        if !log
            .sockets
            .get(&owner)
            .is_some_and(|s| s.contains_key(&id) && s.len() == count)
            || !log.orphaned.insert((owner, id))
        {
            log.violation = Some("orphan lost ownership or was withdrawn twice");
        }
    });
}

pub(crate) fn read(id: u32, seq: u8) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(log) = slot else {
            return;
        };
        // Session IDs are connection-local. Do not attribute an ambiguous
        // sample when two sockets happen to have the same ID.
        let mut claims = log
            .sockets
            .values()
            .filter_map(|s| s.get(&id))
            .filter(|(request, _)| *request == seq);
        if let Some((_, sent)) = claims.next() {
            if claims.next().is_none() {
                log.transport_ms.push(sent.elapsed().as_millis());
            }
        }
    });
}

pub(crate) fn reply(owner: usize, id: u32, seq: u8, count: usize, old: usize, new: usize) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(log) = slot else {
            return;
        };
        let pending = log.sockets.entry(owner).or_default();
        let Some((request, at)) = pending.remove(&id) else {
            log.violation = Some("reply without claim");
            return;
        };
        if request.checked_add(1) != Some(seq) || count != pending.len() {
            log.violation = Some("reply changed unrelated ownership");
        }
        log.replies += 1;
        log.orphaned.remove(&(owner, id));
        log.max_rtt_ms = log.max_rtt_ms.max(at.elapsed().as_millis());
        log.min_window = Some(new.min(log.min_window.unwrap_or(new)));
        log.max_window = log.max_window.max(new);
        if new < old {
            log.cuts += 1;
            log.overhang = log.overhang.max(count.saturating_sub(new));
        }
    });
}

pub(crate) fn close(owner: usize, count: usize) {
    ACTIVE.with_borrow_mut(|slot| {
        let Some(log) = slot else {
            return;
        };
        let lost = log.sockets.remove(&owner).unwrap_or_default();
        for &id in lost.keys() {
            log.orphan_closures += usize::from(log.orphaned.remove(&(owner, id)));
        }
        let lost = lost.len();
        if count != lost {
            log.violation = Some("teardown lost reply ownership");
        }
        log.lost += lost;
    });
}
