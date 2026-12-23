use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Queue(usize),
    Withdraw(usize),
    Claim(usize),
    Release,
    Expand,
    Resize,
}
use Event::*;

fn replay<const BYPASS: bool>(events: &[Event]) -> bool {
    let budget = PhysicalSocketBudget::new(1);
    let direct = Arc::new(Notify::new());
    let mut owners = vec![budget.try_expand().unwrap()];
    let mut claims = [None, None, None];
    let mut order = VecDeque::new();
    let mut cap = 1;
    // The two routed heads share one destination entry. A direct ticket
    // keeps its own place until it withdraws, even if routed demand changes.
    for &event in events {
        match event {
            Queue(i) if claims[i].is_none() => {
                let key = i.min(1);
                if !order.contains(&key) {
                    order.push_back(key);
                }
                let notify = if i == 0 {
                    &direct
                } else {
                    &budget.dispatch_demand
                };
                claims[i] = Some(budget.request_socket(notify));
            }
            Withdraw(i) => {
                drop(claims[i].take());
                if i == 0 || claims[1..].iter().all(Option::is_none) {
                    order.retain(|&k| k != i.min(1));
                }
            }
            Claim(i) if claims[i].is_some() => {
                let key = i.min(1);
                let eligible = order.front() == Some(&key) && owners.len() < cap;
                let permit = if i == 0 && !BYPASS {
                    budget.try_claim_turn(Some(&direct))
                } else {
                    budget.try_dispatch()
                };
                if permit.is_some() != eligible {
                    return false;
                }
                if let Some(permit) = permit {
                    owners.push(permit);
                    if key == 1 {
                        order.rotate_left(1);
                    }
                }
            }
            Release => drop(owners.pop()),
            Expand => {
                let permit = budget.try_expand();
                if permit.is_some() != (order.is_empty() && owners.len() < cap) {
                    return false;
                }
                owners.extend(permit);
            }
            Resize => {
                cap = 3 - cap;
                budget.set_configured_max(cap);
            }
            _ => {}
        }
        if budget.connections_in_use() != owners.len()
            || budget.allows_scale_out_publication() != (owners.len() <= cap)
        {
            return false;
        }
    }
    drop(claims);
    drop(owners);
    budget.try_expand().is_some()
}

#[test]
fn routed_and_direct_claims_respect_fifo() {
    model_check::check(
        &[Queue(0), Queue(1), Release, Claim(0), Claim(1), Resize],
        replay::<false>,
        replay::<true>,
    );
}

proptest::proptest! {
    #[test]
    fn permit_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Queue(0), Queue(1), Queue(2), Withdraw(0), Withdraw(1), Withdraw(2),
        Claim(0), Claim(1), Claim(2), Release, Resize, Expand
    ]), 1..96)) {
        proptest::prop_assert!(replay::<false>(&events));
    }
}
