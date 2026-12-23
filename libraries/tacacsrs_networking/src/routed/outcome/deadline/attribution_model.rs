use super::*;
use crate::model_check;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Event {
    Return,
    Publish,
    Confirm,
    Submit,
    Withdraw,
    Fail,
    Cancel,
}
use Event::*;

// The caller can see a timeout before publication, after setup, or during
// delivery. Only a submitted packet can contribute reply-timeout evidence.
fn replay<const FORGET_WITHDRAWAL: bool>(events: &[Event], stamped: bool) -> bool {
    use DeadlineDecision::{Defer, Fail as Attribute};
    use FailureKind::{CapacityTimeout, Server, SetupTimeout as Setup, Transport};
    use TransportPhase::{Abandoned, Connected, Connecting, Session, Unsent};

    let mut phase = Connecting;
    let mut returned = false;
    let mut shared = false;
    let mut failed = false;
    for &event in events {
        match event {
            Return if phase == Connecting => returned = true,
            Publish if returned && phase == Connecting => phase = Connected,
            Confirm if phase == Connected => shared = true,
            Submit if phase == Connected => phase = Session,
            Withdraw if phase == Session => phase = Unsent,
            Fail if phase == Connecting && !returned => failed = true,
            Cancel if phase == Connecting => phase = Abandoned,
            _ => continue,
        }
        let setup = stamped.then_some(match phase {
            Abandoned => SetupTimeout::Ignored,
            _ if failed => SetupTimeout::Transport,
            Connecting if !returned => SetupTimeout::Pending,
            _ => SetupTimeout::Operation,
        });
        let expected = match phase {
            Abandoned => None,
            Connecting if failed || (!stamped && !returned) => Some(Attribute(Transport)),
            Connecting if !returned => Some(Defer),
            Connected if shared => Some(Attribute(CapacityTimeout)),
            Connected | Connecting => Some(Attribute(Setup)),
            Session => Some(Attribute(Server)),
            Unsent => Some(Attribute(CapacityTimeout)),
        };
        let observed = if FORGET_WITHDRAWAL && phase == Unsent {
            Session
        } else {
            phase
        };
        let decision =
            Timeout::from_setup(observed, setup).map(|timeout| timeout.classify(shared, !returned));
        if decision != expected {
            return false;
        }
        if failed || matches!(phase, Abandoned | Unsent) {
            break;
        }
    }
    true
}

#[test]
fn setup_and_submission_bound_timeout_evidence() {
    model_check::check(
        &[Return, Publish, Confirm, Submit, Withdraw],
        |s| replay::<false>(s, true),
        |s| replay::<true>(s, true),
    );
}

proptest::proptest! {
    #[test]
    fn attribution_sequences(events in proptest::collection::vec(proptest::sample::select(vec![
        Return, Publish, Confirm, Submit, Withdraw, Fail, Cancel
    ]), 1..20)) {
        for stamped in [false, true] {
            proptest::prop_assert!(replay::<false>(&events, stamped));
        }
    }
}
