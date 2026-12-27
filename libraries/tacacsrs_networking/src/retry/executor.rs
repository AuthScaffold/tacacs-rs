//! The one retry loop that applies a [`FailoverPlan`].
//!
//! The client API bridge and the raw TACACS+ proxy bridge use different request
//! types, reply types, and error types. They use the same failover algorithm.
//! This module owns that algorithm. A caller supplies one
//! [`FailoverAttempt`] implementation and receives one [`FailoverOutcome`].
//!
//! A caller must not read [`FailoverPlan`] itself. If a caller needs a new
//! control-flow shape, add a variant here. This keeps strategy interpretation
//! out of the service modules.

use async_trait::async_trait;

use super::plan::{AttemptDisposition, FailoverPlan};

/// Result of one attempt against one selected server.
#[derive(Debug)]
pub enum Attempt<Value, Error> {
    /// The server returned a final result. No other server is tried.
    Accepted(Value),
    /// The server returned a valid reply that reports a server error.
    ///
    /// The plan decides whether the next eligible server receives the request.
    /// If later attempts are not sent, the executor returns this reply.
    Rejected(Value),
    /// The attempt did not produce a reply. The plan decides whether the next
    /// eligible server receives the request.
    Failed {
        /// Error returned to the local client if no other attempt succeeds.
        error: Error,
        /// Replay safety class for this failure.
        disposition: AttemptDisposition,
    },
    /// The request cannot succeed on any server. No other server is tried.
    Aborted(Error),
    /// No alternate has capacity. This attempt was not sent, so a validated
    /// reply from an earlier attempt still determines the caller's result.
    NoCapacity(Error),
}

/// Final result of one local request across all permitted attempts.
#[derive(Debug)]
pub enum FailoverOutcome<Value, Error> {
    /// One attempt returned a final result.
    Accepted(Value),
    /// An attempt returned a server error reply and any later attempts were not sent.
    Rejected(Value),
    /// An attempt failed and no validated reply remains available.
    Failed(Error),
    /// One attempt stopped the request before the plan was exhausted.
    Aborted(Error),
    /// The plan had a zero attempt budget.
    NoAttempt,
}

/// One local request that the failover executor can retry on other servers.
#[async_trait]
pub trait FailoverAttempt: Send {
    /// Value that a successful or rejected attempt produces.
    type Value: Send;
    /// Error that a failed attempt produces.
    type Error: Send;

    /// Runs one attempt. `attempt_index` starts at zero and is for log messages.
    async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error>;

    /// Reports whether another endpoint might be available for a retry.
    fn can_retry(&self) -> bool {
        true
    }

    /// Releases any upstream resources held by a rejected value before retry.
    ///
    /// The executor can still return the value if no later request is sent.
    /// An implementation that holds an open upstream session must close it
    /// without changing the reply.
    async fn prepare_retry(&mut self, _value: &mut Self::Value) {}
}

/// Runs `attempt` until the plan stops permitting another server.
pub async fn run_with_failover<Runner>(
    plan: FailoverPlan,
    runner: &mut Runner,
) -> FailoverOutcome<Runner::Value, Runner::Error>
where
    Runner: FailoverAttempt + ?Sized,
{
    let admission = crate::admission::AdmissionContext::current();
    let mut last_rejection = None;
    for attempt_index in 0..plan.max_attempts() {
        let completed_attempts = attempt_index + 1;
        match runner.attempt(attempt_index).await {
            Attempt::Accepted(value) => return FailoverOutcome::Accepted(value),
            Attempt::Aborted(error) => return FailoverOutcome::Aborted(error),
            Attempt::NoCapacity(error) => {
                if let Some(reply) = last_rejection {
                    admission.preserve_validated_reply();
                    return FailoverOutcome::Rejected(reply);
                }
                return FailoverOutcome::Aborted(error);
            }
            Attempt::Rejected(mut value) => {
                if plan.retry_after(completed_attempts, AttemptDisposition::ServerError)
                    && runner.can_retry()
                {
                    runner.prepare_retry(&mut value).await;
                    last_rejection = Some(value);
                    continue;
                }
                return FailoverOutcome::Rejected(value);
            }
            Attempt::Failed { error, disposition } => {
                if disposition != AttemptDisposition::NotSent {
                    last_rejection = None;
                }
                if plan.retry_after(completed_attempts, disposition) && runner.can_retry() {
                    continue;
                }
                return last_rejection
                    .map_or(FailoverOutcome::Failed(error), FailoverOutcome::Rejected);
            }
        }
    }

    FailoverOutcome::NoAttempt
}

#[cfg(test)]
mod tests {
    use super::*;

    mod outcome_model;

    struct ScriptedRunner {
        scripted: Vec<Attempt<&'static str, &'static str>>,
        prepared: Vec<(usize, &'static str)>,
        attempts: usize,
    }

    impl ScriptedRunner {
        fn new(scripted: Vec<Attempt<&'static str, &'static str>>) -> Self {
            Self {
                scripted,
                prepared: Vec::new(),
                attempts: 0,
            }
        }
    }

    #[async_trait]
    impl FailoverAttempt for ScriptedRunner {
        type Value = &'static str;
        type Error = &'static str;

        fn can_retry(&self) -> bool {
            !self.scripted.is_empty()
        }

        async fn attempt(&mut self, attempt_index: usize) -> Attempt<Self::Value, Self::Error> {
            self.attempts += 1;
            assert_eq!(attempt_index, self.attempts - 1);
            self.scripted.remove(0)
        }

        async fn prepare_retry(&mut self, value: &mut Self::Value) {
            self.prepared.push((self.attempts, value));
        }
    }

    #[tokio::test]
    async fn endpoint_exhaustion_preserves_the_last_validated_rejection() {
        let mut runner = ScriptedRunner::new(vec![Attempt::Rejected("final server ERROR")]);
        let outcome = run_with_failover(FailoverPlan::new(3), &mut runner).await;
        assert!(matches!(outcome, FailoverOutcome::Rejected("final server ERROR")));
        assert!(runner.prepared.is_empty());
        assert_eq!(runner.attempts, 1);
    }

    #[tokio::test]
    async fn accepted_attempt_stops_immediately() {
        let mut runner = ScriptedRunner::new(vec![Attempt::Accepted("first")]);

        let outcome = run_with_failover(FailoverPlan::new(3), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Accepted("first")));
        assert_eq!(runner.attempts, 1);
    }

    #[tokio::test]
    async fn rejected_attempt_is_prepared_for_retry_before_an_alternative_accepts() {
        let mut runner =
            ScriptedRunner::new(vec![Attempt::Rejected("first"), Attempt::Accepted("second")]);

        let outcome = run_with_failover(FailoverPlan::new(2), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Accepted("second")));
        assert_eq!(runner.prepared, vec![(1, "first")]);
    }

    #[tokio::test]
    async fn unsent_retries_preserve_the_latest_validated_rejection() {
        let mut runner = ScriptedRunner::new(vec![
            Attempt::Rejected("first server ERROR"),
            Attempt::Rejected("second server ERROR"),
            Attempt::Failed {
                error: "never sent",
                disposition: AttemptDisposition::NotSent,
            },
        ]);

        let outcome = run_with_failover(FailoverPlan::new(4), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Rejected("second server ERROR")));
        assert_eq!(runner.prepared, vec![(1, "first server ERROR"), (2, "second server ERROR")]);
        assert_eq!(runner.attempts, 3);
    }

    #[tokio::test]
    async fn capacity_stops_retry_and_preserves_only_validated_replies() {
        for rejected in [false, true] {
            for unsent in [false, true] {
                let mut attempts = Vec::new();
                if rejected {
                    attempts.push(Attempt::Rejected("server ERROR"));
                }
                if unsent {
                    attempts.push(Attempt::Failed {
                        error: "connection failed",
                        disposition: AttemptDisposition::NotSent,
                    });
                }
                attempts.push(Attempt::NoCapacity("busy"));
                attempts.push(Attempt::Accepted("unexpected retry"));
                let mut runner = ScriptedRunner::new(attempts);
                let outcome = run_with_failover(FailoverPlan::new(4), &mut runner).await;
                if rejected {
                    assert!(matches!(outcome, FailoverOutcome::Rejected("server ERROR")));
                } else {
                    assert!(matches!(outcome, FailoverOutcome::Aborted("busy")));
                }
                assert_eq!(runner.scripted.len(), 1);
            }
        }
    }

    #[tokio::test]
    async fn definitive_errors_supersede_saved_rejections() {
        for (attempt, aborted) in [
            (Attempt::Aborted("invalid request"), true),
            (
                Attempt::Failed {
                    error: "unknown outcome",
                    disposition: AttemptDisposition::OutcomeUnknown,
                },
                false,
            ),
        ] {
            let mut runner = ScriptedRunner::new(vec![
                Attempt::Rejected("valid server ERROR"),
                attempt,
                Attempt::Accepted("must not execute"),
            ]);

            let outcome = run_with_failover(FailoverPlan::new(3), &mut runner).await;

            if aborted {
                assert!(matches!(outcome, FailoverOutcome::Aborted("invalid request")));
            } else {
                assert!(matches!(outcome, FailoverOutcome::Failed("unknown outcome")));
            }
            assert_eq!(runner.prepared, vec![(1, "valid server ERROR")]);
            assert_eq!(runner.attempts, 2);
        }
    }

    #[tokio::test]
    async fn the_last_rejected_value_is_returned_to_the_caller() {
        let mut runner = ScriptedRunner::new(vec![Attempt::Rejected("only")]);

        let outcome = run_with_failover(FailoverPlan::new(1), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Rejected("only")));
        assert!(runner.prepared.is_empty());
    }

    #[tokio::test]
    async fn aborted_attempt_stops_without_another_server() {
        let mut runner = ScriptedRunner::new(vec![Attempt::Aborted("invalid")]);

        let outcome = run_with_failover(FailoverPlan::new(3), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Aborted("invalid")));
        assert_eq!(runner.attempts, 1);
    }

    #[tokio::test]
    async fn the_last_failure_is_returned_when_every_server_fails() {
        let mut runner = ScriptedRunner::new(vec![
            Attempt::Failed {
                error: "first",
                disposition: AttemptDisposition::NotSent,
            },
            Attempt::Failed {
                error: "second",
                disposition: AttemptDisposition::NotSent,
            },
        ]);

        let outcome = run_with_failover(FailoverPlan::new(2), &mut runner).await;

        assert!(matches!(outcome, FailoverOutcome::Failed("second")));
        assert_eq!(runner.attempts, 2);
    }

    #[tokio::test]
    async fn uncertain_attempt_stops_without_replay() {
        let mut runner = ScriptedRunner::new(vec![
            Attempt::Failed {
                error: "uncertain",
                disposition: AttemptDisposition::OutcomeUnknown,
            },
            Attempt::Accepted("must not execute"),
        ]);
        let outcome = run_with_failover(FailoverPlan::new(2), &mut runner).await;
        assert!(matches!(outcome, FailoverOutcome::Failed("uncertain")));
        assert_eq!(runner.attempts, 1);
    }

    #[tokio::test]
    async fn zero_budget_does_not_call_the_runner() {
        let mut runner = ScriptedRunner::new(Vec::new());
        let outcome = run_with_failover(FailoverPlan::new(0), &mut runner).await;
        assert!(matches!(outcome, FailoverOutcome::NoAttempt));
        assert_eq!(runner.attempts, 0);
    }

    #[tokio::test]
    async fn cancellation_drops_attempt_state_and_prevents_another_attempt() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, AtomicBool, Ordering},
        };
        use tokio::sync::Notify;

        struct AttemptGuard(Arc<AtomicBool>);
        impl Drop for AttemptGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        struct BlockedRunner {
            entered: Arc<Notify>,
            attempts: Arc<AtomicUsize>,
            dropped: Arc<AtomicBool>,
        }
        #[async_trait]
        impl FailoverAttempt for BlockedRunner {
            type Value = ();
            type Error = ();
            async fn attempt(&mut self, _: usize) -> Attempt<(), ()> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                let _guard = AttemptGuard(Arc::clone(&self.dropped));
                self.entered.notify_one();
                std::future::pending().await
            }
        }
        let entered = Arc::new(Notify::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let mut runner = BlockedRunner {
            entered: Arc::clone(&entered),
            attempts: Arc::clone(&attempts),
            dropped: Arc::clone(&dropped),
        };
        let task =
            tokio::spawn(async move { run_with_failover(FailoverPlan::new(3), &mut runner).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(dropped.load(Ordering::SeqCst));
    }
}
