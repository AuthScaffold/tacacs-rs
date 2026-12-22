//! Shared work-conserving operation queue budgets, packet rate limiters, and admission errors.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tacacsrs_networking::admission::{AdmissionError as PoolError, DispatchScheduler, QueueTicket};
use tacacsrs_networking::{RequestDeadline, SharedOperationWeights};
use tacacsrs_protocol::failure::{DeliveryState, FailureCategory, FailureFacts, FailurePhase};
use tacacsrs_protocol::failure::ServiceError;
pub(crate) use tacacsrs_networking::admission::ActivePermit as AdmissionPermit;

use crate::config::RuntimePolicy;

use super::OperationKind;

/// Shared operation queue budgets, packet rate limiters, and live scheduler weights retained across routing generations.
pub(crate) struct AdmissionRegistry {
    rate_limit_rejections: [AtomicU64; 3],
    scheduler: DispatchScheduler,
    weights: Arc<SharedOperationWeights>,
}

fn map_wait_error(error: PoolError, wait_timeout: Duration) -> AdmissionError {
    match error {
        PoolError::Full => AdmissionError::Full,
        PoolError::RateLimited => AdmissionError::RateLimited,
        PoolError::Closed => AdmissionError::Closed,
        PoolError::Expired => AdmissionError::CapacityTimeout { wait_timeout },
    }
}

impl AdmissionRegistry {
    pub(crate) fn close(&self) {
        self.scheduler.close();
    }

    pub(crate) fn new(policy: &RuntimePolicy) -> Self {
        let weights = Arc::new(SharedOperationWeights::new(policy.operation_weights()));
        let scheduler = DispatchScheduler::new(
            OperationKind::ALL.map(|operation| policy.limits(operation).max_packets_per_second()),
            policy.max_upstream_packets_per_second(),
        )
        .with_weights(Arc::clone(&weights));
        let registry = Self {
            rate_limit_rejections: Default::default(),
            scheduler,
            weights,
        };
        registry.update_queue_limits(policy);
        registry
    }

    fn update_queue_limits(&self, policy: &RuntimePolicy) {
        for operation in OperationKind::ALL {
            self.scheduler
                .queue(operation)
                .update(policy.limits(operation).max_queued_requests());
        }
    }

    pub(crate) fn operation_weights(&self) -> Arc<SharedOperationWeights> {
        Arc::clone(&self.weights)
    }

    pub(crate) fn statistics(&self) -> Vec<tacacsrs_config::AdmissionStatistics> {
        OperationKind::ALL
            .into_iter()
            .map(|operation| {
                let snapshot = self.scheduler.queue(operation).snapshot();
                tacacsrs_config::AdmissionStatistics {
                    operation: operation.name(),
                    active: snapshot.active,
                    queued: snapshot.queued,
                    queue_full_rejections: snapshot.queue_full_rejections,
                    capacity_spillovers: snapshot.capacity_spillovers,
                    wire_wait_refusals: snapshot.wire_wait_refusals,
                    rate_limit_rejections: self.rate_limit_rejections[operation.index()]
                        .load(Ordering::Relaxed),
                    wait_expiries: snapshot.wait_expiries,
                }
            })
            .collect()
    }

    pub(crate) fn update(&self, policy: &RuntimePolicy) {
        self.update_queue_limits(policy);
        // A worker can run synchronously when the rate update wakes it.
        self.weights.update(policy.operation_weights());
        self.scheduler.update(
            OperationKind::ALL.map(|operation| policy.limits(operation).max_packets_per_second()),
            policy.max_upstream_packets_per_second(),
        );
    }

    #[cfg(test)]
    pub(crate) async fn acquire(
        &self,
        operation: OperationKind,
        wait_timeout: Duration,
    ) -> Result<AdmissionPermit, AdmissionError> {
        let deadline = RequestDeadline::after(wait_timeout)
            .map_err(|_| AdmissionError::CapacityTimeout { wait_timeout })?;
        self.admit_continuation(operation, deadline).await
    }

    pub(crate) async fn admit_continuation(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        let wait_timeout = deadline.remaining();
        let reservation = self.reserve(operation, deadline)?;
        let permit = self.admit_reserved(reservation, deadline).await?;
        // A continuation already owns its session. Its turn needs no route lookup.
        let queue = self.scheduler.queue(operation);
        permit
            .scope_wire_activation(async {
                self.scheduler
                    .acquire(operation, deadline)
                    .await
                    .map_err(|error| {
                        queue.record_dispatch_error(error);
                        self.rate_error(operation, error, wait_timeout)
                    })
            })
            .await?;
        permit.mark_wire_active();
        Ok(permit)
    }

    fn rate_error(
        &self,
        operation: OperationKind,
        error: PoolError,
        timeout: Duration,
    ) -> AdmissionError {
        if error == PoolError::RateLimited {
            self.rate_limit_rejections[operation.index()].fetch_add(1, Ordering::Relaxed);
        }
        map_wait_error(error, timeout)
    }

    pub(crate) async fn admit_reserved(
        &self,
        ticket: QueueTicket,
        deadline: RequestDeadline,
    ) -> Result<AdmissionPermit, AdmissionError> {
        let wait_timeout = deadline.remaining();
        ticket
            .wait_for_front(deadline)
            .await
            .map_err(|error| map_wait_error(error, wait_timeout))?;
        ticket
            .into_dispatch_permit(deadline)
            .map_err(|error| map_wait_error(error, wait_timeout))
    }

    pub(crate) async fn dispatch<T>(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
        probe: impl std::future::Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        let queue = self.scheduler.queue(operation);
        let allow_wait = queue.allows_waiting();
        match self
            .scheduler
            .dispatch(operation, deadline, allow_wait, probe)
            .await
        {
            Ok(Ok(grant)) => {
                tacacsrs_networking::admission::notify_wire_slot_acquired();
                Ok(grant)
            }
            Ok(Err(error)) => Err(error),
            Err(PoolError::Expired) => {
                queue.record_dispatch_error(PoolError::Expired);
                Err(tacacsrs_networking::DeadlineElapsed::caller().into())
            }
            Err(error) => {
                queue.record_dispatch_error(error);
                Err(self
                    .rate_error(operation, error, deadline.remaining())
                    .into())
            }
        }
    }

    pub(crate) fn reserve(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<QueueTicket, AdmissionError> {
        self.scheduler
            .queue(operation)
            .reserve(deadline)
            .map_err(|error| map_wait_error(error, Duration::ZERO))
    }

    #[cfg(test)]
    pub(crate) fn reserve_queued(
        &self,
        operation: OperationKind,
        deadline: RequestDeadline,
    ) -> Result<QueueTicket, AdmissionError> {
        self.scheduler
            .queue(operation)
            .reserve_queued(deadline)
            .map_err(|error| map_wait_error(error, Duration::ZERO))
    }
}

/// Reason that a local request did not enter the upstream routing path.
#[derive(Debug)]
pub(crate) enum AdmissionError {
    Closed,
    BodyTooLarge { actual: usize, maximum: usize },
    CapacityTimeout { wait_timeout: Duration },
    RateLimited,
    Full,
    NoEligibleServer { operation: OperationKind },
    Unavailable { operation: OperationKind },
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => formatter.write_str("The TACACS+ service is closed"),
            Self::BodyTooLarge { actual, maximum } => write!(
                formatter,
                "TACACS+ request body length {actual} exceeds the configured maximum of {maximum}"
            ),
            Self::CapacityTimeout { wait_timeout } => {
                write!(formatter, "No request capacity became available within {wait_timeout:?}")
            }
            Self::RateLimited => {
                formatter.write_str("The packet rate limit prevents admission before the deadline")
            }
            Self::Full => formatter.write_str("The TACACS+ request admission queue is full"),
            Self::NoEligibleServer { operation } => write!(
                formatter,
                "No configured TACACS+ server supports {}; waiting for initial configuration",
                operation.name()
            ),
            Self::Unavailable { operation } => write!(
                formatter,
                "No TACACS+ server is currently available for {}",
                operation.name()
            ),
        }
    }
}

impl std::error::Error for AdmissionError {}

impl AdmissionError {
    /// Shared classification for binding failures and IPC service errors.
    #[must_use]
    pub(crate) const fn failure_category(&self) -> FailureCategory {
        match self {
            Self::Closed => FailureCategory::Cancelled,
            Self::BodyTooLarge { .. } => FailureCategory::InvalidRequest,
            Self::CapacityTimeout { .. } => FailureCategory::Deadline,
            Self::Full | Self::RateLimited => FailureCategory::Overloaded,
            Self::NoEligibleServer { .. } | Self::Unavailable { .. } => {
                FailureCategory::Unavailable
            }
        }
    }

    #[must_use]
    pub(crate) fn into_service_error(self) -> ServiceError {
        let category = self.failure_category();
        ServiceError::new(
            self.to_string(),
            FailureFacts::new(category, FailurePhase::Admission, DeliveryState::NotSent),
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{FailoverStrategy, OperationPolicies, RequestLimits};

    use super::*;

    fn policy_with_authentication_queue(
        max_body_length: usize,
        max_queued_requests: usize,
        max_pps: u32,
    ) -> RuntimePolicy {
        let authentication = RequestLimits::new(max_body_length, 4)
            .expect("test limits")
            .with_max_queued_requests(max_queued_requests)
            .with_max_packets_per_second(max_pps)
            .expect("pps");
        RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(
                authentication,
                RequestLimits::new(1024, 2).expect("authorization limits"),
                RequestLimits::new(1024, 1).expect("accounting limits"),
            ),
            Duration::from_secs(30),
        )
        .expect("test policy")
    }

    #[tokio::test(start_paused = true)]
    async fn operation_limits_are_independent() {
        let registry = AdmissionRegistry::new(&RuntimePolicy::default());
        let authentication = registry
            .acquire(OperationKind::Authentication, Duration::from_secs(1))
            .await
            .expect("authentication capacity");
        let authorization = registry
            .acquire(OperationKind::Authorization, Duration::from_secs(1))
            .await
            .expect("authorization capacity");

        drop((authentication, authorization));
    }

    #[tokio::test(start_paused = true)]
    async fn rate_and_wire_pressure_are_visible_separately() {
        let registry = AdmissionRegistry::new(&policy_with_authentication_queue(1024, 0, 1));
        let op = OperationKind::Authentication;
        let deadline = RequestDeadline::after(Duration::from_millis(50)).unwrap();
        let permit = registry
            .admit_reserved(registry.reserve(op, deadline).unwrap(), deadline)
            .await
            .unwrap();
        assert!(permit.enter_wire_wait(deadline).is_err());
        registry
            .dispatch(op, deadline, async { Ok(()) })
            .await
            .unwrap();
        permit.mark_wire_active();
        drop(permit);
        assert!(matches!(
            registry.acquire(op, deadline.remaining()).await,
            Err(AdmissionError::RateLimited)
        ));
        assert!(matches!(
            registry.admit_continuation(op, deadline).await,
            Err(AdmissionError::RateLimited)
        ));
        let row = serde_json::to_value(registry.statistics()[op.index()]).unwrap();
        assert_eq!(row["rate-limit-rejections"], "2");
        assert_eq!(row["wire-wait-refusals"], "1");
        assert_eq!(row["queue-full-rejections"], "0");
        assert_eq!(row["wait-expiries"], "0");
    }

    #[tokio::test(start_paused = true)]
    async fn predicted_rate_rejection_is_not_a_wait_expiry() {
        let limits = RequestLimits::new(1024, 4)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap();
        let policy = RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(limits, limits, limits),
            Duration::from_secs(30),
        )
        .unwrap();
        let registry = AdmissionRegistry::new(&policy);
        drop(
            registry
                .acquire(OperationKind::Accounting, Duration::from_secs(1))
                .await
                .unwrap(),
        );
        let start = tokio::time::Instant::now();
        let Err(error) = registry
            .acquire(OperationKind::Accounting, Duration::from_millis(100))
            .await
        else {
            panic!("the next token cannot arrive before the deadline")
        };
        assert_eq!(start.elapsed(), Duration::ZERO);
        let snapshot = &registry.statistics()[2];
        assert_eq!(snapshot.wait_expiries, 0);
        assert_eq!(error.into_service_error().facts.category(), FailureCategory::Overloaded);
        assert_eq!(snapshot.active, 0);
        assert_eq!(snapshot.queued, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn continuation_shares_the_normal_authentication_queue_limit() {
        let registry =
            Arc::new(AdmissionRegistry::new(&policy_with_authentication_queue(1024, 1, 1)));
        let _active = registry
            .acquire(OperationKind::Authentication, Duration::from_secs(5))
            .await
            .unwrap();
        let waiting = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move {
                registry
                    .acquire(OperationKind::Authentication, Duration::from_secs(5))
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(
            matches!(
                registry
                    .acquire(OperationKind::Authentication, Duration::from_secs(5))
                    .await,
                Err(AdmissionError::Full)
            ),
            "excess requests must fail instead of adding an unbounded waiter"
        );

        let cont_deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            registry
                .admit_continuation(OperationKind::Authentication, cont_deadline)
                .await,
            Err(AdmissionError::Full)
        ));
        waiting.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn continuation_timeout_reports_the_whole_queue_and_pacing_wait() {
        let registry = AdmissionRegistry::new(&policy_with_authentication_queue(1024, 2, 1));
        let op = OperationKind::Authentication;
        let budget = Duration::from_secs(2);
        drop(registry.acquire(op, budget).await.unwrap());
        let deadline = RequestDeadline::after(budget).unwrap();
        let login = registry.reserve(op, deadline).unwrap();
        let mut continuation = Box::pin(registry.admit_continuation(op, deadline));
        assert!(futures_util::poll!(&mut continuation).is_pending());
        tokio::time::advance(Duration::from_millis(500)).await;
        drop(login);
        assert!(futures_util::poll!(&mut continuation).is_pending());
        tokio::time::advance(budget).await;
        let Err(AdmissionError::CapacityTimeout { wait_timeout }) = continuation.await else {
            panic!("expected the continuation's deadline to expire during pacing");
        };
        assert_eq!(wait_timeout, budget);
    }

    #[tokio::test(start_paused = true)]
    async fn continuation_waits_behind_a_reserved_login_without_blocking_accounting() {
        let registry = AdmissionRegistry::new(&policy_with_authentication_queue(1024, 2, 10));
        let op = OperationKind::Authentication;
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        let login = registry.reserve(op, deadline).unwrap();
        let continuation = registry.admit_continuation(op, deadline);
        tokio::pin!(continuation);
        tokio::select! {
            biased;
            _ = &mut continuation => panic!("continuation overtook the login"),
            () = tokio::task::yield_now() => {}
        }
        assert_eq!(registry.statistics()[op.index()].queued, 2);
        registry
            .acquire(OperationKind::Accounting, deadline.remaining())
            .await
            .unwrap();
        drop(login);
        let permit = continuation.await.unwrap();
        assert_eq!(registry.statistics()[op.index()].queued, 0);
        assert_eq!(registry.statistics()[op.index()].active, 1);
        drop(permit);
    }

    #[tokio::test(start_paused = true)]
    async fn policy_wakeup_selects_the_new_weight_winner_before_update_returns() {
        use std::future::Future;
        use std::sync::Mutex;
        use std::task::{Context, Poll, Wake, Waker};

        use futures_util::future::BoxFuture;

        // Model a worker running the newly preferred lane as soon as the
        // aggregate rate change notifies it, before update() can continue.
        struct Worker(Mutex<BoxFuture<'static, Result<(), PoolError>>>);
        impl Wake for Worker {
            fn wake(self: Arc<Self>) {
                let mut task = self.0.lock().unwrap();
                let result = task.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                assert_eq!(result, Poll::Ready(Ok(())), "the wake observed stale weights");
            }
        }
        let policy = |auth, author, rate| {
            let limits = |weight| RequestLimits::new(1024, weight).unwrap();
            RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(limits(auth), limits(author), limits(1)),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_max_upstream_packets_per_second(rate)
            .unwrap()
        };
        let registry = Arc::new(AdmissionRegistry::new(&policy(4, 1, 1)));
        let deadline = RequestDeadline::after(Duration::from_secs(10)).unwrap();
        registry
            .scheduler
            .acquire(OperationKind::Accounting, deadline)
            .await
            .unwrap();
        let mut first = Box::pin(
            registry
                .scheduler
                .acquire(OperationKind::Authentication, deadline),
        );
        assert!(first
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        let owner = registry.clone();
        let worker = Arc::new(Worker(Mutex::new(Box::pin(async move {
            owner
                .scheduler
                .acquire(OperationKind::Authorization, deadline)
                .await
        }))));
        let waker = Waker::from(worker.clone());
        assert!(worker
            .0
            .lock()
            .unwrap()
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        registry.update(&policy(1, 4, 2));
        assert!(first
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
        first.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn canonical_queue_and_weight_updates_are_operation_specific_and_retain_waiters() {
        let deadline = || RequestDeadline::after(Duration::from_secs(10)).unwrap();
        let prepare = |queued, auth_weight| {
            let source = tacacsrs_config::policy::parse_runtime_policy(
                &serde_json::to_vec(&serde_json::json!({
                    "tacacsrs:runtime-policy": {
                        "authentication": {"weight":auth_weight,"max-queued-requests":queued},
                        "authorization": {"weight":2,"max-queued-requests":0},
                        "accounting": {"weight":1,"max-queued-requests":1}
                    }
                }))
                .unwrap(),
            )
            .unwrap();
            RuntimePolicy::try_from(&source).unwrap()
        };
        let registry = AdmissionRegistry::new(&prepare(2, 4));
        assert_eq!(
            registry
                .operation_weights()
                .load()
                .get(OperationKind::Authentication)
                .get(),
            4
        );

        let first = registry
            .reserve_queued(OperationKind::Authentication, deadline())
            .unwrap();
        let second = registry
            .reserve_queued(OperationKind::Authentication, deadline())
            .unwrap();
        assert!(matches!(
            registry.reserve_queued(OperationKind::Authentication, deadline()),
            Err(AdmissionError::Full)
        ));
        assert!(matches!(
            registry.reserve_queued(OperationKind::Authorization, deadline()),
            Err(AdmissionError::Full)
        ));
        let accounting = registry
            .reserve_queued(OperationKind::Accounting, deadline())
            .unwrap();

        registry.update(&prepare(0, 12));
        assert_eq!(
            registry
                .operation_weights()
                .load()
                .get(OperationKind::Authentication)
                .get(),
            12
        );
        drop(first);
        assert!(matches!(
            registry.reserve_queued(OperationKind::Authentication, deadline()),
            Err(AdmissionError::Full)
        ));
        let second_permit = registry.admit_reserved(second, deadline()).await.unwrap();
        assert_eq!(registry.statistics()[0].queued, 1);
        second_permit.mark_wire_active();
        assert_eq!(registry.statistics()[0].queued, 0);
        assert_eq!(registry.statistics()[0].active, 1);
        drop(second_permit);
        drop(accounting);
    }

    #[tokio::test(start_paused = true)]
    async fn authentication_flood_is_paced_without_starving_accounting() {
        let auth = RequestLimits::new(1024, 4)
            .unwrap()
            .with_max_packets_per_second(2)
            .unwrap();
        let accounting = RequestLimits::new(1024, 1)
            .unwrap()
            .with_max_packets_per_second(10)
            .unwrap();
        let policy = RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(auth, accounting, accounting),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(10)
        .unwrap();
        let registry = Arc::new(AdmissionRegistry::new(&policy));

        // Exhaust the 2-packet authentication burst immediately.
        drop(
            registry
                .acquire(OperationKind::Authentication, Duration::from_secs(5))
                .await
                .unwrap(),
        );
        drop(
            registry
                .acquire(OperationKind::Authentication, Duration::from_secs(5))
                .await
                .unwrap(),
        );

        // Queue several more authentication requests that must pace at 500 ms each.
        let mut auth_waiters = Vec::new();
        for _ in 0..4 {
            let registry = Arc::clone(&registry);
            auth_waiters.push(tokio::spawn(async move {
                let start = tokio::time::Instant::now();
                let _permit = registry
                    .acquire(OperationKind::Authentication, Duration::from_secs(5))
                    .await
                    .unwrap();
                start.elapsed()
            }));
        }
        tokio::task::yield_now().await;

        // Accounting still has 8 of the 10 aggregate burst tokens available immediately.
        let acct_start = tokio::time::Instant::now();
        for _ in 0..8 {
            drop(
                registry
                    .acquire(OperationKind::Accounting, Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            acct_start.elapsed(),
            Duration::ZERO,
            "throttled authentication waiters must not block accounting at the global limiter"
        );

        let mut elapsed = Vec::new();
        for waiter in auth_waiters {
            elapsed.push(waiter.await.unwrap());
        }
        assert_eq!(
            elapsed,
            vec![
                Duration::from_millis(500),
                Duration::from_millis(1000),
                Duration::from_millis(1500),
                Duration::from_millis(2000),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_upstream_rate_caps_combined_multi_operation_bursts() {
        let per_op = RequestLimits::new(1024, 4)
            .unwrap()
            .with_max_packets_per_second(10)
            .unwrap();
        let policy = RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(per_op, per_op, per_op),
            Duration::from_secs(30),
        )
        .unwrap()
        .with_max_upstream_packets_per_second(4)
        .unwrap();
        let registry = AdmissionRegistry::new(&policy);

        let start = tokio::time::Instant::now();
        for operation in [
            OperationKind::Authentication,
            OperationKind::Authorization,
            OperationKind::Accounting,
            OperationKind::Accounting,
        ] {
            drop(
                registry
                    .acquire(operation, Duration::from_secs(5))
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(start.elapsed(), Duration::ZERO);

        // A 5th request in any operation must wait 250 ms for the 4 pkt/s aggregate limiter.
        drop(
            registry
                .acquire(OperationKind::Authorization, Duration::from_secs(5))
                .await
                .unwrap(),
        );
        assert_eq!(start.elapsed(), Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_or_cancelled_rate_wait_preserves_operation_tokens() {
        use std::future::Future as _;

        for queued in [0, 4] {
            let auth = RequestLimits::new(1024, 4)
                .unwrap()
                .with_max_queued_requests(queued)
                .with_max_packets_per_second(1)
                .unwrap();
            let accounting = auth.with_max_packets_per_second(10).unwrap();
            let policy = RuntimePolicy::new(
                FailoverStrategy::default(),
                FailoverStrategy::default(),
                OperationPolicies::new(auth, accounting, accounting),
                Duration::from_secs(30),
            )
            .unwrap()
            .with_max_upstream_packets_per_second(10)
            .unwrap();
            let registry = AdmissionRegistry::new(&policy);
            for _ in 0..10 {
                drop(
                    registry
                        .acquire(OperationKind::Accounting, Duration::from_secs(1))
                        .await
                        .unwrap(),
                );
            }
            let mut rejected =
                Box::pin(registry.acquire(OperationKind::Authentication, Duration::from_secs(1)));
            if queued == 0 {
                assert!(matches!(rejected.await, Err(AdmissionError::Full)));
            } else {
                assert!(rejected
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                    .is_pending());
                drop(rejected);
            }
            tokio::time::advance(Duration::from_millis(100)).await;
            assert!(
                registry
                    .acquire(OperationKind::Authentication, Duration::from_millis(20))
                    .await
                    .is_ok(),
                "a rejected or cancelled aggregate wait consumed the operation token"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn infeasible_continuation_does_not_count_an_elapsed_wait() {
        let auth = RequestLimits::new(1024, 4)
            .unwrap()
            .with_max_packets_per_second(1)
            .unwrap();
        let policy = RuntimePolicy::new(
            FailoverStrategy::default(),
            FailoverStrategy::default(),
            OperationPolicies::new(auth, auth, auth),
            Duration::from_secs(30),
        )
        .unwrap();
        let registry = AdmissionRegistry::new(&policy);

        // Exhaust the 1 pkt/s burst token.
        drop(
            registry
                .acquire(OperationKind::Authentication, Duration::from_secs(1))
                .await
                .unwrap(),
        );

        let short = RequestDeadline::after(Duration::from_millis(100)).unwrap();
        let Err(error) = registry
            .admit_continuation(OperationKind::Authentication, short)
            .await
        else {
            panic!("continuation exceeded its rate allowance")
        };
        assert!(short.check().is_ok());
        let stats = &registry.statistics()[OperationKind::Authentication.index()];
        assert_eq!(stats.wait_expiries, 0);
        assert_eq!(error.into_service_error().facts.category(), FailureCategory::Overloaded);
        assert_eq!(stats.active, 0);
        assert_eq!(stats.queued, 0);
    }
}
