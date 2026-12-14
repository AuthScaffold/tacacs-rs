//! One absolute budget shared by all stages of a request.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;

/// Absolute request expiry. Copying it never renews the budget.
#[derive(Debug, Clone, Copy)]
pub struct RequestDeadline(Instant);

impl RequestDeadline {
    /// Uses an existing absolute expiry.
    #[must_use]
    pub const fn at(expires_at: Instant) -> Self {
        Self(expires_at)
    }

    /// Creates a deadline from a relative budget exactly once.
    ///
    /// # Errors
    /// Returns an error if the budget exceeds the clock's range.
    pub fn after(budget: Duration) -> anyhow::Result<Self> {
        Instant::now()
            .checked_add(budget)
            .map(Self)
            .ok_or_else(|| anyhow::anyhow!("Request deadline exceeds the clock range"))
    }

    /// Returns the absolute expiry.
    #[must_use]
    pub const fn expires_at(self) -> Instant {
        self.0
    }

    /// Returns the unspent portion of this request's budget.
    #[must_use]
    pub fn remaining(self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }

    /// Shortens a stage budget without extending the absolute request expiry.
    #[must_use]
    pub fn capped(self, budget: Duration) -> Self {
        Self(
            Instant::now()
                .checked_add(budget)
                .map_or(self.0, |stage| stage.min(self.0)),
        )
    }

    /// Checks expiry before work starts.
    ///
    /// # Errors
    /// Returns [`DeadlineElapsed`] when no budget remains.
    pub fn check(self) -> Result<(), DeadlineElapsed> {
        if Instant::now() >= self.0 {
            Err(DeadlineElapsed::caller())
        } else {
            Ok(())
        }
    }

    /// Runs a stage within the existing budget and drops it on expiry.
    ///
    /// # Errors
    /// Returns [`DeadlineElapsed`] without polling an already-expired stage.
    pub async fn run<Output>(
        self,
        future: impl Future<Output = Output>,
    ) -> Result<Output, DeadlineElapsed> {
        self.check()?;
        tokio::time::timeout_at(self.0, future)
            .await
            .map_err(|_| DeadlineElapsed::caller())
    }
}

/// An execution budget expired.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
pub struct DeadlineElapsed {
    server_authoritative: bool,
}

impl DeadlineElapsed {
    /// Expiry governed by the overall caller or local request budget.
    #[must_use]
    pub const fn caller() -> Self {
        Self {
            server_authoritative: false,
        }
    }

    /// Expiry governed by the per-attempt upstream server timeout.
    #[must_use]
    pub const fn server() -> Self {
        Self {
            server_authoritative: true,
        }
    }

    /// Returns `true` when the server timeout governed this expiry.
    #[must_use]
    pub const fn is_server_authoritative(self) -> bool {
        self.server_authoritative
    }
}

impl std::fmt::Display for DeadlineElapsed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("The TACACS+ request deadline expired")
    }
}

impl std::error::Error for DeadlineElapsed {}

impl tacacsrs_logging::FaultClassified for DeadlineElapsed {
    fn fault_code(&self) -> tacacsrs_logging::FaultCode {
        if self.server_authoritative {
            tacacsrs_logging::FaultCode::ServerTimeout
        } else {
            tacacsrs_logging::FaultCode::RequestDeadlineElapsed
        }
    }
}

/// Absolute exchange deadline and whether its expiry is evidence about the server.
#[derive(Debug, Clone, Copy)]
pub struct ExchangeDeadline {
    deadline: RequestDeadline,
    server: bool,
}

impl ExchangeDeadline {
    /// Bounds setup by a server timeout when no caller deadline is available.
    pub(crate) const fn for_server(deadline: RequestDeadline) -> Self {
        Self {
            deadline,
            server: true,
        }
    }

    /// Caps upstream work at the earlier deadline. Equal deadlines use the server budget.
    #[must_use]
    pub fn earliest(caller: RequestDeadline, server: RequestDeadline) -> Self {
        if caller.expires_at() < server.expires_at() {
            caller.into()
        } else {
            Self::for_server(server)
        }
    }

    /// Returns the absolute expiry used to bound execution.
    #[must_use]
    pub const fn deadline(self) -> RequestDeadline {
        self.deadline
    }

    /// Returns the deadline if the server budget bounds execution.
    #[must_use]
    pub const fn server_deadline(self) -> Option<RequestDeadline> {
        if self.server {
            Some(self.deadline)
        } else {
            None
        }
    }

    /// Returns the [`DeadlineElapsed`] value preserving whether the server timeout was authoritative.
    #[must_use]
    pub const fn elapsed(self) -> DeadlineElapsed {
        if self.server {
            DeadlineElapsed::server()
        } else {
            DeadlineElapsed::caller()
        }
    }

    /// Checks expiry while preserving whether the server timeout or caller budget governed it.
    ///
    /// # Errors
    /// Returns [`DeadlineElapsed`] when no budget remains.
    pub fn check(self) -> Result<(), DeadlineElapsed> {
        self.deadline.check().map_err(|_| self.elapsed())
    }

    /// Runs `future` within this deadline while preserving authoritative timeout classification.
    ///
    /// # Errors
    /// Returns [`DeadlineElapsed`] without polling an already-expired stage.
    pub async fn run<Output>(
        self,
        future: impl Future<Output = Output>,
    ) -> Result<Output, DeadlineElapsed> {
        self.check()?;
        tokio::time::timeout_at(self.deadline.0, future)
            .await
            .map_err(|_| self.elapsed())
    }
}

impl From<RequestDeadline> for ExchangeDeadline {
    fn from(deadline: RequestDeadline) -> Self {
        Self {
            deadline,
            server: false,
        }
    }
}

/// One active execution turn started from an [`ExecutionBudget`].
#[derive(Debug, Clone, Copy)]
pub struct ActiveTurn {
    started_at: Instant,
    deadline: RequestDeadline,
}

impl ActiveTurn {
    /// Returns the instant when this active turn started.
    #[must_use]
    pub const fn started_at(self) -> Instant {
        self.started_at
    }

    /// Returns the absolute deadline bounding this active turn.
    #[must_use]
    pub const fn deadline(self) -> RequestDeadline {
        self.deadline
    }
}

/// Pausable active-work budget across one or more turns, optionally capped by a hard expiry.
///
/// Interactive proxy sessions spend active budget during admission, upstream
/// round trips, and reply delivery, then pause the budget via [`Self::finish_turn`]
/// while waiting on downstream client prompt input.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionBudget {
    total: Duration,
    remaining: Duration,
    hard_expiry: Option<Instant>,
}

impl ExecutionBudget {
    /// Creates an execution budget of `total`, optionally capped by `hard_expiry`.
    #[must_use]
    pub const fn new(total: Duration, hard_expiry: Option<Instant>) -> Self {
        Self {
            total,
            remaining: total,
            hard_expiry,
        }
    }

    /// Returns the configured initial budget before any active time was spent.
    #[must_use]
    pub const fn total(self) -> Duration {
        self.total
    }

    /// Starts an active turn at `now`, bounded by the remaining budget and any hard expiry.
    #[must_use]
    pub fn start_turn_at(&self, now: Instant) -> ActiveTurn {
        let unspent_expiry = now.checked_add(self.remaining).unwrap_or(now);
        let expires_at = self
            .hard_expiry
            .map_or(unspent_expiry, |hard| unspent_expiry.min(hard));
        ActiveTurn {
            started_at: now,
            deadline: RequestDeadline::at(expires_at),
        }
    }

    /// Starts an active turn bounded by the remaining budget and any hard expiry.
    #[must_use]
    pub fn start_turn(&self) -> ActiveTurn {
        self.start_turn_at(Instant::now())
    }

    /// Deducts the duration elapsed between `turn.started_at()` and `now`, then pauses the budget.
    pub fn finish_turn_at(&mut self, turn: ActiveTurn, now: Instant) {
        self.remaining = self
            .remaining
            .saturating_sub(now.saturating_duration_since(turn.started_at));
    }

    /// Deducts the elapsed duration of `turn` and pauses the budget.
    pub fn finish_turn(&mut self, turn: ActiveTurn) {
        self.finish_turn_at(turn, Instant::now());
    }

    /// Marks the remaining active budget as completely exhausted.
    pub fn exhaust(&mut self) {
        self.remaining = Duration::ZERO;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stages_share_budget_and_expired_work_is_not_polled() {
        let deadline = RequestDeadline::after(Duration::from_secs(5)).unwrap();
        deadline
            .run(tokio::time::sleep(Duration::from_secs(3)))
            .await
            .unwrap();
        assert_eq!(
            deadline
                .run(tokio::time::sleep(Duration::from_secs(3)))
                .await,
            Err(DeadlineElapsed::caller())
        );
        assert_eq!(
            deadline
                .run(async { panic!("expired work must not run") })
                .await,
            Err(DeadlineElapsed::caller())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn execution_budget_pauses_between_turns_and_honors_hard_expiry() {
        let mut budget = ExecutionBudget::new(Duration::from_secs(10), None);
        let first = budget.start_turn();
        first
            .deadline()
            .run(tokio::time::sleep(Duration::from_secs(3)))
            .await
            .unwrap();
        budget.finish_turn(first);

        // Idle wait while paused does not consume the remaining 7s active budget.
        tokio::time::sleep(Duration::from_secs(120)).await;

        let second = budget.start_turn();
        assert_eq!(second.deadline().remaining(), Duration::from_secs(7));

        let hard = Instant::now() + Duration::from_secs(2);
        let capped = ExecutionBudget::new(Duration::from_secs(30), Some(hard));
        assert_eq!(capped.start_turn().deadline().remaining(), Duration::from_secs(2));
    }
}
