//! Sibling connection setup, publication, and detection of early server resets.

use std::sync::Arc;

use crate::ExchangeDeadline;
use crate::connection::MultiplexedConnection;
use crate::scheduler::{ScaleOutCapacity, TurnScheduler};
use crate::single_connect::{SIBLING_STARTUP_WINDOW, SharedConnectionCache, SingleConnectionState};
use crate::transport::Transport;
use crate::transport_observation::SetupProgress;

use super::maintenance::{PoolSetupGuard, PoolTaskKind, PoolTasks, ensure_pruner};
use super::TacacsClient;

impl TacacsClient {
    /// Returns the time to rescan if only the peer-limit cooldown prevents expansion.
    pub(super) fn maybe_spawn_scale_out(&self) -> Option<tokio::time::Instant> {
        if self.lifecycle.ensure_open().is_err() || self.shared_connection.live_pooled_count() == 0
        {
            return None;
        }
        let socket_budget = self.endpoint.socket_budget();
        match socket_budget.scale_out_capacity() {
            ScaleOutCapacity::Cooldown(until) => return Some(until),
            ScaleOutCapacity::Busy => return None,
            ScaleOutCapacity::Available => {}
        }

        let dial_guard =
            PoolSetupGuard::try_acquire(&self.pool_tasks, &self.turn_scheduler, false)?;

        if self.lifecycle.ensure_open().is_err() || self.shared_connection.live_pooled_count() == 0
        {
            return None;
        }
        let expected_generation = self.shared_connection.generation();
        let slot_permit = self.turn_scheduler.try_acquire_scale_out_slot()?;
        let origin = self.shared_connection.begin_sibling_transport()?;
        let sibling_dial_guard = self.shared_connection.begin_sibling_dial(&origin);

        let endpoint = self.endpoint.for_dial();
        let lifecycle = Arc::clone(&self.lifecycle);
        let shared_connection = Arc::clone(&self.shared_connection);
        let single_state = Arc::clone(&self.single_connection_state);
        let turn_scheduler = Arc::clone(&self.turn_scheduler);
        let tasks = Arc::clone(&self.pool_tasks);
        let wedge_timeout = self.orphan_wedge_timeout();

        PoolTasks::spawn(&self.pool_tasks, PoolTaskKind::ScaleOut, async move {
            // On cancellation, finalize sibling failure evidence before releasing setup.
            let task_dial_guard = dial_guard;
            let mut sibling_dial_guard = sibling_dial_guard;
            let setup_deadline = endpoint
                .connection_timeout()
                .and_then(|t| crate::RequestDeadline::after(t).ok())
                .map(ExchangeDeadline::for_server);
            let setup = Arc::new(SetupProgress::started(origin.clone(), setup_deadline, None));
            let result = lifecycle
                .establish(endpoint.clone(), setup, Some(slot_permit))
                .await;

            #[cfg(test)]
            super::test_hooks::PoolHooks::pause(
                &tasks,
                |hooks| hooks.scale_out_result_pause.take(),
                (),
            )
            .await;

            match result {
                Ok(transport) => {
                    let counters = transport.counters();
                    let conn = Arc::new(MultiplexedConnection::new_scale_out(
                        Some(Arc::clone(endpoint.log_identity())),
                        endpoint.obfuscation_key.clone(),
                        endpoint.packet_body_limit(),
                        counters,
                        Arc::downgrade(&shared_connection),
                        Arc::downgrade(&single_state),
                        origin,
                        endpoint.pool_options(),
                        wedge_timeout,
                        Some(Arc::clone(&turn_scheduler)),
                    ));
                    if shared_connection.start_driver(&conn, transport).is_err() {
                        // Closure won the registration fence. Dropping the transport
                        // returns the permit and wakes the next destination claimant.
                        return Ok(());
                    }
                    let published = shared_connection
                        .publish_scale_out_if_current(
                            expected_generation,
                            Arc::clone(&conn),
                            &socket_budget,
                            &mut sibling_dial_guard,
                            || single_state.update(SingleConnectionState::Supported),
                        )
                        .await;
                    drop(sibling_dial_guard);
                    drop(task_dial_guard);
                    turn_scheduler.wake_selected_waiter();

                    if published {
                        turn_scheduler.register_member(&conn);
                        ensure_pruner(&tasks, &shared_connection, &single_state, &turn_scheduler);
                        watch_early_reset(conn, &shared_connection, &turn_scheduler).await;
                    } else {
                        let _ = conn.retire_for_scale_in();
                    }
                }
                Err(error) => {
                    drop(sibling_dial_guard);
                    let surviving = shared_connection.live_pooled_count();
                    let clamped =
                        (surviving > 0).then(|| turn_scheduler.clamp_after_capacity_failure());
                    drop(task_dial_guard);
                    if let Some(clamped) = clamped {
                        tracing::debug!(
                            server.name = endpoint.server_name(),
                            server.addr = %endpoint.address(),
                            clamped_max_connections = clamped,
                            error = %format_args!("{error:#}"),
                            "Isolated scale-out connection failure; keeping active pooled connections"
                        );
                    }
                    turn_scheduler.wake_selected_waiter();
                }
            }
            Ok(())
        });
        None
    }
}

async fn watch_early_reset(
    conn: Arc<MultiplexedConnection>,
    cache: &Arc<SharedConnectionCache>,
    scheduler: &TurnScheduler,
) {
    let weak_conn = Arc::downgrade(&conn);
    let weak_cache = Arc::downgrade(cache);
    drop(conn);
    let Some(conn) = weak_conn.upgrade() else {
        return;
    };
    tokio::select! {
        () = tokio::time::sleep(SIBLING_STARTUP_WINDOW.saturating_sub(conn.age())) => {
            if conn.single_connection_state() == SingleConnectionState::Negotiating {
                scheduler.wake_selected_waiter();
            }
        }
        () = conn.wait_driver_exited() => {}
    }
    if conn.driver_finished() && conn.abrupt_close() && conn.last_reply_at().is_none() {
        if let Some(cache) = weak_cache.upgrade() {
            let _ = cache.evict_if_same(&conn, || {}).await;
            if cache.live_pooled_count() > 0 {
                scheduler.clamp_after_capacity_failure();
            }
        }
    }
}
