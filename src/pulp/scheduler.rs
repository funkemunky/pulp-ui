//! Background runner for cron-scheduled repository syncs.
//!
//! Every tick it loads enabled schedules, and for each one that is due it atomically
//! claims the run in the database (compare-and-set on `revision`, so only one replica
//! fires it), then asks Pulp to sync the repository as the schedule's owner.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::db::{NewAuditLog, Store, SyncScheduleRecord};
use crate::error::AppError;
use crate::pulp::client::PulpClient;
use crate::pulp::cron::CronSchedule;
use crate::pulp::plugins::id_from_href;
use crate::pulp::UpstreamAuth;

/// Outcome of a single scheduled run, mostly useful for tests and logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledRunOutcome {
    Started { schedule_id: String, task_href: Option<String> },
    Skipped { schedule_id: String, reason: String },
    Failed { schedule_id: String, error: String },
}

#[derive(Clone)]
pub struct SyncScheduler {
    store: Store,
    pulp: PulpClient,
}

impl SyncScheduler {
    pub fn new(store: Store, pulp: PulpClient) -> Self {
        Self { store, pulp }
    }

    pub async fn run_periodic(self, tick_secs: u64) {
        let mut ticker = tokio::time::interval(Duration::from_secs(tick_secs.max(5)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let outcomes = self.run_due(Utc::now()).await;
            if !outcomes.is_empty() {
                tracing::debug!(count = outcomes.len(), "Sync scheduler: processed due schedules");
            }
        }
    }

    /// Run every schedule that is due at `now`. Missed runs (e.g. while all pods were down)
    /// collapse into a single catch-up run; the next run is computed from `now`.
    pub async fn run_due(&self, now: DateTime<Utc>) -> Vec<ScheduledRunOutcome> {
        let schedules = match self.store.list_enabled_sync_schedules().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "Sync scheduler: failed to load schedules");
                return Vec::new();
            }
        };

        let mut outcomes = Vec::new();
        for sched in schedules {
            let cron = match CronSchedule::parse(&sched.cron_expr) {
                Ok(c) => c,
                Err(e) => {
                    let _ = self
                        .store
                        .record_sync_schedule_result(&sched.id, "failed", None, Some(&e), true)
                        .await;
                    outcomes.push(ScheduledRunOutcome::Failed { schedule_id: sched.id, error: e });
                    continue;
                }
            };
            let next = cron.next_after(now);
            match sched.next_run_at {
                None => {
                    let _ = self
                        .store
                        .set_sync_schedule_next_run(&sched.id, sched.revision, next)
                        .await;
                }
                Some(due) if due <= now => {
                    match self
                        .store
                        .claim_sync_schedule_run(&sched.id, sched.revision, next, now)
                        .await
                    {
                        Ok(true) => outcomes.push(self.execute(&sched).await),
                        Ok(false) => {} // Another replica claimed it, or it was edited.
                        Err(e) => {
                            tracing::warn!(error = %e, schedule = %sched.id, "Sync scheduler: claim failed")
                        }
                    }
                }
                Some(_) => {}
            }
        }
        outcomes
    }

    async fn execute(&self, sched: &SyncScheduleRecord) -> ScheduledRunOutcome {
        // Run as the person who created the schedule so Pulp's RBAC still applies.
        let auth = UpstreamAuth::UserContext {
            username: sched.owner_username.clone(),
            basic_password: None,
        };

        // Don't pile up tasks: skip this run if the previous scheduled sync is still going.
        if let Some(prev) = sched.last_task_href.as_deref().filter(|h| !h.is_empty()) {
            if let Ok(task) = self.pulp.get_task_by_href(prev, &auth).await {
                let state = task.state.as_deref().unwrap_or("");
                if matches!(state, "waiting" | "running" | "canceling") {
                    let reason = "Skipped because the previous sync is still running.".to_string();
                    let _ = self
                        .store
                        .record_sync_schedule_result(&sched.id, "skipped", None, Some(&reason), false)
                        .await;
                    return ScheduledRunOutcome::Skipped { schedule_id: sched.id.clone(), reason };
                }
            }
        }

        let result = self
            .pulp
            .sync_repository(&sched.repo_href, sched.remote_href.as_deref(), sched.mirror, &auth)
            .await;

        match result {
            Ok(resp) => {
                let task_href = resp.get("task").and_then(Value::as_str).map(str::to_string);
                let msg = task_href
                    .as_deref()
                    .map(|h| format!("Started task {}", id_from_href(h)));
                let _ = self
                    .store
                    .record_sync_schedule_result(&sched.id, "started", task_href.as_deref(), msg.as_deref(), false)
                    .await;
                self.audit(sched, "ok", task_href.as_deref().map(id_from_href)).await;
                ScheduledRunOutcome::Started { schedule_id: sched.id.clone(), task_href }
            }
            Err(err) => {
                // A 404 means the repository (or its sync endpoint) is gone; pause the schedule.
                let (msg, disable) = match &err {
                    AppError::Upstream(404, _) => (
                        "The repository or its sync endpoint no longer exists, so this schedule was paused.".to_string(),
                        true,
                    ),
                    AppError::Upstream(code, body) => (format!("Pulp returned HTTP {code}: {body}"), false),
                    other => (other.to_string(), false),
                };
                let msg: String = msg.chars().take(500).collect();
                let _ = self
                    .store
                    .record_sync_schedule_result(&sched.id, "failed", None, Some(&msg), disable)
                    .await;
                self.audit(sched, "error", Some(msg.clone())).await;
                tracing::warn!(schedule = %sched.id, repo = %sched.repo_href, error = %msg, "Scheduled sync failed");
                ScheduledRunOutcome::Failed { schedule_id: sched.id.clone(), error: msg }
            }
        }
    }

    async fn audit(&self, sched: &SyncScheduleRecord, status: &str, details: Option<String>) {
        let _ = self
            .store
            .record_audit(NewAuditLog {
                actor_username: sched.owner_username.clone(),
                auth_source: "scheduler".to_string(),
                action: "repo:sync:scheduled".to_string(),
                resource: sched.repo_href.clone(),
                status: status.to_string(),
                details,
            })
            .await;
    }
}
