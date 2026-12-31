-- Scheduled (cron) repository syncs (SQLite)

CREATE TABLE IF NOT EXISTS sync_schedules (
    id              TEXT PRIMARY KEY,
    plugin          TEXT NOT NULL,
    flavor          TEXT NOT NULL,
    repo_id         TEXT NOT NULL,
    repo_href       TEXT NOT NULL,
    repo_name       TEXT NOT NULL,
    remote_href     TEXT,
    mirror          INTEGER NOT NULL DEFAULT 0,
    cron_expr       TEXT NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 1,
    owner_username  TEXT NOT NULL,
    next_run_at     TEXT,
    last_run_at     TEXT,
    last_status     TEXT,
    last_task_href  TEXT,
    last_message    TEXT,
    revision        INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_schedules_repo ON sync_schedules (plugin, flavor, repo_id);
CREATE INDEX IF NOT EXISTS idx_sync_schedules_enabled ON sync_schedules (enabled);
