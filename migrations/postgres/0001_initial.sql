-- Initial schema for pulp-ui (PostgreSQL)

CREATE TABLE IF NOT EXISTS sessions (
    id                    TEXT PRIMARY KEY,
    pulp_username         TEXT NOT NULL,
    email                 TEXT,
    display_name          TEXT,
    is_admin              BOOLEAN NOT NULL DEFAULT FALSE,
    auth_method           TEXT NOT NULL,
    csrf_token            TEXT NOT NULL,
    encrypted_credentials TEXT,
    oidc_id_token         TEXT,
    active_domain         TEXT NOT NULL DEFAULT 'default',
    created_at            TIMESTAMPTZ NOT NULL,
    expires_at            TIMESTAMPTZ NOT NULL,
    last_seen_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(pulp_username);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS oidc_auth_states (
    state          TEXT PRIMARY KEY,
    nonce          TEXT NOT NULL,
    pkce_verifier  TEXT NOT NULL,
    redirect_after TEXT,
    created_at     TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oidc_states_expires_at ON oidc_auth_states(expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    description   TEXT,
    key_prefix    TEXT NOT NULL UNIQUE,
    key_hash      TEXT NOT NULL,
    pulp_username TEXT NOT NULL,
    created_by    TEXT NOT NULL,
    scopes        TEXT NOT NULL,
    expires_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(key_prefix);
CREATE INDEX IF NOT EXISTS idx_api_keys_username ON api_keys(pulp_username);

CREATE TABLE IF NOT EXISTS audit_logs (
    id             TEXT PRIMARY KEY,
    actor_username TEXT NOT NULL,
    auth_source    TEXT NOT NULL,
    action         TEXT NOT NULL,
    resource       TEXT NOT NULL,
    status         TEXT NOT NULL,
    details        TEXT,
    created_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_username);
