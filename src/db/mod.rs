pub mod models;

use std::str::FromStr;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{PgPool, Row, SqlitePool};
use uuid::Uuid;

pub use models::*;

#[derive(Clone)]
pub enum Db {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

#[derive(Clone)]
pub struct Store {
    db: Db,
}

impl Store {
    pub async fn connect(database_url: &str) -> Result<Self> {
        let lower = database_url.trim().to_ascii_lowercase();
        let db = if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
            let options = PgConnectOptions::from_str(database_url)
                .context("Invalid PostgreSQL DATABASE_URL")?;
            let pool = PgPoolOptions::new()
                .max_connections(20)
                .connect_with(options)
                .await
                .context("Failed to connect to PostgreSQL database")?;
            sqlx::migrate!("./migrations/postgres")
                .run(&pool)
                .await
                .context("Failed to run PostgreSQL migrations")?;
            tracing::info!("Connected to PostgreSQL database and applied migrations");
            Db::Postgres(pool)
        } else {
            let is_memory = lower.contains(":memory:");
            let options = SqliteConnectOptions::from_str(database_url)
                .context("Invalid SQLite DATABASE_URL")?
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(if is_memory {
                    SqliteJournalMode::Memory
                } else {
                    SqliteJournalMode::Wal
                });
            let pool = SqlitePoolOptions::new()
                .max_connections(if is_memory { 1 } else { 8 })
                .connect_with(options)
                .await
                .context("Failed to connect to SQLite database")?;
            sqlx::migrate!("./migrations/sqlite")
                .run(&pool)
                .await
                .context("Failed to run SQLite migrations")?;
            tracing::info!(memory = is_memory, "Connected to SQLite database and applied migrations");
            Db::Sqlite(pool)
        };
        Ok(Self { db })
    }

    pub fn backend_name(&self) -> &'static str {
        match &self.db {
            Db::Sqlite(_) => "sqlite",
            Db::Postgres(_) => "postgres",
        }
    }

    pub async fn ping(&self) -> Result<()> {
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("SELECT 1").execute(pool).await?;
            }
            Db::Postgres(pool) => {
                sqlx::query("SELECT 1").execute(pool).await?;
            }
        }
        Ok(())
    }

    // ---- Sessions ----

    pub async fn create_session(&self, s: NewSession) -> Result<SessionRecord> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO sessions (id, pulp_username, email, display_name, is_admin, auth_method, csrf_token, encrypted_credentials, oidc_id_token, active_domain, created_at, expires_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                )
                .bind(&s.id)
                .bind(&s.pulp_username)
                .bind(&s.email)
                .bind(&s.display_name)
                .bind(if s.is_admin { 1i64 } else { 0i64 })
                .bind(&s.auth_method)
                .bind(&s.csrf_token)
                .bind(&s.encrypted_credentials)
                .bind(&s.oidc_id_token)
                .bind(&s.active_domain)
                .bind(now.to_rfc3339())
                .bind(s.expires_at.to_rfc3339())
                .bind(now.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO sessions (id, pulp_username, email, display_name, is_admin, auth_method, csrf_token, encrypted_credentials, oidc_id_token, active_domain, created_at, expires_at, last_seen_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
                )
                .bind(&s.id)
                .bind(&s.pulp_username)
                .bind(&s.email)
                .bind(&s.display_name)
                .bind(s.is_admin)
                .bind(&s.auth_method)
                .bind(&s.csrf_token)
                .bind(&s.encrypted_credentials)
                .bind(&s.oidc_id_token)
                .bind(&s.active_domain)
                .bind(now)
                .bind(s.expires_at)
                .bind(now)
                .execute(pool)
                .await?;
            }
        }
        Ok(SessionRecord {
            id: s.id,
            pulp_username: s.pulp_username,
            email: s.email,
            display_name: s.display_name,
            is_admin: s.is_admin,
            auth_method: s.auth_method,
            csrf_token: s.csrf_token,
            encrypted_credentials: s.encrypted_credentials,
            oidc_id_token: s.oidc_id_token,
            active_domain: s.active_domain,
            created_at: now,
            expires_at: s.expires_at,
            last_seen_at: now,
        })
    }

    pub async fn get_session(&self, id: &str) -> Result<Option<SessionRecord>> {
        let maybe = match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT id, pulp_username, email, display_name, is_admin, auth_method, csrf_token, encrypted_credentials, oidc_id_token, active_domain, created_at, expires_at, last_seen_at
                     FROM sessions WHERE id = ?1",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?;
                row.map(map_session_sqlite).transpose()?
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, pulp_username, email, display_name, is_admin, auth_method, csrf_token, encrypted_credentials, oidc_id_token, active_domain, created_at, expires_at, last_seen_at
                     FROM sessions WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?;
                row.map(map_session_pg)
            }
        };

        if let Some(ref sess) = maybe {
            if sess.expires_at <= Utc::now() {
                let _ = self.delete_session(id).await;
                return Ok(None);
            }
        }
        Ok(maybe)
    }

    pub async fn touch_session(&self, id: &str) -> Result<()> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("UPDATE sessions SET last_seen_at = ?1 WHERE id = ?2")
                    .bind(now.to_rfc3339())
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query("UPDATE sessions SET last_seen_at = $1 WHERE id = $2")
                    .bind(now)
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn update_session_domain(&self, id: &str, domain: &str) -> Result<()> {
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("UPDATE sessions SET active_domain = ?1 WHERE id = ?2")
                    .bind(domain)
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query("UPDATE sessions SET active_domain = $1 WHERE id = $2")
                    .bind(domain)
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn delete_session(&self, id: &str) -> Result<()> {
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("DELETE FROM sessions WHERE id = ?1")
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query("DELETE FROM sessions WHERE id = $1")
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn purge_expired_sessions(&self) -> Result<u64> {
        let now = Utc::now();
        let affected = match &self.db {
            Db::Sqlite(pool) => {
                let r1 = sqlx::query("DELETE FROM sessions WHERE expires_at <= ?1")
                    .bind(now.to_rfc3339())
                    .execute(pool)
                    .await?;
                let r2 = sqlx::query("DELETE FROM oidc_auth_states WHERE expires_at <= ?1")
                    .bind(now.to_rfc3339())
                    .execute(pool)
                    .await?;
                r1.rows_affected() + r2.rows_affected()
            }
            Db::Postgres(pool) => {
                let r1 = sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
                    .bind(now)
                    .execute(pool)
                    .await?;
                let r2 = sqlx::query("DELETE FROM oidc_auth_states WHERE expires_at <= $1")
                    .bind(now)
                    .execute(pool)
                    .await?;
                r1.rows_affected() + r2.rows_affected()
            }
        };
        Ok(affected)
    }

    // ---- OIDC Auth States ----

    pub async fn create_oidc_state(&self, s: OidcAuthStateRecord) -> Result<()> {
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO oidc_auth_states (state, nonce, pkce_verifier, redirect_after, created_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .bind(&s.state)
                .bind(&s.nonce)
                .bind(&s.pkce_verifier)
                .bind(&s.redirect_after)
                .bind(s.created_at.to_rfc3339())
                .bind(s.expires_at.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO oidc_auth_states (state, nonce, pkce_verifier, redirect_after, created_at, expires_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(&s.state)
                .bind(&s.nonce)
                .bind(&s.pkce_verifier)
                .bind(&s.redirect_after)
                .bind(s.created_at)
                .bind(s.expires_at)
                .execute(pool)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn consume_oidc_state(&self, state: &str) -> Result<Option<OidcAuthStateRecord>> {
        let maybe = match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT state, nonce, pkce_verifier, redirect_after, created_at, expires_at
                     FROM oidc_auth_states WHERE state = ?1",
                )
                .bind(state)
                .fetch_optional(pool)
                .await?;
                sqlx::query("DELETE FROM oidc_auth_states WHERE state = ?1")
                    .bind(state)
                    .execute(pool)
                    .await?;
                row.map(|r| -> Result<OidcAuthStateRecord> {
                    Ok(OidcAuthStateRecord {
                        state: r.get("state"),
                        nonce: r.get("nonce"),
                        pkce_verifier: r.get("pkce_verifier"),
                        redirect_after: r.get("redirect_after"),
                        created_at: parse_ts(&r.get::<String, _>("created_at"))?,
                        expires_at: parse_ts(&r.get::<String, _>("expires_at"))?,
                    })
                })
                .transpose()?
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(
                    "DELETE FROM oidc_auth_states WHERE state = $1
                     RETURNING state, nonce, pkce_verifier, redirect_after, created_at, expires_at",
                )
                .bind(state)
                .fetch_optional(pool)
                .await?;
                row.map(|r| OidcAuthStateRecord {
                    state: r.get("state"),
                    nonce: r.get("nonce"),
                    pkce_verifier: r.get("pkce_verifier"),
                    redirect_after: r.get("redirect_after"),
                    created_at: r.get("created_at"),
                    expires_at: r.get("expires_at"),
                })
            }
        };

        Ok(maybe.filter(|rec| rec.expires_at > Utc::now()))
    }

    // ---- API Keys ----

    pub async fn create_api_key(&self, k: NewApiKey) -> Result<ApiKeyRecord> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO api_keys (id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .bind(&k.id)
                .bind(&k.name)
                .bind(&k.description)
                .bind(&k.key_prefix)
                .bind(&k.key_hash)
                .bind(&k.pulp_username)
                .bind(&k.created_by)
                .bind(&k.scopes)
                .bind(k.expires_at.map(|d| d.to_rfc3339()))
                .bind(now.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO api_keys (id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                )
                .bind(&k.id)
                .bind(&k.name)
                .bind(&k.description)
                .bind(&k.key_prefix)
                .bind(&k.key_hash)
                .bind(&k.pulp_username)
                .bind(&k.created_by)
                .bind(&k.scopes)
                .bind(k.expires_at)
                .bind(now)
                .execute(pool)
                .await?;
            }
        }
        Ok(ApiKeyRecord {
            id: k.id,
            name: k.name,
            description: k.description,
            key_prefix: k.key_prefix,
            key_hash: k.key_hash,
            pulp_username: k.pulp_username,
            created_by: k.created_by,
            scopes: k.scopes,
            expires_at: k.expires_at,
            last_used_at: None,
            revoked_at: None,
            created_at: now,
        })
    }

    pub async fn find_api_key_by_prefix(&self, prefix: &str) -> Result<Option<ApiKeyRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE key_prefix = ?1",
                )
                .bind(prefix)
                .fetch_optional(pool)
                .await?;
                row.map(map_api_key_sqlite).transpose()
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE key_prefix = $1",
                )
                .bind(prefix)
                .fetch_optional(pool)
                .await?;
                Ok(row.map(map_api_key_pg))
            }
        }
    }

    pub async fn get_api_key(&self, id: &str) -> Result<Option<ApiKeyRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE id = ?1",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?;
                row.map(map_api_key_sqlite).transpose()
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE id = $1",
                )
                .bind(id)
                .fetch_optional(pool)
                .await?;
                Ok(row.map(map_api_key_pg))
            }
        }
    }

    pub async fn list_api_keys_for_user(&self, username: &str) -> Result<Vec<ApiKeyRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let rows = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE pulp_username = ?1 ORDER BY created_at DESC",
                )
                .bind(username)
                .fetch_all(pool)
                .await?;
                rows.into_iter().map(map_api_key_sqlite).collect()
            }
            Db::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys WHERE pulp_username = $1 ORDER BY created_at DESC",
                )
                .bind(username)
                .fetch_all(pool)
                .await?;
                Ok(rows.into_iter().map(map_api_key_pg).collect())
            }
        }
    }

    pub async fn list_all_api_keys(&self) -> Result<Vec<ApiKeyRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let rows = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys ORDER BY created_at DESC",
                )
                .fetch_all(pool)
                .await?;
                rows.into_iter().map(map_api_key_sqlite).collect()
            }
            Db::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT id, name, description, key_prefix, key_hash, pulp_username, created_by, scopes, expires_at, last_used_at, revoked_at, created_at
                     FROM api_keys ORDER BY created_at DESC",
                )
                .fetch_all(pool)
                .await?;
                Ok(rows.into_iter().map(map_api_key_pg).collect())
            }
        }
    }

    pub async fn revoke_api_key(&self, id: &str) -> Result<bool> {
        let now = Utc::now();
        let affected = match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("UPDATE api_keys SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL")
                    .bind(now.to_rfc3339())
                    .bind(id)
                    .execute(pool)
                    .await?
                    .rows_affected()
            }
            Db::Postgres(pool) => {
                sqlx::query("UPDATE api_keys SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL")
                    .bind(now)
                    .bind(id)
                    .execute(pool)
                    .await?
                    .rows_affected()
            }
        };
        Ok(affected > 0)
    }

    pub async fn delete_api_key(&self, id: &str) -> Result<bool> {
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query("DELETE FROM api_keys WHERE id = ?1")
                .bind(id)
                .execute(pool)
                .await?
                .rows_affected(),
            Db::Postgres(pool) => sqlx::query("DELETE FROM api_keys WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    pub async fn touch_api_key_used(&self, id: &str) -> Result<()> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query("UPDATE api_keys SET last_used_at = ?1 WHERE id = ?2")
                    .bind(now.to_rfc3339())
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query("UPDATE api_keys SET last_used_at = $1 WHERE id = $2")
                    .bind(now)
                    .bind(id)
                    .execute(pool)
                    .await?;
            }
        }
        Ok(())
    }

    // ---- Audit Logs ----

    pub async fn record_audit(&self, entry: NewAuditLog) -> Result<()> {
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO audit_logs (id, actor_username, auth_source, action, resource, status, details, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )
                .bind(&id)
                .bind(&entry.actor_username)
                .bind(&entry.auth_source)
                .bind(&entry.action)
                .bind(&entry.resource)
                .bind(&entry.status)
                .bind(&entry.details)
                .bind(now.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO audit_logs (id, actor_username, auth_source, action, resource, status, details, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(&id)
                .bind(&entry.actor_username)
                .bind(&entry.auth_source)
                .bind(&entry.action)
                .bind(&entry.resource)
                .bind(&entry.status)
                .bind(&entry.details)
                .bind(now)
                .execute(pool)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn list_recent_audits(&self, limit: i64) -> Result<Vec<AuditLogRecord>> {
        let limit = limit.clamp(1, 500);
        match &self.db {
            Db::Sqlite(pool) => {
                let rows = sqlx::query(
                    "SELECT id, actor_username, auth_source, action, resource, status, details, created_at
                     FROM audit_logs ORDER BY created_at DESC LIMIT ?1",
                )
                .bind(limit)
                .fetch_all(pool)
                .await?;
                rows.into_iter()
                    .map(|r| -> Result<AuditLogRecord> {
                        Ok(AuditLogRecord {
                            id: r.get("id"),
                            actor_username: r.get("actor_username"),
                            auth_source: r.get("auth_source"),
                            action: r.get("action"),
                            resource: r.get("resource"),
                            status: r.get("status"),
                            details: r.get("details"),
                            created_at: parse_ts(&r.get::<String, _>("created_at"))?,
                        })
                    })
                    .collect()
            }
            Db::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT id, actor_username, auth_source, action, resource, status, details, created_at
                     FROM audit_logs ORDER BY created_at DESC LIMIT $1",
                )
                .bind(limit)
                .fetch_all(pool)
                .await?;
                Ok(rows
                    .into_iter()
                    .map(|r| AuditLogRecord {
                        id: r.get("id"),
                        actor_username: r.get("actor_username"),
                        auth_source: r.get("auth_source"),
                        action: r.get("action"),
                        resource: r.get("resource"),
                        status: r.get("status"),
                        details: r.get("details"),
                        created_at: r.get("created_at"),
                    })
                    .collect())
            }
        }
    }

    // ---- Runtime App Settings ----

    pub async fn get_app_setting(&self, key: &str) -> Result<Option<AppSettingRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT key, value_json, updated_by, updated_at FROM app_settings WHERE key = ?1",
                )
                .bind(key)
                .fetch_optional(pool)
                .await?;
                row.map(|r| -> Result<AppSettingRecord> {
                    Ok(AppSettingRecord {
                        key: r.get("key"),
                        value_json: r.get("value_json"),
                        updated_by: r.get("updated_by"),
                        updated_at: parse_ts(&r.get::<String, _>("updated_at"))?,
                    })
                })
                .transpose()
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT key, value_json, updated_by, updated_at FROM app_settings WHERE key = $1",
                )
                .bind(key)
                .fetch_optional(pool)
                .await?;
                Ok(row.map(|r| AppSettingRecord {
                    key: r.get("key"),
                    value_json: r.get("value_json"),
                    updated_by: r.get("updated_by"),
                    updated_at: r.get("updated_at"),
                }))
            }
        }
    }

    pub async fn upsert_app_setting(
        &self,
        key: &str,
        value_json: &str,
        updated_by: &str,
    ) -> Result<AppSettingRecord> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO app_settings (key, value_json, updated_by, updated_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(key) DO UPDATE SET
                         value_json = excluded.value_json,
                         updated_by = excluded.updated_by,
                         updated_at = excluded.updated_at",
                )
                .bind(key)
                .bind(value_json)
                .bind(updated_by)
                .bind(now.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO app_settings (key, value_json, updated_by, updated_at)
                     VALUES ($1, $2, $3, $4)
                     ON CONFLICT(key) DO UPDATE SET
                         value_json = EXCLUDED.value_json,
                         updated_by = EXCLUDED.updated_by,
                         updated_at = EXCLUDED.updated_at",
                )
                .bind(key)
                .bind(value_json)
                .bind(updated_by)
                .bind(now)
                .execute(pool)
                .await?;
            }
        }
        Ok(AppSettingRecord {
            key: key.to_string(),
            value_json: value_json.to_string(),
            updated_by: updated_by.to_string(),
            updated_at: now,
        })
    }

    pub async fn delete_app_setting(&self, key: &str) -> Result<bool> {
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query("DELETE FROM app_settings WHERE key = ?1")
                .bind(key)
                .execute(pool)
                .await?
                .rows_affected(),
            Db::Postgres(pool) => sqlx::query("DELETE FROM app_settings WHERE key = $1")
                .bind(key)
                .execute(pool)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    // ---- Scheduled repository syncs ----

    pub async fn create_sync_schedule(&self, n: NewSyncSchedule) -> Result<SyncScheduleRecord> {
        let now = Utc::now();
        let id = Uuid::new_v4().to_string();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO sync_schedules (id, plugin, flavor, repo_id, repo_href, repo_name, remote_href, mirror, cron_expr, enabled, owner_username, next_run_at, revision, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, 0, ?12, ?12)",
                )
                .bind(&id)
                .bind(&n.plugin)
                .bind(&n.flavor)
                .bind(&n.repo_id)
                .bind(&n.repo_href)
                .bind(&n.repo_name)
                .bind(&n.remote_href)
                .bind(if n.mirror { 1i64 } else { 0i64 })
                .bind(&n.cron_expr)
                .bind(&n.owner_username)
                .bind(n.next_run_at.map(|d| d.to_rfc3339()))
                .bind(now.to_rfc3339())
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO sync_schedules (id, plugin, flavor, repo_id, repo_href, repo_name, remote_href, mirror, cron_expr, enabled, owner_username, next_run_at, revision, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, $10, $11, 0, $12, $12)",
                )
                .bind(&id)
                .bind(&n.plugin)
                .bind(&n.flavor)
                .bind(&n.repo_id)
                .bind(&n.repo_href)
                .bind(&n.repo_name)
                .bind(&n.remote_href)
                .bind(n.mirror)
                .bind(&n.cron_expr)
                .bind(&n.owner_username)
                .bind(n.next_run_at)
                .bind(now)
                .execute(pool)
                .await?;
            }
        }
        Ok(SyncScheduleRecord {
            id,
            plugin: n.plugin,
            flavor: n.flavor,
            repo_id: n.repo_id,
            repo_href: n.repo_href,
            repo_name: n.repo_name,
            remote_href: n.remote_href,
            mirror: n.mirror,
            cron_expr: n.cron_expr,
            enabled: true,
            owner_username: n.owner_username,
            next_run_at: n.next_run_at,
            last_run_at: None,
            last_status: None,
            last_task_href: None,
            last_message: None,
            revision: 0,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn get_sync_schedule(&self, id: &str) -> Result<Option<SyncScheduleRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let row = sqlx::query(&format!("SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE id = ?1"))
                    .bind(id)
                    .fetch_optional(pool)
                    .await?;
                row.map(map_sync_schedule_sqlite).transpose()
            }
            Db::Postgres(pool) => {
                let row = sqlx::query(&format!("SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE id = $1"))
                    .bind(id)
                    .fetch_optional(pool)
                    .await?;
                Ok(row.map(map_sync_schedule_pg))
            }
        }
    }

    /// Schedules attached to one repository, oldest first.
    pub async fn list_sync_schedules_for_repo(
        &self,
        plugin: &str,
        flavor: &str,
        repo_id: &str,
    ) -> Result<Vec<SyncScheduleRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let rows = sqlx::query(&format!(
                    "SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE plugin = ?1 AND flavor = ?2 AND repo_id = ?3 ORDER BY created_at ASC"
                ))
                .bind(plugin)
                .bind(flavor)
                .bind(repo_id)
                .fetch_all(pool)
                .await?;
                rows.into_iter().map(map_sync_schedule_sqlite).collect()
            }
            Db::Postgres(pool) => {
                let rows = sqlx::query(&format!(
                    "SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE plugin = $1 AND flavor = $2 AND repo_id = $3 ORDER BY created_at ASC"
                ))
                .bind(plugin)
                .bind(flavor)
                .bind(repo_id)
                .fetch_all(pool)
                .await?;
                Ok(rows.into_iter().map(map_sync_schedule_pg).collect())
            }
        }
    }

    pub async fn list_enabled_sync_schedules(&self) -> Result<Vec<SyncScheduleRecord>> {
        match &self.db {
            Db::Sqlite(pool) => {
                let rows = sqlx::query(&format!(
                    "SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE enabled = 1"
                ))
                .fetch_all(pool)
                .await?;
                rows.into_iter().map(map_sync_schedule_sqlite).collect()
            }
            Db::Postgres(pool) => {
                let rows = sqlx::query(&format!(
                    "SELECT {SYNC_SCHEDULE_COLUMNS} FROM sync_schedules WHERE enabled = TRUE"
                ))
                .fetch_all(pool)
                .await?;
                Ok(rows.into_iter().map(map_sync_schedule_pg).collect())
            }
        }
    }

    /// Pause or resume a schedule. Resuming sets a fresh `next_run_at` so missed runs are skipped.
    pub async fn set_sync_schedule_enabled(
        &self,
        id: &str,
        enabled: bool,
        next_run_at: Option<DateTime<Utc>>,
    ) -> Result<bool> {
        let now = Utc::now();
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query(
                "UPDATE sync_schedules SET enabled = ?1, next_run_at = ?2, revision = revision + 1, updated_at = ?3 WHERE id = ?4",
            )
            .bind(if enabled { 1i64 } else { 0i64 })
            .bind(next_run_at.map(|d| d.to_rfc3339()))
            .bind(now.to_rfc3339())
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected(),
            Db::Postgres(pool) => sqlx::query(
                "UPDATE sync_schedules SET enabled = $1, next_run_at = $2, revision = revision + 1, updated_at = $3 WHERE id = $4",
            )
            .bind(enabled)
            .bind(next_run_at)
            .bind(now)
            .bind(id)
            .execute(pool)
            .await?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    pub async fn delete_sync_schedule(&self, id: &str) -> Result<bool> {
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query("DELETE FROM sync_schedules WHERE id = ?1")
                .bind(id)
                .execute(pool)
                .await?
                .rows_affected(),
            Db::Postgres(pool) => sqlx::query("DELETE FROM sync_schedules WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await?
                .rows_affected(),
        };
        Ok(affected > 0)
    }

    pub async fn delete_sync_schedules_for_repo(
        &self,
        plugin: &str,
        flavor: &str,
        repo_id: &str,
    ) -> Result<u64> {
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query(
                "DELETE FROM sync_schedules WHERE plugin = ?1 AND flavor = ?2 AND repo_id = ?3",
            )
            .bind(plugin)
            .bind(flavor)
            .bind(repo_id)
            .execute(pool)
            .await?
            .rows_affected(),
            Db::Postgres(pool) => sqlx::query(
                "DELETE FROM sync_schedules WHERE plugin = $1 AND flavor = $2 AND repo_id = $3",
            )
            .bind(plugin)
            .bind(flavor)
            .bind(repo_id)
            .execute(pool)
            .await?
            .rows_affected(),
        };
        Ok(affected)
    }

    /// Atomically claim a due run. Only one replica wins the compare-and-set on `revision`,
    /// so a scheduled sync fires once even when several pods share the database.
    pub async fn claim_sync_schedule_run(
        &self,
        id: &str,
        expected_revision: i64,
        next_run_at: Option<DateTime<Utc>>,
        run_at: DateTime<Utc>,
    ) -> Result<bool> {
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query(
                "UPDATE sync_schedules SET next_run_at = ?1, last_run_at = ?2, last_status = 'running', last_message = NULL, revision = revision + 1, updated_at = ?2
                 WHERE id = ?3 AND revision = ?4 AND enabled = 1",
            )
            .bind(next_run_at.map(|d| d.to_rfc3339()))
            .bind(run_at.to_rfc3339())
            .bind(id)
            .bind(expected_revision)
            .execute(pool)
            .await?
            .rows_affected(),
            Db::Postgres(pool) => sqlx::query(
                "UPDATE sync_schedules SET next_run_at = $1, last_run_at = $2, last_status = 'running', last_message = NULL, revision = revision + 1, updated_at = $2
                 WHERE id = $3 AND revision = $4 AND enabled = TRUE",
            )
            .bind(next_run_at)
            .bind(run_at)
            .bind(id)
            .bind(expected_revision)
            .execute(pool)
            .await?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    /// Set `next_run_at` for a schedule that has none yet (no run is triggered).
    pub async fn set_sync_schedule_next_run(
        &self,
        id: &str,
        expected_revision: i64,
        next_run_at: Option<DateTime<Utc>>,
    ) -> Result<bool> {
        let now = Utc::now();
        let affected = match &self.db {
            Db::Sqlite(pool) => sqlx::query(
                "UPDATE sync_schedules SET next_run_at = ?1, revision = revision + 1, updated_at = ?2 WHERE id = ?3 AND revision = ?4",
            )
            .bind(next_run_at.map(|d| d.to_rfc3339()))
            .bind(now.to_rfc3339())
            .bind(id)
            .bind(expected_revision)
            .execute(pool)
            .await?
            .rows_affected(),
            Db::Postgres(pool) => sqlx::query(
                "UPDATE sync_schedules SET next_run_at = $1, revision = revision + 1, updated_at = $2 WHERE id = $3 AND revision = $4",
            )
            .bind(next_run_at)
            .bind(now)
            .bind(id)
            .bind(expected_revision)
            .execute(pool)
            .await?
            .rows_affected(),
        };
        Ok(affected > 0)
    }

    /// Record the outcome of a scheduled run. `disable` pauses the schedule (e.g. repository gone).
    pub async fn record_sync_schedule_result(
        &self,
        id: &str,
        status: &str,
        task_href: Option<&str>,
        message: Option<&str>,
        disable: bool,
    ) -> Result<()> {
        let now = Utc::now();
        match &self.db {
            Db::Sqlite(pool) => {
                sqlx::query(
                    "UPDATE sync_schedules SET last_status = ?1, last_task_href = COALESCE(?2, last_task_href), last_message = ?3,
                         enabled = CASE WHEN ?4 = 1 THEN 0 ELSE enabled END, updated_at = ?5
                     WHERE id = ?6",
                )
                .bind(status)
                .bind(task_href)
                .bind(message)
                .bind(if disable { 1i64 } else { 0i64 })
                .bind(now.to_rfc3339())
                .bind(id)
                .execute(pool)
                .await?;
            }
            Db::Postgres(pool) => {
                sqlx::query(
                    "UPDATE sync_schedules SET last_status = $1, last_task_href = COALESCE($2, last_task_href), last_message = $3,
                         enabled = CASE WHEN $4 THEN FALSE ELSE enabled END, updated_at = $5
                     WHERE id = $6",
                )
                .bind(status)
                .bind(task_href)
                .bind(message)
                .bind(disable)
                .bind(now)
                .bind(id)
                .execute(pool)
                .await?;
            }
        }
        Ok(())
    }
}

fn parse_ts(raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .with_context(|| format!("Invalid RFC3339 timestamp in DB: '{raw}'"))
}

fn parse_opt_ts(raw: Option<String>) -> Result<Option<DateTime<Utc>>> {
    raw.map(|s| parse_ts(&s)).transpose()
}

fn map_session_sqlite(r: SqliteRow) -> Result<SessionRecord> {
    Ok(SessionRecord {
        id: r.get("id"),
        pulp_username: r.get("pulp_username"),
        email: r.get("email"),
        display_name: r.get("display_name"),
        is_admin: r.get::<i64, _>("is_admin") != 0,
        auth_method: r.get("auth_method"),
        csrf_token: r.get("csrf_token"),
        encrypted_credentials: r.get("encrypted_credentials"),
        oidc_id_token: r.get("oidc_id_token"),
        active_domain: r.get("active_domain"),
        created_at: parse_ts(&r.get::<String, _>("created_at"))?,
        expires_at: parse_ts(&r.get::<String, _>("expires_at"))?,
        last_seen_at: parse_ts(&r.get::<String, _>("last_seen_at"))?,
    })
}

fn map_session_pg(r: PgRow) -> SessionRecord {
    SessionRecord {
        id: r.get("id"),
        pulp_username: r.get("pulp_username"),
        email: r.get("email"),
        display_name: r.get("display_name"),
        is_admin: r.get("is_admin"),
        auth_method: r.get("auth_method"),
        csrf_token: r.get("csrf_token"),
        encrypted_credentials: r.get("encrypted_credentials"),
        oidc_id_token: r.get("oidc_id_token"),
        active_domain: r.get("active_domain"),
        created_at: r.get("created_at"),
        expires_at: r.get("expires_at"),
        last_seen_at: r.get("last_seen_at"),
    }
}

fn map_api_key_sqlite(r: SqliteRow) -> Result<ApiKeyRecord> {
    Ok(ApiKeyRecord {
        id: r.get("id"),
        name: r.get("name"),
        description: r.get("description"),
        key_prefix: r.get("key_prefix"),
        key_hash: r.get("key_hash"),
        pulp_username: r.get("pulp_username"),
        created_by: r.get("created_by"),
        scopes: r.get("scopes"),
        expires_at: parse_opt_ts(r.get("expires_at"))?,
        last_used_at: parse_opt_ts(r.get("last_used_at"))?,
        revoked_at: parse_opt_ts(r.get("revoked_at"))?,
        created_at: parse_ts(&r.get::<String, _>("created_at"))?,
    })
}

fn map_api_key_pg(r: PgRow) -> ApiKeyRecord {
    ApiKeyRecord {
        id: r.get("id"),
        name: r.get("name"),
        description: r.get("description"),
        key_prefix: r.get("key_prefix"),
        key_hash: r.get("key_hash"),
        pulp_username: r.get("pulp_username"),
        created_by: r.get("created_by"),
        scopes: r.get("scopes"),
        expires_at: r.get("expires_at"),
        last_used_at: r.get("last_used_at"),
        revoked_at: r.get("revoked_at"),
        created_at: r.get("created_at"),
    }
}


const SYNC_SCHEDULE_COLUMNS: &str = "id, plugin, flavor, repo_id, repo_href, repo_name, remote_href, mirror, cron_expr, enabled, owner_username, next_run_at, last_run_at, last_status, last_task_href, last_message, revision, created_at, updated_at";

fn map_sync_schedule_sqlite(r: SqliteRow) -> Result<SyncScheduleRecord> {
    Ok(SyncScheduleRecord {
        id: r.get("id"),
        plugin: r.get("plugin"),
        flavor: r.get("flavor"),
        repo_id: r.get("repo_id"),
        repo_href: r.get("repo_href"),
        repo_name: r.get("repo_name"),
        remote_href: r.get("remote_href"),
        mirror: r.get::<i64, _>("mirror") != 0,
        cron_expr: r.get("cron_expr"),
        enabled: r.get::<i64, _>("enabled") != 0,
        owner_username: r.get("owner_username"),
        next_run_at: parse_opt_ts(r.get("next_run_at"))?,
        last_run_at: parse_opt_ts(r.get("last_run_at"))?,
        last_status: r.get("last_status"),
        last_task_href: r.get("last_task_href"),
        last_message: r.get("last_message"),
        revision: r.get("revision"),
        created_at: parse_ts(&r.get::<String, _>("created_at"))?,
        updated_at: parse_ts(&r.get::<String, _>("updated_at"))?,
    })
}

fn map_sync_schedule_pg(r: PgRow) -> SyncScheduleRecord {
    SyncScheduleRecord {
        id: r.get("id"),
        plugin: r.get("plugin"),
        flavor: r.get("flavor"),
        repo_id: r.get("repo_id"),
        repo_href: r.get("repo_href"),
        repo_name: r.get("repo_name"),
        remote_href: r.get("remote_href"),
        mirror: r.get("mirror"),
        cron_expr: r.get("cron_expr"),
        enabled: r.get("enabled"),
        owner_username: r.get("owner_username"),
        next_run_at: r.get("next_run_at"),
        last_run_at: r.get("last_run_at"),
        last_status: r.get("last_status"),
        last_task_href: r.get("last_task_href"),
        last_message: r.get("last_message"),
        revision: r.get("revision"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}
