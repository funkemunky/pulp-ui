use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub pulp_username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub auth_method: String,
    pub csrf_token: String,
    pub encrypted_credentials: Option<String>,
    pub oidc_id_token: Option<String>,
    pub active_domain: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct NewSession {
    pub id: String,
    pub pulp_username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub auth_method: String,
    pub csrf_token: String,
    pub encrypted_credentials: Option<String>,
    pub oidc_id_token: Option<String>,
    pub active_domain: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct OidcAuthStateRecord {
    pub state: String,
    pub nonce: String,
    pub pkce_verifier: String,
    pub redirect_after: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub key_prefix: String,
    #[serde(skip_serializing)]
    pub key_hash: String,
    pub pulp_username: String,
    pub created_by: String,
    pub scopes: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl ApiKeyRecord {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }

    pub fn is_expired(&self) -> bool {
        self.expires_at.map(|e| e <= Utc::now()).unwrap_or(false)
    }

    pub fn is_active(&self) -> bool {
        !self.is_revoked() && !self.is_expired()
    }

    pub fn status_label(&self) -> &'static str {
        if self.is_revoked() {
            "revoked"
        } else if self.is_expired() {
            "expired"
        } else {
            "active"
        }
    }

    pub fn scope_list(&self) -> Vec<String> {
        self.scopes
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

#[derive(Clone, Debug)]
pub struct NewApiKey {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub key_prefix: String,
    pub key_hash: String,
    pub pulp_username: String,
    pub created_by: String,
    pub scopes: String,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub actor_username: String,
    pub auth_source: String,
    pub action: String,
    pub resource: String,
    pub status: String,
    pub details: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct NewAuditLog {
    pub actor_username: String,
    pub auth_source: String,
    pub action: String,
    pub resource: String,
    pub status: String,
    pub details: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppSettingRecord {
    pub key: String,
    pub value_json: String,
    pub updated_by: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncScheduleRecord {
    pub id: String,
    pub plugin: String,
    pub flavor: String,
    pub repo_id: String,
    pub repo_href: String,
    pub repo_name: String,
    pub remote_href: Option<String>,
    pub mirror: bool,
    pub cron_expr: String,
    pub enabled: bool,
    pub owner_username: String,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_task_href: Option<String>,
    pub last_message: Option<String>,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct NewSyncSchedule {
    pub plugin: String,
    pub flavor: String,
    pub repo_id: String,
    pub repo_href: String,
    pub repo_name: String,
    pub remote_href: Option<String>,
    pub mirror: bool,
    pub cron_expr: String,
    pub owner_username: String,
    pub next_run_at: Option<DateTime<Utc>>,
}
