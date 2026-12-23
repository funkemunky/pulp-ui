use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use axum::http::header::HeaderName;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::auth::crypto::{decrypt_string, encrypt_string, sha256_hex};
use crate::config::{Config, DockerTokenMode, PulpAuthMode};
use crate::db::Store;
use crate::error::{AppError, AppResult};

pub const SECURITY_SETTINGS_KEY: &str = "security_settings";
pub const DEFAULT_REALM_ORDER: [&str; 5] = [
    "oidc",
    "trusted_proxy",
    "pulp_basic",
    "api_keys",
    "docker_bearer",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RealmInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub status_detail: String,
}

#[derive(Clone)]
pub struct EffectiveSecuritySettings {
    pub realm_order: Vec<String>,
    pub api_keys_enabled: bool,

    // Upstream Pulp authentication & sessions
    pub pulp_auth_mode: PulpAuthMode,
    pub pulp_remote_user_header: String,
    pub pulp_proxy_shared_secret_header: Option<String>,
    pub pulp_proxy_shared_secret: Option<String>,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,

    // Local Pulp Basic login
    pub auth_enable_basic_login: bool,

    // Trusted reverse-proxy SSO
    pub auth_trust_proxy_headers: bool,
    pub auth_trust_proxy_user_header: String,
    pub auth_trust_proxy_email_header: String,
    pub auth_trust_proxy_groups_header: String,
    pub auth_trust_proxy_secret_header: Option<String>,
    pub auth_trust_proxy_secret: Option<String>,
    pub auth_proxy_logout_url: Option<String>,
    pub auth_allow_anonymous_browse: bool,

    // OpenID Connect (OIDC)
    pub oidc_enabled: bool,
    pub oidc_issuer_url: Option<String>,
    pub oidc_client_id: Option<String>,
    pub oidc_client_secret: Option<String>,
    pub oidc_redirect_url: String,
    pub oidc_scopes: Vec<String>,
    pub oidc_username_claim: String,
    pub oidc_groups_claim: String,
    pub oidc_admin_groups: Vec<String>,
    pub oidc_auto_provision_user: bool,
    pub oidc_button_label: String,

    // Docker Registry V2 & Bearer Token gateway
    pub docker_gateway_enabled: bool,
    pub docker_service_name: String,
    pub docker_token_mode: DockerTokenMode,
    pub docker_token_issuer: String,
    pub docker_token_ttl_seconds: u64,

    // Persistence metadata
    pub has_db_override: bool,
    pub updated_by: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for EffectiveSecuritySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EffectiveSecuritySettings")
            .field("realm_order", &self.realm_order)
            .field("api_keys_enabled", &self.api_keys_enabled)
            .field("pulp_auth_mode", &self.pulp_auth_mode)
            .field("pulp_remote_user_header", &self.pulp_remote_user_header)
            .field(
                "pulp_proxy_shared_secret",
                &self.pulp_proxy_shared_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_ttl_hours", &self.session_ttl_hours)
            .field("cookie_secure", &self.cookie_secure)
            .field("auth_enable_basic_login", &self.auth_enable_basic_login)
            .field("auth_trust_proxy_headers", &self.auth_trust_proxy_headers)
            .field(
                "auth_allow_anonymous_browse",
                &self.auth_allow_anonymous_browse,
            )
            .field(
                "auth_trust_proxy_secret",
                &self.auth_trust_proxy_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oidc_enabled", &self.oidc_enabled)
            .field("oidc_issuer_url", &self.oidc_issuer_url)
            .field("oidc_client_id", &self.oidc_client_id)
            .field(
                "oidc_client_secret",
                &self.oidc_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("docker_gateway_enabled", &self.docker_gateway_enabled)
            .field("docker_token_mode", &self.docker_token_mode)
            .field("has_db_override", &self.has_db_override)
            .finish()
    }
}

impl EffectiveSecuritySettings {
    pub fn from_config(config: &Config) -> Self {
        Self {
            realm_order: DEFAULT_REALM_ORDER.iter().map(|s| (*s).to_string()).collect(),
            api_keys_enabled: true,
            pulp_auth_mode: config.pulp_auth_mode,
            pulp_remote_user_header: config.pulp_remote_user_header.clone(),
            pulp_proxy_shared_secret_header: config.pulp_proxy_shared_secret_header.clone(),
            pulp_proxy_shared_secret: config.pulp_proxy_shared_secret.clone(),
            session_ttl_hours: config.session_ttl_hours,
            cookie_secure: config.cookie_secure,
            auth_enable_basic_login: config.auth_enable_basic_login,
            auth_trust_proxy_headers: config.auth_trust_proxy_headers,
            auth_trust_proxy_user_header: config.auth_trust_proxy_user_header.clone(),
            auth_trust_proxy_email_header: config.auth_trust_proxy_email_header.clone(),
            auth_trust_proxy_groups_header: config.auth_trust_proxy_groups_header.clone(),
            auth_trust_proxy_secret_header: config.auth_trust_proxy_secret_header.clone(),
            auth_trust_proxy_secret: config.auth_trust_proxy_secret.clone(),
            auth_proxy_logout_url: config.auth_proxy_logout_url.clone(),
            auth_allow_anonymous_browse: config.auth_allow_anonymous_browse,
            oidc_enabled: config.oidc_enabled,
            oidc_issuer_url: config.oidc_issuer_url.clone(),
            oidc_client_id: config.oidc_client_id.clone(),
            oidc_client_secret: config.oidc_client_secret.clone(),
            oidc_redirect_url: config.oidc_redirect_url.clone(),
            oidc_scopes: config.oidc_scopes.clone(),
            oidc_username_claim: config.oidc_username_claim.clone(),
            oidc_groups_claim: config.oidc_groups_claim.clone(),
            oidc_admin_groups: config.oidc_admin_groups.clone(),
            oidc_auto_provision_user: config.oidc_auto_provision_user,
            oidc_button_label: config.oidc_button_label.clone(),
            docker_gateway_enabled: config.docker_gateway_enabled,
            docker_service_name: config.docker_service_name.clone(),
            docker_token_mode: config.docker_token_mode,
            docker_token_issuer: config.docker_token_issuer.clone(),
            docker_token_ttl_seconds: config.docker_token_ttl_seconds,
            has_db_override: false,
            updated_by: None,
            updated_at: None,
        }
    }

    pub fn realms(&self) -> Vec<RealmInfo> {
        let mut out = Vec::with_capacity(DEFAULT_REALM_ORDER.len());
        for id in normalize_realm_order(&self.realm_order.join(",")) {
            let info = match id.as_str() {
                "oidc" => RealmInfo {
                    id,
                    name: "OpenID Connect (OIDC / SSO)".to_string(),
                    description: "Authorization Code + PKCE login against an external identity provider.".to_string(),
                    enabled: self.oidc_enabled,
                    status_detail: self
                        .oidc_issuer_url
                        .clone()
                        .unwrap_or_else(|| "Not configured".to_string()),
                },
                "trusted_proxy" => RealmInfo {
                    id,
                    name: "Trusted Proxy SSO Realm".to_string(),
                    description: "Accept authenticated user/email/group headers from a reverse proxy (e.g. oauth2-proxy).".to_string(),
                    enabled: self.auth_trust_proxy_headers,
                    status_detail: format!("Header: {}", self.auth_trust_proxy_user_header),
                },
                "pulp_basic" => RealmInfo {
                    id,
                    name: "Pulp Local Basic Realm".to_string(),
                    description: "Interactive username and password authentication verified against Pulp 3.".to_string(),
                    enabled: self.auth_enable_basic_login,
                    status_detail: format!("Upstream mode: {}", self.pulp_auth_mode.as_str()),
                },
                "api_keys" => RealmInfo {
                    id,
                    name: "API Key / User Token Realm".to_string(),
                    description: "Scoped Argon2id-hashed tokens (pui_...) via Bearer, X-API-Key, or HTTP Basic.".to_string(),
                    enabled: self.api_keys_enabled,
                    status_detail: "Scoped REST, content & CLI auth".to_string(),
                },
                "docker_bearer" => RealmInfo {
                    id,
                    name: "Docker Registry V2 Bearer Realm".to_string(),
                    description: "OCI /v2/ challenge & /token/ exchange for Docker, Podman, and Buildx.".to_string(),
                    enabled: self.docker_gateway_enabled,
                    status_detail: format!("mode: {} · {}", self.docker_token_mode.as_str(), self.docker_service_name),
                },
                _ => continue,
            };
            out.push(info);
        }
        out
    }

    pub fn oidc_fingerprint(&self) -> String {
        let raw = format!(
            "{}|{}|{}|{}",
            self.oidc_issuer_url.as_deref().unwrap_or(""),
            self.oidc_client_id.as_deref().unwrap_or(""),
            self.oidc_client_secret.as_deref().unwrap_or(""),
            self.oidc_redirect_url
        );
        sha256_hex(raw.as_bytes())
    }

    pub fn scopes_string(&self) -> String {
        self.oidc_scopes.join(" ")
    }

    pub fn admin_groups_string(&self) -> String {
        self.oidc_admin_groups.join(", ")
    }

    pub fn realm_order_csv(&self) -> String {
        normalize_realm_order(&self.realm_order.join(",")).join(",")
    }

    pub fn has_oidc_client_secret(&self) -> bool {
        self.oidc_client_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty())
    }

    pub fn has_pulp_proxy_secret(&self) -> bool {
        self.pulp_proxy_shared_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty())
    }

    pub fn has_trust_proxy_secret(&self) -> bool {
        self.auth_trust_proxy_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty())
    }
}

#[derive(Serialize, Deserialize)]
struct StoredSecuritySettings {
    realm_order: Vec<String>,
    api_keys_enabled: bool,
    pulp_auth_mode: String,
    pulp_remote_user_header: String,
    pulp_proxy_shared_secret_header: Option<String>,
    encrypted_pulp_proxy_shared_secret: Option<String>,
    session_ttl_hours: i64,
    cookie_secure: bool,
    auth_enable_basic_login: bool,
    auth_trust_proxy_headers: bool,
    auth_trust_proxy_user_header: String,
    auth_trust_proxy_email_header: String,
    auth_trust_proxy_groups_header: String,
    auth_trust_proxy_secret_header: Option<String>,
    encrypted_auth_trust_proxy_secret: Option<String>,
    auth_proxy_logout_url: Option<String>,
    #[serde(default)]
    auth_allow_anonymous_browse: Option<bool>,
    oidc_enabled: bool,
    oidc_issuer_url: Option<String>,
    oidc_client_id: Option<String>,
    encrypted_oidc_client_secret: Option<String>,
    oidc_redirect_url: String,
    oidc_scopes: Vec<String>,
    oidc_username_claim: String,
    oidc_groups_claim: String,
    oidc_admin_groups: Vec<String>,
    oidc_auto_provision_user: bool,
    oidc_button_label: String,
    docker_gateway_enabled: bool,
    docker_service_name: String,
    docker_token_mode: String,
    docker_token_issuer: String,
    docker_token_ttl_seconds: u64,
}

impl StoredSecuritySettings {
    fn from_effective(s: &EffectiveSecuritySettings, session_secret: &str) -> Result<Self> {
        let enc = |opt: &Option<String>| -> Result<Option<String>> {
            match opt.as_deref().filter(|v| !v.is_empty()) {
                Some(raw) => Ok(Some(encrypt_string(session_secret, raw)?)),
                None => Ok(None),
            }
        };

        Ok(Self {
            realm_order: normalize_realm_order(&s.realm_order.join(",")),
            api_keys_enabled: s.api_keys_enabled,
            pulp_auth_mode: s.pulp_auth_mode.as_str().to_string(),
            pulp_remote_user_header: s.pulp_remote_user_header.clone(),
            pulp_proxy_shared_secret_header: s.pulp_proxy_shared_secret_header.clone(),
            encrypted_pulp_proxy_shared_secret: enc(&s.pulp_proxy_shared_secret)?,
            session_ttl_hours: s.session_ttl_hours,
            cookie_secure: s.cookie_secure,
            auth_enable_basic_login: s.auth_enable_basic_login,
            auth_trust_proxy_headers: s.auth_trust_proxy_headers,
            auth_trust_proxy_user_header: s.auth_trust_proxy_user_header.clone(),
            auth_trust_proxy_email_header: s.auth_trust_proxy_email_header.clone(),
            auth_trust_proxy_groups_header: s.auth_trust_proxy_groups_header.clone(),
            auth_trust_proxy_secret_header: s.auth_trust_proxy_secret_header.clone(),
            encrypted_auth_trust_proxy_secret: enc(&s.auth_trust_proxy_secret)?,
            auth_proxy_logout_url: s.auth_proxy_logout_url.clone(),
            auth_allow_anonymous_browse: Some(s.auth_allow_anonymous_browse),
            oidc_enabled: s.oidc_enabled,
            oidc_issuer_url: s.oidc_issuer_url.clone(),
            oidc_client_id: s.oidc_client_id.clone(),
            encrypted_oidc_client_secret: enc(&s.oidc_client_secret)?,
            oidc_redirect_url: s.oidc_redirect_url.clone(),
            oidc_scopes: s.oidc_scopes.clone(),
            oidc_username_claim: s.oidc_username_claim.clone(),
            oidc_groups_claim: s.oidc_groups_claim.clone(),
            oidc_admin_groups: s.oidc_admin_groups.clone(),
            oidc_auto_provision_user: s.oidc_auto_provision_user,
            oidc_button_label: s.oidc_button_label.clone(),
            docker_gateway_enabled: s.docker_gateway_enabled,
            docker_service_name: s.docker_service_name.clone(),
            docker_token_mode: s.docker_token_mode.as_str().to_string(),
            docker_token_issuer: s.docker_token_issuer.clone(),
            docker_token_ttl_seconds: s.docker_token_ttl_seconds,
        })
    }

    fn into_effective(
        self,
        session_secret: &str,
        default_allow_anonymous_browse: bool,
        updated_by: String,
        updated_at: DateTime<Utc>,
    ) -> Result<EffectiveSecuritySettings> {
        let dec = |opt: Option<String>| -> Result<Option<String>> {
            match opt.as_deref().filter(|v| !v.is_empty()) {
                Some(cipher) => Ok(Some(decrypt_string(session_secret, cipher)?)),
                None => Ok(None),
            }
        };

        Ok(EffectiveSecuritySettings {
            realm_order: normalize_realm_order(&self.realm_order.join(",")),
            api_keys_enabled: self.api_keys_enabled,
            pulp_auth_mode: PulpAuthMode::parse(&self.pulp_auth_mode)?,
            pulp_remote_user_header: self.pulp_remote_user_header,
            pulp_proxy_shared_secret_header: self.pulp_proxy_shared_secret_header,
            pulp_proxy_shared_secret: dec(self.encrypted_pulp_proxy_shared_secret)?,
            session_ttl_hours: self.session_ttl_hours.max(1),
            cookie_secure: self.cookie_secure,
            auth_enable_basic_login: self.auth_enable_basic_login,
            auth_trust_proxy_headers: self.auth_trust_proxy_headers,
            auth_trust_proxy_user_header: self.auth_trust_proxy_user_header,
            auth_trust_proxy_email_header: self.auth_trust_proxy_email_header,
            auth_trust_proxy_groups_header: self.auth_trust_proxy_groups_header,
            auth_trust_proxy_secret_header: self.auth_trust_proxy_secret_header,
            auth_trust_proxy_secret: dec(self.encrypted_auth_trust_proxy_secret)?,
            auth_proxy_logout_url: self.auth_proxy_logout_url,
            auth_allow_anonymous_browse: self
                .auth_allow_anonymous_browse
                .unwrap_or(default_allow_anonymous_browse),
            oidc_enabled: self.oidc_enabled,
            oidc_issuer_url: self.oidc_issuer_url,
            oidc_client_id: self.oidc_client_id,
            oidc_client_secret: dec(self.encrypted_oidc_client_secret)?,
            oidc_redirect_url: self.oidc_redirect_url,
            oidc_scopes: self.oidc_scopes,
            oidc_username_claim: self.oidc_username_claim,
            oidc_groups_claim: self.oidc_groups_claim,
            oidc_admin_groups: self.oidc_admin_groups,
            oidc_auto_provision_user: self.oidc_auto_provision_user,
            oidc_button_label: self.oidc_button_label,
            docker_gateway_enabled: self.docker_gateway_enabled,
            docker_service_name: self.docker_service_name,
            docker_token_mode: DockerTokenMode::parse(&self.docker_token_mode)?,
            docker_token_issuer: self.docker_token_issuer,
            docker_token_ttl_seconds: self.docker_token_ttl_seconds.max(60),
            has_db_override: true,
            updated_by: Some(updated_by),
            updated_at: Some(updated_at),
        })
    }
}

#[derive(Clone)]
pub struct LiveSecurityConfig {
    base_config: Arc<Config>,
    current: Arc<RwLock<Arc<EffectiveSecuritySettings>>>,
    last_synced: Arc<RwLock<Option<Instant>>>,
}

impl LiveSecurityConfig {
    pub fn new(base_config: Arc<Config>) -> Self {
        let initial = Arc::new(EffectiveSecuritySettings::from_config(&base_config));
        Self {
            base_config,
            current: Arc::new(RwLock::new(initial)),
            last_synced: Arc::new(RwLock::new(None)),
        }
    }

    pub fn current(&self) -> Arc<EffectiveSecuritySettings> {
        self.current.read().expect("security lock poisoned").clone()
    }

    pub async fn refresh_from_store(&self, store: &Store) -> Result<()> {
        let next = match store.get_app_setting(SECURITY_SETTINGS_KEY).await? {
            Some(rec) => {
                let stored: StoredSecuritySettings = serde_json::from_str(&rec.value_json)
                    .context("Failed to deserialize stored security_settings JSON")?;
                Arc::new(stored.into_effective(
                    &self.base_config.session_secret,
                    self.base_config.auth_allow_anonymous_browse,
                    rec.updated_by,
                    rec.updated_at,
                )?)
            }
            None => Arc::new(EffectiveSecuritySettings::from_config(&self.base_config)),
        };

        *self.current.write().expect("security lock poisoned") = next;
        *self.last_synced.write().expect("sync lock poisoned") = Some(Instant::now());
        Ok(())
    }

    pub async fn maybe_refresh(&self, store: &Store) {
        let needs_refresh = {
            let guard = self.last_synced.read().expect("sync lock poisoned");
            guard
                .map(|t| t.elapsed() >= Duration::from_secs(5))
                .unwrap_or(true)
        };
        if needs_refresh {
            if let Err(e) = self.refresh_from_store(store).await {
                tracing::warn!(error = %e, "Failed refreshing runtime security settings from store");
            }
        }
    }

    pub async fn save_override(
        &self,
        store: &Store,
        mut next: EffectiveSecuritySettings,
        updated_by: &str,
    ) -> Result<Arc<EffectiveSecuritySettings>> {
        let stored = StoredSecuritySettings::from_effective(&next, &self.base_config.session_secret)?;
        let json_str = serde_json::to_string(&stored)?;
        let rec = store
            .upsert_app_setting(SECURITY_SETTINGS_KEY, &json_str, updated_by)
            .await?;

        next.has_db_override = true;
        next.updated_by = Some(rec.updated_by);
        next.updated_at = Some(rec.updated_at);
        let arc = Arc::new(next);
        *self.current.write().expect("security lock poisoned") = Arc::clone(&arc);
        *self.last_synced.write().expect("sync lock poisoned") = Some(Instant::now());
        Ok(arc)
    }

    pub async fn reset_to_defaults(
        &self,
        store: &Store,
    ) -> Result<Arc<EffectiveSecuritySettings>> {
        store.delete_app_setting(SECURITY_SETTINGS_KEY).await?;
        let next = Arc::new(EffectiveSecuritySettings::from_config(&self.base_config));
        *self.current.write().expect("security lock poisoned") = Arc::clone(&next);
        *self.last_synced.write().expect("sync lock poisoned") = Some(Instant::now());
        Ok(next)
    }
}

pub fn normalize_realm_order(raw: &str) -> Vec<String> {
    let mut order = Vec::with_capacity(DEFAULT_REALM_ORDER.len());
    for part in raw.split(',') {
        let candidate = part.trim().to_ascii_lowercase();
        if DEFAULT_REALM_ORDER.contains(&candidate.as_str()) && !order.contains(&candidate) {
            order.push(candidate);
        }
    }
    for def in DEFAULT_REALM_ORDER {
        let s = def.to_string();
        if !order.contains(&s) {
            order.push(s);
        }
    }
    order
}

pub fn validate_header_name(label: &str, raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(format!("{label} cannot be empty.")));
    }
    HeaderName::from_bytes(trimmed.as_bytes()).map_err(|_| {
        AppError::BadRequest(format!(
            "Invalid HTTP header name '{trimmed}' for {label}."
        ))
    })?;
    Ok(trimmed.to_string())
}
