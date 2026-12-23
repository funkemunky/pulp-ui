use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;

use crate::db::{ApiKeyRecord, Store};
use crate::error::{AppError, AppResult};

pub const API_KEY_PREFIX_TAG: &str = "pui_";

/// Special usernames recognized when Docker, Cargo, pip, or curl pass an API key as the HTTP Basic password.
const PLACEHOLDER_USERNAMES: &[&str] = &["_token", "apikey", "api-key", "oauth2", "pulp-token", "token", ""];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    ApiRead,
    ApiWrite,
    DockerPull,
    DockerPush,
    ContentRead,
    ContentWrite,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "*",
            Self::ApiRead => "api:read",
            Self::ApiWrite => "api:write",
            Self::DockerPull => "docker:pull",
            Self::DockerPush => "docker:push",
            Self::ContentRead => "content:read",
            Self::ContentWrite => "content:write",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Full Access (*)",
            Self::ApiRead => "API Read",
            Self::ApiWrite => "API Write",
            Self::DockerPull => "Docker Pull",
            Self::DockerPush => "Docker Push",
            Self::ContentRead => "Content Read (APT/Cargo/Maven/PyPI/NPM/RPM)",
            Self::ContentWrite => "Content Write / Publish",
        }
    }

    pub fn all_options() -> &'static [Scope] {
        &[
            Scope::ApiRead,
            Scope::ApiWrite,
            Scope::DockerPull,
            Scope::DockerPush,
            Scope::ContentRead,
            Scope::ContentWrite,
            Scope::All,
        ]
    }

    pub fn normalize_list(raw: &[String]) -> Vec<String> {
        let valid = [
            "*",
            "api:read",
            "api:write",
            "docker:pull",
            "docker:push",
            "content:read",
            "content:write",
        ];
        let mut out: Vec<String> = raw
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| valid.contains(&s.as_str()))
            .collect();
        out.sort();
        out.dedup();
        if out.is_empty() {
            out.push("api:read".to_string());
            out.push("docker:pull".to_string());
            out.push("content:read".to_string());
        }
        out
    }
}

pub fn has_scope(record: &ApiKeyRecord, required: Scope) -> bool {
    let scopes = record.scope_list();
    if scopes.iter().any(|s| s == "*") {
        return true;
    }
    let req = required.as_str();
    if scopes.iter().any(|s| s == req) {
        return true;
    }
    // Imply read scope from matching write scope
    match required {
        Scope::ApiRead => scopes.iter().any(|s| s == "api:write"),
        Scope::DockerPull => scopes.iter().any(|s| s == "docker:push"),
        Scope::ContentRead => scopes.iter().any(|s| s == "content:write"),
        _ => false,
    }
}

/// Check whether an API key satisfies all Docker scopes requested (e.g. `repository:ns/app:pull,push`).
pub fn check_docker_scopes(record: &ApiKeyRecord, scope_params: &[String]) -> bool {
    if scope_params.is_empty() {
        // Login token check without specific repo scope: requires either docker:pull, docker:push, or *.
        return has_scope(record, Scope::DockerPull) || has_scope(record, Scope::DockerPush);
    }

    for raw in scope_params {
        // Format: <type>:<name>:<action1,action2>
        let mut parts = raw.split(':');
        let _resource_type = parts.next();
        let _resource_name = parts.next();
        // Actions are the last segment (resource_name can itself contain `:` for ports or digests)
        if let Some(actions_part) = raw.rsplit(':').next() {
            for action in actions_part.split(',').map(|a| a.trim().to_ascii_lowercase()) {
                match action.as_str() {
                    "pull" | "" => {
                        if !has_scope(record, Scope::DockerPull) {
                            return false;
                        }
                    }
                    "push" | "delete" | "*" => {
                        if !has_scope(record, Scope::DockerPush) {
                            return false;
                        }
                    }
                    _ => {
                        if !has_scope(record, Scope::DockerPush) {
                            return false;
                        }
                    }
                }
            }
        }
    }
    true
}

pub fn looks_like_api_key(token: &str) -> bool {
    extract_prefix(token).is_some()
}

/// Extracts `pui_<8alnum>` prefix from a raw key of format `pui_<8alnum>_<secret>`.
pub fn extract_prefix(raw_key: &str) -> Option<&str> {
    let rest = raw_key.strip_prefix(API_KEY_PREFIX_TAG)?;
    let (short_prefix, secret) = rest.split_once('_')?;
    if short_prefix.len() != 8 || !short_prefix.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    if secret.len() < 24 {
        return None;
    }
    Some(&raw_key[..API_KEY_PREFIX_TAG.len() + 8])
}

/// Generates a new API key returning `(raw_secret_key, lookup_prefix, argon2id_hash)`.
pub fn generate_api_key() -> AppResult<(String, String, String)> {
    const ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    let short: String = (0..8)
        .map(|_| {
            let idx = rng.gen_range(0..ALNUM.len());
            ALNUM[idx] as char
        })
        .collect();

    let mut secret_bytes = [0u8; 32];
    rng.fill(&mut secret_bytes);
    let secret = URL_SAFE_NO_PAD.encode(secret_bytes);

    let key_prefix = format!("{API_KEY_PREFIX_TAG}{short}");
    let raw_key = format!("{key_prefix}_{secret}");
    let key_hash = hash_api_key(&raw_key)?;

    Ok((raw_key, key_prefix, key_hash))
}

pub fn hash_api_key(raw_key: &str) -> AppResult<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(raw_key.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Failed to hash API key: {e}")))
}

pub fn verify_api_key_hash(raw_key: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(raw_key.as_bytes(), &parsed)
        .is_ok()
}

pub fn is_placeholder_username(username: &str) -> bool {
    let lower = username.trim().to_ascii_lowercase();
    PLACEHOLDER_USERNAMES.contains(&lower.as_str())
}

/// Validate a raw API key, checking prefix, Argon2id hash, revocation, expiration,
/// optional username binding, and required scope. Touches `last_used_at` asynchronously.
pub async fn authenticate_api_key(
    store: &Store,
    raw_key: &str,
    required_scope: Option<Scope>,
    expected_username: Option<&str>,
) -> AppResult<ApiKeyRecord> {
    let prefix = extract_prefix(raw_key)
        .ok_or_else(|| AppError::Unauthorized("Malformed API key format".to_string()))?;

    let record = store
        .find_api_key_by_prefix(prefix)
        .await?
        .ok_or_else(|| AppError::Unauthorized("Invalid API key".to_string()))?;

    if !verify_api_key_hash(raw_key, &record.key_hash) {
        return Err(AppError::Unauthorized("Invalid API key".to_string()));
    }

    if record.is_revoked() {
        return Err(AppError::Unauthorized("API key has been revoked".to_string()));
    }

    if record.is_expired() {
        return Err(AppError::Unauthorized("API key has expired".to_string()));
    }

    if let Some(username) = expected_username {
        if !is_placeholder_username(username)
            && !username.eq_ignore_ascii_case(&record.pulp_username)
        {
            return Err(AppError::Unauthorized(
                "API key does not belong to the supplied username".to_string(),
            ));
        }
    }

    if let Some(scope) = required_scope {
        if !has_scope(&record, scope) {
            return Err(AppError::Forbidden(format!(
                "API key lacks required scope '{}'",
                scope.as_str()
            )));
        }
    }

    let store_bg = store.clone();
    let key_id = record.id.clone();
    tokio::spawn(async move {
        let _ = store_bg.touch_api_key_used(&key_id).await;
    });

    Ok(record)
}
