use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreTokenResponse,
};
use openidconnect::{
    AdditionalProviderMetadata, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    ProviderMetadata, RedirectUrl, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::auth::LiveSecurityConfig;
use crate::config::Config;
use crate::db::{OidcAuthStateRecord, Store};
use crate::error::{AppError, AppResult};

#[derive(Clone, Debug)]
pub struct OidcUserIdentity {
    pub pulp_username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub is_admin: bool,
    pub id_token: String,
}

struct DiscoveredOidc {
    config_fingerprint: String,
    issuer: String,
    end_session_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    client: OidcClient,
}

type OidcClient = openidconnect::Client<
    openidconnect::EmptyAdditionalClaims,
    openidconnect::core::CoreAuthDisplay,
    openidconnect::core::CoreGenderClaim,
    openidconnect::core::CoreJweContentEncryptionAlgorithm,
    openidconnect::core::CoreJsonWebKey,
    openidconnect::core::CoreAuthPrompt,
    openidconnect::StandardErrorResponse<openidconnect::core::CoreErrorResponseType>,
    CoreTokenResponse,
    openidconnect::core::CoreTokenIntrospectionResponse,
    openidconnect::core::CoreRevocableToken,
    openidconnect::core::CoreRevocationErrorResponse,
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct EndSessionMetadata {
    #[serde(default)]
    end_session_endpoint: Option<String>,
}

impl AdditionalProviderMetadata for EndSessionMetadata {}

type ExtendedProviderMetadata = ProviderMetadata<
    EndSessionMetadata,
    openidconnect::core::CoreAuthDisplay,
    openidconnect::core::CoreClientAuthMethod,
    openidconnect::core::CoreClaimName,
    openidconnect::core::CoreClaimType,
    openidconnect::core::CoreGrantType,
    openidconnect::core::CoreJweContentEncryptionAlgorithm,
    openidconnect::core::CoreJweKeyManagementAlgorithm,
    openidconnect::core::CoreJsonWebKey,
    openidconnect::core::CoreResponseMode,
    openidconnect::core::CoreResponseType,
    openidconnect::core::CoreSubjectIdentifierType,
>;

#[derive(Clone)]
pub struct OidcManager {
    config: Arc<Config>,
    security: LiveSecurityConfig,
    http_client: openidconnect::reqwest::Client,
    discovered: Arc<RwLock<Option<Arc<DiscoveredOidc>>>>,
}

impl OidcManager {
    pub fn new(config: Arc<Config>, security: LiveSecurityConfig) -> Result<Self> {
        // Security best practice from `openidconnect`: restrict redirects strictly to same-origin
        // (up to 3 hops) to support providers like Nextcloud (301 -> /index.php/.well-known/...)
        // while preventing cross-origin SSRF.
        let redirect_policy = openidconnect::reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 3 {
                return attempt.stop();
            }
            if let Some(first) = attempt.previous().first() {
                let target = attempt.url();
                if target.scheme() == first.scheme()
                    && target.host_str() == first.host_str()
                    && target.port_or_known_default() == first.port_or_known_default()
                {
                    return attempt.follow();
                }
            }
            attempt.stop()
        });
        let mut builder = openidconnect::reqwest::ClientBuilder::new().redirect(redirect_policy);
        if config.pulp_insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http_client = builder
            .build()
            .context("Failed to build HTTP client for OIDC")?;

        Ok(Self {
            config,
            security,
            http_client,
            discovered: Arc::new(RwLock::new(None)),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.security.current().oidc_enabled
    }

    pub async fn invalidate_cache(&self) {
        let mut guard = self.discovered.write().await;
        *guard = None;
    }

    pub async fn test_discovery(&self, issuer_str: &str) -> AppResult<String> {
        let trimmed = issuer_str.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(AppError::BadRequest("OIDC Issuer URL is required.".into()));
        }
        let parsed = url::Url::parse(trimmed)
            .map_err(|e| AppError::BadRequest(format!("Invalid OIDC Issuer URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AppError::BadRequest(
                "OIDC Issuer URL must use http:// or https://".into(),
            ));
        }

        let issuer_url = IssuerUrl::new(trimmed.to_string())
            .map_err(|e| AppError::Oidc(format!("Invalid OIDC Issuer URL: {e}")))?;
        let provider_metadata =
            ExtendedProviderMetadata::discover_async(issuer_url, &self.http_client)
                .await
                .map_err(|e| {
                    AppError::Oidc(format!("OIDC discovery failed for '{trimmed}': {e}"))
                })?;

        let has_userinfo = provider_metadata.userinfo_endpoint().is_some();
        let has_end_session = provider_metadata
            .additional_metadata()
            .end_session_endpoint
            .is_some();
        Ok(format!(
            "OIDC discovery succeeded for {trimmed} (userinfo={}, end_session={}).",
            if has_userinfo { "yes" } else { "no" },
            if has_end_session { "yes" } else { "no" },
        ))
    }

    pub async fn warm_up(&self) {
        if !self.is_enabled() {
            return;
        }
        let sec = self.security.current();
        match self.ensure_discovered().await {
            Ok(_) => tracing::info!(
                issuer = sec.oidc_issuer_url.as_deref().unwrap_or(""),
                "OIDC provider metadata discovered successfully"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "OIDC discovery failed at startup (will retry on first login)"
            ),
        }
    }

    async fn ensure_discovered(&self) -> AppResult<()> {
        let sec = self.security.current();
        let fingerprint = sec.oidc_fingerprint();
        if let Some(existing) = self.discovered.read().await.as_ref() {
            if existing.config_fingerprint == fingerprint {
                return Ok(());
            }
        }

        let issuer_str = sec
            .oidc_issuer_url
            .as_deref()
            .ok_or_else(|| AppError::Oidc("OIDC_ISSUER_URL is not configured".into()))?;
        let client_id_str = sec
            .oidc_client_id
            .as_deref()
            .ok_or_else(|| AppError::Oidc("OIDC_CLIENT_ID is not configured".into()))?;

        let issuer_url = IssuerUrl::new(issuer_str.to_string())
            .map_err(|e| AppError::Oidc(format!("Invalid OIDC_ISSUER_URL: {e}")))?;
        let redirect_url = RedirectUrl::new(sec.oidc_redirect_url.clone())
            .map_err(|e| AppError::Oidc(format!("Invalid OIDC_REDIRECT_URL: {e}")))?;

        let provider_metadata =
            ExtendedProviderMetadata::discover_async(issuer_url, &self.http_client)
                .await
                .map_err(|e| AppError::Oidc(format!("OIDC discovery failed for '{issuer_str}': {e}")))?;

        let end_session_endpoint: Option<String> = provider_metadata
            .additional_metadata()
            .end_session_endpoint
            .clone();
        let userinfo_endpoint = provider_metadata
            .userinfo_endpoint()
            .map(|u| u.to_string());

        let client_id = ClientId::new(client_id_str.to_string());
        let client_secret = sec.oidc_client_secret.clone().map(ClientSecret::new);

        let client = CoreClient::from_provider_metadata(provider_metadata, client_id, client_secret)
            .set_redirect_uri(redirect_url);

        let mut guard = self.discovered.write().await;
        *guard = Some(Arc::new(DiscoveredOidc {
            config_fingerprint: fingerprint,
            issuer: issuer_str.to_string(),
            end_session_endpoint,
            userinfo_endpoint,
            client,
        }));
        Ok(())
    }

    pub async fn begin_login(&self, store: &Store, redirect_after: Option<String>) -> AppResult<String> {
        let sec = self.security.current();
        if !sec.oidc_enabled {
            return Err(AppError::BadRequest("OIDC authentication is not enabled".into()));
        }
        self.ensure_discovered().await?;

        let oidc = self
            .discovered
            .read()
            .await
            .clone()
            .ok_or_else(|| AppError::Oidc("OIDC client not initialized".into()))?;

        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = oidc
            .client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(pkce_challenge);

        for scope in &sec.oidc_scopes {
            if scope != "openid" {
                req = req.add_scope(Scope::new(scope.clone()));
            }
        }

        let (auth_url, csrf_state, nonce) = req.url();
        drop(oidc);

        let now = Utc::now();
        store
            .create_oidc_state(OidcAuthStateRecord {
                state: csrf_state.secret().clone(),
                nonce: nonce.secret().clone(),
                pkce_verifier: pkce_verifier.secret().clone(),
                redirect_after: sanitize_redirect_path(redirect_after),
                created_at: now,
                expires_at: now + Duration::minutes(10),
            })
            .await?;

        Ok(auth_url.to_string())
    }

    pub async fn complete_callback(
        &self,
        store: &Store,
        code: &str,
        state: &str,
    ) -> AppResult<(OidcUserIdentity, String)> {
        let sec = self.security.current();
        if !sec.oidc_enabled {
            return Err(AppError::BadRequest("OIDC authentication is not enabled".into()));
        }

        let saved_state = store
            .consume_oidc_state(state)
            .await?
            .ok_or_else(|| AppError::Unauthorized("Invalid or expired OIDC login state".into()))?;

        self.ensure_discovered().await?;

        let oidc = self
            .discovered
            .read()
            .await
            .clone()
            .ok_or_else(|| AppError::Oidc("OIDC client not initialized".into()))?;
        let userinfo_endpoint = oidc.userinfo_endpoint.clone();

        let token_response = oidc
            .client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| AppError::Oidc(format!("OIDC token endpoint unavailable: {e}")))?
            .set_pkce_verifier(PkceCodeVerifier::new(saved_state.pkce_verifier))
            .request_async(&self.http_client)
            .await
            .map_err(|e| AppError::Oidc(format!("OIDC token exchange failed: {e}")))?;

        let id_token = token_response
            .id_token()
            .ok_or_else(|| AppError::Oidc("OIDC provider did not return an id_token".into()))?;
        let id_token_raw = id_token.to_string();

        // Cryptographically verifies signature, issuer, audience, expiration, and nonce.
        let nonce = Nonce::new(saved_state.nonce);
        let verified_claims = {
            let id_token_verifier = oidc.client.id_token_verifier();
            id_token
                .claims(&id_token_verifier, &nonce)
                .map_err(|e| AppError::Oidc(format!("ID token verification failed: {e}")))?
                .clone()
        };

        // Parse the verified JWT payload JSON to read arbitrary configured claims (username, groups, etc.).
        let mut raw_claims = decode_jwt_payload_json(&id_token_raw)
            .map_err(|e| AppError::Oidc(format!("Failed to decode verified ID token claims: {e}")))?;

        // Optionally enrich missing claims from the UserInfo endpoint (ignore failures gracefully).
        let needs_userinfo = raw_claims.get(&sec.oidc_username_claim).is_none()
            || (!sec.oidc_admin_groups.is_empty()
                && raw_claims.get(&sec.oidc_groups_claim).is_none());
        if needs_userinfo {
            if let Some(ui_url) = userinfo_endpoint {
                if let Ok(resp) = self
                    .http_client
                    .get(&ui_url)
                    .bearer_auth(token_response.access_token().secret())
                    .send()
                    .await
                {
                    if resp.status().is_success() {
                        if let Ok(ui_json) = resp.json::<Value>().await {
                            merge_json_objects(&mut raw_claims, &ui_json);
                        }
                    }
                }
            }
        }

        let sub = verified_claims.subject().as_str().to_string();
        let email = verified_claims
            .email()
            .map(|e| e.as_str().to_string())
            .or_else(|| json_string(&raw_claims, "email"));
        let display_name = verified_claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str().to_string())
            .or_else(|| json_string(&raw_claims, "name"))
            .or_else(|| json_string(&raw_claims, "preferred_username"));

        let raw_username = json_string(&raw_claims, &sec.oidc_username_claim)
            .or_else(|| {
                verified_claims
                    .preferred_username()
                    .map(|u| u.as_str().to_string())
            })
            .or_else(|| email.clone())
            .unwrap_or_else(|| sub.clone());
        let pulp_username = normalize_username(&raw_username);

        let groups = extract_string_array(&raw_claims, &sec.oidc_groups_claim);
        let is_admin = if sec.oidc_admin_groups.is_empty() {
            false
        } else {
            groups.iter().any(|g| {
                sec.oidc_admin_groups
                    .iter()
                    .any(|admin_g| admin_g.eq_ignore_ascii_case(g))
            })
        };

        let redirect_after = saved_state.redirect_after.unwrap_or_else(|| "/".to_string());
        Ok((
            OidcUserIdentity {
                pulp_username,
                email,
                display_name,
                groups,
                is_admin,
                id_token: id_token_raw,
            },
            redirect_after,
        ))
    }

    pub async fn end_session_url(&self, id_token_hint: Option<&str>) -> Option<String> {
        if !self.is_enabled() {
            return None;
        }
        let _ = self.ensure_discovered().await;
        let guard = self.discovered.read().await;
        let oidc = guard.as_ref()?;
        let endpoint = oidc.end_session_endpoint.as_ref()?;
        let mut url = url::Url::parse(endpoint).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(hint) = id_token_hint {
                pairs.append_pair("id_token_hint", hint);
            }
            pairs.append_pair(
                "post_logout_redirect_uri",
                &format!("{}/login", self.config.public_url),
            );
        }
        Some(url.to_string())
    }

    pub async fn issuer_url(&self) -> Option<String> {
        let sec = self.security.current();
        let guard = self.discovered.read().await;
        guard
            .as_ref()
            .filter(|d| d.config_fingerprint == sec.oidc_fingerprint())
            .map(|d| d.issuer.clone())
            .or(sec.oidc_issuer_url.clone())
    }
}

fn decode_jwt_payload_json(jwt: &str) -> Result<Value> {
    let payload_b64 = jwt
        .split('.')
        .nth(1)
        .ok_or_else(|| anyhow!("Malformed JWT"))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .context("Invalid base64url JWT payload")?;
    serde_json::from_slice(&payload_bytes).context("Invalid JSON JWT payload")
}

fn json_string(obj: &Value, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn extract_string_array(obj: &Value, key: &str) -> Vec<String> {
    // Support nested claim paths like "realm_access.roles"
    let mut current = obj;
    for segment in key.split('.') {
        match current.get(segment) {
            Some(next) => current = next,
            None => return Vec::new(),
        }
    }
    match current {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Value::String(s) => s
            .split([',', ' '])
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn merge_json_objects(base: &mut Value, extra: &Value) {
    if let (Some(base_map), Some(extra_map)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in extra_map {
            base_map.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
}

pub fn normalize_username(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '+') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "oidc-user".to_string()
    } else {
        cleaned
    }
}

pub fn sanitize_redirect_path(input: Option<String>) -> Option<String> {
    let path = input?;
    let trimmed = path.trim();
    if trimmed.starts_with('/') && !trimmed.starts_with("//") && !trimmed.contains('\\') {
        Some(trimmed.to_string())
    } else {
        None
    }
}
