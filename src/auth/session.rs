use axum::extract::{FromRequestParts, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use chrono::{Duration, Utc};
use time::Duration as TimeDuration;

use crate::auth::api_keys::{authenticate_api_key, looks_like_api_key, Scope};
use crate::auth::crypto::{constant_time_eq, decrypt_string, encrypt_string, random_token};
use crate::db::{NewAuditLog, NewSession, SessionRecord};
use crate::error::{AppError, AppResult};
use crate::pulp::UpstreamAuth;
use crate::AppState;

pub const SESSION_COOKIE_NAME: &str = "pulp_ui_session";

#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub pulp_username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_admin: bool,
    pub auth_source: String, // "oidc" | "basic" | "api_key"
    pub csrf_token: String,
    pub active_domain: String,
    pub basic_password: Option<String>,
    pub session_id: Option<String>,
    pub api_key_id: Option<String>,
    pub oidc_id_token: Option<String>,
}

impl AuthenticatedUser {
    pub fn upstream_auth(&self) -> UpstreamAuth {
        UpstreamAuth::UserContext {
            username: self.pulp_username.clone(),
            basic_password: self.basic_password.clone(),
        }
    }

    pub fn display_label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.pulp_username)
    }

    pub fn domain_opt(&self) -> Option<&str> {
        if self.active_domain.is_empty() {
            None
        } else {
            Some(self.active_domain.as_str())
        }
    }
}

pub fn build_session_cookie(state: &AppState, session_id: String) -> Cookie<'static> {
    let sec = state.security.current();
    Cookie::build((SESSION_COOKIE_NAME, session_id))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(sec.cookie_secure)
        .max_age(TimeDuration::hours(sec.session_ttl_hours))
        .build()
}

pub fn build_clear_session_cookie(state: &AppState) -> Cookie<'static> {
    build_clear_named_cookie(state, SESSION_COOKIE_NAME.to_string(), true)
}

pub fn build_clear_named_cookie(state: &AppState, name: String, http_only: bool) -> Cookie<'static> {
    let sec = state.security.current();
    Cookie::build((name, ""))
        .path("/")
        .http_only(http_only)
        .same_site(SameSite::Lax)
        .secure(sec.cookie_secure)
        .max_age(TimeDuration::seconds(0))
        .build()
}

pub fn extract_cookie_names_with_prefixes(headers: &HeaderMap, prefixes: &[&str]) -> Vec<String> {
    let Some(cookie_header) = headers.get(COOKIE).and_then(|v| v.to_str().ok()) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for part in cookie_header.split(';') {
        if let Some((k, _)) = part.trim().split_once('=') {
            let name = k.trim();
            if prefixes.iter().any(|p| name.starts_with(p)) && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
            }
        }
    }
    names
}

#[allow(clippy::too_many_arguments)]
pub async fn create_user_session(
    state: &AppState,
    pulp_username: String,
    email: Option<String>,
    display_name: Option<String>,
    is_admin: bool,
    auth_method: &str,
    basic_password: Option<&str>,
    oidc_id_token: Option<String>,
) -> AppResult<SessionRecord> {
    let sec = state.security.current();
    let session_id = random_token(32);
    let csrf_token = random_token(24);
    let encrypted_credentials = match basic_password {
        Some(pw) => Some(encrypt_string(&state.config.session_secret, pw)?),
        None => None,
    };
    let expires_at = Utc::now() + Duration::hours(sec.session_ttl_hours);

    let record = state
        .store
        .create_session(NewSession {
            id: session_id,
            pulp_username,
            email,
            display_name,
            is_admin,
            auth_method: auth_method.to_string(),
            csrf_token,
            encrypted_credentials,
            oidc_id_token,
            active_domain: state.config.pulp_default_domain.clone(),
            expires_at,
        })
        .await?;

    Ok(record)
}

pub fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name && !v.is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let header_val = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let encoded = header_val
        .strip_prefix("Basic ")
        .or_else(|| header_val.strip_prefix("basic "))?;
    let decoded = B64_STD.decode(encoded.trim()).ok()?;
    let as_str = String::from_utf8(decoded).ok()?;
    let (user, pass) = as_str.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let header_val = headers.get(AUTHORIZATION)?.to_str().ok()?;
    header_val
        .strip_prefix("Bearer ")
        .or_else(|| header_val.strip_prefix("bearer "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn extract_x_api_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub async fn load_user_from_session(
    state: &AppState,
    headers: &HeaderMap,
) -> AppResult<Option<AuthenticatedUser>> {
    let Some(session_id) = extract_cookie_value(headers, SESSION_COOKIE_NAME) else {
        return Ok(None);
    };
    let Some(sess) = state.store.get_session(&session_id).await? else {
        return Ok(None);
    };

    let basic_password = match sess.encrypted_credentials.as_deref() {
        Some(enc) => match decrypt_string(&state.config.session_secret, enc) {
            Ok(pw) => Some(pw),
            Err(e) => {
                tracing::warn!(session = %sess.id, error = %e, "Failed to decrypt stored session credential");
                None
            }
        },
        None => None,
    };

    // Update last_seen asynchronously without blocking the request.
    let store_bg = state.store.clone();
    let sid = sess.id.clone();
    tokio::spawn(async move {
        let _ = store_bg.touch_session(&sid).await;
    });

    Ok(Some(AuthenticatedUser {
        pulp_username: sess.pulp_username,
        email: sess.email,
        display_name: sess.display_name,
        is_admin: sess.is_admin,
        auth_source: sess.auth_method,
        csrf_token: sess.csrf_token,
        active_domain: sess.active_domain,
        basic_password,
        session_id: Some(sess.id),
        api_key_id: None,
        oidc_id_token: sess.oidc_id_token,
    }))
}

pub async fn resolve_api_caller(
    state: &AppState,
    headers: &HeaderMap,
    required_scope: Option<Scope>,
) -> AppResult<Option<AuthenticatedUser>> {
    state.security.maybe_refresh(&state.store).await;
    let sec = state.security.current();

    // 1. Check X-API-Key header
    if let Some(raw_key) = extract_x_api_key(headers) {
        if !sec.api_keys_enabled {
            return Err(AppError::Unauthorized(
                "API Key authentication realm is disabled".into(),
            ));
        }
        let key = authenticate_api_key(&state.store, &raw_key, required_scope, None).await?;
        return Ok(Some(user_from_api_key(state, key)));
    }

    // 2. Check Authorization: Bearer pui_...
    if let Some(token) = extract_bearer_token(headers) {
        if looks_like_api_key(&token) {
            if !sec.api_keys_enabled {
                return Err(AppError::Unauthorized(
                    "API Key authentication realm is disabled".into(),
                ));
            }
            let key = authenticate_api_key(&state.store, &token, required_scope, None).await?;
            return Ok(Some(user_from_api_key(state, key)));
        }
    }

    // 3. Check Authorization: Basic user:pass (where pass may be a pui_ API key or native Pulp password)
    if let Some((username, password)) = parse_basic_auth(headers) {
        if looks_like_api_key(&password) {
            if !sec.api_keys_enabled {
                return Err(AppError::Unauthorized(
                    "API Key authentication realm is disabled".into(),
                ));
            }
            let key =
                authenticate_api_key(&state.store, &password, required_scope, Some(&username))
                    .await?;
            return Ok(Some(user_from_api_key(state, key)));
        } else {
            return Ok(Some(AuthenticatedUser {
                pulp_username: username,
                email: None,
                display_name: None,
                is_admin: false,
                auth_source: "basic".to_string(),
                csrf_token: String::new(),
                active_domain: state.config.pulp_default_domain.clone(),
                basic_password: Some(password),
                session_id: None,
                api_key_id: None,
                oidc_id_token: None,
            }));
        }
    }

    // 4. Fall back to browser session cookie
    load_user_from_session(state, headers).await
}

fn user_from_api_key(state: &AppState, key: crate::db::ApiKeyRecord) -> AuthenticatedUser {
    AuthenticatedUser {
        pulp_username: key.pulp_username,
        email: None,
        display_name: None,
        is_admin: false,
        auth_source: "api_key".to_string(),
        csrf_token: String::new(),
        active_domain: state.config.pulp_default_domain.clone(),
        basic_password: None,
        session_id: None,
        api_key_id: Some(key.id),
        oidc_id_token: None,
    }
}

pub fn verify_csrf(user: &AuthenticatedUser, form_token: Option<&str>, headers: &HeaderMap) -> AppResult<()> {
    // Non-cookie callers (API keys / Basic Auth headers) are not vulnerable to browser CSRF.
    if user.session_id.is_none() {
        return Ok(());
    }
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .or(form_token)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_eq(&user.csrf_token, provided) {
        return Err(AppError::Forbidden(
            "Invalid or missing CSRF token. Please refresh the page and try again.".to_string(),
        ));
    }
    Ok(())
}

/// Opt-in middleware for deployments behind a trusted SSO reverse proxy (e.g. nginx + oauth2-proxy).
pub async fn trusted_proxy_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    state.security.maybe_refresh(&state.store).await;
    let sec = state.security.current();
    if !sec.auth_trust_proxy_headers {
        return next.run(req).await;
    }

    let path = req.uri().path();
    let skip = path.starts_with("/healthz")
        || path.starts_with("/readyz")
        || path.starts_with("/static/")
        || path.starts_with("/v2")
        || path.starts_with("/token")
        || path.starts_with("/pulp/")
        || path.starts_with("/api/")
        || path.starts_with("/pypi/")
        || path.starts_with("/login")
        || path.starts_with("/logout")
        || path.starts_with("/auth/oidc/");
    if skip {
        return next.run(req).await;
    }

    if req.headers().contains_key(AUTHORIZATION) || req.headers().contains_key("x-api-key") {
        return next.run(req).await;
    }

    if let Some(expected_secret) = sec.auth_trust_proxy_secret.as_deref() {
        let Some(secret_header_name) = sec.auth_trust_proxy_secret_header.as_deref() else {
            return next.run(req).await;
        };
        let provided = req
            .headers()
            .get(secret_header_name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if provided.is_empty() || !constant_time_eq(expected_secret, provided) {
            return next.run(req).await;
        }
    }

    let raw_user = req
        .headers()
        .get(sec.auth_trust_proxy_user_header.as_str())
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(username) = raw_user.map(ToString::to_string) else {
        return next.run(req).await;
    };

    if let Ok(Some(existing)) = load_user_from_session(&state, req.headers()).await {
        if existing.pulp_username == username {
            return next.run(req).await;
        }
    }

    let email = req
        .headers()
        .get(sec.auth_trust_proxy_email_header.as_str())
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let groups: Vec<String> = req
        .headers()
        .get(sec.auth_trust_proxy_groups_header.as_str())
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|g| !g.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let is_admin = username == "admin"
        || groups.iter().any(|g| {
            sec.oidc_admin_groups
                .iter()
                .any(|admin_g| admin_g.eq_ignore_ascii_case(g))
        });

    let session = match create_user_session(
        &state,
        username.clone(),
        email,
        None,
        is_admin,
        "proxy",
        None,
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(username = %username, error = %e, "Failed to create session from trusted proxy headers");
            return next.run(req).await;
        }
    };

    let store_bg = state.store.clone();
    let actor = username.clone();
    let details = if groups.is_empty() {
        None
    } else {
        Some(format!("groups={}", groups.join(",")))
    };
    tokio::spawn(async move {
        let _ = store_bg
            .record_audit(NewAuditLog {
                actor_username: actor,
                auth_source: "proxy".to_string(),
                action: "auth:proxy_login".to_string(),
                resource: "/".to_string(),
                status: "ok".to_string(),
                details,
            })
            .await;
    });

    // Inject the new session cookie into the request headers while preserving other cookies.
    let mut cookie_parts: Vec<String> = req
        .headers()
        .get(COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|raw| {
            raw.split(';')
                .map(str::trim)
                .filter(|part| {
                    !part.is_empty()
                        && part
                            .split_once('=')
                            .map(|(k, _)| k.trim() != SESSION_COOKIE_NAME)
                            .unwrap_or(true)
                })
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    cookie_parts.push(format!("{SESSION_COOKIE_NAME}={}", session.id));
    if let Ok(hv) = HeaderValue::from_str(&cookie_parts.join("; ")) {
        req.headers_mut().insert(COOKIE, hv);
    }

    let mut resp = next.run(req).await;
    let set_cookie_str = build_session_cookie(&state, session.id).to_string();
    if let Ok(hv) = HeaderValue::from_str(&set_cookie_str) {
        resp.headers_mut().append(SET_COOKIE, hv);
    }
    resp
}

pub fn maybe_clear_stale_session_cookie(
    state: &AppState,
    headers: &HeaderMap,
    resp: &mut Response,
) {
    if extract_cookie_value(headers, SESSION_COOKIE_NAME).is_some() {
        let clear_str = build_clear_session_cookie(state).to_string();
        if let Ok(hv) = HeaderValue::from_str(&clear_str) {
            resp.headers_mut().append(SET_COOKIE, hv);
        }
    }
}

/// Axum extractor that returns `Some(AuthenticatedUser)` when a valid browser session is present,
/// or `None` for anonymous visitors.
pub struct OptionalWebUser(pub Option<AuthenticatedUser>);

impl FromRequestParts<AppState> for OptionalWebUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let user = load_user_from_session(state, &parts.headers).await?;
        Ok(Self(user))
    }
}

/// Axum extractor requiring a logged-in browser session (redirects to `/login` when absent).
pub struct RequireWebUser(pub AuthenticatedUser);

pub enum WebAuthRejection {
    Redirect(Response),
    Error(AppError),
}

impl IntoResponse for WebAuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Redirect(r) => r,
            Self::Error(e) => e.into_response(),
        }
    }
}

impl FromRequestParts<AppState> for RequireWebUser {
    type Rejection = WebAuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        match load_user_from_session(state, &parts.headers).await {
            Ok(Some(user)) => Ok(Self(user)),
            Ok(None) => {
                let is_htmx = parts.headers.get("hx-request").is_some();
                let mut resp = if is_htmx {
                    let mut r = (axum::http::StatusCode::UNAUTHORIZED, "").into_response();
                    r.headers_mut()
                        .insert("hx-redirect", "/login".parse().unwrap());
                    r
                } else {
                    let next = parts.uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
                    let location = if next != "/" && next.starts_with('/') && !next.starts_with("//") {
                        format!("/login?next={}", urlencoding::encode(next))
                    } else {
                        "/login".to_string()
                    };
                    Redirect::to(&location).into_response()
                };
                maybe_clear_stale_session_cookie(state, &parts.headers, &mut resp);
                Err(WebAuthRejection::Redirect(resp))
            }
            Err(e) => Err(WebAuthRejection::Error(e)),
        }
    }
}

/// Axum extractor requiring any valid API authentication (API key, session cookie, or Basic Auth).
pub struct RequireApiAuth(pub AuthenticatedUser);

pub struct JsonAuthRejection(AppError);

impl IntoResponse for JsonAuthRejection {
    fn into_response(self) -> Response {
        self.0.into_json_response()
    }
}

impl FromRequestParts<AppState> for RequireApiAuth {
    type Rejection = JsonAuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        match resolve_api_caller(state, &parts.headers, None).await {
            Ok(Some(user)) => Ok(Self(user)),
            Ok(None) => Err(JsonAuthRejection(AppError::Unauthorized(
                "Missing valid session, Bearer API key, X-API-Key, or Basic credentials".into(),
            ))),
            Err(e) => Err(JsonAuthRejection(e)),
        }
    }
}
