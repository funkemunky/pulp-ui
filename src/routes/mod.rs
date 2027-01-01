pub mod api_keys;
pub mod artifacts;
pub mod auth;
pub mod browse;
pub mod dashboard;
pub mod repositories;
pub mod resources;
pub mod search;
pub mod system;
pub mod tasks;
pub mod users;

use askama::Template;
use axum::extract::{Path, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use rust_embed::Embed;
use serde_json::json;

use crate::auth::AuthenticatedUser;
use crate::pulp::{str_field, PluginSpec};
use crate::AppState;

#[derive(Embed)]
#[folder = "static/"]
struct StaticAssets;

pub struct HtmlTemplate<T>(pub T);

impl<T: Template> IntoResponse for HtmlTemplate<T> {
    fn into_response(self) -> Response {
        match self.0.render() {
            Ok(html) => Html(html).into_response(),
            Err(err) => {
                tracing::error!(error = %err, "Failed to render Askama template");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Template rendering error: {err}"),
                )
                    .into_response()
            }
        }
    }
}

#[derive(Clone)]
pub struct NavContext {
    pub user: AuthenticatedUser,
    pub active_nav: String,
    pub nav_mode: String, // "browse" | "admin"
    pub quick_search_query: String,
    pub public_url: String,
    pub docker_host: String,
    pub pulp_url: String,
    pub active_domain: String,
    pub domains_enabled: bool,
    pub available_domains: Vec<String>,
    pub pulp_connected: bool,
    pub worker_count: usize,
    pub storage_used_human: String,
    pub installed_plugins: Vec<PluginSpec>,
    pub flash: Option<String>,
    pub flash_kind: String, // "success" | "error" | "info"
}

impl NavContext {
    pub fn is_nav(&self, name: &str) -> bool {
        self.active_nav == name
    }

    pub fn is_mode(&self, mode: &str) -> bool {
        self.nav_mode == mode
    }

    pub fn display_user(&self) -> &str {
        self.user.display_label()
    }
}

pub async fn build_nav_context(
    state: &AppState,
    user: &AuthenticatedUser,
    active_nav: &str,
    flash: Option<(String, &str)>,
) -> NavContext {
    let auth = user.upstream_auth();
    let (status_res, plugins) = tokio::join!(
        state.pulp.get_status_cached(&auth),
        state.pulp.plugins(&auth),
    );
    let status = status_res.ok();
    let pulp_connected = status.is_some();
    let worker_count = status.as_ref().map(|s| s.online_workers.len()).unwrap_or(0);
    let storage_used_human = status
        .as_ref()
        .map(|s| s.storage_used_human())
        .unwrap_or_else(|| "—".to_string());
    let domains_enabled = state.pulp.domains_enabled().await
        || status.as_ref().and_then(|s| s.domain_enabled).unwrap_or(false);

    let mut available_domains = vec![state.config.pulp_default_domain.clone()];
    if domains_enabled {
        if let Ok(domains) = state.pulp.list_domains(&auth).await {
            for d in domains {
                let name = str_field(&d, "name");
                if !name.is_empty() && !available_domains.contains(&name) {
                    available_domains.push(name);
                }
            }
        }
    }

    let installed_plugins: Vec<PluginSpec> = plugins.into_iter().filter(|p| p.installed).collect();

    let (flash_msg, flash_kind) = match flash {
        Some((m, k)) => (Some(m), k.to_string()),
        None => (None, "info".to_string()),
    };

    let nav_mode = if matches!(active_nav, "dashboard" | "browse" | "search" | "upload") {
        "browse"
    } else {
        "admin"
    }
    .to_string();

    NavContext {
        user: user.clone(),
        active_nav: active_nav.to_string(),
        nav_mode,
        quick_search_query: String::new(),
        public_url: state.config.public_url.clone(),
        docker_host: state.config.docker_registry_host(),
        pulp_url: state.config.pulp_url.clone(),
        active_domain: user.active_domain.clone(),
        domains_enabled,
        available_domains,
        pulp_connected,
        worker_count,
        storage_used_human,
        installed_plugins,
        flash: flash_msg,
        flash_kind,
    }
}

/// Serves embedded assets with a content-hash ETag. Clients revalidate on every
/// load (`no-cache`), so a new release's CSS/JS is picked up immediately while
/// unchanged assets cost only a `304 Not Modified`.
pub async fn serve_static(Path(path): Path<String>, headers: HeaderMap) -> Response {
    let clean = path.trim_start_matches('/');
    match StaticAssets::get(clean) {
        Some(content) => {
            let hash = content.metadata.sha256_hash();
            let etag = format!("\"{}\"", hex_prefix(&hash));
            let not_modified = headers
                .get(IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|t| t.trim() == etag || t.trim() == "*"));
            let builder = Response::builder()
                .header(ETAG, &etag)
                .header(CACHE_CONTROL, "no-cache");
            let resp = if not_modified {
                builder.status(StatusCode::NOT_MODIFIED).body(axum::body::Body::empty())
            } else {
                let mime = mime_guess::from_path(clean).first_or_octet_stream();
                builder
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, mime.as_ref())
                    .body(axum::body::Body::from(content.data.into_owned()))
            };
            resp.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        None => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    bytes.iter().take(12).map(|b| format!("{b:02x}")).collect()
}

pub async fn healthz(State(state): State<AppState>) -> Response {
    match state.store.ping().await {
        Ok(_) => (
            StatusCode::OK,
            Json(json!({
                "status": "ok",
                "database": state.store.backend_name()
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "status": "error",
                "error": format!("database unreachable: {e}")
            })),
        )
            .into_response(),
    }
}

pub async fn readyz(State(state): State<AppState>) -> Response {
    let db_ok = state.store.ping().await.is_ok();
    let pulp_ok = state.pulp.get_status_anonymous().await.is_ok();
    let sec = state.security.current();
    let status_code = if db_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status_code,
        Json(json!({
            "status": if db_ok { "ready" } else { "not_ready" },
            "database": { "ok": db_ok, "backend": state.store.backend_name() },
            "pulp": { "reachable": pulp_ok, "url": state.config.pulp_url },
            "oidc_enabled": sec.oidc_enabled,
            "docker_gateway_enabled": sec.docker_gateway_enabled
        })),
    )
        .into_response()
}

/// Let enhanced forms handle the destination before the browser follows a POST redirect.
pub async fn form_redirect_middleware(req: Request, next: Next) -> Response {
    let enhanced = req.method() == axum::http::Method::POST
        && req.headers().get("x-pulp-form").is_some_and(|value| value == "true");
    let mut response = next.run(req).await;
    if enhanced && response.status() == StatusCode::SEE_OTHER {
        if let Some(location) = response.headers_mut().remove(axum::http::header::LOCATION) {
            response.headers_mut().insert("x-pulp-location", location);
            *response.status_mut() = StatusCode::OK;
        }
    }
    response
}

pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.entry("x-content-type-options").or_insert(HeaderValue::from_static("nosniff"));
    headers.entry("x-frame-options").or_insert(HeaderValue::from_static("DENY"));
    headers.entry("referrer-policy").or_insert(HeaderValue::from_static("strict-origin-when-cross-origin"));
    resp
}

pub async fn record_audit_bg(
    state: &AppState,
    user: &AuthenticatedUser,
    action: &str,
    resource: &str,
    status: &str,
    details: Option<String>,
) {
    let store = state.store.clone();
    let entry = crate::db::NewAuditLog {
        actor_username: user.pulp_username.clone(),
        auth_source: user.auth_source.clone(),
        action: action.to_string(),
        resource: resource.to_string(),
        status: status.to_string(),
        details,
    };
    tokio::spawn(async move {
        let _ = store.record_audit(entry).await;
    });
}
