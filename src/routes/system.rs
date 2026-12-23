use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_csrf, RequireWebUser};
use crate::db::AuditLogRecord;
use crate::error::{AppError, AppResult};
use crate::pulp::{str_field, PulpVersion};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

pub struct SimpleRow {
    pub name: String,
    pub detail: String,
    pub href: String,
}

#[derive(Template)]
#[template(path = "system.html")]
struct SystemTemplate {
    nav: NavContext,
    active_section: String,
    versions: Vec<PulpVersion>,
    worker_count: usize,
    content_app_count: usize,
    db_connected: bool,
    redis_connected: bool,
    storage_used_human: String,
    domains: Vec<SimpleRow>,
    content_guards: Vec<SimpleRow>,
    signing_services: Vec<SimpleRow>,
    audits: Vec<AuditLogRecord>,
    auth_mode: String,
    remote_user_header: String,
    oidc_enabled: bool,
    oidc_issuer: String,
    docker_gateway_enabled: bool,
    docker_token_mode: String,
    db_backend: String,
    api_result: Option<String>,
    api_path: String,
}

#[derive(Template)]
#[template(path = "client_setup.html")]
struct ClientSetupTemplate {
    nav: NavContext,
    docker_service: String,
    oidc_enabled: bool,
}

#[derive(Deserialize)]
pub struct SystemQuery {
    pub section: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
    pub api_path: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateDomainForm {
    pub _csrf: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub storage_class: Option<String>,
    pub storage_settings: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateGuardForm {
    pub _csrf: Option<String>,
    pub guard_type: String, // "rbac" | "header" | "content_redirect"
    pub name: String,
    pub header_name: Option<String>,
    pub header_value: Option<String>,
}

#[derive(Deserialize)]
pub struct RawApiForm {
    pub _csrf: Option<String>,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
}

pub async fn system_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<SystemQuery>,
) -> Response {
    let flash = q.msg.map(|m| {
        (
            m,
            if q.kind.as_deref() == Some("error") {
                "error"
            } else {
                "success"
            },
        )
    });
    let section = q.section.unwrap_or_else(|| "all".to_string());
    render_system(
        state,
        user,
        &section,
        flash,
        None,
        q.api_path.unwrap_or_else(|| "status/".into()),
    )
    .await
}

async fn render_system(
    state: AppState,
    user: crate::auth::AuthenticatedUser,
    section: &str,
    flash: Option<(String, &str)>,
    api_result: Option<String>,
    api_path: String,
) -> Response {
    let active_nav = match section {
        "guards" => "system_guards",
        "security" => "system_security",
        "domains" => "system_domains",
        "api" => "system_api",
        "audit" => "system_audit",
        _ => "system",
    };
    let nav = build_nav_context(&state, &user, active_nav, flash).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let status = state.pulp.get_status(&auth).await.ok();
    let worker_count = status.as_ref().map(|s| s.online_workers.len()).unwrap_or(0);
    let content_app_count = status
        .as_ref()
        .map(|s| s.online_content_apps.len())
        .unwrap_or(0);
    let db_connected = status
        .as_ref()
        .and_then(|s| s.database_connection.as_ref())
        .map(|d| d.connected)
        .unwrap_or(false);
    let redis_connected = status
        .as_ref()
        .and_then(|s| s.redis_connection.as_ref())
        .map(|r| r.connected)
        .unwrap_or(false);
    let storage_used_human = status
        .as_ref()
        .map(|s| s.storage_used_human())
        .unwrap_or_else(|| "—".to_string());
    let versions = status.map(|s| s.versions).unwrap_or_default();
    let domains = state
        .pulp
        .list_domains(&auth)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|d| SimpleRow {
            name: str_field(&d, "name"),
            detail: str_field(&d, "storage_class"),
            href: str_field(&d, "pulp_href"),
        })
        .collect();

    let content_guards = state
        .pulp
        .list_content_guards(domain, &auth)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|g| SimpleRow {
            name: str_field(&g, "name"),
            detail: str_field(&g, "description"),
            href: str_field(&g, "pulp_href"),
        })
        .collect();

    let signing_services = state
        .pulp
        .list_signing_services(domain, &auth)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| SimpleRow {
            name: str_field(&s, "name"),
            detail: str_field(&s, "pubkey_fingerprint"),
            href: str_field(&s, "pulp_href"),
        })
        .collect();

    let audits = state.store.list_recent_audits(50).await.unwrap_or_default();
    let oidc_issuer = state.oidc.issuer_url().await.unwrap_or_default();

    HtmlTemplate(SystemTemplate {
        nav,
        active_section: section.to_string(),
        versions,
        worker_count,
        content_app_count,
        db_connected,
        redis_connected,
        storage_used_human,
        domains,
        content_guards,
        signing_services,
        audits,
        auth_mode: state.config.pulp_auth_mode.as_str().to_string(),
        remote_user_header: state.config.pulp_remote_user_header.clone(),
        oidc_enabled: state.config.oidc_enabled,
        oidc_issuer,
        docker_gateway_enabled: state.config.docker_gateway_enabled,
        docker_token_mode: state.config.docker_token_mode.as_str().to_string(),
        db_backend: state.store.backend_name().to_string(),
        api_result,
        api_path,
    })
    .into_response()
}

pub async fn create_domain(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateDomainForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let storage_class = form
        .storage_class
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("pulpcore.app.models.storage.FileSystem");
    let storage_settings: Value = match form.storage_settings.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => serde_json::from_str(raw)
            .map_err(|e| AppError::BadRequest(format!("Invalid storage_settings JSON: {e}")))?,
        None => json!({ "location": format!("/var/lib/pulp/media/{}", form.name.trim()) }),
    };
    let payload = json!({
        "name": form.name.trim(),
        "description": form.description.as_deref().unwrap_or("").trim(),
        "storage_class": storage_class,
        "storage_settings": storage_settings,
    });
    state
        .pulp
        .post_json::<Value>("domains/", None, &user.upstream_auth(), &payload)
        .await?;
    record_audit_bg(&state, &user, "domain:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/system?msg=Domain+created").into_response())
}

pub async fn create_content_guard(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateGuardForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let mut payload = json!({ "name": form.name.trim() });
    let path = match form.guard_type.as_str() {
        "header" => {
            if let Some(hn) = form.header_name.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["header_name"] = json!(hn.trim());
            }
            if let Some(hv) = form.header_value.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["header_value"] = json!(hv.trim());
            }
            "contentguards/core/header/"
        }
        "content_redirect" => "contentguards/core/content_redirect/",
        _ => "contentguards/core/rbac/",
    };
    state
        .pulp
        .post_json::<Value>(path, user.domain_opt(), &user.upstream_auth(), &payload)
        .await?;
    record_audit_bg(&state, &user, "contentguard:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/system?msg=Content+guard+created").into_response())
}

pub async fn refresh_plugins(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
) -> Response {
    state.pulp.invalidate_plugin_cache().await;
    let _ = state.pulp.plugins(&user.upstream_auth()).await;
    Redirect::to("/system?msg=Plugin+discovery+cache+refreshed").into_response()
}

pub async fn raw_api_console(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<RawApiForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let path = form.path.trim().trim_start_matches('/');
    if path.contains("..") {
        return Err(AppError::BadRequest("Invalid API path".into()));
    }
    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    let result = match form.method.to_ascii_uppercase().as_str() {
        "POST" => {
            let body: Value = match form.body.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => serde_json::from_str(s)
                    .map_err(|e| AppError::BadRequest(format!("Invalid JSON body: {e}")))?,
                None => json!({}),
            };
            state.pulp.post_json::<Value>(path, domain, &auth, &body).await
        }
        "DELETE" => state
            .pulp
            .delete_path(path, domain, &auth)
            .await
            .map(|t| json!({ "deleted": true, "task": t })),
        _ => state.pulp.get_json::<Value>(path, domain, &auth).await,
    };

    let formatted = match result {
        Ok(val) => serde_json::to_string_pretty(&val).unwrap_or_default(),
        Err(e) => format!("ERROR: {e}"),
    };
    Ok(render_system(state, user, "api", None, Some(formatted), path.to_string()).await)
}

pub async fn client_setup_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
) -> Response {
    let nav = build_nav_context(&state, &user, "client_setup", None).await;
    HtmlTemplate(ClientSetupTemplate {
        nav,
        docker_service: state.config.docker_service_name.clone(),
        oidc_enabled: state.config.oidc_enabled,
    })
    .into_response()
}
