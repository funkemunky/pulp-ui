use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::Form;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::{generate_api_key, verify_csrf, RequireApiAuth, RequireWebUser, Scope};
use crate::db::{ApiKeyRecord, NewApiKey};
use crate::error::{AppError, AppResult};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

pub struct ScopeOption {
    pub value: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub default_checked: bool,
}

fn scope_title(scope: Scope) -> &'static str {
    match scope {
        Scope::All => "Full access",
        Scope::ApiRead => "Read API",
        Scope::ApiWrite => "Write API",
        Scope::DockerPull => "Pull images",
        Scope::DockerPush => "Push images",
        Scope::ContentRead => "Download packages",
        Scope::ContentWrite => "Publish packages",
    }
}

fn scope_description(scope: Scope) -> &'static str {
    match scope {
        Scope::All => "Full access to everything this account can do",
        Scope::ApiRead => "Read repositories, tasks and other data through the API",
        Scope::ApiWrite => "Create, change and delete things through the API",
        Scope::DockerPull => "Pull container images",
        Scope::DockerPush => "Push container images",
        Scope::ContentRead => "Download packages (APT, Cargo, Maven, PyPI, npm, RPM)",
        Scope::ContentWrite => "Publish and upload packages",
    }
}

#[derive(Template)]
#[template(path = "api_keys.html")]
struct ApiKeysTemplate {
    nav: NavContext,
    keys: Vec<ApiKeyRecord>,
    show_all: bool,
    scope_options: Vec<ScopeOption>,
    newly_created_key: Option<String>,
    newly_created_name: Option<String>,
    newly_created_username: Option<String>,
    cargo_supported: bool,
    cargo_tokens: Vec<Value>,
    newly_created_cargo_token: Option<String>,
}

#[derive(Deserialize)]
pub struct ApiKeysQuery {
    pub all: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateApiKeyForm {
    pub _csrf: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub pulp_username: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub expires_days: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateCargoTokenForm {
    pub _csrf: Option<String>,
    pub name: String,
}

pub async fn list_api_keys_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<ApiKeysQuery>,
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
    let show_all = user.is_admin && matches!(q.all.as_deref(), Some("1") | Some("true"));
    render_api_keys_page(state, user, show_all, flash, None, None, None, None).await
}

#[allow(clippy::too_many_arguments)]
async fn render_api_keys_page(
    state: AppState,
    user: crate::auth::AuthenticatedUser,
    show_all: bool,
    flash: Option<(String, &str)>,
    newly_created_key: Option<String>,
    newly_created_name: Option<String>,
    newly_created_username: Option<String>,
    newly_created_cargo_token: Option<String>,
) -> Response {
    let nav = build_nav_context(&state, &user, "api_keys", flash).await;
    let keys = if show_all {
        state.store.list_all_api_keys().await.unwrap_or_default()
    } else {
        state
            .store
            .list_api_keys_for_user(&user.pulp_username)
            .await
            .unwrap_or_default()
    };

    let cargo_supported = nav.installed_plugins.iter().any(|p| p.id == "rust");
    let cargo_tokens = if cargo_supported {
        state
            .pulp
            .list_cargo_tokens(&user.upstream_auth())
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let scope_options = Scope::all_options()
        .iter()
        .map(|s| ScopeOption {
            value: s.as_str(),
            label: scope_title(*s),
            description: scope_description(*s),
            default_checked: matches!(
                s,
                Scope::ApiRead | Scope::DockerPull | Scope::DockerPush | Scope::ContentRead
            ),
        })
        .collect();

    HtmlTemplate(ApiKeysTemplate {
        nav,
        keys,
        show_all,
        scope_options,
        newly_created_key,
        newly_created_name,
        newly_created_username,
        cargo_supported,
        cargo_tokens,
        newly_created_cargo_token,
    })
    .into_response()
}

pub async fn create_api_key_form(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateApiKeyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    let name = form.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("API key name is required".into()));
    }

    // Only admins can mint an API key bound to a different Pulp username.
    let target_username = match form.pulp_username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(other) if user.is_admin => other.to_string(),
        Some(other) if other.eq_ignore_ascii_case(&user.pulp_username) => user.pulp_username.clone(),
        Some(_) => {
            return Err(AppError::Forbidden(
                "Only administrators can create API keys for another Pulp user.".into(),
            ));
        }
        None => user.pulp_username.clone(),
    };

    let scopes = Scope::normalize_list(&form.scopes).join(",");
    let expires_at = form
        .expires_days
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|d| *d > 0)
        .map(|d| Utc::now() + Duration::days(d));

    let (raw_key, key_prefix, key_hash) = generate_api_key()?;
    let id = Uuid::new_v4().to_string();

    state
        .store
        .create_api_key(NewApiKey {
            id: id.clone(),
            name: name.to_string(),
            description: form.description.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
            key_prefix: key_prefix.clone(),
            key_hash,
            pulp_username: target_username.clone(),
            created_by: user.pulp_username.clone(),
            scopes: scopes.clone(),
            expires_at,
        })
        .await?;

    record_audit_bg(
        &state,
        &user,
        "api_key:create",
        &format!("{key_prefix} ({target_username})"),
        "ok",
        Some(format!("scopes={scopes}")),
    )
    .await;

    Ok(render_api_keys_page(
        state,
        user,
        false,
        Some(("API key created. Copy it now — it will not be shown again.".into(), "success")),
        Some(raw_key),
        Some(name.to_string()),
        Some(target_username),
        None,
    )
    .await)
}

pub async fn revoke_api_key(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let key = state
        .store
        .get_api_key(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".into()))?;
    if !user.is_admin && key.pulp_username != user.pulp_username {
        return Err(AppError::Forbidden("Cannot revoke another user's API key".into()));
    }
    state.store.revoke_api_key(&id).await?;
    record_audit_bg(&state, &user, "api_key:revoke", &key.key_prefix, "ok", None).await;
    Ok(Redirect::to("/api-keys?msg=API+key+revoked").into_response())
}

pub async fn delete_api_key(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let key = state
        .store
        .get_api_key(&id)
        .await?
        .ok_or_else(|| AppError::NotFound("API key not found".into()))?;
    if !user.is_admin && key.pulp_username != user.pulp_username {
        return Err(AppError::Forbidden("Cannot delete another user's API key".into()));
    }
    state.store.delete_api_key(&id).await?;
    record_audit_bg(&state, &user, "api_key:delete", &key.key_prefix, "ok", None).await;
    Ok(Redirect::to("/api-keys?msg=API+key+deleted").into_response())
}

pub async fn create_cargo_token(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateCargoTokenForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let created = state
        .pulp
        .create_cargo_token(form.name.trim(), &user.upstream_auth())
        .await?;
    let token_val = created
        .get("token")
        .or_else(|| created.get("key"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    record_audit_bg(&state, &user, "cargo_token:create", form.name.trim(), "ok", None).await;
    Ok(render_api_keys_page(
        state,
        user,
        false,
        Some(("Native Pulp Cargo token created.".into(), "success")),
        None,
        None,
        None,
        token_val,
    )
    .await)
}

// ---- JSON REST API for automation ----

#[derive(Deserialize)]
pub struct CreateApiKeyJson {
    pub name: String,
    pub description: Option<String>,
    pub pulp_username: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub expires_days: Option<i64>,
}

#[derive(Serialize)]
pub struct CreateApiKeyJsonResp {
    pub id: String,
    pub name: String,
    pub key_prefix: String,
    pub pulp_username: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub token: String,
}

pub async fn api_list_keys(
    State(state): State<AppState>,
    RequireApiAuth(user): RequireApiAuth,
) -> Response {
    let res = if user.is_admin {
        state.store.list_all_api_keys().await
    } else {
        state.store.list_api_keys_for_user(&user.pulp_username).await
    };
    match res {
        Ok(keys) => (StatusCode::OK, Json(json!({ "results": keys }))).into_response(),
        Err(e) => AppError::Database(sqlx::Error::Protocol(e.to_string())).into_json_response(),
    }
}

pub async fn api_create_key(
    State(state): State<AppState>,
    RequireApiAuth(user): RequireApiAuth,
    Json(body): Json<CreateApiKeyJson>,
) -> Response {
    let name = body.name.trim();
    if name.is_empty() {
        return AppError::BadRequest("name is required".into()).into_json_response();
    }
    let target_username = match body.pulp_username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(other) if user.is_admin => other.to_string(),
        Some(other) if other.eq_ignore_ascii_case(&user.pulp_username) => user.pulp_username.clone(),
        Some(_) => {
            return AppError::Forbidden("Only admins can create keys for other users".into())
                .into_json_response();
        }
        None => user.pulp_username.clone(),
    };
    let scopes_vec = Scope::normalize_list(&body.scopes.unwrap_or_default());
    let expires_at = body
        .expires_days
        .filter(|d| *d > 0)
        .map(|d| Utc::now() + Duration::days(d));

    let (raw_key, key_prefix, key_hash) = match generate_api_key() {
        Ok(v) => v,
        Err(e) => return e.into_json_response(),
    };
    let id = Uuid::new_v4().to_string();
    let created = state
        .store
        .create_api_key(NewApiKey {
            id: id.clone(),
            name: name.to_string(),
            description: body.description,
            key_prefix: key_prefix.clone(),
            key_hash,
            pulp_username: target_username.clone(),
            created_by: user.pulp_username,
            scopes: scopes_vec.join(","),
            expires_at,
        })
        .await;

    match created {
        Ok(_) => (
            StatusCode::CREATED,
            Json(CreateApiKeyJsonResp {
                id,
                name: name.to_string(),
                key_prefix,
                pulp_username: target_username,
                scopes: scopes_vec,
                expires_at: expires_at.map(|d| d.to_rfc3339()),
                token: raw_key,
            }),
        )
            .into_response(),
        Err(e) => AppError::Internal(e).into_json_response(),
    }
}

pub async fn api_delete_key(
    State(state): State<AppState>,
    RequireApiAuth(user): RequireApiAuth,
    Path(id): Path<String>,
) -> Response {
    let key = match state.store.get_api_key(&id).await {
        Ok(Some(k)) => k,
        Ok(None) => return AppError::NotFound("API key not found".into()).into_json_response(),
        Err(e) => return AppError::Internal(e).into_json_response(),
    };
    if !user.is_admin && key.pulp_username != user.pulp_username {
        return AppError::Forbidden("Forbidden".into()).into_json_response();
    }
    match state.store.delete_api_key(&id).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => AppError::Internal(e).into_json_response(),
    }
}
