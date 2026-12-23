use askama::Template;
use axum::extract::{Form, Multipart, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_csrf, RequireWebUser};
use crate::error::{AppError, AppResult};
use crate::pulp::{
    id_from_href, upload_artifact_to_repo, PluginSpec, PulpArtifact, RepositorySummary,
    UploadMetadata,
};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct ArtifactsQuery {
    pub sha256: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Template)]
#[template(path = "artifacts.html")]
struct ArtifactsTemplate {
    nav: NavContext,
    artifacts: Vec<PulpArtifact>,
    total_count: usize,
    sha256_filter: String,
}

#[derive(Deserialize)]
pub struct UploadQuery {
    pub plugin: Option<String>,
    pub repo: Option<String>,
}

#[derive(Template)]
#[template(path = "upload.html")]
struct UploadTemplate {
    nav: NavContext,
    plugins: Vec<PluginSpec>,
    repos: Vec<RepositorySummary>,
    selected_plugin: String,
    selected_repo: String,
    result_message: Option<String>,
    result_sha256: Option<String>,
    result_artifact_href: Option<String>,
    result_task_id: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub _csrf: Option<String>,
}

pub async fn list_artifacts(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<ArtifactsQuery>,
) -> Response {
    let flash = q.msg.map(|m| {
        let k = if q.kind.as_deref() == Some("error") {
            "error"
        } else {
            "success"
        };
        (m, k)
    });
    let nav = build_nav_context(&state, &user, "artifacts", flash).await;
    let auth = user.upstream_auth();
    let sha256_filter = q.sha256.clone().unwrap_or_default();

    let (artifacts, total_count) = match state
        .pulp
        .list_artifacts(user.domain_opt(), &auth, q.sha256.as_deref())
        .await
    {
        Ok(page) => (page.results, page.count),
        Err(_) => (Vec::new(), 0),
    };

    HtmlTemplate(ArtifactsTemplate {
        nav,
        artifacts,
        total_count,
        sha256_filter,
    })
    .into_response()
}

pub async fn upload_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<UploadQuery>,
) -> Response {
    let nav = build_nav_context(&state, &user, "upload", None).await;
    let auth = user.upstream_auth();
    let plugins = state.pulp.plugins(&auth).await;
    let repos = state
        .pulp
        .list_all_repositories(user.domain_opt(), &auth, None, None)
        .await;
    let selected_plugin = q.plugin.unwrap_or_default();
    let selected_repo = q.repo.unwrap_or_default();

    HtmlTemplate(UploadTemplate {
        nav,
        plugins,
        repos,
        selected_plugin,
        selected_repo,
        result_message: None,
        result_sha256: None,
        result_artifact_href: None,
        result_task_id: None,
        error: None,
    })
    .into_response()
}

pub async fn upload_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> AppResult<Response> {
    let mut csrf_token: Option<String> = None;
    let mut plugin_id: Option<String> = None;
    let mut repo_href: Option<String> = None;
    let mut filename = "artifact.bin".to_string();
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut meta = UploadMetadata::default();

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Multipart error: {e}")))?
    {
        let name = field.name().unwrap_or("").to_string();
        match name.as_str() {
            "_csrf" => csrf_token = Some(field.text().await.unwrap_or_default()),
            "plugin_id" => plugin_id = clean_opt(field.text().await.ok()),
            "repository" => {
                // Accepts either raw href or "plugin_id::href"
                if let Some(val) = clean_opt(field.text().await.ok()) {
                    if let Some((pid, href)) = val.split_once("::") {
                        if plugin_id.is_none() && !pid.is_empty() {
                            plugin_id = Some(pid.to_string());
                        }
                        repo_href = Some(href.to_string());
                    } else {
                        repo_href = Some(val);
                    }
                }
            }
            "file" => {
                if let Some(fname) = field.file_name() {
                    if !fname.trim().is_empty() {
                        filename = fname.trim().to_string();
                    }
                }
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Failed reading uploaded file: {e}")))?;
                file_bytes = Some(bytes.to_vec());
            }
            "relative_path" => meta.relative_path = clean_opt(field.text().await.ok()),
            "group_id" => meta.group_id = clean_opt(field.text().await.ok()),
            "artifact_id" => meta.artifact_id = clean_opt(field.text().await.ok()),
            "version" => meta.version = clean_opt(field.text().await.ok()),
            "deb_distribution" => meta.deb_distribution = clean_opt(field.text().await.ok()),
            "deb_component" => meta.deb_component = clean_opt(field.text().await.ok()),
            "content_type" => meta.content_type_slug = clean_opt(field.text().await.ok()),
            "extra_json" => meta.extra_json = clean_opt(field.text().await.ok()),
            _ => {}
        }
    }

    verify_csrf(&user, csrf_token.as_deref(), &headers)?;

    let nav = build_nav_context(&state, &user, "upload", None).await;
    let auth = user.upstream_auth();
    let plugins = state.pulp.plugins(&auth).await;
    let repos = state
        .pulp
        .list_all_repositories(user.domain_opt(), &auth, None, None)
        .await;

    let Some(data) = file_bytes.filter(|b| !b.is_empty()) else {
        return Ok(HtmlTemplate(UploadTemplate {
            nav,
            plugins,
            repos,
            selected_plugin: plugin_id.unwrap_or_default(),
            selected_repo: repo_href.unwrap_or_default(),
            result_message: None,
            result_sha256: None,
            result_artifact_href: None,
            result_task_id: None,
            error: Some("Please select a file to upload.".into()),
        })
        .into_response());
    };

    let spec = plugin_id
        .as_deref()
        .and_then(|pid| plugins.iter().find(|p| p.id == pid));

    match upload_artifact_to_repo(
        &state.pulp,
        spec,
        repo_href.as_deref(),
        &filename,
        data,
        &meta,
        user.domain_opt(),
        &auth,
    )
    .await
    {
        Ok(outcome) => {
            record_audit_bg(
                &state,
                &user,
                "artifact:upload",
                repo_href.as_deref().unwrap_or("/artifacts/"),
                "ok",
                Some(format!("file={filename} sha256={} chunked={}", outcome.sha256, outcome.used_chunked_upload)),
            )
            .await;

            Ok(HtmlTemplate(UploadTemplate {
                nav,
                plugins,
                repos,
                selected_plugin: plugin_id.unwrap_or_default(),
                selected_repo: repo_href.unwrap_or_default(),
                result_message: Some(outcome.message),
                result_sha256: Some(outcome.sha256),
                result_artifact_href: Some(outcome.artifact_href),
                result_task_id: outcome.task_href.as_deref().map(id_from_href),
                error: None,
            })
            .into_response())
        }
        Err(e) => Ok(HtmlTemplate(UploadTemplate {
            nav,
            plugins,
            repos,
            selected_plugin: plugin_id.unwrap_or_default(),
            selected_repo: repo_href.unwrap_or_default(),
            result_message: None,
            result_sha256: None,
            result_artifact_href: None,
            result_task_id: None,
            error: Some(e.public_message()),
        })
        .into_response()),
    }
}

pub async fn cleanup_orphans(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let resp = state.pulp.cleanup_orphans(user.domain_opt(), &auth).await?;
    let tid = resp.get("task").and_then(Value::as_str).map(id_from_href);
    record_audit_bg(&state, &user, "orphans:cleanup", "/orphans/", "ok", tid.clone()).await;
    let msg = match tid {
        Some(id) => format!("Orphan cleanup task started ({id})"),
        None => "Orphan cleanup queued".to_string(),
    };
    Ok(Redirect::to(&format!("/artifacts?msg={}", urlencoding::encode(&msg))).into_response())
}

// ---- JSON chunked upload endpoints for large browser uploads with live progress bar ----

#[derive(Deserialize)]
pub struct ChunkInitReq {
    pub size: u64,
}

pub async fn api_upload_init(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Json(req): Json<ChunkInitReq>,
) -> Response {
    if let Err(e) = verify_csrf(&user, None, &headers) {
        return e.into_json_response();
    }
    let auth = user.upstream_auth();
    match state
        .pulp
        .init_chunked_upload(req.size, user.domain_opt(), &auth)
        .await
    {
        Ok(val) => {
            let href = val.get("pulp_href").and_then(Value::as_str).unwrap_or("");
            (
                axum::http::StatusCode::OK,
                Json(json!({
                    "upload_id": id_from_href(href),
                    "upload_href": href,
                    "size": req.size
                })),
            )
                .into_response()
        }
        Err(e) => e.into_json_response(),
    }
}

pub async fn api_upload_commit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    axum::extract::Path(upload_id): axum::extract::Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(e) = verify_csrf(&user, None, &headers) {
        return e.into_json_response();
    }
    let sha256 = body.get("sha256").and_then(Value::as_str).unwrap_or("");
    if sha256.is_empty() {
        return AppError::BadRequest("sha256 is required".into()).into_json_response();
    }
    let upload_href = format!("/pulp/api/v3/uploads/{upload_id}/");
    let auth = user.upstream_auth();
    match state.pulp.commit_upload(&upload_href, sha256, &auth).await {
        Ok(v) => (axum::http::StatusCode::ACCEPTED, Json(v)).into_response(),
        Err(e) => e.into_json_response(),
    }
}

fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
