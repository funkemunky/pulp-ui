use std::collections::BTreeMap;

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
    id_from_href, infer_extension_from_filename, upload_artifact_to_repo, upload_maven_component,
    MavenAssetInput, MavenComponentUploadRequest, MavenUploadedAsset, PluginSpec, PulpArtifact,
    RepositorySummary, UploadMetadata,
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
    pub mode: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct MavenUploadFormCtx {
    pub action_url: String,
    pub cancel_url: String,
    pub show_repo_select: bool,
    pub selected_repo_href: String,
    pub selected_repo_name: String,
    pub maven_repos: Vec<RepositorySummary>,
}

pub struct MavenUploadResultView {
    pub message: String,
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub generated_pom: bool,
    pub assets: Vec<MavenUploadedAsset>,
    pub task_id: Option<String>,
    pub browse_url: Option<String>,
}

#[derive(Template)]
#[template(path = "upload.html")]
struct UploadTemplate {
    nav: NavContext,
    plugins: Vec<PluginSpec>,
    repos: Vec<RepositorySummary>,
    selected_plugin: String,
    selected_repo: String,
    show_repo_picker: bool,
    is_maven_mode: bool,
    maven_form: MavenUploadFormCtx,
    maven_result: Option<MavenUploadResultView>,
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

#[derive(Default)]
pub struct RawAssetRow {
    pub filename: String,
    pub data: Option<Vec<u8>>,
    pub classifier: Option<String>,
    pub extension: Option<String>,
}

#[derive(Default)]
pub struct ParsedUploadForm {
    pub csrf_token: Option<String>,
    pub plugin_id: Option<String>,
    pub repo_href: Option<String>,
    pub maven_upload_mode: bool,
    pub legacy_filename: String,
    pub legacy_file_bytes: Option<Vec<u8>>,
    pub legacy_classifier: Option<String>,
    pub legacy_extension: Option<String>,
    pub indexed_assets: BTreeMap<usize, RawAssetRow>,
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub generate_pom: bool,
    pub packaging: Option<String>,
    pub meta: UploadMetadata,
}

pub async fn parse_upload_multipart(mut multipart: Multipart) -> AppResult<ParsedUploadForm> {
    let mut parsed = ParsedUploadForm {
        legacy_filename: "artifact.bin".to_string(),
        ..Default::default()
    };

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::BadRequest(format!("Multipart error: {e}")))?
    {
        let name = field.name().unwrap_or("").to_string();
        if let Some(idx) = parse_indexed_suffix(&name, "asset_file_") {
            let fname = field
                .file_name()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("artifact.bin")
                .to_string();
            let bytes = field
                .bytes()
                .await
                .map_err(|e| AppError::BadRequest(format!("Failed reading uploaded file: {e}")))?;
            let entry = parsed.indexed_assets.entry(idx).or_default();
            entry.filename = fname;
            if !bytes.is_empty() {
                entry.data = Some(bytes.to_vec());
            }
            continue;
        }
        if let Some(idx) = parse_indexed_suffix(&name, "asset_classifier_") {
            let val = clean_opt(field.text().await.ok());
            parsed.indexed_assets.entry(idx).or_default().classifier = val;
            continue;
        }
        if let Some(idx) = parse_indexed_suffix(&name, "asset_extension_") {
            let val = clean_opt(field.text().await.ok());
            parsed.indexed_assets.entry(idx).or_default().extension = val;
            continue;
        }

        match name.as_str() {
            "_csrf" => parsed.csrf_token = Some(field.text().await.unwrap_or_default()),
            "plugin_id" => parsed.plugin_id = clean_opt(field.text().await.ok()),
            "maven_upload_mode" => {
                let v = field.text().await.unwrap_or_default();
                parsed.maven_upload_mode = matches!(v.trim(), "1" | "true" | "on");
            }
            "repository" => {
                if let Some(val) = clean_opt(field.text().await.ok()) {
                    if let Some((pid, href)) = val.split_once("::") {
                        if parsed.plugin_id.is_none() && !pid.is_empty() {
                            parsed.plugin_id = Some(pid.to_string());
                        }
                        parsed.repo_href = Some(href.to_string());
                    } else {
                        parsed.repo_href = Some(val);
                    }
                }
            }
            "file" => {
                if let Some(fname) = field.file_name() {
                    if !fname.trim().is_empty() {
                        parsed.legacy_filename = fname.trim().to_string();
                    }
                }
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| AppError::BadRequest(format!("Failed reading uploaded file: {e}")))?;
                if !bytes.is_empty() {
                    parsed.legacy_file_bytes = Some(bytes.to_vec());
                }
            }
            "classifier" => parsed.legacy_classifier = clean_opt(field.text().await.ok()),
            "extension" => parsed.legacy_extension = clean_opt(field.text().await.ok()),
            "group_id" => {
                let v = clean_opt(field.text().await.ok());
                parsed.group_id = v.clone();
                parsed.meta.group_id = v;
            }
            "artifact_id" => {
                let v = clean_opt(field.text().await.ok());
                parsed.artifact_id = v.clone();
                parsed.meta.artifact_id = v;
            }
            "version" => {
                let v = clean_opt(field.text().await.ok());
                parsed.version = v.clone();
                parsed.meta.version = v;
            }
            "generate_pom" => {
                let v = field.text().await.unwrap_or_default();
                parsed.generate_pom = matches!(v.trim(), "on" | "true" | "1");
            }
            "packaging" => parsed.packaging = clean_opt(field.text().await.ok()),
            "relative_path" => parsed.meta.relative_path = clean_opt(field.text().await.ok()),
            "deb_distribution" => parsed.meta.deb_distribution = clean_opt(field.text().await.ok()),
            "deb_component" => parsed.meta.deb_component = clean_opt(field.text().await.ok()),
            "content_type" => parsed.meta.content_type_slug = clean_opt(field.text().await.ok()),
            "extra_json" => parsed.meta.extra_json = clean_opt(field.text().await.ok()),
            _ => {}
        }
    }

    Ok(parsed)
}

fn parse_indexed_suffix(name: &str, prefix: &str) -> Option<usize> {
    name.strip_prefix(prefix)?.parse::<usize>().ok()
}

pub fn build_maven_assets_from_form(parsed: &ParsedUploadForm) -> AppResult<Vec<MavenAssetInput>> {
    let mut assets = Vec::new();

    if !parsed.indexed_assets.is_empty() {
        for (idx, row) in &parsed.indexed_assets {
            let Some(data) = row.data.as_ref().filter(|b| !b.is_empty()) else {
                // Skip completely empty trailing rows only if there's no data & no metadata;
                // otherwise error clearly so user isn't silently missing an asset.
                if row.classifier.is_some() || row.extension.is_some() {
                    return Err(AppError::BadRequest(format!(
                        "Asset {} is missing a file.",
                        idx + 1
                    )));
                }
                continue;
            };
            let filename = if row.filename.is_empty() {
                "artifact.bin".to_string()
            } else {
                row.filename.clone()
            };
            let extension = row
                .extension
                .clone()
                .or_else(|| infer_extension_from_filename(&filename))
                .ok_or_else(|| {
                    AppError::BadRequest(format!(
                        "Could not determine file extension for '{filename}'. Please enter an Extension."
                    ))
                })?;
            assets.push(MavenAssetInput {
                filename,
                classifier: row.classifier.clone(),
                extension,
                data: data.clone(),
            });
        }
    }

    if assets.is_empty() {
        if let Some(data) = parsed.legacy_file_bytes.as_ref().filter(|b| !b.is_empty()) {
            let extension = parsed
                .legacy_extension
                .clone()
                .or_else(|| infer_extension_from_filename(&parsed.legacy_filename))
                .unwrap_or_else(|| "jar".to_string());
            assets.push(MavenAssetInput {
                filename: parsed.legacy_filename.clone(),
                classifier: parsed.legacy_classifier.clone(),
                extension,
                data: data.clone(),
            });
        }
    }

    Ok(assets)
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
        .list_repositories_enriched(
            user.domain_opt(),
            &auth,
            None,
            None,
            &nav.public_url,
            &nav.docker_host,
        )
        .await;

    let selected_repo = q.repo.unwrap_or_default();
    let mut selected_plugin = q.plugin.unwrap_or_default();
    if selected_plugin.is_empty() && !selected_repo.is_empty() {
        if let Some(found) = repos.iter().find(|r| r.pulp_href == selected_repo) {
            selected_plugin = found.plugin_id.clone();
        }
    }

    let generic_mode = q.mode.as_deref() == Some("generic");
    let show_repo_picker = selected_plugin.is_empty() && selected_repo.is_empty() && !generic_mode;
    let is_maven_mode = selected_plugin == "maven"
        || (!selected_repo.is_empty()
            && repos
                .iter()
                .any(|r| r.pulp_href == selected_repo && r.plugin_id == "maven"));

    let maven_form = build_maven_form_ctx(&repos, &selected_repo);

    HtmlTemplate(UploadTemplate {
        nav,
        plugins,
        repos,
        selected_plugin,
        selected_repo,
        show_repo_picker,
        is_maven_mode,
        maven_form,
        maven_result: None,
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
    multipart: Multipart,
) -> AppResult<Response> {
    let parsed = parse_upload_multipart(multipart).await?;
    verify_csrf(&user, parsed.csrf_token.as_deref(), &headers)?;

    let nav = build_nav_context(&state, &user, "upload", None).await;
    let auth = user.upstream_auth();
    let plugins = state.pulp.plugins(&auth).await;
    let repos = state
        .pulp
        .list_repositories_enriched(
            user.domain_opt(),
            &auth,
            None,
            None,
            &nav.public_url,
            &nav.docker_host,
        )
        .await;

    let selected_repo = parsed.repo_href.clone().unwrap_or_default();
    let mut selected_plugin = parsed.plugin_id.clone().unwrap_or_default();
    if selected_plugin.is_empty() && !selected_repo.is_empty() {
        if let Some(found) = repos.iter().find(|r| r.pulp_href == selected_repo) {
            selected_plugin = found.plugin_id.clone();
        }
    }

    let is_maven_repo = selected_repo.starts_with("/pulp/api/v3/repositories/maven/")
        || repos
            .iter()
            .any(|r| r.pulp_href == selected_repo && r.plugin_id == "maven");
    let use_maven_flow = (selected_plugin == "maven"
        || parsed.maven_upload_mode
        || !parsed.indexed_assets.is_empty()
        || is_maven_repo)
        && parsed.meta.relative_path.is_none();

    let maven_form = build_maven_form_ctx(&repos, &selected_repo);

    if use_maven_flow {
        let assets = match build_maven_assets_from_form(&parsed) {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => {
                return Ok(HtmlTemplate(UploadTemplate {
                    nav,
                    plugins,
                    repos,
                    selected_plugin: "maven".to_string(),
                    selected_repo,
                    show_repo_picker: false,
                    is_maven_mode: true,
                    maven_form,
                    maven_result: None,
                    result_message: None,
                    result_sha256: None,
                    result_artifact_href: None,
                    result_task_id: None,
                    error: Some("Please select at least one asset file to upload.".into()),
                })
                .into_response());
            }
            Err(e) => {
                return Ok(HtmlTemplate(UploadTemplate {
                    nav,
                    plugins,
                    repos,
                    selected_plugin: "maven".to_string(),
                    selected_repo,
                    show_repo_picker: false,
                    is_maven_mode: true,
                    maven_form,
                    maven_result: None,
                    result_message: None,
                    result_sha256: None,
                    result_artifact_href: None,
                    result_task_id: None,
                    error: Some(e.public_message()),
                })
                .into_response());
            }
        };

        let req = MavenComponentUploadRequest {
            group_id: parsed.group_id,
            artifact_id: parsed.artifact_id,
            version: parsed.version,
            generate_pom: parsed.generate_pom,
            packaging: parsed.packaging,
            assets,
            extra_json: parsed.meta.extra_json,
        };

        match upload_maven_component(
            &state.pulp,
            parsed.repo_href.as_deref(),
            &req,
            user.domain_opt(),
            &auth,
        )
        .await
        {
            Ok(outcome) => {
                let browse_url = repos
                    .iter()
                    .find(|r| r.pulp_href == selected_repo)
                    .map(|r| {
                        format!(
                            "{}?filter={}",
                            r.browse_url(),
                            urlencoding::encode(&outcome.browse_filter)
                        )
                    });
                record_audit_bg(
                    &state,
                    &user,
                    "artifact:upload",
                    parsed.repo_href.as_deref().unwrap_or("/artifacts/"),
                    "ok",
                    Some(format!(
                        "maven={}:{}:{} assets={}",
                        outcome.group_id,
                        outcome.artifact_id,
                        outcome.version,
                        outcome.assets.len()
                    )),
                )
                .await;

                return Ok(HtmlTemplate(UploadTemplate {
                    nav,
                    plugins,
                    repos,
                    selected_plugin: "maven".to_string(),
                    selected_repo,
                    show_repo_picker: false,
                    is_maven_mode: true,
                    maven_form,
                    maven_result: Some(MavenUploadResultView {
                        message: outcome.message,
                        group_id: outcome.group_id,
                        artifact_id: outcome.artifact_id,
                        version: outcome.version,
                        generated_pom: outcome.generated_pom,
                        assets: outcome.assets,
                        task_id: outcome.task_href.as_deref().map(id_from_href),
                        browse_url,
                    }),
                    result_message: None,
                    result_sha256: None,
                    result_artifact_href: None,
                    result_task_id: None,
                    error: None,
                })
                .into_response());
            }
            Err(e) => {
                return Ok(HtmlTemplate(UploadTemplate {
                    nav,
                    plugins,
                    repos,
                    selected_plugin: "maven".to_string(),
                    selected_repo,
                    show_repo_picker: false,
                    is_maven_mode: true,
                    maven_form,
                    maven_result: None,
                    result_message: None,
                    result_sha256: None,
                    result_artifact_href: None,
                    result_task_id: None,
                    error: Some(e.public_message()),
                })
                .into_response());
            }
        }
    }

    let Some(data) = parsed.legacy_file_bytes.filter(|b| !b.is_empty()) else {
        return Ok(HtmlTemplate(UploadTemplate {
            nav,
            plugins,
            repos,
            selected_plugin,
            selected_repo,
            show_repo_picker: false,
            is_maven_mode: false,
            maven_form,
            maven_result: None,
            result_message: None,
            result_sha256: None,
            result_artifact_href: None,
            result_task_id: None,
            error: Some("Please select a file to upload.".into()),
        })
        .into_response());
    };

    let spec = if selected_plugin.is_empty() {
        None
    } else {
        plugins.iter().find(|p| p.id == selected_plugin)
    };
    let filename = parsed.legacy_filename;

    match upload_artifact_to_repo(
        &state.pulp,
        spec,
        parsed.repo_href.as_deref(),
        &filename,
        data,
        &parsed.meta,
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
                parsed.repo_href.as_deref().unwrap_or("/artifacts/"),
                "ok",
                Some(format!(
                    "file={filename} sha256={} chunked={}",
                    outcome.sha256, outcome.used_chunked_upload
                )),
            )
            .await;

            Ok(HtmlTemplate(UploadTemplate {
                nav,
                plugins,
                repos,
                selected_plugin,
                selected_repo,
                show_repo_picker: false,
                is_maven_mode: false,
                maven_form,
                maven_result: None,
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
            selected_plugin,
            selected_repo,
            show_repo_picker: false,
            is_maven_mode: false,
            maven_form,
            maven_result: None,
            result_message: None,
            result_sha256: None,
            result_artifact_href: None,
            result_task_id: None,
            error: Some(e.public_message()),
        })
        .into_response()),
    }
}

fn build_maven_form_ctx(repos: &[RepositorySummary], selected_repo: &str) -> MavenUploadFormCtx {
    let maven_repos: Vec<RepositorySummary> = repos
        .iter()
        .filter(|r| r.plugin_id == "maven")
        .cloned()
        .collect();
    let selected_repo_name = maven_repos
        .iter()
        .find(|r| r.pulp_href == selected_repo)
        .map(|r| r.name.clone())
        .unwrap_or_default();
    MavenUploadFormCtx {
        action_url: "/artifacts/upload".to_string(),
        cancel_url: "/artifacts/upload".to_string(),
        show_repo_select: true,
        selected_repo_href: selected_repo.to_string(),
        selected_repo_name,
        maven_repos,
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
