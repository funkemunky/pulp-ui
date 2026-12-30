use askama::Template;
use axum::extract::{Form, Multipart, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_csrf, RequireWebUser};
use crate::error::{AppError, AppResult};
use crate::pulp::{
    content_to_view, id_from_href, str_field, upload_artifact_to_repo, upload_maven_component,
    ContentItemView, DistributionSummary, MavenComponentUploadRequest, PluginSpec,
    PublicationSummary, RemoteSummary, RepositorySummary, format_name_for_plugin,
};
use crate::routes::artifacts::{
    build_maven_assets_from_form, parse_upload_multipart, MavenUploadFormCtx,
};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct RepoListQuery {
    pub plugin: Option<String>,
    pub q: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Template)]
#[template(path = "repositories.html")]
struct RepoListTemplate {
    nav: NavContext,
    repos: Vec<RepositorySummary>,
    all_plugins: Vec<PluginSpec>,
    selected_plugin: String,
    search: String,
}

#[derive(Template)]
#[template(path = "repository_new.html")]
struct RepoNewTemplate {
    nav: NavContext,
    plugins: Vec<PluginSpec>,
    selected_plugin: String,
    remotes: Vec<RemoteSummary>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct NewRepoQuery {
    pub plugin: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateRepoForm {
    pub _csrf: Option<String>,
    pub plugin_flavor: String, // "plugin_id::flavor"
    pub name: String,
    pub description: Option<String>,
    pub remote: Option<String>,
    pub retain_repo_versions: Option<String>,
    pub autopublish: Option<String>,
    pub distribution_base_path: Option<String>,
    pub distribution_private: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateRepoForm {
    pub _csrf: Option<String>,
    pub description: Option<String>,
    pub remote: Option<String>,
    pub retain_repo_versions: Option<String>,
    pub autopublish: Option<String>,
}

#[derive(Deserialize)]
pub struct RepoDetailQuery {
    pub tab: Option<String>,
    pub version: Option<String>,
    pub content_type: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

pub struct RepoVersionRow {
    pub number: String,
    pub pulp_href: String,
    pub created: String,
    pub added_count: usize,
    pub removed_count: usize,
    pub present_count: usize,
}

#[derive(Template)]
#[template(path = "repository_detail.html")]
struct RepoDetailTemplate {
    nav: NavContext,
    plugin: PluginSpec,
    flavor: String,
    repo_id: String,
    repo_href: String,
    repo_name: String,
    repo_description: String,
    repo_remote: String,
    repo_remote_name: String,
    repo_remote_url: String,
    repo_autopublish: bool,
    repo_retain_versions: String,
    latest_version_href: String,
    selected_version_href: String,
    selected_content_type: String,
    active_tab: String,
    content_items: Vec<ContentItemView>,
    versions: Vec<RepoVersionRow>,
    available_remotes: Vec<RemoteSummary>,
    publications: Vec<PublicationSummary>,
    distributions: Vec<DistributionSummary>,
    is_push_repo: bool,
    supports_sync: bool,
    primary_dist_base_path: String,
    primary_dist_url: String,
    maven_form: MavenUploadFormCtx,
}

impl RepoDetailTemplate {
    pub fn urlenc(&self, s: &str) -> String {
        urlencoding::encode(s).into_owned()
    }
}

#[derive(Deserialize)]
pub struct CsrfOnlyForm {
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct SyncRepoForm {
    pub _csrf: Option<String>,
    pub remote: Option<String>,
    pub mirror: Option<String>,
}

#[derive(Deserialize)]
pub struct PublishRepoForm {
    pub _csrf: Option<String>,
    pub flavor: Option<String>,
}

#[derive(Deserialize)]
pub struct RemoveContentForm {
    pub _csrf: Option<String>,
    pub content_href: String,
    pub return_to: Option<String>,
}

#[derive(Deserialize)]
pub struct ContainerTagForm {
    pub _csrf: Option<String>,
    pub tag: String,
    pub digest: Option<String>,
}

pub async fn list_repositories(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<RepoListQuery>,
) -> Response {
    let flash = q.msg.map(|m| {
        let k = if q.kind.as_deref() == Some("error") {
            "error"
        } else {
            "success"
        };
        (m, k)
    });
    let nav = build_nav_context(&state, &user, "repositories", flash).await;
    let auth = user.upstream_auth();
    let selected_plugin = q.plugin.clone().unwrap_or_else(|| "all".to_string());
    let search = q.q.clone().unwrap_or_default();

    let all_plugins = state.pulp.plugins(&auth).await;
    let repos = state
        .pulp
        .cached_enriched_repos(user.domain_opt(), &auth, &nav.public_url, &nav.docker_host)
        .await;

    // Filter in memory (cache returns all repos).
    let selected_plugin_lc = selected_plugin.to_ascii_lowercase();
    let search_lc = search.trim().to_ascii_lowercase();
    let repos: Vec<RepositorySummary> = repos
        .into_iter()
        .filter(|r| {
            if selected_plugin != "all"
                && !selected_plugin.is_empty()
                && !r.plugin_id.eq_ignore_ascii_case(&selected_plugin_lc)
                && !format_name_for_plugin(&r.plugin_id).eq_ignore_ascii_case(&selected_plugin_lc)
            {
                return false;
            }
            if !search_lc.is_empty() {
                let desc = r.description.as_deref().unwrap_or("");
                if !r.name.to_ascii_lowercase().contains(&search_lc)
                    && !desc.to_ascii_lowercase().contains(&search_lc)
                {
                    return false;
                }
            }
            true
        })
        .collect();

    HtmlTemplate(RepoListTemplate {
        nav,
        repos,
        all_plugins,
        selected_plugin,
        search,
    })
    .into_response()
}

pub async fn new_repository_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<NewRepoQuery>,
) -> Response {
    let nav = build_nav_context(&state, &user, "repositories", None).await;
    let auth = user.upstream_auth();
    let plugins = state.pulp.plugins(&auth).await;
    let remotes = state.pulp.list_all_remotes(user.domain_opt(), &auth, None).await;
    let selected_plugin = q.plugin.unwrap_or_default();
    HtmlTemplate(RepoNewTemplate {
        nav,
        plugins,
        selected_plugin,
        remotes,
        error: None,
    })
    .into_response()
}

pub async fn create_repository_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateRepoForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    let (plugin_id, flavor) = form
        .plugin_flavor
        .split_once("::")
        .ok_or_else(|| AppError::BadRequest("Invalid repository type selection".into()))?;
    let name = form.name.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("Repository name is required".into()));
    }

    let mut payload = json!({ "name": name });
    if let Some(desc) = form.description.as_deref().filter(|s| !s.trim().is_empty()) {
        payload["description"] = json!(desc.trim());
    }
    if let Some(rem) = form.remote.as_deref().filter(|s| !s.trim().is_empty()) {
        payload["remote"] = json!(rem.trim());
    }
    if let Some(ret) = form
        .retain_repo_versions
        .as_deref()
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|n| *n > 0)
    {
        payload["retain_repo_versions"] = json!(ret);
    }
    if form.autopublish.as_deref() == Some("on") || form.autopublish.as_deref() == Some("true") {
        payload["autopublish"] = json!(true);
    }

    let auth = user.upstream_auth();
    let created = state
        .pulp
        .create_repository(plugin_id, flavor, &payload, user.domain_opt(), &auth)
        .await?;
    let href = str_field(&created, "pulp_href");
    let id = id_from_href(&href);

    let mut msg = "Repository created".to_string();
    let mut kind = "success";

    // Optional one-step distribution creation (Nexus-style repository exposure).
    if let Some(base_path) = form
        .distribution_base_path
        .as_deref()
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        let plugins = state.pulp.plugins(&auth).await;
        if let Some(dist_flavor) = plugins
            .iter()
            .find(|p| p.id == plugin_id)
            .and_then(|p| p.primary_distribution_flavor())
        {
            let mut dist_payload = json!({
                "name": name,
                "base_path": base_path,
                "repository": href,
            });
            if plugin_id == "container" {
                let is_priv = matches!(form.distribution_private.as_deref(), Some("on") | Some("true"));
                dist_payload["private"] = json!(is_priv);
            }
            let dist_path = format!("distributions/{plugin_id}/{dist_flavor}/");
            match state
                .pulp
                .post_json::<Value>(&dist_path, user.domain_opt(), &auth, &dist_payload)
                .await
            {
                Ok(_) => {
                    msg = format!("Repository created and exposed at '{base_path}'");
                }
                Err(e) => {
                    msg = format!("Repository created, but distribution failed: {}", e.public_message());
                    kind = "error";
                }
            }
        }
    }

    record_audit_bg(
        &state,
        &user,
        "repo:create",
        &format!("{plugin_id}/{flavor}/{name}"),
        "ok",
        None,
    )
    .await;

    Ok(Redirect::to(&format!(
        "/repositories/{}/{}/{}?msg={}&kind={kind}",
        urlencoding::encode(plugin_id),
        urlencoding::encode(flavor),
        urlencoding::encode(&id),
        urlencoding::encode(&msg)
    ))
    .into_response())
}

pub async fn repository_detail(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    Query(q): Query<RepoDetailQuery>,
) -> AppResult<Response> {
    let flash = q.msg.map(|m| {
        let k = if q.kind.as_deref() == Some("error") {
            "error"
        } else {
            "success"
        };
        (m, k)
    });
    let nav = build_nav_context(&state, &user, "repositories", flash).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let all_plugins = state.pulp.plugins(&auth).await;
    let plugin = all_plugins
        .into_iter()
        .find(|p| p.id == plugin_id)
        .ok_or_else(|| AppError::NotFound(format!("Unknown plugin '{plugin_id}'")))?;

    let repo = state
        .pulp
        .get_repository_raw(&plugin_id, &flavor, &id, domain, &auth)
        .await?;

    let repo_href = str_field(&repo, "pulp_href");
    let repo_name = str_field(&repo, "name");
    let repo_description = str_field(&repo, "description");
    let repo_remote = str_field(&repo, "remote");
    let repo_autopublish = repo.get("autopublish").and_then(Value::as_bool).unwrap_or(false);
    let repo_retain_versions = repo
        .get("retain_repo_versions")
        .and_then(Value::as_i64)
        .map(|n| n.to_string())
        .unwrap_or_default();
    let latest_version_href = str_field(&repo, "latest_version_href");
    let selected_version_href = q
        .version
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| latest_version_href.clone());

    let selected_content_type = q
        .content_type
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| plugin.content_types.first().map(|c| c.slug.clone()))
        .unwrap_or_default();

    let mut content_items = Vec::new();
    if !selected_version_href.is_empty() {
        if let Some(ct_spec) = plugin
            .content_types
            .iter()
            .find(|c| c.slug == selected_content_type)
            .or_else(|| plugin.content_types.first())
        {
            if let Ok(page) = state
                .pulp
                .list_repo_content(&ct_spec.path, &selected_version_href, domain, &auth)
                .await
            {
                content_items = page
                    .results
                    .iter()
                    .map(|v| content_to_view(&ct_spec.slug, v))
                    .collect();
            }
        }
    }

    let (raw_versions, available_remotes, all_pubs, all_dists) = tokio::join!(
        state.pulp.list_repo_versions(&repo_href, &auth),
        state.pulp.list_all_remotes(domain, &auth, Some(&plugin_id)),
        state.pulp.list_all_publications(domain, &auth, Some(&plugin_id)),
        state.pulp.list_all_distributions(domain, &auth, Some(&plugin_id)),
    );
    let raw_versions = raw_versions.unwrap_or_default();
    let versions: Vec<RepoVersionRow> = raw_versions
        .iter()
        .map(|v| {
            let href = str_field(v, "pulp_href");
            let num = v
                .get("number")
                .map(|n| n.to_string())
                .unwrap_or_else(|| id_from_href(&href));
            let summary = v.get("content_summary");
            let count_map = |key: &str| -> usize {
                summary
                    .and_then(|s| s.get(key))
                    .and_then(Value::as_object)
                    .map(|m| {
                        m.values()
                            .filter_map(|item| item.get("count").and_then(Value::as_u64))
                            .sum::<u64>() as usize
                    })
                    .unwrap_or(0)
            };
            RepoVersionRow {
                number: num,
                pulp_href: href,
                created: str_field(v, "pulp_created"),
                added_count: count_map("added"),
                removed_count: count_map("removed"),
                present_count: count_map("present"),
            }
        })
        .collect();

    let publications: Vec<PublicationSummary> = all_pubs
        .into_iter()
        .filter(|p| p.repository == repo_href || p.repository.is_empty())
        .collect();

    let distributions: Vec<DistributionSummary> = all_dists
        .into_iter()
        .filter(|d| {
            d.target == repo_href
                || publications.iter().any(|p| p.pulp_href == d.target)
                || d.name == repo_name
        })
        .collect();

    let primary_dist_base_path = distributions
        .first()
        .map(|d| d.base_path.clone())
        .unwrap_or_else(|| repo_name.clone());
    let primary_dist_url = distributions
        .first()
        .map(|d| {
            crate::pulp::client::compute_distribution_url(
                &plugin_id,
                &d.base_path,
                &d.base_url,
                &nav.public_url,
                &nav.docker_host,
            )
        })
        .unwrap_or_default();

    let is_push_repo = plugin
        .repo_flavor_spec(&flavor)
        .map(|f| f.is_push_repo)
        .unwrap_or(false);
    let supports_sync = plugin
        .repo_flavor_spec(&flavor)
        .map(|f| f.supports_sync)
        .unwrap_or(!is_push_repo);
    let (repo_remote_name, repo_remote_url) = available_remotes
        .iter()
        .find(|r| r.pulp_href == repo_remote)
        .map(|r| (r.name.clone(), r.url.clone()))
        .unwrap_or_default();
    let active_tab = q.tab.unwrap_or_else(|| "content".to_string());
    let maven_form = MavenUploadFormCtx {
        action_url: format!("/repositories/{plugin_id}/{flavor}/{id}/upload"),
        cancel_url: format!("/repositories/{plugin_id}/{flavor}/{id}?tab=content"),
        show_repo_select: false,
        selected_repo_href: repo_href.clone(),
        selected_repo_name: repo_name.clone(),
        maven_repos: Vec::new(),
    };

    Ok(HtmlTemplate(RepoDetailTemplate {
        nav,
        plugin,
        flavor,
        repo_id: id,
        repo_href,
        repo_name,
        repo_description,
        repo_remote,
        repo_remote_name,
        repo_remote_url,
        repo_autopublish,
        repo_retain_versions,
        latest_version_href,
        selected_version_href,
        selected_content_type,
        active_tab,
        content_items,
        versions,
        available_remotes,
        publications,
        distributions,
        is_push_repo,
        supports_sync,
        primary_dist_base_path,
        primary_dist_url,
        maven_form,
    })
    .into_response())
}

pub async fn sync_repository_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<SyncRepoForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();

    let plugins = state.pulp.plugins(&auth).await;
    let supports_sync = plugins
        .iter()
        .find(|p| p.id == plugin_id)
        .and_then(|p| p.repo_flavor_spec(&flavor))
        .map(|f| f.supports_sync)
        .unwrap_or(true);
    if !supports_sync {
        let msg = if plugin_id == "maven" {
            "Maven repositories do not support manual sync tasks in Pulp; attach a Maven remote to the repository and distribution for on-demand pull-through caching."
        } else {
            "This repository type does not support remote sync tasks in Pulp."
        };
        return Ok(Redirect::to(&format!(
            "/repositories/{}/{}/{}?tab=sync&kind=error&msg={}",
            urlencoding::encode(&plugin_id),
            urlencoding::encode(&flavor),
            urlencoding::encode(&id),
            urlencoding::encode(msg)
        ))
        .into_response());
    }

    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    let mirror = form.mirror.as_deref() == Some("on") || form.mirror.as_deref() == Some("true");

    let resp = match state
        .pulp
        .sync_repository(&repo_href, form.remote.as_deref(), mirror, &auth)
        .await
    {
        Ok(val) => val,
        Err(AppError::Upstream(404, _)) => {
            let msg = format!(
                "Pulp does not expose a /sync/ endpoint for {plugin_id}/{flavor} repositories."
            );
            return Ok(Redirect::to(&format!(
                "/repositories/{}/{}/{}?tab=sync&kind=error&msg={}",
                urlencoding::encode(&plugin_id),
                urlencoding::encode(&flavor),
                urlencoding::encode(&id),
                urlencoding::encode(&msg)
            ))
            .into_response());
        }
        Err(err) => return Err(err),
    };
    let task_id = resp.get("task").and_then(Value::as_str).map(id_from_href);

    record_audit_bg(&state, &user, "repo:sync", &repo_href, "ok", task_id.clone()).await;

    let msg = match task_id {
        Some(tid) => format!("Sync started (task {tid})"),
        None => "Sync queued".to_string(),
    };
    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=sync&msg={}",
        urlencoding::encode(&msg)
    ))
    .into_response())
}

pub async fn publish_repository_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<PublishRepoForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let plugins = state.pulp.plugins(&auth).await;
    let spec = plugins
        .iter()
        .find(|p| p.id == plugin_id)
        .ok_or_else(|| AppError::NotFound("Unknown plugin".into()))?;
    let pub_flavor = form
        .flavor
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| spec.primary_publication_flavor())
        .ok_or_else(|| {
            AppError::BadRequest(format!(
                "Plugin '{}' does not use separate publications",
                spec.id
            ))
        })?;

    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    let path = format!("publications/{plugin_id}/{pub_flavor}/");
    let resp: Value = state
        .pulp
        .post_json(&path, domain, &auth, &json!({ "repository": repo_href }))
        .await?;
    let task_id = resp.get("task").and_then(Value::as_str).map(id_from_href);

    record_audit_bg(&state, &user, "repo:publish", &repo_href, "ok", task_id.clone()).await;

    let msg = match task_id {
        Some(tid) => format!("Publication queued (task {tid})"),
        None => "Publication created".to_string(),
    };
    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=publish&msg={}",
        urlencoding::encode(&msg)
    ))
    .into_response())
}

pub async fn upload_to_repository(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    multipart: Multipart,
) -> AppResult<Response> {
    let parsed = parse_upload_multipart(multipart).await?;
    verify_csrf(&user, parsed.csrf_token.as_deref(), &headers)?;

    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");

    if plugin_id == "maven" && parsed.meta.relative_path.is_none() {
        let assets = build_maven_assets_from_form(&parsed)?;
        if assets.is_empty() {
            return Err(AppError::BadRequest(
                "Please select at least one asset file to upload.".into(),
            ));
        }
        let req = MavenComponentUploadRequest {
            group_id: parsed.group_id,
            artifact_id: parsed.artifact_id,
            version: parsed.version,
            generate_pom: parsed.generate_pom,
            packaging: parsed.packaging,
            assets,
            extra_json: parsed.meta.extra_json,
        };
        let outcome = upload_maven_component(&state.pulp, Some(&repo_href), &req, domain, &auth).await?;

        record_audit_bg(
            &state,
            &user,
            "artifact:upload",
            &format!(
                "{repo_href} ({}:{}:{})",
                outcome.group_id, outcome.artifact_id, outcome.version
            ),
            "ok",
            Some(format!("assets={}", outcome.assets.len())),
        )
        .await;

        return Ok(Redirect::to(&format!(
            "/browse/{plugin_id}/{flavor}/{id}?filter={}&msg={}",
            urlencoding::encode(&outcome.browse_filter),
            urlencoding::encode(&outcome.message)
        ))
        .into_response());
    }

    let filename = parsed.legacy_filename;
    let data = parsed
        .legacy_file_bytes
        .filter(|b| !b.is_empty())
        .ok_or_else(|| AppError::BadRequest("Please select a non-empty file to upload".into()))?;

    let plugins = state.pulp.plugins(&auth).await;
    let spec = plugins.iter().find(|p| p.id == plugin_id);

    let outcome = upload_artifact_to_repo(
        &state.pulp,
        spec,
        Some(&repo_href),
        &filename,
        data,
        &parsed.meta,
        domain,
        &auth,
    )
    .await?;

    record_audit_bg(
        &state,
        &user,
        "artifact:upload",
        &format!("{repo_href} ({filename})"),
        "ok",
        Some(format!("sha256={}", outcome.sha256)),
    )
    .await;

    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=content&msg={}",
        urlencoding::encode(&outcome.message)
    ))
    .into_response())
}

pub async fn remove_content_from_repo(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<RemoveContentForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    state
        .pulp
        .modify_repository(&repo_href, &[], std::slice::from_ref(&form.content_href), &auth)
        .await?;

    record_audit_bg(&state, &user, "content:remove", &repo_href, "ok", Some(form.content_href)).await;
    let target = form
        .return_to
        .as_deref()
        .filter(|s| s.starts_with('/') && !s.starts_with("//"))
        .map(|s| {
            let sep = if s.contains('?') { '&' } else { '?' };
            format!("{s}{sep}msg=Content+removal+queued")
        })
        .unwrap_or_else(|| {
            format!("/repositories/{plugin_id}/{flavor}/{id}?tab=content&msg=Content+removal+queued")
        });
    Ok(Redirect::to(&target).into_response())
}

pub async fn container_tag_manifest(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<ContainerTagForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let digest = form
        .digest
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| AppError::BadRequest("Manifest digest is required".into()))?;
    let auth = user.upstream_auth();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    state
        .pulp
        .container_tag(&repo_href, form.tag.trim(), digest.trim(), &auth)
        .await?;
    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=content&msg=Tag+update+queued"
    ))
    .into_response())
}

pub async fn container_untag_manifest(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<ContainerTagForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    state
        .pulp
        .container_untag(&repo_href, form.tag.trim(), &auth)
        .await?;
    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=content&msg=Untag+queued"
    ))
    .into_response())
}

pub async fn update_repository_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<UpdateRepoForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");

    let mut payload = json!({});
    if let Some(desc) = form.description.as_deref() {
        let trimmed = desc.trim();
        payload["description"] = if trimmed.is_empty() {
            Value::Null
        } else {
            json!(trimmed)
        };
    }
    if let Some(rem) = form.remote.as_deref() {
        let trimmed = rem.trim();
        payload["remote"] = if trimmed.is_empty() {
            Value::Null
        } else {
            json!(trimmed)
        };
    }
    if let Some(ret) = form.retain_repo_versions.as_deref() {
        let trimmed = ret.trim();
        if trimmed.is_empty() {
            payload["retain_repo_versions"] = Value::Null;
        } else if let Ok(n) = trimmed.parse::<i64>() {
            if n > 0 {
                payload["retain_repo_versions"] = json!(n);
            }
        }
    }
    if !flavor.contains("push") && matches!(plugin_id.as_str(), "deb" | "rpm" | "python" | "file" | "gem") {
        let auto = matches!(form.autopublish.as_deref(), Some("on") | Some("true"));
        payload["autopublish"] = json!(auto);
    }

    state.pulp.update_repository(&repo_href, &payload, &auth).await?;
    record_audit_bg(&state, &user, "repo:update", &repo_href, "ok", None).await;
    Ok(Redirect::to(&format!(
        "/repositories/{plugin_id}/{flavor}/{id}?tab=settings&msg=Repository+settings+updated"
    ))
    .into_response())
}

pub async fn delete_repository(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let repo_href = format!("/pulp/api/v3/repositories/{plugin_id}/{flavor}/{id}/");
    state.pulp.delete_href(&repo_href, &auth).await?;

    record_audit_bg(&state, &user, "repo:delete", &repo_href, "ok", None).await;
    Ok(Redirect::to("/repositories?msg=Repository+deleted").into_response())
}
