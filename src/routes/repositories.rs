use askama::Template;
use axum::extract::{Form, Multipart, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{verify_csrf, AuthenticatedUser, RequireWebUser};
use crate::error::{AppError, AppResult};
use crate::pulp::plugins::RepoFlavorSpec;
use crate::pulp::{
    content_to_view, id_from_href, str_field, upload_artifact_to_repo, upload_maven_component,
    ContentItemView, DistributionSummary, MavenComponentUploadRequest, PluginSpec,
    PublicationSummary, PulpClient, RemoteSummary, RepositorySummary, format_name_for_plugin,
    cron_templates, find_cron_template, CronSchedule, CronTemplate,
};
use crate::db::{NewSyncSchedule, SyncScheduleRecord};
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
    formats: Vec<RepoFormatChoice>,
    selected_format: String,
}

struct RepoFormatChoice {
    value: String,
    label: String,
    installed: bool,
    remotes: Vec<RemoteSummary>,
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
    repo_remote_unlisted: bool,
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
    can_schedule: bool,
    sync_schedules: Vec<SyncScheduleView>,
    cron_templates: Vec<CronTemplate>,
}

/// Maximum number of sync schedules a single repository may have.
const MAX_SCHEDULES_PER_REPO: usize = 10;

pub struct SyncScheduleView {
    pub id: String,
    pub description: String,
    pub cron_expr: String,
    pub remote_label: String,
    pub mirror: bool,
    pub enabled: bool,
    pub next_run: String,
    pub last_run: String,
    pub last_state: String,
    pub last_state_label: String,
    pub last_message: String,
    pub last_task_id: String,
    pub owner: String,
    pub can_manage: bool,
}

fn format_utc(ts: Option<chrono::DateTime<chrono::Utc>>) -> String {
    ts.map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_default()
}

fn schedule_view(
    rec: SyncScheduleRecord,
    remotes: &[RemoteSummary],
    default_remote_name: &str,
    user: &crate::auth::AuthenticatedUser,
) -> SyncScheduleView {
    let description = CronSchedule::parse(&rec.cron_expr)
        .map(|c| c.describe())
        .unwrap_or_else(|_| "Invalid schedule".to_string());
    let remote_label = match rec.remote_href.as_deref().filter(|h| !h.is_empty()) {
        Some(href) => remotes
            .iter()
            .find(|r| r.pulp_href == href)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| id_from_href(href)),
        None if default_remote_name.is_empty() => "Repository default".to_string(),
        None => format!("{default_remote_name} (default)"),
    };
    let (last_state, last_state_label) = match rec.last_status.as_deref() {
        Some("started") => ("ok", "Started"),
        Some("running") => ("running", "Starting"),
        Some("skipped") => ("skipped", "Skipped"),
        Some("failed") => ("failed", "Failed"),
        _ => ("", ""),
    };
    SyncScheduleView {
        description,
        cron_expr: rec.cron_expr,
        remote_label,
        mirror: rec.mirror,
        enabled: rec.enabled,
        next_run: if rec.enabled { format_utc(rec.next_run_at) } else { String::new() },
        last_run: format_utc(rec.last_run_at),
        last_state: last_state.to_string(),
        last_state_label: last_state_label.to_string(),
        last_message: rec.last_message.unwrap_or_default(),
        last_task_id: rec.last_task_href.as_deref().map(id_from_href).unwrap_or_default(),
        can_manage: user.is_admin || user.pulp_username == rec.owner_username,
        owner: rec.owner_username,
        id: rec.id,
    }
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
pub struct CreateScheduleForm {
    pub _csrf: Option<String>,
    pub template: Option<String>,
    pub cron: Option<String>,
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
    let format_choice = |plugin: &PluginSpec, flavor: &RepoFlavorSpec| {
        RepoFormatChoice {
            value: format!("{}::{}", plugin.id, flavor.flavor),
            label: format!("{} ({})", plugin.display_name, flavor.label),
            installed: plugin.installed,
            remotes: remotes
                .iter()
                .filter(|remote| repository_remote_matches(plugin, &flavor.flavor, remote))
                .cloned()
                .collect(),
        }
    };
    let formats: Vec<_> = plugins
        .iter()
        .flat_map(|plugin| {
            plugin.repo_flavors.iter().map(move |flavor| format_choice(plugin, flavor))
        })
        .collect();
    let selected_format = q
        .plugin
        .as_deref()
        .and_then(|id| plugins.iter().find(|plugin| plugin.id == id))
        .and_then(|plugin| {
            plugin.primary_repo_flavor().map(|flavor| format!("{}::{}", plugin.id, flavor.flavor))
        })
        .or_else(|| formats.first().map(|format| format.value.clone()))
        .unwrap_or_default();
    HtmlTemplate(RepoNewTemplate {
        nav,
        formats,
        selected_format,
    })
    .into_response()
}

fn repository_remote_matches(plugin: &PluginSpec, repo_flavor: &str, remote: &RemoteSummary) -> bool {
    !remote.pulp_href.is_empty()
        && remote.plugin_id == plugin.id
        && plugin.accepts_repository_remote(repo_flavor, &remote.flavor)
}

async fn validate_repository_remote(
    state: &AppState,
    user: &AuthenticatedUser,
    plugin_id: &str,
    repo_flavor: &str,
    href: &str,
    explicit: bool,
) -> AppResult<()> {
    let auth = user.upstream_auth();
    let plugins = state.pulp.plugins(&auth).await;
    let prefix = PulpClient::api_href(user.domain_opt(), "remotes/", state.pulp.domains_enabled().await);
    let selection = href
        .strip_prefix(&prefix)
        .and_then(|path| path.strip_suffix('/'))
        .and_then(|path| path.split_once('/'))
        .and_then(|(plugin, rest)| rest.split_once('/').map(|(flavor, id)| (plugin, flavor, id)));
    let compatible = selection.is_some_and(|(plugin, remote_flavor, id)| {
        plugin == plugin_id
            && !id.is_empty()
            && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            && plugins
                .iter()
                .find(|spec| spec.id == plugin_id)
                .is_some_and(|spec| spec.accepts_repository_remote(repo_flavor, remote_flavor))
    });
    if !compatible {
        let message = match (plugin_id, repo_flavor) {
            ("container", "container") => "Choose a container image remote. For GHCR, use https://ghcr.io and enter owner/image as the upstream image repository. For registry-wide caching, use a pull-through remote and a pull-through distribution.",
            ("container", "container-push") => "Push repositories receive images from container clients. Leave the remote empty.",
            _ => "Choose a remote compatible with this repository format in the current domain.",
        };
        return Err(AppError::BadRequest(message.into()));
    }
    // An explicit choice must still exist and be visible to the caller. Pulp
    // resolves an attached default itself, which can work without remote view permission.
    if explicit {
        match state.pulp.get_href_json::<Value>(href, &auth).await {
            Ok(_) => {}
            Err(AppError::Upstream(403 | 404, _)) => {
                return Err(AppError::BadRequest(
                    "This remote is no longer available. Choose a remote from the list.".into(),
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
    if let Some(remote) = form.remote.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        validate_repository_remote(&state, &user, plugin_id, flavor, remote, true).await?;
        payload["remote"] = json!(remote);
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

    let (raw_versions, mut available_remotes, all_pubs, all_dists) = tokio::join!(
        state.pulp.list_repo_versions(&repo_href, &auth),
        state.pulp.list_all_remotes(domain, &auth, Some(&plugin_id)),
        state.pulp.list_all_publications(domain, &auth, Some(&plugin_id)),
        state.pulp.list_all_distributions(domain, &auth, Some(&plugin_id)),
    );
    available_remotes.retain(|remote| repository_remote_matches(&plugin, &flavor, remote));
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
    let listed_remote = available_remotes
        .iter()
        .find(|remote| remote.pulp_href == repo_remote);
    let repo_remote_unlisted = !repo_remote.is_empty() && listed_remote.is_none();
    let (repo_remote_name, repo_remote_url) = listed_remote
        .map(|remote| (remote.name.clone(), remote.url.clone()))
        .unwrap_or_default();
    let active_tab = q.tab.unwrap_or_else(|| "content".to_string());
    let can_schedule = supports_sync && !is_push_repo;
    let sync_schedules = if active_tab == "sync" && can_schedule {
        state
            .store
            .list_sync_schedules_for_repo(&plugin_id, &flavor, &id)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "Failed to load sync schedules");
                Vec::new()
            })
            .into_iter()
            .map(|rec| schedule_view(rec, &available_remotes, &repo_remote_name, &user))
            .collect()
    } else {
        Vec::new()
    };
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
        repo_remote_unlisted,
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
        can_schedule,
        sync_schedules,
        cron_templates: cron_templates(),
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
        .map(|f| f.supports_sync && !f.is_push_repo)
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

    let repo = state
        .pulp
        .get_repository_raw(&plugin_id, &flavor, &id, user.domain_opt(), &auth)
        .await?;
    let repo_href = str_field(&repo, "pulp_href");
    let remote = form.remote.as_deref().map(str::trim).filter(|value| !value.is_empty());
    let default_remote = str_field(&repo, "remote");
    let chosen_remote = remote
        .or_else(|| (!default_remote.is_empty()).then_some(default_remote.as_str()))
        .ok_or_else(|| AppError::BadRequest(
            "This repository has no default remote. Choose a remote to sync.".into(),
        ))?;
    validate_repository_remote(&state, &user, &plugin_id, &flavor, chosen_remote, remote.is_some()).await?;
    let mirror = form.mirror.as_deref() == Some("on") || form.mirror.as_deref() == Some("true");

    let resp = match state
        .pulp
        .sync_repository(&repo_href, remote, mirror, &auth)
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

fn sync_tab_redirect(plugin_id: &str, flavor: &str, id: &str, msg: &str, is_error: bool) -> Response {
    Redirect::to(&format!(
        "/repositories/{}/{}/{}?tab=sync{}&msg={}",
        urlencoding::encode(plugin_id),
        urlencoding::encode(flavor),
        urlencoding::encode(id),
        if is_error { "&kind=error" } else { "" },
        urlencoding::encode(msg)
    ))
    .into_response()
}

pub async fn create_sync_schedule_submit(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<CreateScheduleForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let auth = user.upstream_auth();
    let fail = |msg: &str| -> AppResult<Response> { Ok(sync_tab_redirect(&plugin_id, &flavor, &id, msg, true)) };

    let plugins = state.pulp.plugins(&auth).await;
    let flavor_spec = plugins
        .iter()
        .find(|p| p.id == plugin_id)
        .and_then(|p| p.repo_flavor_spec(&flavor));
    let schedulable = flavor_spec
        .map(|f| f.supports_sync && !f.is_push_repo)
        .unwrap_or(false);
    if !schedulable {
        return fail("This repository type can't sync from a remote, so it can't be scheduled.");
    }

    // Resolve the cron expression from the chosen template (or the custom field).
    let template_key = form.template.as_deref().unwrap_or("").trim();
    let expr = if template_key.is_empty() || template_key == "custom" {
        form.cron.as_deref().unwrap_or("").trim().to_string()
    } else {
        match find_cron_template(template_key) {
            Some(t) => t.expr.to_string(),
            None => return fail("Unknown schedule template."),
        }
    };
    let cron = match CronSchedule::parse_for_sync(&expr) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };

    // Loading the repository with the caller's credentials confirms they can see it.
    let repo = state
        .pulp
        .get_repository_raw(&plugin_id, &flavor, &id, user.domain_opt(), &auth)
        .await?;
    let repo_href = str_field(&repo, "pulp_href");
    let repo_name = str_field(&repo, "name");
    let default_remote = str_field(&repo, "remote");

    let remote_href = form
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let Some(chosen_remote) = remote_href
        .as_deref()
        .or_else(|| (!default_remote.is_empty()).then_some(default_remote.as_str()))
    else {
        return fail("This repository has no default remote. Choose a remote for the schedule.");
    };
    match validate_repository_remote(
        &state, &user, &plugin_id, &flavor, chosen_remote, remote_href.is_some(),
    )
    .await
    {
        Ok(()) => {}
        Err(AppError::BadRequest(message)) => return fail(&message),
        Err(error) => return Err(error),
    }

    let existing = state
        .store
        .list_sync_schedules_for_repo(&plugin_id, &flavor, &id)
        .await
        .map_err(AppError::Internal)?;
    if existing.len() >= MAX_SCHEDULES_PER_REPO {
        return fail(&format!(
            "A repository can have at most {MAX_SCHEDULES_PER_REPO} schedules. Delete one first."
        ));
    }
    if existing
        .iter()
        .any(|s| s.cron_expr == cron.expression() && s.remote_href == remote_href)
    {
        return fail("An identical schedule already exists.");
    }

    let mirror = matches!(form.mirror.as_deref(), Some("on") | Some("true"));
    let next_run_at = cron.next_after(chrono::Utc::now());
    let rec = state
        .store
        .create_sync_schedule(NewSyncSchedule {
            plugin: plugin_id.clone(),
            flavor: flavor.clone(),
            repo_id: id.clone(),
            repo_href: repo_href.clone(),
            repo_name,
            remote_href,
            mirror,
            cron_expr: cron.expression().to_string(),
            owner_username: user.pulp_username.clone(),
            next_run_at,
        })
        .await
        .map_err(AppError::Internal)?;

    record_audit_bg(
        &state,
        &user,
        "repo:sync:schedule:create",
        &repo_href,
        "ok",
        Some(format!("{} ({})", rec.cron_expr, rec.id)),
    )
    .await;

    let msg = match next_run_at {
        Some(t) => format!("Schedule saved. First sync runs {}", t.format("%Y-%m-%d %H:%M UTC")),
        None => "Schedule saved".to_string(),
    };
    Ok(sync_tab_redirect(&plugin_id, &flavor, &id, &msg, false))
}

/// Load a schedule and make sure it belongs to this repository and the caller may change it.
async fn load_managed_schedule(
    state: &AppState,
    user: &crate::auth::AuthenticatedUser,
    plugin_id: &str,
    flavor: &str,
    id: &str,
    schedule_id: &str,
) -> AppResult<SyncScheduleRecord> {
    let rec = state
        .store
        .get_sync_schedule(schedule_id)
        .await
        .map_err(AppError::Internal)?
        .filter(|r| r.plugin == plugin_id && r.flavor == flavor && r.repo_id == id)
        .ok_or_else(|| AppError::NotFound("Schedule not found".into()))?;
    if !user.is_admin && user.pulp_username != rec.owner_username {
        return Err(AppError::Forbidden(
            "Only the person who created this schedule or an admin can change it.".into(),
        ));
    }
    Ok(rec)
}

pub async fn toggle_sync_schedule(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id, schedule_id)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let rec = load_managed_schedule(&state, &user, &plugin_id, &flavor, &id, &schedule_id).await?;
    let enable = !rec.enabled;
    // Resuming starts from now, so runs missed while paused are not replayed.
    let next_run_at = if enable {
        CronSchedule::parse(&rec.cron_expr)
            .ok()
            .and_then(|c| c.next_after(chrono::Utc::now()))
    } else {
        rec.next_run_at
    };
    state
        .store
        .set_sync_schedule_enabled(&rec.id, enable, next_run_at)
        .await
        .map_err(AppError::Internal)?;
    let action = if enable { "repo:sync:schedule:resume" } else { "repo:sync:schedule:pause" };
    record_audit_bg(&state, &user, action, &rec.repo_href, "ok", Some(rec.id.clone())).await;
    let msg = if enable { "Schedule resumed" } else { "Schedule paused" };
    Ok(sync_tab_redirect(&plugin_id, &flavor, &id, msg, false))
}

pub async fn delete_sync_schedule(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id, schedule_id)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let rec = load_managed_schedule(&state, &user, &plugin_id, &flavor, &id, &schedule_id).await?;
    state
        .store
        .delete_sync_schedule(&rec.id)
        .await
        .map_err(AppError::Internal)?;
    record_audit_bg(&state, &user, "repo:sync:schedule:delete", &rec.repo_href, "ok", Some(rec.id.clone())).await;
    Ok(sync_tab_redirect(&plugin_id, &flavor, &id, "Schedule deleted", false))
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
            validate_repository_remote(&state, &user, &plugin_id, &flavor, trimmed, true).await?;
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

    let repo_path = format!(
        "repositories/{}/{}/{}/",
        urlencoding::encode(&plugin_id),
        urlencoding::encode(&flavor),
        urlencoding::encode(&id),
    );
    let repo_href = PulpClient::api_href(user.domain_opt(), &repo_path, state.pulp.domains_enabled().await);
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
    if let Err(e) = state
        .store
        .delete_sync_schedules_for_repo(&plugin_id, &flavor, &id)
        .await
    {
        tracing::warn!(error = %e, "Failed to delete sync schedules for removed repository");
    }

    record_audit_bg(&state, &user, "repo:delete", &repo_href, "ok", None).await;
    Ok(Redirect::to("/repositories?msg=Repository+deleted").into_response())
}
