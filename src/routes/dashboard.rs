use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::auth::{maybe_clear_stale_session_cookie, AuthenticatedUser, OptionalWebUser};
use crate::db::AuditLogRecord;
use crate::pulp::types::format_name_for_plugin;
use crate::pulp::{PluginSpec, PulpTask, RepositorySummary};
use crate::routes::{build_nav_context, HtmlTemplate, NavContext};
use crate::AppState;

pub struct PluginCard {
    pub spec: PluginSpec,
    pub repo_count: usize,
}

pub struct PublicFormatOption {
    pub id: String,
    pub short_badge: String,
    pub display_name: String,
}

#[derive(Deserialize)]
pub struct PublicIndexQuery {
    pub q: Option<String>,
    pub format: Option<String>,
}

#[derive(Template)]
#[template(path = "public_index.html")]
struct PublicIndexTemplate {
    repos: Vec<RepositorySummary>,
    available_formats: Vec<PublicFormatOption>,
    selected_format: String,
    search: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    nav: NavContext,
    worker_count: usize,
    content_app_count: usize,
    storage_used_human: String,
    db_connected: bool,
    redis_connected: bool,
    repo_total: usize,
    artifact_total: usize,
    user_total: usize,
    api_key_total: usize,
    plugin_cards: Vec<PluginCard>,
    recent_tasks: Vec<PulpTask>,
    recent_audits: Vec<AuditLogRecord>,
    oidc_enabled: bool,
    docker_gateway_enabled: bool,
    pulp_auth_mode: String,
}

pub async fn index(
    State(state): State<AppState>,
    OptionalWebUser(maybe_user): OptionalWebUser,
    headers: HeaderMap,
    Query(q): Query<PublicIndexQuery>,
) -> Response {
    match maybe_user {
        Some(user) => render_authenticated_dashboard(state, user).await,
        None => {
            let mut resp = render_public_index(&state, q).await;
            maybe_clear_stale_session_cookie(&state, &headers, &mut resp);
            resp
        }
    }
}

async fn render_public_index(state: &AppState, q: PublicIndexQuery) -> Response {
    state.security.maybe_refresh(&state.store).await;
    if !state.security.current().auth_allow_anonymous_browse {
        return Redirect::to("/login").into_response();
    }

    let docker_host = state.config.docker_registry_host();
    let all_public = state
        .pulp
        .list_public_repositories(None, None, &state.config.public_url, &docker_host)
        .await;
    let anon_auth = state.pulp.anonymous_browse_auth();
    let plugins = state.pulp.plugins(&anon_auth).await;

    let mut seen_ids = Vec::new();
    let mut available_formats = Vec::new();
    for repo in &all_public {
        if !seen_ids.contains(&repo.plugin_id) {
            seen_ids.push(repo.plugin_id.clone());
            let (short_badge, display_name) = plugins
                .iter()
                .find(|p| p.id == repo.plugin_id)
                .map(|p| (p.short_badge.clone(), p.display_name.clone()))
                .unwrap_or_else(|| (repo.plugin_badge.clone(), repo.plugin_id.clone()));
            available_formats.push(PublicFormatOption {
                id: repo.plugin_id.clone(),
                short_badge,
                display_name,
            });
        }
    }

    let selected_format = q
        .format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("all")
        .to_string();
    let search = q.q.unwrap_or_default();
    let search_lc = search.trim().to_ascii_lowercase();

    let repos: Vec<RepositorySummary> = all_public
        .into_iter()
        .filter(|r| {
            if selected_format != "all"
                && !r.plugin_id.eq_ignore_ascii_case(&selected_format)
                && !format_name_for_plugin(&r.plugin_id).eq_ignore_ascii_case(&selected_format)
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

    HtmlTemplate(PublicIndexTemplate {
        repos,
        available_formats,
        selected_format,
        search,
    })
    .into_response()
}

async fn render_authenticated_dashboard(state: AppState, user: AuthenticatedUser) -> Response {
    let nav = build_nav_context(&state, &user, "dashboard", None).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let (
        status_res,
        all_plugins,
        repos,
        artifacts_res,
        users_res,
        api_keys_res,
        tasks_res,
        audits_res,
    ) = tokio::join!(
        state.pulp.get_status_cached(&auth),
        state.pulp.plugins(&auth),
        state.pulp.cached_enriched_repos(user.domain_opt(), &auth, &nav.public_url, &nav.docker_host),
        state.pulp.list_artifacts(domain, &auth, None),
        state.pulp.list_users(&auth, None),
        state.store.list_api_keys_for_user(&user.pulp_username),
        state.pulp.list_tasks(domain, None, 8, &auth),
        state.store.list_recent_audits(10),
    );
    let status = status_res.ok();
    let worker_count = status.as_ref().map(|s| s.online_workers.len()).unwrap_or(0);
    let content_app_count = status
        .as_ref()
        .map(|s| s.online_content_apps.len())
        .unwrap_or(0);
    let storage_used_human = status
        .as_ref()
        .map(|s| s.storage_used_human())
        .unwrap_or_else(|| "—".to_string());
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
    let repo_total = repos.len();

    let plugin_cards: Vec<PluginCard> = all_plugins
        .into_iter()
        .map(|spec| {
            let repo_count = repos.iter().filter(|r| r.plugin_id == spec.id).count();
            PluginCard { spec, repo_count }
        })
        .collect();

    let artifact_total = artifacts_res.map(|p| p.count).unwrap_or(0);
    let user_total = users_res.map(|p| p.count).unwrap_or(0);
    let api_key_total = api_keys_res
        .map(|v| v.iter().filter(|k| k.is_active()).count())
        .unwrap_or(0);
    let recent_tasks = tasks_res.map(|p| p.results).unwrap_or_default();
    let recent_audits = audits_res.unwrap_or_default();

    let sec = state.security.current();
    let tmpl = DashboardTemplate {
        nav,
        worker_count,
        content_app_count,
        storage_used_human,
        db_connected,
        redis_connected,
        repo_total,
        artifact_total,
        user_total,
        api_key_total,
        plugin_cards,
        recent_tasks,
        recent_audits,
        oidc_enabled: sec.oidc_enabled,
        docker_gateway_enabled: sec.docker_gateway_enabled,
        pulp_auth_mode: sec.pulp_auth_mode.as_str().to_string(),
    };
    HtmlTemplate(tmpl).into_response()
}
