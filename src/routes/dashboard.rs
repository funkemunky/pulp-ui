use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Response};

use crate::auth::RequireWebUser;
use crate::db::AuditLogRecord;
use crate::pulp::{PluginSpec, PulpTask};
use crate::routes::{build_nav_context, HtmlTemplate, NavContext};
use crate::AppState;

pub struct PluginCard {
    pub spec: PluginSpec,
    pub repo_count: usize,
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
    RequireWebUser(user): RequireWebUser,
) -> Response {
    let nav = build_nav_context(&state, &user, "dashboard", None).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let status = state.pulp.get_status(&auth).await.ok();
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
    let all_plugins = state.pulp.plugins(&auth).await;
    let repos = state.pulp.list_all_repositories(domain, &auth, None, None).await;
    let repo_total = repos.len();

    let plugin_cards: Vec<PluginCard> = all_plugins
        .into_iter()
        .map(|spec| {
            let repo_count = repos.iter().filter(|r| r.plugin_id == spec.id).count();
            PluginCard { spec, repo_count }
        })
        .collect();

    let artifact_total = state
        .pulp
        .list_artifacts(domain, &auth, None)
        .await
        .map(|p| p.count)
        .unwrap_or(0);
    let user_total = state
        .pulp
        .list_users(&auth, None)
        .await
        .map(|p| p.count)
        .unwrap_or(0);
    let api_key_total = state
        .store
        .list_api_keys_for_user(&user.pulp_username)
        .await
        .map(|v| v.iter().filter(|k| k.is_active()).count())
        .unwrap_or(0);

    let recent_tasks = state
        .pulp
        .list_tasks(domain, None, 8, &auth)
        .await
        .map(|p| p.results)
        .unwrap_or_default();
    let recent_audits = state.store.list_recent_audits(10).await.unwrap_or_default();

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
