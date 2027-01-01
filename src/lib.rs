pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod proxy;
pub mod pulp;
pub mod routes;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{any, get, post};
use axum::Router;
use tower_http::compression::CompressionLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;

use crate::auth::{LiveSecurityConfig, OidcManager};
use crate::config::Config;
use crate::db::Store;
use crate::pulp::PulpClient;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub security: LiveSecurityConfig,
    pub store: Store,
    pub pulp: PulpClient,
    pub oidc: OidcManager,
}

impl AppState {
    pub fn new(config: Arc<Config>, store: Store) -> anyhow::Result<Self> {
        let security = LiveSecurityConfig::new(Arc::clone(&config));
        let pulp = PulpClient::new(Arc::clone(&config), security.clone())?;
        let oidc = OidcManager::new(Arc::clone(&config), security.clone())?;
        Ok(Self {
            config,
            security,
            store,
            pulp,
            oidc,
        })
    }

    pub async fn load_runtime_settings(&self) -> anyhow::Result<()> {
        self.security.refresh_from_store(&self.store).await
    }
}

pub fn build_router(state: AppState) -> Router {
    let max_upload_bytes = state.config.max_upload_mb.saturating_mul(1024 * 1024);

    // Upload routes with elevated body limit.
    let upload_routes = Router::new()
        .route("/artifacts/upload", post(routes::artifacts::upload_submit))
        .route(
            "/repositories/{plugin}/{flavor}/{id}/upload",
            post(routes::repositories::upload_to_repository),
        )
        .layer(DefaultBodyLimit::max(max_upload_bytes));

    // Streaming proxy routes with body limit disabled (for multi-GB Docker layers & packages).
    let proxy_routes = Router::new()
        // Docker Registry V2 & Token Auth Gateway
        .route("/v2", get(proxy::docker::docker_v2_base))
        .route("/v2/", get(proxy::docker::docker_v2_base))
        .route("/v2/{*path}", any(proxy::docker::docker_v2_proxy))
        .route(
            "/token",
            get(proxy::docker::docker_token_endpoint).post(proxy::docker::docker_token_endpoint),
        )
        .route(
            "/token/",
            get(proxy::docker::docker_token_endpoint).post(proxy::docker::docker_token_endpoint),
        )
        // Authenticated Pulp REST API Proxy
        .route("/pulp/api/v3/{*path}", any(proxy::api_proxy::proxy_pulp_api))
        .route(
            "/pulp/{domain}/api/v3/{*path}",
            any(proxy::api_proxy::proxy_pulp_domain_api),
        )
        .route("/api/pulp/{*path}", any(proxy::api_proxy::proxy_api_pulp_alias))
        // Authenticated Content / Cargo / PyPI Proxy
        .route(
            "/pulp/content/{*path}",
            any(proxy::content_proxy::proxy_pulp_content),
        )
        .route(
            "/pulp/cargo/{*path}",
            any(proxy::content_proxy::proxy_pulp_cargo),
        )
        .route("/pypi/{*path}", any(proxy::content_proxy::proxy_pulp_pypi))
        .layer(DefaultBodyLimit::disable());

    Router::new()
        // Health & static assets
        .route("/healthz", get(routes::healthz))
        .route("/readyz", get(routes::readyz))
        .route("/static/{*path}", get(routes::serve_static))
        // Authentication & session routes
        .route("/login", get(routes::auth::login_page))
        .route("/login/basic", post(routes::auth::basic_login_submit))
        .route("/auth/oidc/login", get(routes::auth::oidc_login_start))
        .route("/auth/oidc/callback", get(routes::auth::oidc_callback))
        .route("/logout", post(routes::auth::logout))
        .route("/domain/switch", post(routes::auth::switch_domain))
        // Dashboard / Welcome
        .route("/", get(routes::dashboard::index))
        // Nexus-style Browse Tree & Asset Inspector
        .route("/browse", get(routes::browse::browse_index))
        .route(
            "/browse/{plugin}/{flavor}/{id}",
            get(routes::browse::browse_repository),
        )
        .route(
            "/browse/{plugin}/{flavor}/{id}/inspect",
            get(routes::browse::inspect_repo_asset),
        )
        // Nexus-style Multi-Facet Search
        .route("/search", get(routes::search::search_page))
        .route("/search/inspect", get(routes::search::search_inspect))
        // Repositories
        .route("/repositories", get(routes::repositories::list_repositories))
        .route(
            "/repositories/new",
            get(routes::repositories::new_repository_page)
                .post(routes::repositories::create_repository_submit),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}",
            get(routes::repositories::repository_detail),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/update",
            post(routes::repositories::update_repository_submit),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/sync",
            post(routes::repositories::sync_repository_submit),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/schedules",
            post(routes::repositories::create_sync_schedule_submit),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/schedules/{schedule_id}/toggle",
            post(routes::repositories::toggle_sync_schedule),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/schedules/{schedule_id}/delete",
            post(routes::repositories::delete_sync_schedule),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/publish",
            post(routes::repositories::publish_repository_submit),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/content/remove",
            post(routes::repositories::remove_content_from_repo),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/container/tag",
            post(routes::repositories::container_tag_manifest),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/container/untag",
            post(routes::repositories::container_untag_manifest),
        )
        .route(
            "/repositories/{plugin}/{flavor}/{id}/delete",
            post(routes::repositories::delete_repository),
        )
        // Artifacts & Upload UI
        .route("/artifacts", get(routes::artifacts::list_artifacts))
        .route("/artifacts/upload", get(routes::artifacts::upload_page))
        .route(
            "/artifacts/orphans/cleanup",
            post(routes::artifacts::cleanup_orphans),
        )
        .route(
            "/api/v1/uploads/init",
            post(routes::artifacts::api_upload_init),
        )
        .route(
            "/api/v1/uploads/{id}/commit",
            post(routes::artifacts::api_upload_commit),
        )
        // Remotes, Publications & Distributions
        .route(
            "/remotes",
            get(routes::resources::list_remotes).post(routes::resources::create_remote),
        )
        .route(
            "/remotes/{plugin}/{flavor}/{id}/delete",
            post(routes::resources::delete_remote),
        )
        .route(
            "/publications",
            get(routes::resources::list_publications).post(routes::resources::create_publication),
        )
        .route(
            "/distributions",
            get(routes::resources::list_distributions).post(routes::resources::create_distribution),
        )
        .route("/resources/delete", post(routes::resources::delete_resource))
        // Users, Groups & RBAC Roles
        .route(
            "/users",
            get(routes::users::list_users).post(routes::users::create_user),
        )
        .route("/users/{id}", get(routes::users::user_detail))
        .route("/users/{id}/update", post(routes::users::update_user))
        .route("/users/{id}/delete", post(routes::users::delete_user))
        .route(
            "/users/{id}/roles/add",
            post(routes::users::assign_user_role),
        )
        .route(
            "/users/{id}/roles/{role_id}/remove",
            post(routes::users::remove_user_role),
        )
        .route(
            "/groups",
            get(routes::users::list_groups).post(routes::users::create_group),
        )
        .route("/groups/{id}", get(routes::users::group_detail))
        .route(
            "/groups/{id}/users/add",
            post(routes::users::add_group_member),
        )
        .route(
            "/groups/{id}/users/{user_id}/remove",
            post(routes::users::remove_group_member),
        )
        .route(
            "/roles",
            get(routes::users::list_roles).post(routes::users::create_role),
        )
        // API Keys & Native Cargo Tokens
        .route(
            "/api-keys",
            get(routes::api_keys::list_api_keys_page).post(routes::api_keys::create_api_key_form),
        )
        .route(
            "/api-keys/{id}/revoke",
            post(routes::api_keys::revoke_api_key),
        )
        .route(
            "/api-keys/{id}/delete",
            post(routes::api_keys::delete_api_key),
        )
        .route(
            "/api-keys/cargo",
            post(routes::api_keys::create_cargo_token),
        )
        .route(
            "/api/v1/api-keys",
            get(routes::api_keys::api_list_keys).post(routes::api_keys::api_create_key),
        )
        .route(
            "/api/v1/api-keys/{id}",
            axum::routing::delete(routes::api_keys::api_delete_key),
        )
        // Tasks
        .route("/tasks", get(routes::tasks::list_tasks))
        .route("/tasks/table", get(routes::tasks::tasks_table_partial))
        .route("/tasks/purge", post(routes::tasks::purge_tasks))
        .route("/tasks/{id}", get(routes::tasks::task_detail))
        .route("/tasks/{id}/cancel", post(routes::tasks::cancel_task))
        // System, Domains, Content Guards, Realms & Auth, Raw API Console, Client Setup
        .route("/system", get(routes::system::system_page))
        .route(
            "/system/security",
            post(routes::system::update_security_settings),
        )
        .route(
            "/system/security/oidc/test",
            post(routes::system::test_oidc_discovery),
        )
        .route(
            "/system/security/reset",
            post(routes::system::reset_security_settings),
        )
        .route("/system/domains", post(routes::system::create_domain))
        .route(
            "/system/content-guards",
            post(routes::system::create_content_guard),
        )
        .route(
            "/system/plugins/refresh",
            post(routes::system::refresh_plugins),
        )
        .route("/system/api", post(routes::system::raw_api_console))
        .route("/system/client-setup", get(routes::system::client_setup_page))
        .merge(upload_routes)
        .layer(middleware::from_fn(routes::form_redirect_middleware))
        .merge(proxy_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::session::trusted_proxy_auth_middleware,
        ))
        .layer(middleware::from_fn(routes::security_headers_middleware))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(PropagateRequestIdLayer::x_request_id())
        .with_state(state)
}
