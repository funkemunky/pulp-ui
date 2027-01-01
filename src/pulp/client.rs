use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures_util::stream::{self, StreamExt};
use reqwest::multipart::{Form, Part};
use reqwest::{Client, Method, Response};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};

use crate::auth::{EffectiveSecuritySettings, LiveSecurityConfig};
use crate::config::{Config, PulpAuthMode};
use crate::error::{AppError, AppResult};
use crate::pulp::auth_strategy::{apply_upstream_auth, UpstreamAuth};
use crate::pulp::plugins::{builtin_plugins, discover_plugins, id_from_href, PluginSpec};
use crate::pulp::types::*;

const PLUGIN_CACHE_TTL: Duration = Duration::from_secs(900);
const PLUGIN_CACHE_DEGRADED_TTL: Duration = Duration::from_secs(300);
const STATUS_CACHE_TTL: Duration = Duration::from_secs(15);
const PULP_LIST_CONCURRENCY: usize = 6;
const PULP_ENRICHED_LIST_CONCURRENCY: usize = 4;

struct PluginCache {
    plugins: Vec<PluginSpec>,
    domains_enabled: bool,
    openapi_loaded: bool,
    fetched_at: Instant,
}

struct StatusCache {
    status: PulpStatus,
    fetched_at: Instant,
}

struct PublicCatalogCache {
    repos: Vec<RepositorySummary>,
    public_url: String,
    docker_host: String,
    fetched_at: Instant,
}

const MAX_ENRICHED_SNAPSHOTS: usize = 16;
const ENRICHED_IDLE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, PartialEq, Eq)]
struct EnrichedRepoKey {
    username: String,
    domain: Option<String>,
    public_url: String,
    docker_host: String,
}

struct EnrichedRepoCache {
    key: EnrichedRepoKey,
    settings: Arc<EffectiveSecuritySettings>,
    repos: Vec<RepositorySummary>,
    fetched_at: Instant,
    last_used: Instant,
}

fn same_repo_auth(a: &EffectiveSecuritySettings, b: &EffectiveSecuritySettings) -> bool {
    a.pulp_auth_mode == b.pulp_auth_mode
        && a.pulp_remote_user_header == b.pulp_remote_user_header
        && a.pulp_proxy_shared_secret_header == b.pulp_proxy_shared_secret_header
        && a.pulp_proxy_shared_secret == b.pulp_proxy_shared_secret
}

#[derive(Clone)]
pub struct PulpClient {
    config: Arc<Config>,
    security: LiveSecurityConfig,
    http: Client,
    plugin_cache: Arc<RwLock<Option<PluginCache>>>,
    plugin_refresh_lock: Arc<Mutex<()>>,
    status_cache: Arc<RwLock<Option<StatusCache>>>,
    status_refresh_lock: Arc<Mutex<()>>,
    public_catalog_cache: Arc<RwLock<Option<PublicCatalogCache>>>,
    public_catalog_refresh_lock: Arc<Mutex<()>>,
    enriched_cache: Arc<RwLock<Vec<EnrichedRepoCache>>>,
    enriched_refresh_lock: Arc<Mutex<()>>,
}

impl PulpClient {
    pub fn new(config: Arc<Config>, security: LiveSecurityConfig) -> Result<Self> {
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none());
        if config.pulp_insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder
            .build()
            .context("Failed to initialize Pulp HTTP client")?;

        Ok(Self {
            config,
            security,
            http,
            plugin_cache: Arc::new(RwLock::new(None)),
            plugin_refresh_lock: Arc::new(Mutex::new(())),
            status_cache: Arc::new(RwLock::new(None)),
            status_refresh_lock: Arc::new(Mutex::new(())),
            public_catalog_cache: Arc::new(RwLock::new(None)),
            public_catalog_refresh_lock: Arc::new(Mutex::new(())),
            enriched_cache: Arc::new(RwLock::new(Vec::new())),
            enriched_refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn http_client(&self) -> &Client {
        &self.http
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Build a full upstream Pulp API URL respecting domains when enabled.
    pub fn api_url(&self, domain: Option<&str>, path: &str, domains_enabled: bool) -> String {
        format!("{}{}", self.config.pulp_url, Self::api_href(domain, path, domains_enabled))
    }

    pub(crate) fn api_href(domain: Option<&str>, path: &str, domains_enabled: bool) -> String {
        let clean = path.trim_start_matches('/');
        // Core non-domain endpoints always live under /pulp/api/v3/.
        let is_global = clean.starts_with("status/")
            || clean.starts_with("users/")
            || clean.starts_with("groups/")
            || clean.starts_with("roles/")
            || clean.starts_with("domains/")
            || clean.starts_with("docs/")
            || clean.starts_with("cargo/tokens/");
        if !is_global && domains_enabled {
            if let Some(d) = domain.filter(|s| !s.is_empty()) {
                return format!("/pulp/{d}/api/v3/{clean}");
            }
        }
        format!("/pulp/api/v3/{clean}")
    }

    /// Convert a Pulp `pulp_href` (relative path starting with `/`) into a full upstream URL.
    pub fn href_to_url(&self, href: &str) -> String {
        if href.starts_with("http://") || href.starts_with("https://") {
            href.to_string()
        } else {
            format!("{}{}", self.config.pulp_url, href)
        }
    }

    pub async fn domains_enabled(&self) -> bool {
        if let Some(explicit) = self.config.pulp_domains_enabled {
            return explicit;
        }
        if let Some(cache) = self.plugin_cache.read().await.as_ref() {
            return cache.domains_enabled;
        }
        false
    }

    async fn send_request(
        &self,
        method: Method,
        url: &str,
        auth: &UpstreamAuth,
        json_body: Option<&Value>,
    ) -> AppResult<Response> {
        let mut req = self.http.request(method.clone(), url);
        let sec = self.security.current();
        req = apply_upstream_auth(&self.config, &sec, req, auth);
        if let Some(body) = json_body {
            req = req.json(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Upstream(502, format!("Failed to reach Pulp at {url}: {e}")))?;
        Ok(resp)
    }

    async fn parse_json_response<T: DeserializeOwned>(&self, resp: Response) -> AppResult<T> {
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| AppError::Upstream(502, format!("Failed reading Pulp response: {e}")))?;
        if !status.is_success() {
            return Err(AppError::Upstream(status.as_u16(), extract_pulp_error(&text)));
        }
        serde_json::from_str::<T>(&text).map_err(|e| {
            AppError::Upstream(
                502,
                format!("Invalid JSON returned by Pulp: {e} (body: {})", truncate(&text, 240)),
            )
        })
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<T> {
        let de = self.domains_enabled().await;
        let url = self.api_url(domain, path, de);
        let resp = self.send_request(Method::GET, &url, auth, None).await?;
        self.parse_json_response(resp).await
    }

    pub async fn get_href_json<T: DeserializeOwned>(
        &self,
        href: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<T> {
        let url = self.href_to_url(href);
        let resp = self.send_request(Method::GET, &url, auth, None).await?;
        self.parse_json_response(resp).await
    }

    pub async fn post_json<T: DeserializeOwned>(
        &self,
        path: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        body: &Value,
    ) -> AppResult<T> {
        let de = self.domains_enabled().await;
        let url = self.api_url(domain, path, de);
        let resp = self.send_request(Method::POST, &url, auth, Some(body)).await?;
        let parsed = self.parse_json_response(resp).await?;
        let clean = path.trim_start_matches('/');
        if clean.starts_with("repositories/")
            || clean.starts_with("distributions/")
            || clean.starts_with("publications/")
        {
            self.invalidate_public_catalog_cache().await;
            self.invalidate_enriched_cache().await;
        }
        Ok(parsed)
    }

    pub async fn post_href_json<T: DeserializeOwned>(
        &self,
        href: &str,
        auth: &UpstreamAuth,
        body: &Value,
    ) -> AppResult<T> {
        let url = self.href_to_url(href);
        let resp = self.send_request(Method::POST, &url, auth, Some(body)).await?;
        let parsed = self.parse_json_response(resp).await?;
        if href.contains("/repositories/") {
            self.invalidate_public_catalog_cache().await;
            self.invalidate_enriched_cache().await;
        }
        Ok(parsed)
    }

    pub async fn patch_href_json<T: DeserializeOwned>(
        &self,
        href: &str,
        auth: &UpstreamAuth,
        body: &Value,
    ) -> AppResult<T> {
        let url = self.href_to_url(href);
        let resp = self.send_request(Method::PATCH, &url, auth, Some(body)).await?;
        let parsed = self.parse_json_response(resp).await?;
        if href.contains("/repositories/")
            || href.contains("/distributions/")
            || href.contains("/publications/")
        {
            self.invalidate_public_catalog_cache().await;
            self.invalidate_enriched_cache().await;
        }
        Ok(parsed)
    }

    pub async fn delete_href(&self, href: &str, auth: &UpstreamAuth) -> AppResult<Option<String>> {
        let url = self.href_to_url(href);
        let resp = self.send_request(Method::DELETE, &url, auth, None).await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(AppError::Upstream(status.as_u16(), extract_pulp_error(&text)));
        }
        if href.contains("/repositories/")
            || href.contains("/distributions/")
            || href.contains("/publications/")
        {
            self.invalidate_public_catalog_cache().await;
            self.invalidate_enriched_cache().await;
        }
        // DELETE often returns 202 with `{"task": "..."}` or 204 No Content.
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            if let Some(task) = val.get("task").and_then(Value::as_str) {
                return Ok(Some(task.to_string()));
            }
        }
        Ok(None)
    }

    pub async fn delete_path(
        &self,
        path: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<Option<String>> {
        let de = self.domains_enabled().await;
        let url = self.api_url(domain, path, de);
        self.delete_href(&url, auth).await
    }

    // ---- Status & Dynamic Plugin Discovery ----

    pub async fn get_status(&self, auth: &UpstreamAuth) -> AppResult<PulpStatus> {
        self.get_json("status/", None, auth).await
    }

    pub async fn get_status_cached(&self, auth: &UpstreamAuth) -> AppResult<PulpStatus> {
        if let Some(cache) = self.status_cache.read().await.as_ref() {
            if cache.fetched_at.elapsed() < STATUS_CACHE_TTL {
                return Ok(cache.status.clone());
            }
        }

        let _refresh_guard = self.status_refresh_lock.lock().await;
        if let Some(cache) = self.status_cache.read().await.as_ref() {
            if cache.fetched_at.elapsed() < STATUS_CACHE_TTL {
                return Ok(cache.status.clone());
            }
        }

        let status = self.get_status(auth).await?;
        let mut guard = self.status_cache.write().await;
        *guard = Some(StatusCache {
            status: status.clone(),
            fetched_at: Instant::now(),
        });
        Ok(status)
    }

    pub async fn get_status_anonymous(&self) -> AppResult<PulpStatus> {
        self.get_status(&UpstreamAuth::Anonymous).await
    }

    pub async fn get_openapi_schema(&self, auth: &UpstreamAuth) -> AppResult<Value> {
        self.get_json("docs/api.json", None, auth).await
    }

    pub async fn plugins(&self, auth: &UpstreamAuth) -> Vec<PluginSpec> {
        if let Some(cache) = self.plugin_cache.read().await.as_ref() {
            let ttl = if cache.openapi_loaded {
                PLUGIN_CACHE_TTL
            } else {
                PLUGIN_CACHE_DEGRADED_TTL
            };
            if cache.fetched_at.elapsed() < ttl {
                return cache.plugins.clone();
            }
        }

        let _refresh_guard = self.plugin_refresh_lock.lock().await;
        if let Some(cache) = self.plugin_cache.read().await.as_ref() {
            let ttl = if cache.openapi_loaded {
                PLUGIN_CACHE_TTL
            } else {
                PLUGIN_CACHE_DEGRADED_TTL
            };
            if cache.fetched_at.elapsed() < ttl {
                return cache.plugins.clone();
            }
        }

        let status = match self.get_status(auth).await {
            Ok(s) => Some(s),
            Err(_) if !matches!(auth, UpstreamAuth::ServiceAccount) => {
                self.get_status(&UpstreamAuth::ServiceAccount).await.ok()
            }
            Err(_) => None,
        };

        let Some(status) = status else {
            return builtin_plugins();
        };

        {
            let mut status_guard = self.status_cache.write().await;
            *status_guard = Some(StatusCache {
                status: status.clone(),
                fetched_at: Instant::now(),
            });
        }

        let versions: Vec<(String, String)> = status
            .versions
            .iter()
            .map(|v| (v.component.clone(), v.version.clone()))
            .collect();
        let domains_enabled = self
            .config
            .pulp_domains_enabled
            .unwrap_or(status.domain_enabled.unwrap_or(false));

        let openapi = match self.get_openapi_schema(auth).await {
            Ok(v) => Some(v),
            Err(AppError::Upstream(401 | 403, _)) if !matches!(auth, UpstreamAuth::Anonymous) => {
                match self.get_openapi_schema(&UpstreamAuth::Anonymous).await {
                    Ok(v) => Some(v),
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed to load Pulp OpenAPI schema during plugin discovery; using status versions only");
                        None
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to load Pulp OpenAPI schema during plugin discovery; using status versions only");
                None
            }
        };

        let discovered = discover_plugins(&versions, openapi.as_ref());
        let mut guard = self.plugin_cache.write().await;
        *guard = Some(PluginCache {
            plugins: discovered.clone(),
            domains_enabled,
            openapi_loaded: openapi.is_some(),
            fetched_at: Instant::now(),
        });
        discovered
    }

    pub async fn invalidate_public_catalog_cache(&self) {
        let _refresh = self.public_catalog_refresh_lock.lock().await;
        let mut guard = self.public_catalog_cache.write().await;
        *guard = None;
    }

    pub async fn invalidate_enriched_cache(&self) {
        let _refresh = self.enriched_refresh_lock.lock().await;
        self.enriched_cache.write().await.clear();
    }

    pub async fn invalidate_plugin_cache(&self) {
        {
            let mut guard = self.plugin_cache.write().await;
            *guard = None;
        }
        {
            let mut guard = self.status_cache.write().await;
            *guard = None;
        }
        self.invalidate_public_catalog_cache().await;
        self.invalidate_enriched_cache().await;
    }

    /// Verifies a username/password directly against Pulp's REST API using HTTP Basic Auth.
    pub async fn verify_basic_credentials(&self, username: &str, password: &str) -> AppResult<Option<PulpUser>> {
        let url = self.api_url(None, "users/?limit=1", false);
        let resp = self
            .http
            .get(&url)
            .basic_auth(username, Some(password))
            .send()
            .await
            .map_err(|e| AppError::Upstream(502, format!("Failed to reach Pulp: {e}")))?;

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(None);
        }
        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            // Credentials valid, but user lacks permission to list users.
            return Ok(Some(PulpUser {
                username: username.to_string(),
                is_active: true,
                ..Default::default()
            }));
        }
        if !resp.status().is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(AppError::Upstream(502, extract_pulp_error(&text)));
        }

        // Try fetching the caller's exact user record.
        let user_url = self.api_url(
            None,
            &format!("users/?username={}", urlencoding::encode(username)),
            false,
        );
        if let Ok(ur) = self
            .http
            .get(&user_url)
            .basic_auth(username, Some(password))
            .send()
            .await
        {
            if ur.status().is_success() {
                if let Ok(page) = ur.json::<PaginatedResponse<PulpUser>>().await {
                    if let Some(u) = page.results.into_iter().next() {
                        return Ok(Some(u));
                    }
                }
            }
        }

        Ok(Some(PulpUser {
            username: username.to_string(),
            is_active: true,
            is_staff: true,
            ..Default::default()
        }))
    }

    /// Ensures an OIDC-authenticated user exists in Pulp (using the configured service account).
    pub async fn ensure_oidc_user(
        &self,
        username: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        is_admin: bool,
    ) -> Result<()> {
        if !self.security.current().oidc_auto_provision_user {
            return Ok(());
        }
        let Some(_) = self.config.pulp_admin_username.as_deref() else {
            tracing::debug!(
                username,
                "Skipping Pulp OIDC user auto-provisioning because PULP_ADMIN_USERNAME is not set"
            );
            return Ok(());
        };
        let auth = UpstreamAuth::ServiceAccount;
        let encoded = urlencoding::encode(username);
        let existing: PaginatedResponse<PulpUser> = self
            .get_json(&format!("users/?username={encoded}"), None, &auth)
            .await?;

        if existing.results.is_empty() {
            let (first_name, last_name) = split_display_name(display_name.unwrap_or(""));
            let random_pw = crate::auth::crypto::random_token(24);
            let payload = json!({
                "username": username,
                "password": random_pw,
                "email": email.unwrap_or(""),
                "first_name": first_name,
                "last_name": last_name,
                "is_staff": is_admin,
                "is_active": true,
            });
            let _: PulpUser = self.post_json("users/", None, &auth, &payload).await?;
            tracing::info!(username, is_admin, "Auto-provisioned OIDC user in Pulp");
        }
        Ok(())
    }

    // ---- Users, Groups & Roles ----

    pub async fn list_users(&self, auth: &UpstreamAuth, query: Option<&str>) -> AppResult<PaginatedResponse<PulpUser>> {
        let path = match query.filter(|s| !s.trim().is_empty()) {
            Some(q) => format!("users/?username__contains={}&limit=200", urlencoding::encode(q.trim())),
            None => "users/?limit=200".to_string(),
        };
        self.get_json(&path, None, auth).await
    }

    pub async fn get_user(&self, id: &str, auth: &UpstreamAuth) -> AppResult<PulpUser> {
        self.get_json(&format!("users/{}/", urlencoding::encode(id)), None, auth)
            .await
    }

    pub async fn create_user(&self, payload: &Value, auth: &UpstreamAuth) -> AppResult<PulpUser> {
        self.post_json("users/", None, auth, payload).await
    }

    pub async fn update_user(&self, id: &str, payload: &Value, auth: &UpstreamAuth) -> AppResult<PulpUser> {
        let href = format!("/pulp/api/v3/users/{}/", urlencoding::encode(id));
        self.patch_href_json(&href, auth, payload).await
    }

    pub async fn delete_user(&self, id: &str, auth: &UpstreamAuth) -> AppResult<()> {
        let href = format!("/pulp/api/v3/users/{}/", urlencoding::encode(id));
        self.delete_href(&href, auth).await?;
        Ok(())
    }

    pub async fn list_user_roles(&self, id: &str, auth: &UpstreamAuth) -> AppResult<Vec<PulpRoleAssignment>> {
        let page: PaginatedResponse<PulpRoleAssignment> = self
            .get_json(&format!("users/{}/roles/?limit=200", urlencoding::encode(id)), None, auth)
            .await?;
        Ok(page.results)
    }

    pub async fn add_user_role(
        &self,
        id: &str,
        role: &str,
        content_object: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let body = json!({
            "role": role,
            "content_object": content_object.filter(|s| !s.trim().is_empty()),
        });
        self.post_json(
            &format!("users/{}/roles/", urlencoding::encode(id)),
            None,
            auth,
            &body,
        )
        .await
    }

    pub async fn remove_user_role(&self, user_id: &str, role_assignment_id: &str, auth: &UpstreamAuth) -> AppResult<()> {
        let href = format!(
            "/pulp/api/v3/users/{}/roles/{}/",
            urlencoding::encode(user_id),
            urlencoding::encode(role_assignment_id)
        );
        self.delete_href(&href, auth).await?;
        Ok(())
    }

    pub async fn list_groups(&self, auth: &UpstreamAuth) -> AppResult<Vec<PulpGroup>> {
        let page: PaginatedResponse<PulpGroup> = self.get_json("groups/?limit=200", None, auth).await?;
        Ok(page.results)
    }

    pub async fn get_group(&self, id: &str, auth: &UpstreamAuth) -> AppResult<PulpGroup> {
        self.get_json(&format!("groups/{}/", urlencoding::encode(id)), None, auth)
            .await
    }

    pub async fn list_group_users(&self, id: &str, auth: &UpstreamAuth) -> AppResult<Vec<PulpUser>> {
        let page: PaginatedResponse<PulpUser> = self
            .get_json(
                &format!("groups/{}/users/?limit=200", urlencoding::encode(id)),
                None,
                auth,
            )
            .await?;
        Ok(page.results)
    }

    pub async fn add_group_user(
        &self,
        id: &str,
        username: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        self.post_json(
            &format!("groups/{}/users/", urlencoding::encode(id)),
            None,
            auth,
            &json!({ "username": username }),
        )
        .await
    }

    pub async fn remove_group_user(
        &self,
        id: &str,
        user_id: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<()> {
        let href = format!(
            "/pulp/api/v3/groups/{}/users/{}/",
            urlencoding::encode(id),
            urlencoding::encode(user_id)
        );
        self.delete_href(&href, auth).await?;
        Ok(())
    }

    pub async fn create_group(&self, name: &str, auth: &UpstreamAuth) -> AppResult<PulpGroup> {
        self.post_json("groups/", None, auth, &json!({ "name": name }))
            .await
    }

    pub async fn list_roles(&self, auth: &UpstreamAuth) -> AppResult<Vec<PulpRole>> {
        let page: PaginatedResponse<PulpRole> = self.get_json("roles/?limit=200", None, auth).await?;
        Ok(page.results)
    }

    pub async fn create_role(&self, payload: &Value, auth: &UpstreamAuth) -> AppResult<PulpRole> {
        self.post_json("roles/", None, auth, payload).await
    }

    // ---- Repositories ----

    pub async fn list_all_repositories(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        search: Option<&str>,
    ) -> Vec<RepositorySummary> {
        let plugins = self.plugins(auth).await;
        self.list_all_repositories_with_plugins(
            &plugins,
            domain,
            auth,
            filter_plugin,
            search,
            PULP_LIST_CONCURRENCY,
        )
        .await
    }

    async fn list_all_repositories_with_plugins(
        &self,
        plugins: &[PluginSpec],
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        search: Option<&str>,
        concurrency: usize,
    ) -> Vec<RepositorySummary> {
        let search_lc = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let targets: Vec<(PluginSpec, String, String)> = plugins
            .iter()
            .filter(|p| p.installed)
            .filter(|spec| {
                filter_plugin
                    .filter(|s| !s.is_empty() && *s != "all")
                    .is_none_or(|fp| spec.id == fp)
            })
            .flat_map(|spec| {
                spec.repo_flavors.iter().map(move |rf| {
                    (spec.clone(), rf.flavor.clone(), format!("{}?limit=200", rf.path))
                })
            })
            .collect();

        let client = self.clone();
        let dom = domain.map(ToString::to_string);
        let auth_c = auth.clone();
        let search_c = search_lc.clone();

        let mut all: Vec<RepositorySummary> = stream::iter(targets)
            .map(move |(spec, flavor, path)| {
                let client = client.clone();
                let dom = dom.clone();
                let auth_c = auth_c.clone();
                let search_c = search_c.clone();
                async move {
                    let mut items = Vec::new();
                    if let Ok(page) = client
                        .get_json::<PaginatedResponse<Value>>(&path, dom.as_deref(), &auth_c)
                        .await
                    {
                        for val in page.results {
                            let summary = parse_repo_summary(&spec, &flavor, &val);
                            if let Some(ref q) = search_c {
                                let desc = summary.description.as_deref().unwrap_or("");
                                if !summary.name.to_ascii_lowercase().contains(q)
                                    && !desc.to_ascii_lowercase().contains(q)
                                {
                                    continue;
                                }
                            }
                            items.push(summary);
                        }
                    }
                    items
                }
            })
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        all.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id).then_with(|| a.name.cmp(&b.name)));
        all
    }

    pub async fn get_repository_raw(
        &self,
        plugin_id: &str,
        flavor: &str,
        id: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let path = format!(
            "repositories/{}/{}/{}/",
            urlencoding::encode(plugin_id),
            urlencoding::encode(flavor),
            urlencoding::encode(id)
        );
        self.get_json(&path, domain, auth).await
    }

    pub async fn create_repository(
        &self,
        plugin_id: &str,
        flavor: &str,
        payload: &Value,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let path = format!(
            "repositories/{}/{}/",
            urlencoding::encode(plugin_id),
            urlencoding::encode(flavor)
        );
        self.post_json(&path, domain, auth, payload).await
    }

    pub async fn sync_repository(
        &self,
        repo_href: &str,
        remote_href: Option<&str>,
        mirror: bool,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let mut body = json!({ "mirror": mirror });
        if let Some(r) = remote_href.filter(|s| !s.trim().is_empty()) {
            body["remote"] = json!(r);
        }
        let sync_href = format!("{}/sync/", repo_href.trim_end_matches('/'));
        self.post_href_json(&sync_href, auth, &body).await
    }

    pub async fn modify_repository(
        &self,
        repo_href: &str,
        add_units: &[String],
        remove_units: &[String],
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let modify_href = format!("{}/modify/", repo_href.trim_end_matches('/'));
        let body = json!({
            "add_content_units": add_units,
            "remove_content_units": remove_units,
        });
        self.post_href_json(&modify_href, auth, &body).await
    }

    pub async fn list_repo_versions(
        &self,
        repo_href: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<Vec<Value>> {
        let versions_href = format!("{}/versions/?limit=50", repo_href.trim_end_matches('/'));
        let page: PaginatedResponse<Value> = self.get_href_json(&versions_href, auth).await?;
        Ok(page.results)
    }

    pub async fn list_repositories_enriched(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        search: Option<&str>,
        public_url: &str,
        docker_host: &str,
    ) -> Vec<RepositorySummary> {
        let plugins = self.plugins(auth).await;
        let (mut repos, distributions, publications) = tokio::join!(
            self.list_all_repositories_with_plugins(
                &plugins,
                domain,
                auth,
                filter_plugin,
                search,
                PULP_ENRICHED_LIST_CONCURRENCY,
            ),
            self.list_all_distributions_with_plugins(
                &plugins,
                domain,
                auth,
                filter_plugin,
                PULP_ENRICHED_LIST_CONCURRENCY,
            ),
            self.list_all_publications_with_plugins(
                &plugins,
                domain,
                auth,
                filter_plugin,
                PULP_ENRICHED_LIST_CONCURRENCY,
            ),
        );

        let pub_to_repo: std::collections::HashMap<&str, String> = publications
            .iter()
            .filter(|p| !p.pulp_href.is_empty())
            .filter_map(|p| {
                let repo_href = if !p.repository.is_empty() {
                    Some(p.repository.clone())
                } else if let Some((prefix, _)) = p.repository_version.split_once("/versions/") {
                    if !prefix.is_empty() {
                        Some(format!("{prefix}/"))
                    } else {
                        None
                    }
                } else {
                    None
                };
                repo_href.map(|r| (p.pulp_href.as_str(), r))
            })
            .collect();

        for repo in &mut repos {
            let matching: Vec<&DistributionSummary> = distributions
                .iter()
                .filter(|d| dist_matches_repo(d, repo, &pub_to_repo))
                .collect();
            if let Some(dist) = matching
                .iter()
                .copied()
                .find(|d| d.is_public())
                .or_else(|| matching.first().copied())
            {
                repo.distribution_base_path = dist.base_path.clone();
                repo.distribution_url = compute_distribution_url(
                    &dist.plugin_id,
                    &dist.base_path,
                    &dist.base_url,
                    public_url,
                    docker_host,
                );
                repo.is_public = dist.is_public();
            }
        }
        repos
    }

    pub fn anonymous_browse_auth(&self) -> UpstreamAuth {
        if self.config.pulp_admin_username.is_some() && self.config.pulp_admin_password.is_some() {
            UpstreamAuth::ServiceAccount
        } else {
            UpstreamAuth::Anonymous
        }
    }

    async fn cached_public_repositories(
        &self,
        public_url: &str,
        docker_host: &str,
    ) -> Vec<RepositorySummary> {
        let ttl = Duration::from_secs(self.config.public_catalog_cache_ttl_secs);
        self.refresh_public_repositories(public_url, docker_host, ttl).await
    }

    pub(super) async fn refresh_public_repositories(
        &self,
        public_url: &str,
        docker_host: &str,
        refresh_age: Duration,
    ) -> Vec<RepositorySummary> {
        let ttl = Duration::from_secs(self.config.public_catalog_cache_ttl_secs);
        if !ttl.is_zero() {
            if let Some(cache) = self.public_catalog_cache.read().await.as_ref() {
                if cache.fetched_at.elapsed() < refresh_age
                    && cache.public_url == public_url
                    && cache.docker_host == docker_host
                {
                    return cache.repos.clone();
                }
            }
        }

        let _refresh_guard = self.public_catalog_refresh_lock.lock().await;
        if !ttl.is_zero() {
            if let Some(cache) = self.public_catalog_cache.read().await.as_ref() {
                if cache.fetched_at.elapsed() < refresh_age
                    && cache.public_url == public_url
                    && cache.docker_host == docker_host
                {
                    return cache.repos.clone();
                }
            }
        }

        let auth = self.anonymous_browse_auth();
        let repos: Vec<RepositorySummary> = self
            .list_repositories_enriched(None, &auth, None, None, public_url, docker_host)
            .await
            .into_iter()
            .filter(|r| r.is_public)
            .collect();

        if !ttl.is_zero() {
            let mut guard = self.public_catalog_cache.write().await;
            *guard = Some(PublicCatalogCache {
                repos: repos.clone(),
                public_url: public_url.to_string(),
                docker_host: docker_host.to_string(),
                fetched_at: Instant::now(),
            });
        }
        repos
    }

    pub async fn list_public_repositories(
        &self,
        filter_plugin: Option<&str>,
        search: Option<&str>,
        public_url: &str,
        docker_host: &str,
    ) -> Vec<RepositorySummary> {
        let fp = filter_plugin
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let search_lc = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        self.cached_public_repositories(public_url, docker_host)
            .await
            .into_iter()
            .filter(|r| {
                if let Some(plugin) = fp {
                    if !r.plugin_id.eq_ignore_ascii_case(plugin)
                        && !format_name_for_plugin(&r.plugin_id).eq_ignore_ascii_case(plugin)
                    {
                        return false;
                    }
                }
                if let Some(ref q) = search_lc {
                    let desc = r.description.as_deref().unwrap_or("");
                    if !r.name.to_ascii_lowercase().contains(q)
                        && !desc.to_ascii_lowercase().contains(q)
                    {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    pub async fn find_public_repository(
        &self,
        plugin_id: &str,
        flavor: &str,
        id: &str,
        public_url: &str,
        docker_host: &str,
    ) -> Option<RepositorySummary> {
        self.cached_public_repositories(public_url, docker_host)
            .await
            .into_iter()
            .find(|r| r.plugin_id == plugin_id && r.flavor == flavor && r.id == id)
    }

    /// Cache repository metadata only for the same upstream identity and domain.
    pub async fn cached_enriched_repos(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        public_url: &str,
        docker_host: &str,
    ) -> Vec<RepositorySummary> {
        let ttl = Duration::from_secs(self.config.public_catalog_cache_ttl_secs);
        let settings = self.security.current();
        let key = match auth {
            UpstreamAuth::UserContext { username, basic_password: None }
                if !ttl.is_zero() && matches!(settings.pulp_auth_mode,
                    PulpAuthMode::Hybrid | PulpAuthMode::RemoteUser | PulpAuthMode::ServiceAccount) =>
            {
                EnrichedRepoKey {
                    username: username.clone(),
                    domain: domain.map(str::to_owned),
                    public_url: public_url.to_owned(),
                    docker_host: docker_host.to_owned(),
                }
            }
            _ => return self.list_repositories_enriched(domain, auth, None, None, public_url, docker_host).await,
        };

        if let Some(repos) = self.fresh_enriched_repos(&key, &settings, ttl).await {
            return repos;
        }
        let _refresh = self.enriched_refresh_lock.lock().await;
        if let Some(repos) = self.fresh_enriched_repos(&key, &settings, ttl).await {
            return repos;
        }
        let repos = self.list_repositories_enriched(domain, auth, None, None, public_url, docker_host).await;
        if same_repo_auth(&settings, &self.security.current()) {
            let mut cache = self.enriched_cache.write().await;
            cache.retain(|entry| entry.key != key && entry.last_used.elapsed() < ENRICHED_IDLE_TTL);
            if cache.len() >= MAX_ENRICHED_SNAPSHOTS {
                cache.sort_by_key(|entry| entry.last_used);
                cache.remove(0);
            }
            let now = Instant::now();
            cache.push(EnrichedRepoCache {
                key,
                settings,
                repos: repos.clone(),
                fetched_at: now,
                last_used: now,
            });
        }
        repos
    }

    async fn fresh_enriched_repos(
        &self,
        key: &EnrichedRepoKey,
        settings: &EffectiveSecuritySettings,
        ttl: Duration,
    ) -> Option<Vec<RepositorySummary>> {
        let mut cache = self.enriched_cache.write().await;
        let entry = cache.iter_mut().find(|entry| {
            &entry.key == key
                && entry.fetched_at.elapsed() < ttl
                && same_repo_auth(&entry.settings, settings)
        })?;
        entry.last_used = Instant::now();
        Some(entry.repos.clone())
    }

    pub(super) async fn warm_enriched_repos(&self, refresh_age: Duration) {
        let settings = self.security.current();
        let keys = {
            let mut cache = self.enriched_cache.write().await;
            cache.retain(|entry| entry.last_used.elapsed() < ENRICHED_IDLE_TTL
                && same_repo_auth(&entry.settings, &settings));
            cache.iter().filter(|entry| entry.fetched_at.elapsed() >= refresh_age)
                .map(|entry| entry.key.clone()).collect::<Vec<_>>()
        };
        for key in keys {
            let Ok(_refresh) = self.enriched_refresh_lock.try_lock() else {
                return;
            };
            if !self.enriched_cache.read().await.iter().any(|entry|
                entry.key == key && entry.fetched_at.elapsed() >= refresh_age
                && same_repo_auth(&entry.settings, &settings)
            ) || !same_repo_auth(&settings, &self.security.current()) {
                continue;
            }
            let auth = UpstreamAuth::UserContext {
                username: key.username.clone(),
                basic_password: None,
            };
            let repos = self.list_repositories_enriched(
                key.domain.as_deref(), &auth, None, None, &key.public_url, &key.docker_host,
            ).await;
            if same_repo_auth(&settings, &self.security.current()) {
                if let Some(entry) = self.enriched_cache.write().await.iter_mut().find(|entry| entry.key == key) {
                    entry.repos = repos;
                    entry.fetched_at = Instant::now();
                }
            }
        }
    }

    pub async fn verify_content_in_repo_version(
        &self,
        content_path: &str,
        repository_version_href: &str,
        content_href: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> bool {
        if repository_version_href.is_empty() || content_href.is_empty() {
            return false;
        }
        let sep = if content_path.contains('?') { '&' } else { '?' };
        let path = format!(
            "{content_path}{sep}repository_version={}&pulp_href__in={}&limit=50",
            urlencoding::encode(repository_version_href),
            urlencoding::encode(content_href),
        );
        match self.get_json::<PaginatedResponse<Value>>(&path, domain, auth).await {
            Ok(page) => page
                .results
                .iter()
                .any(|v| str_field(v, "pulp_href") == content_href),
            Err(_) => false,
        }
    }

    pub async fn update_repository(
        &self,
        repo_href: &str,
        payload: &Value,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        self.patch_href_json(repo_href, auth, payload).await
    }

    pub async fn get_artifact_by_href(
        &self,
        href: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<PulpArtifact> {
        self.get_href_json(href, auth).await
    }

    pub async fn list_repo_content(
        &self,
        content_path: &str,
        repository_version_href: &str,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<PaginatedResponse<Value>> {
        self.list_repo_content_paged(content_path, repository_version_href, 200, 0, domain, auth)
            .await
    }

    pub async fn list_repo_content_paged(
        &self,
        content_path: &str,
        repository_version_href: &str,
        limit: usize,
        offset: usize,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<PaginatedResponse<Value>> {
        let sep = if content_path.contains('?') { '&' } else { '?' };
        let path = format!(
            "{content_path}{sep}repository_version={}&limit={limit}&offset={offset}",
            urlencoding::encode(repository_version_href)
        );
        self.get_json(&path, domain, auth).await
    }

    pub async fn search_content(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        params: &SearchParams,
        public_url: &str,
        docker_host: &str,
    ) -> Vec<SearchResultRow> {
        let plugins = self.plugins(auth).await;
        let repos = self
            .list_repositories_enriched(domain, auth, None, None, public_url, docker_host)
            .await;
        self.search_content_with_context(domain, auth, params, &plugins, &repos)
            .await
    }

    pub async fn search_content_with_context(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        params: &SearchParams,
        plugins: &[PluginSpec],
        repos: &[RepositorySummary],
    ) -> Vec<SearchResultRow> {

        let q_lc = params.q.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let format_filter = params
            .format
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "all");
        let repo_filter = params.repo.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let group_lc = params.group.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let name_lc = params.name.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let version_lc = params.version.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let sha_lc = params.sha256.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());

        let format_matches = |spec: &PluginSpec| -> bool {
            let Some(ref ff) = format_filter else {
                return true;
            };
            spec.id.eq_ignore_ascii_case(ff)
                || format_name_for_plugin(&spec.id).eq_ignore_ascii_case(ff)
        };

        let mut results: Vec<SearchResultRow> = Vec::new();

        // If a specific repository is selected, search within its latest version across its content types.
        if let Some(ref rf) = repo_filter {
            let matched_repos: Vec<&RepositorySummary> = repos
                .iter()
                .filter(|r| {
                    r.name.to_ascii_lowercase().contains(rf)
                        || r.pulp_href.to_ascii_lowercase() == *rf
                })
                .collect();

            let mut futs = Vec::new();
            for repo in matched_repos {
                let Some(ref lv) = repo.latest_version_href else {
                    continue;
                };
                let Some(spec) = plugins.iter().find(|p| p.id == repo.plugin_id && p.installed) else {
                    continue;
                };
                if !format_matches(spec) {
                    continue;
                }
                for ct in spec.content_types.iter().take(2) {
                    let client = self.clone();
                    let ct_path = ct.path.clone();
                    let ct_slug = ct.slug.clone();
                    let lv = lv.clone();
                    let dom = domain.map(ToString::to_string);
                    let auth_c = auth.clone();
                    let spec_c = spec.clone();
                    let repo_c = repo.clone();
                    futs.push(async move {
                        let page = client
                            .list_repo_content_paged(&ct_path, &lv, 150, 0, dom.as_deref(), &auth_c)
                            .await
                            .ok()?;
                        Some((spec_c, ct_slug, Some(repo_c), page.results))
                    });
                }
            }

            for item in futures_util::future::join_all(futs).await.into_iter().flatten() {
                push_matching_search_rows(
                    item.0,
                    &item.1,
                    item.2.as_ref(),
                    &item.3,
                    q_lc.as_deref(),
                    group_lc.as_deref(),
                    name_lc.as_deref(),
                    version_lc.as_deref(),
                    sha_lc.as_deref(),
                    &mut results,
                );
            }
        } else {
            let mut futs = Vec::new();
            for spec in plugins.iter().filter(|p| p.installed && format_matches(p)) {
                let Some(ct) = spec.content_types.first() else {
                    continue;
                };
                let mut path = format!("{}?limit=150", ct.path);
                if let Some(ref sha) = sha_lc {
                    if !matches!(spec.id.as_str(), "container" | "rpm") {
                        path.push_str(&format!("&sha256={}", urlencoding::encode(sha)));
                    }
                }
                let client = self.clone();
                let ct_slug = ct.slug.clone();
                let dom = domain.map(ToString::to_string);
                let auth_c = auth.clone();
                let spec_c = spec.clone();
                let only_repo = {
                    let matching: Vec<&RepositorySummary> =
                        repos.iter().filter(|r| r.plugin_id == spec.id).collect();
                    if matching.len() == 1 {
                        Some(matching[0].clone())
                    } else {
                        None
                    }
                };
                futs.push(async move {
                    let page = client
                        .get_json::<PaginatedResponse<Value>>(&path, dom.as_deref(), &auth_c)
                        .await
                        .ok()?;
                    Some((spec_c, ct_slug, only_repo, page.results))
                });
            }

            for item in futures_util::future::join_all(futs).await.into_iter().flatten() {
                push_matching_search_rows(
                    item.0,
                    &item.1,
                    item.2.as_ref(),
                    &item.3,
                    q_lc.as_deref(),
                    group_lc.as_deref(),
                    name_lc.as_deref(),
                    version_lc.as_deref(),
                    sha_lc.as_deref(),
                    &mut results,
                );
            }
        }

        results.sort_by(|a, b| {
            a.plugin_id
                .cmp(&b.plugin_id)
                .then_with(|| a.group.cmp(&b.group))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.version.cmp(&b.version))
        });
        results.truncate(250);
        results
    }

    // ---- Artifacts & Chunked Uploads ----

    pub async fn list_artifacts(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        sha256: Option<&str>,
    ) -> AppResult<PaginatedResponse<PulpArtifact>> {
        let path = match sha256.filter(|s| !s.trim().is_empty()) {
            Some(s) => format!("artifacts/?sha256={}&limit=200", urlencoding::encode(s.trim())),
            None => "artifacts/?limit=200".to_string(),
        };
        self.get_json(&path, domain, auth).await
    }

    pub async fn create_artifact_bytes(
        &self,
        filename: &str,
        bytes: Vec<u8>,
        sha256: Option<&str>,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<PulpArtifact> {
        let de = self.domains_enabled().await;
        let url = self.api_url(domain, "artifacts/", de);
        let part = Part::bytes(bytes).file_name(filename.to_string());
        let mut form = Form::new().part("file", part);
        if let Some(hash) = sha256 {
            form = form.text("sha256", hash.to_string());
        }
        let sec = self.security.current();
        let req = apply_upstream_auth(&self.config, &sec, self.http.post(&url).multipart(form), auth);
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Upstream(502, format!("Artifact upload failed: {e}")))?;
        self.parse_json_response(resp).await
    }

    pub async fn init_chunked_upload(
        &self,
        size: u64,
        domain: Option<&str>,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        self.post_json("uploads/", domain, auth, &json!({ "size": size }))
            .await
    }

    pub async fn put_upload_chunk(
        &self,
        upload_href: &str,
        chunk: Vec<u8>,
        start: u64,
        end_inclusive: u64,
        total: u64,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let url = self.href_to_url(upload_href);
        let content_range = format!("bytes {start}-{end_inclusive}/{total}");
        let form = Form::new().part("file", Part::bytes(chunk).file_name("chunk.bin"));
        let sec = self.security.current();
        let req = apply_upstream_auth(
            &self.config,
            &sec,
            self.http
                .put(&url)
                .header("Content-Range", content_range)
                .multipart(form),
            auth,
        );
        let resp = req
            .send()
            .await
            .map_err(|e| AppError::Upstream(502, format!("Upload chunk failed: {e}")))?;
        self.parse_json_response(resp).await
    }

    pub async fn commit_upload(
        &self,
        upload_href: &str,
        sha256: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let commit_href = format!("{}/commit/", upload_href.trim_end_matches('/'));
        self.post_href_json(&commit_href, auth, &json!({ "sha256": sha256 }))
            .await
    }

    pub async fn cleanup_orphans(&self, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<Value> {
        self.post_json("orphans/cleanup/", domain, auth, &json!({ "orphan_protection_time": 0 }))
            .await
    }

    // ---- Remotes, Publications, Distributions ----

    pub async fn list_all_remotes(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
    ) -> Vec<RemoteSummary> {
        let plugins = self.plugins(auth).await;
        self.list_all_remotes_with_plugins(
            &plugins,
            domain,
            auth,
            filter_plugin,
            PULP_LIST_CONCURRENCY,
        )
        .await
    }

    async fn list_all_remotes_with_plugins(
        &self,
        plugins: &[PluginSpec],
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        concurrency: usize,
    ) -> Vec<RemoteSummary> {
        let targets: Vec<(PluginSpec, String, String)> = plugins
            .iter()
            .filter(|p| p.installed)
            .filter(|spec| {
                filter_plugin
                    .filter(|s| !s.is_empty() && *s != "all")
                    .is_none_or(|fp| spec.id == fp)
            })
            .flat_map(|spec| {
                spec.remote_flavors.iter().map(move |flavor| {
                    (
                        spec.clone(),
                        flavor.clone(),
                        format!("remotes/{}/{}/?limit=200", spec.id, flavor),
                    )
                })
            })
            .collect();

        let client = self.clone();
        let dom = domain.map(ToString::to_string);
        let auth_c = auth.clone();
        let mut out: Vec<RemoteSummary> = stream::iter(targets)
            .map(move |(spec, flavor, path)| {
                let client = client.clone();
                let dom = dom.clone();
                let auth_c = auth_c.clone();
                async move {
                    let mut items = Vec::new();
                    if let Ok(page) = client
                        .get_json::<PaginatedResponse<Value>>(&path, dom.as_deref(), &auth_c)
                        .await
                    {
                        for v in page.results {
                            let href = v
                                .get("pulp_href")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            items.push(RemoteSummary {
                                plugin_id: spec.id.clone(),
                                plugin_badge: spec.short_badge.clone(),
                                plugin_color: spec.color.clone(),
                                flavor: flavor.clone(),
                                id: id_from_href(&href),
                                pulp_href: href,
                                name: str_field(&v, "name"),
                                url: str_field(&v, "url"),
                                policy: str_field_or(&v, "policy", "immediate"),
                            });
                        }
                    }
                    items
                }
            })
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        out.sort_by(|a, b| {
            a.plugin_id
                .cmp(&b.plugin_id)
                .then_with(|| a.flavor.cmp(&b.flavor))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.pulp_href.cmp(&b.pulp_href))
        });
        out
    }

    pub async fn list_all_publications(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
    ) -> Vec<PublicationSummary> {
        let plugins = self.plugins(auth).await;
        self.list_all_publications_with_plugins(
            &plugins,
            domain,
            auth,
            filter_plugin,
            PULP_LIST_CONCURRENCY,
        )
        .await
    }

    async fn list_all_publications_with_plugins(
        &self,
        plugins: &[PluginSpec],
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        concurrency: usize,
    ) -> Vec<PublicationSummary> {
        let targets: Vec<(PluginSpec, String, String)> = plugins
            .iter()
            .filter(|p| p.installed)
            .filter(|spec| {
                filter_plugin
                    .filter(|s| !s.is_empty() && *s != "all")
                    .is_none_or(|fp| spec.id == fp)
            })
            .flat_map(|spec| {
                spec.publication_flavors.iter().map(move |flavor| {
                    (
                        spec.clone(),
                        flavor.clone(),
                        format!("publications/{}/{}/?limit=200", spec.id, flavor),
                    )
                })
            })
            .collect();

        let client = self.clone();
        let dom = domain.map(ToString::to_string);
        let auth_c = auth.clone();
        let mut out: Vec<PublicationSummary> = stream::iter(targets)
            .map(move |(spec, flavor, path)| {
                let client = client.clone();
                let dom = dom.clone();
                let auth_c = auth_c.clone();
                async move {
                    let mut items = Vec::new();
                    if let Ok(page) = client
                        .get_json::<PaginatedResponse<Value>>(&path, dom.as_deref(), &auth_c)
                        .await
                    {
                        for v in page.results {
                            let href = v
                                .get("pulp_href")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            items.push(PublicationSummary {
                                plugin_id: spec.id.clone(),
                                plugin_badge: spec.short_badge.clone(),
                                plugin_color: spec.color.clone(),
                                flavor: flavor.clone(),
                                id: id_from_href(&href),
                                pulp_href: href,
                                repository: str_field(&v, "repository"),
                                repository_version: str_field(&v, "repository_version"),
                                pulp_created: str_field(&v, "pulp_created"),
                            });
                        }
                    }
                    items
                }
            })
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        out.sort_by(|a, b| {
            a.plugin_id
                .cmp(&b.plugin_id)
                .then_with(|| a.flavor.cmp(&b.flavor))
                .then_with(|| a.pulp_created.cmp(&b.pulp_created))
                .then_with(|| a.pulp_href.cmp(&b.pulp_href))
        });
        out
    }

    pub async fn list_all_distributions(
        &self,
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
    ) -> Vec<DistributionSummary> {
        let plugins = self.plugins(auth).await;
        self.list_all_distributions_with_plugins(
            &plugins,
            domain,
            auth,
            filter_plugin,
            PULP_LIST_CONCURRENCY,
        )
        .await
    }

    async fn list_all_distributions_with_plugins(
        &self,
        plugins: &[PluginSpec],
        domain: Option<&str>,
        auth: &UpstreamAuth,
        filter_plugin: Option<&str>,
        concurrency: usize,
    ) -> Vec<DistributionSummary> {
        let targets: Vec<(PluginSpec, String, String)> = plugins
            .iter()
            .filter(|p| p.installed)
            .filter(|spec| {
                filter_plugin
                    .filter(|s| !s.is_empty() && *s != "all")
                    .is_none_or(|fp| spec.id == fp)
            })
            .flat_map(|spec| {
                spec.distribution_flavors.iter().map(move |flavor| {
                    (
                        spec.clone(),
                        flavor.clone(),
                        format!("distributions/{}/{}/?limit=200", spec.id, flavor),
                    )
                })
            })
            .collect();

        let client = self.clone();
        let dom = domain.map(ToString::to_string);
        let auth_c = auth.clone();
        let mut out: Vec<DistributionSummary> = stream::iter(targets)
            .map(move |(spec, flavor, path)| {
                let client = client.clone();
                let dom = dom.clone();
                let auth_c = auth_c.clone();
                async move {
                    let mut items = Vec::new();
                    if let Ok(page) = client
                        .get_json::<PaginatedResponse<Value>>(&path, dom.as_deref(), &auth_c)
                        .await
                    {
                        for v in page.results {
                            let href = v
                                .get("pulp_href")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let target = v
                                .get("repository")
                                .and_then(Value::as_str)
                                .or_else(|| v.get("publication").and_then(Value::as_str))
                                .unwrap_or("")
                                .to_string();
                            items.push(DistributionSummary {
                                plugin_id: spec.id.clone(),
                                plugin_badge: spec.short_badge.clone(),
                                plugin_color: spec.color.clone(),
                                flavor: flavor.clone(),
                                id: id_from_href(&href),
                                pulp_href: href,
                                name: str_field(&v, "name"),
                                base_path: str_field(&v, "base_path"),
                                base_url: str_field(&v, "base_url"),
                                target,
                                is_private: v
                                    .get("private")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                is_hidden: v
                                    .get("hidden")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                                content_guard: str_field(&v, "content_guard"),
                            });
                        }
                    }
                    items
                }
            })
            .buffer_unordered(concurrency.max(1))
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        out.sort_by(|a, b| {
            a.plugin_id
                .cmp(&b.plugin_id)
                .then_with(|| a.flavor.cmp(&b.flavor))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.pulp_href.cmp(&b.pulp_href))
        });
        out
    }

    // ---- Tasks ----

    pub async fn list_tasks(
        &self,
        domain: Option<&str>,
        state: Option<&str>,
        limit: usize,
        auth: &UpstreamAuth,
    ) -> AppResult<PaginatedResponse<PulpTask>> {
        let mut path = format!("tasks/?ordering=-pulp_created&limit={limit}");
        if let Some(st) = state.filter(|s| !s.is_empty() && *s != "all") {
            path.push_str(&format!("&state={}", urlencoding::encode(st)));
        }
        self.get_json(&path, domain, auth).await
    }

    pub async fn get_task(&self, id: &str, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<PulpTask> {
        self.get_json(&format!("tasks/{}/", urlencoding::encode(id)), domain, auth)
            .await
    }

    pub async fn get_task_by_href(&self, href: &str, auth: &UpstreamAuth) -> AppResult<PulpTask> {
        self.get_href_json(href, auth).await
    }

    pub async fn wait_for_task(&self, task_href: &str, auth: &UpstreamAuth, timeout_secs: u64) -> AppResult<PulpTask> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let task = self.get_task_by_href(task_href, auth).await?;
            if task.is_terminal() {
                if task.state_str() == "failed" {
                    return Err(AppError::Upstream(
                        500,
                        format!("Pulp task failed: {}", task.error_summary()),
                    ));
                }
                return Ok(task);
            }
            if Instant::now() >= deadline {
                return Ok(task);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    pub async fn cancel_task(&self, id: &str, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<PulpTask> {
        let de = self.domains_enabled().await;
        let url = self.api_url(domain, &format!("tasks/{}/", urlencoding::encode(id)), de);
        self.patch_href_json(&url, auth, &json!({ "state": "canceled" }))
            .await
    }

    pub async fn purge_tasks(&self, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<Value> {
        self.post_json("tasks/purge/", domain, auth, &json!({}))
            .await
    }

    // ---- Domains, Content Guards, Signing Services, Cargo Tokens ----

    pub async fn list_domains(&self, auth: &UpstreamAuth) -> AppResult<Vec<Value>> {
        let page: PaginatedResponse<Value> = self.get_json("domains/?limit=100", None, auth).await?;
        Ok(page.results)
    }

    pub async fn list_content_guards(&self, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<Vec<Value>> {
        let page: PaginatedResponse<Value> = self.get_json("contentguards/?limit=100", domain, auth).await?;
        Ok(page.results)
    }

    pub async fn list_signing_services(&self, domain: Option<&str>, auth: &UpstreamAuth) -> AppResult<Vec<Value>> {
        let page: PaginatedResponse<Value> = self.get_json("signing-services/?limit=100", domain, auth).await?;
        Ok(page.results)
    }

    pub async fn list_cargo_tokens(&self, auth: &UpstreamAuth) -> AppResult<Vec<Value>> {
        let page: PaginatedResponse<Value> = self.get_json("cargo/tokens/?limit=100", None, auth).await?;
        Ok(page.results)
    }

    pub async fn create_cargo_token(&self, name: &str, auth: &UpstreamAuth) -> AppResult<Value> {
        self.post_json("cargo/tokens/", None, auth, &json!({ "name": name }))
            .await
    }

    // ---- Container Tag / Untag ----

    pub async fn container_tag(
        &self,
        repo_href: &str,
        tag: &str,
        digest: &str,
        auth: &UpstreamAuth,
    ) -> AppResult<Value> {
        let url = format!("{}/tag/", repo_href.trim_end_matches('/'));
        self.post_href_json(&url, auth, &json!({ "tag": tag, "digest": digest }))
            .await
    }

    pub async fn container_untag(&self, repo_href: &str, tag: &str, auth: &UpstreamAuth) -> AppResult<Value> {
        let url = format!("{}/untag/", repo_href.trim_end_matches('/'));
        self.post_href_json(&url, auth, &json!({ "tag": tag }))
            .await
    }
}

fn parse_repo_summary(spec: &PluginSpec, flavor: &str, v: &Value) -> RepositorySummary {
    let href = str_field(v, "pulp_href");
    let remote = v.get("remote").and_then(Value::as_str).map(ToString::to_string);
    let repo_type = if flavor.contains("push") {
        "push"
    } else if remote.is_some() {
        "proxy"
    } else {
        "hosted"
    }
    .to_string();

    RepositorySummary {
        plugin_id: spec.id.clone(),
        plugin_badge: spec.short_badge.clone(),
        plugin_color: spec.color.clone(),
        flavor: flavor.to_string(),
        id: id_from_href(&href),
        pulp_href: href,
        name: str_field(v, "name"),
        description: v.get("description").and_then(Value::as_str).map(ToString::to_string),
        latest_version_href: v
            .get("latest_version_href")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        remote,
        autopublish: v.get("autopublish").and_then(Value::as_bool).unwrap_or(false),
        retain_repo_versions: v.get("retain_repo_versions").and_then(Value::as_i64),
        pulp_created: v.get("pulp_created").and_then(Value::as_str).map(ToString::to_string),
        repo_type,
        distribution_url: String::new(),
        distribution_base_path: String::new(),
        is_public: false,
    }
}

fn dist_matches_repo(
    dist: &DistributionSummary,
    repo: &RepositorySummary,
    pub_to_repo: &std::collections::HashMap<&str, String>,
) -> bool {
    if !dist.target.is_empty() {
        dist.target == repo.pulp_href
            || pub_to_repo
                .get(dist.target.as_str())
                .is_some_and(|r| r == &repo.pulp_href)
    } else {
        dist.plugin_id == repo.plugin_id && dist.name == repo.name
    }
}

pub fn compute_distribution_url(
    plugin_id: &str,
    base_path: &str,
    raw_base_url: &str,
    public_url: &str,
    docker_host: &str,
) -> String {
    let clean_base = base_path.trim_matches('/');
    let pub_clean = public_url.trim_end_matches('/');
    if clean_base.is_empty() {
        return raw_base_url.to_string();
    }
    match plugin_id {
        "container" => format!("{docker_host}/{clean_base}"),
        "rust" => format!("{pub_clean}/pulp/cargo/{clean_base}/index/"),
        "python" => format!("{pub_clean}/pypi/{clean_base}/simple/"),
        _ => {
            if !raw_base_url.is_empty() && raw_base_url.starts_with(pub_clean) {
                raw_base_url.to_string()
            } else {
                format!("{pub_clean}/pulp/content/{clean_base}/")
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_matching_search_rows(
    spec: PluginSpec,
    ct_slug: &str,
    repo: Option<&RepositorySummary>,
    items: &[Value],
    q_lc: Option<&str>,
    group_lc: Option<&str>,
    name_lc: Option<&str>,
    version_lc: Option<&str>,
    sha_lc: Option<&str>,
    out: &mut Vec<SearchResultRow>,
) {
    let format_name = format_name_for_plugin(&spec.id).to_string();
    for raw in items {
        let view = content_to_view(ct_slug, raw);
        let haystack = format!(
            "{} {} {} {} {} {}",
            view.group, view.name, view.version, view.filename, view.relative_path, view.sha256
        )
        .to_ascii_lowercase();

        if let Some(q) = q_lc {
            if !haystack.contains(q) {
                continue;
            }
        }
        if let Some(g) = group_lc {
            if !view.group.to_ascii_lowercase().contains(g)
                && !view.relative_path.to_ascii_lowercase().contains(g)
            {
                continue;
            }
        }
        if let Some(n) = name_lc {
            if !view.name.to_ascii_lowercase().contains(n)
                && !view.display_name.to_ascii_lowercase().contains(n)
                && !view.filename.to_ascii_lowercase().contains(n)
            {
                continue;
            }
        }
        if let Some(ver) = version_lc {
            if !view.version.to_ascii_lowercase().contains(ver)
                && !view.version_or_tag.to_ascii_lowercase().contains(ver)
            {
                continue;
            }
        }
        if let Some(sha) = sha_lc {
            if !view.sha256.to_ascii_lowercase().contains(sha)
                && !view.sha1.to_ascii_lowercase().contains(sha)
                && !view.md5.to_ascii_lowercase().contains(sha)
            {
                continue;
            }
        }

        let (repo_name, repo_browse_url, repo_plugin, repo_flavor, repo_id) = match repo {
            Some(r) => (
                r.name.clone(),
                r.browse_url(),
                r.plugin_id.clone(),
                r.flavor.clone(),
                r.id.clone(),
            ),
            None => (
                "—".to_string(),
                format!("/browse?format={}", urlencoding::encode(&spec.id)),
                spec.id.clone(),
                String::new(),
                String::new(),
            ),
        };

        out.push(SearchResultRow {
            plugin_id: spec.id.clone(),
            plugin_badge: spec.short_badge.clone(),
            plugin_color: spec.color.clone(),
            format_name: format_name.clone(),
            content_type: ct_slug.to_string(),
            group: view.group,
            name: if view.name.is_empty() || view.name == "—" {
                view.display_name
            } else {
                view.name
            },
            version: if view.version.is_empty() || view.version == "—" {
                view.version_or_tag
            } else {
                view.version
            },
            path: view.relative_path,
            sha256: view.sha256,
            size_human: view.size_human,
            created: view.created,
            content_href: view.pulp_href,
            artifact_href: view.artifact_href,
            repo_name,
            repo_browse_url,
            repo_plugin,
            repo_flavor,
            repo_id,
        });
    }
}

pub fn content_to_view(content_type: &str, v: &Value) -> ContentItemView {
    let href = str_field(v, "pulp_href");
    let created = str_field(v, "pulp_created");
    let md5 = str_field(v, "md5");
    let sha1 = str_field(v, "sha1");
    let sha512 = str_field(v, "sha512");
    let artifact_href = str_field(v, "artifact");
    let raw_json = serde_json::to_string_pretty(v).unwrap_or_default();

    // Maven artifact JSON has group_id / artifact_id / version / filename without relative_path.
    let group_id = str_field(v, "group_id");
    let artifact_id = str_field(v, "artifact_id");
    if !group_id.is_empty() && !artifact_id.is_empty() {
        let version = str_field(v, "version");
        let filename = first_nonempty(v, &["filename", "name", "pulp_href"]);
        let rel = if !version.is_empty() {
            format!("{}/{artifact_id}/{version}/{filename}", group_id.replace('.', "/"))
        } else {
            format!("{}/{artifact_id}/{filename}", group_id.replace('.', "/"))
        };
        let sha256 = first_nonempty(v, &["sha256", "pkgId", "digest"]);
        let size_human = v
            .get("size")
            .and_then(Value::as_u64)
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_string());
        return ContentItemView {
            id: id_from_href(&href),
            pulp_href: href,
            content_type: content_type.to_string(),
            display_name: filename.clone(),
            version_or_tag: if version.is_empty() { "—".into() } else { version.clone() },
            relative_path: rel,
            sha256,
            artifact_href,
            size_human,
            raw_json,
            group: group_id,
            name: artifact_id,
            version,
            filename,
            md5,
            sha1,
            sha512,
            created,
            extra_href: String::new(),
        };
    }

    // Container tags have tagged_manifest.
    let tagged_manifest = str_field(v, "tagged_manifest");
    if content_type == "tags" || !tagged_manifest.is_empty() {
        let tag_name = first_nonempty(v, &["name", "pulp_href"]);
        return ContentItemView {
            id: id_from_href(&href),
            pulp_href: href,
            content_type: content_type.to_string(),
            display_name: tag_name.clone(),
            version_or_tag: tag_name.clone(),
            relative_path: tag_name.clone(),
            sha256: "—".to_string(),
            artifact_href,
            size_human: "—".to_string(),
            raw_json,
            group: String::new(),
            name: tag_name.clone(),
            version: tag_name,
            filename: String::new(),
            md5,
            sha1,
            sha512,
            created,
            extra_href: tagged_manifest,
        };
    }

    // Container manifests have digest / media_type / compressed_image_size.
    let digest = str_field(v, "digest");
    if content_type == "manifests" || !digest.is_empty() {
        let os = str_field(v, "os");
        let arch = str_field(v, "architecture");
        let media_type = str_field(v, "media_type");
        let version_or_tag = if !os.is_empty() || !arch.is_empty() {
            format!(
                "{}/{}",
                if os.is_empty() { "unknown" } else { &os },
                if arch.is_empty() { "unknown" } else { &arch }
            )
        } else if !media_type.is_empty() {
            media_type
        } else {
            "—".to_string()
        };
        let size_human = v
            .get("compressed_image_size")
            .or_else(|| v.get("size"))
            .and_then(Value::as_u64)
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_string());
        return ContentItemView {
            id: id_from_href(&href),
            pulp_href: href,
            content_type: content_type.to_string(),
            display_name: digest.clone(),
            version_or_tag,
            relative_path: format!("manifests/{digest}"),
            sha256: digest.clone(),
            artifact_href,
            size_human,
            raw_json,
            group: str_field(v, "type"),
            name: digest,
            version: str_field(v, "schema_version"),
            filename: String::new(),
            md5,
            sha1,
            sha512,
            created,
            extra_href: str_field(v, "config_blob"),
        };
    }

    // APT/DEB packages & all other plugins (RPM, Python, Rust, NPM, File, Ansible, Gem).
    let display_name = first_nonempty(
        v,
        &[
            "package",
            "name",
            "filename",
            "relative_path",
            "digest",
            "commit",
            "pulp_href",
        ],
    );
    let version = first_nonempty(v, &["version", "epoch", "release", "tag"]);
    let version_or_tag = if version != "—" {
        version.clone()
    } else {
        first_nonempty(v, &["media_type"])
    };
    let relative_path = first_nonempty(v, &["relative_path", "filename", "name"]);
    let filename = relative_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty() && *s != "—")
        .map(ToString::to_string)
        .unwrap_or_else(|| display_name.clone());
    let group = {
        let g = first_nonempty(v, &["section", "namespace", "group", "architecture"]);
        if g == "—" { String::new() } else { g }
    };
    let sha256 = first_nonempty(v, &["sha256", "pkgId", "digest"]);
    let size_human = v
        .get("size")
        .or_else(|| v.get("size_package"))
        .and_then(Value::as_u64)
        .map(format_bytes)
        .or_else(|| {
            // Debian `installed_size` is in KiB.
            v.get("installed_size")
                .and_then(Value::as_u64)
                .map(|kib| format_bytes(kib.saturating_mul(1024)))
        })
        .unwrap_or_else(|| "—".to_string());

    ContentItemView {
        id: id_from_href(&href),
        pulp_href: href,
        content_type: content_type.to_string(),
        display_name: display_name.clone(),
        version_or_tag,
        relative_path,
        sha256,
        artifact_href,
        size_human,
        raw_json,
        group,
        name: display_name,
        version: if version == "—" { String::new() } else { version },
        filename,
        md5,
        sha1,
        sha512,
        created,
        extra_href: String::new(),
    }
}

fn first_nonempty(v: &Value, keys: &[&str]) -> String {
    for k in keys {
        if let Some(s) = v.get(*k).and_then(Value::as_str) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    "—".to_string()
}

pub fn str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn str_field_or(v: &Value, key: &str, default: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
        .to_string()
}

fn split_display_name(name: &str) -> (String, String) {
    let trimmed = name.trim();
    if let Some((first, rest)) = trimmed.split_once(' ') {
        (first.to_string(), rest.trim().to_string())
    } else {
        (trimmed.to_string(), String::new())
    }
}

pub fn extract_pulp_error(body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(detail) = val.get("detail").and_then(Value::as_str) {
            return detail.to_string();
        }
        return serde_json::to_string(&val).unwrap_or_else(|_| truncate(body, 300));
    }
    let trimmed = body.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        let slice = if let Some(idx) = lower.find("<body") {
            &trimmed[idx..]
        } else {
            trimmed
        };
        let mut out = String::with_capacity(slice.len().min(300));
        let mut in_tag = false;
        let mut last_was_space = true;
        for ch in slice.chars() {
            match ch {
                '<' => {
                    in_tag = true;
                    if !last_was_space {
                        out.push(' ');
                        last_was_space = true;
                    }
                }
                '>' => in_tag = false,
                c if !in_tag => {
                    if c.is_whitespace() {
                        if !last_was_space {
                            out.push(' ');
                            last_was_space = true;
                        }
                    } else {
                        out.push(c);
                        last_was_space = false;
                    }
                }
                _ => {}
            }
        }
        let cleaned = out.trim();
        if !cleaned.is_empty() {
            return truncate(cleaned, 300);
        }
    }
    truncate(trimmed, 300)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}
