use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::RequireWebUser;
use crate::error::AppResult;
use crate::pulp::{PluginSpec, RepositorySummary, SearchParams, SearchResultRow};
use crate::routes::browse::{build_asset_inspector, validate_pulp_href, AssetInspectorTemplate};
use crate::routes::{build_nav_context, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Template)]
#[template(path = "search.html")]
struct SearchTemplate {
    nav: NavContext,
    q: String,
    format: String,
    repo: String,
    group: String,
    name: String,
    version: String,
    sha256: String,
    has_searched: bool,
    results: Vec<SearchResultRow>,
    all_plugins: Vec<PluginSpec>,
    repos: Vec<RepositorySummary>,
}

impl SearchTemplate {
    pub fn urlenc(&self, s: &str) -> String {
        urlencoding::encode(s).into_owned()
    }
}

#[derive(Deserialize)]
pub struct SearchInspectQuery {
    pub href: String,
    pub plugin: String,
    pub ct: Option<String>,
    pub repo_plugin: Option<String>,
    pub repo_flavor: Option<String>,
    pub repo_id: Option<String>,
}

pub async fn search_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(params): Query<SearchParams>,
) -> Response {
    let mut nav = build_nav_context(&state, &user, "search", None).await;
    let q = params.q.clone().unwrap_or_default();
    nav.quick_search_query = q.clone();

    let format = params.format.clone().unwrap_or_else(|| "all".to_string());
    let repo = params.repo.clone().unwrap_or_default();
    let group = params.group.clone().unwrap_or_default();
    let name = params.name.clone().unwrap_or_default();
    let version = params.version.clone().unwrap_or_default();
    let sha256 = params.sha256.clone().unwrap_or_default();

    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let all_plugins = state.pulp.plugins(&auth).await;
    let repos = state
        .pulp
        .list_repositories_enriched(domain, &auth, None, None, &nav.public_url, &nav.docker_host)
        .await;

    let has_searched = params.has_any_filter();
    let results = if has_searched {
        state
            .pulp
            .search_content(domain, &auth, &params, &nav.public_url, &nav.docker_host)
            .await
    } else {
        Vec::new()
    };

    HtmlTemplate(SearchTemplate {
        nav,
        q,
        format,
        repo,
        group,
        name,
        version,
        sha256,
        has_searched,
        results,
        all_plugins,
        repos,
    })
    .into_response()
}

pub async fn search_inspect(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<SearchInspectQuery>,
) -> AppResult<Response> {
    let href = validate_pulp_href(&q.href)?;
    let ct = q.ct.unwrap_or_default();
    let rp = q.repo_plugin.unwrap_or_default();
    let rf = q.repo_flavor.unwrap_or_default();
    let rid = q.repo_id.unwrap_or_default();
    let return_to = if !rp.is_empty() && !rf.is_empty() && !rid.is_empty() {
        format!("/browse/{rp}/{rf}/{rid}")
    } else {
        "/search".to_string()
    };

    let item = build_asset_inspector(
        &state,
        &user,
        href,
        &q.plugin,
        &ct,
        &rp,
        &rf,
        &rid,
        &return_to,
    )
    .await?;

    Ok(HtmlTemplate(AssetInspectorTemplate {
        item,
        csrf_token: user.csrf_token,
        is_anonymous: false,
    })
    .into_response())
}
