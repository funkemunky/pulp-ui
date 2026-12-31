use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::Value;

use crate::auth::{maybe_clear_stale_session_cookie, AuthenticatedUser, OptionalWebUser};
use crate::error::{AppError, AppResult};
use crate::pulp::client::compute_distribution_url;
use crate::pulp::types::format_name_for_plugin;
use crate::pulp::{
    build_content_tree, content_to_view, file_badge, format_bytes, infer_extension_from_filename,
    str_field, AssetInspectorView, KeyValue, PluginSpec, RepositorySummary, TreeRow, UpstreamAuth,
};
use crate::routes::{build_nav_context, HtmlTemplate, NavContext};
use crate::AppState;

const BROWSE_PAGE_SIZE: usize = 500;

#[derive(Deserialize)]
pub struct BrowseIndexQuery {
    pub q: Option<String>,
    pub format: Option<String>,
}

#[derive(Template)]
#[template(path = "browse.html")]
struct BrowseIndexTemplate {
    nav: NavContext,
    repos: Vec<RepositorySummary>,
    all_plugins: Vec<PluginSpec>,
    selected_format: String,
    search: String,
}

impl BrowseIndexTemplate {
    pub fn urlenc(&self, s: &str) -> String {
        urlencoding::encode(s).into_owned()
    }
}

#[derive(Deserialize)]
pub struct BrowseRepoQuery {
    pub version: Option<String>,
    pub content_type: Option<String>,
    pub page: Option<usize>,
    pub filter: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

pub struct BrowseVersionOption {
    pub number: String,
    pub pulp_href: String,
    pub present_count: usize,
}

#[derive(Template)]
#[template(path = "browse_repo.html")]
struct BrowseRepoTemplate {
    nav: NavContext,
    plugin: PluginSpec,
    format_name: String,
    flavor: String,
    repo_id: String,
    repo_href: String,
    repo_name: String,
    repo_description: String,
    repo_type: String,
    distribution_url: String,
    distribution_base_path: String,
    selected_version_href: String,
    selected_content_type: String,
    initial_filter: String,
    versions: Vec<BrowseVersionOption>,
    tree_rows: Vec<TreeRow>,
    item_count: usize,
    total_count: usize,
    page: usize,
    total_pages: usize,
    has_prev: bool,
    has_next: bool,
    prev_page: usize,
    next_page: usize,
}

impl BrowseRepoTemplate {
    pub fn urlenc(&self, s: &str) -> String {
        urlencoding::encode(s).into_owned()
    }
}

#[derive(Template)]
#[template(path = "public_browse_repo.html")]
struct PublicBrowseRepoTemplate {
    plugin: PluginSpec,
    format_name: String,
    flavor: String,
    repo_id: String,
    repo_name: String,
    repo_description: String,
    repo_type: String,
    distribution_url: String,
    distribution_base_path: String,
    selected_version_href: String,
    selected_content_type: String,
    initial_filter: String,
    versions: Vec<BrowseVersionOption>,
    tree_rows: Vec<TreeRow>,
    item_count: usize,
    total_count: usize,
    page: usize,
    total_pages: usize,
    has_prev: bool,
    has_next: bool,
    prev_page: usize,
    next_page: usize,
}

impl PublicBrowseRepoTemplate {
    pub fn urlenc(&self, s: &str) -> String {
        urlencoding::encode(s).into_owned()
    }
}

#[derive(Deserialize)]
pub struct InspectQuery {
    pub href: String,
    pub ct: Option<String>,
    pub return_to: Option<String>,
    pub version: Option<String>,
}

#[derive(Template)]
#[template(path = "asset_inspector_partial.html")]
pub struct AssetInspectorTemplate {
    pub item: AssetInspectorView,
    pub csrf_token: String,
    pub is_anonymous: bool,
}

pub fn validate_pulp_href(href: &str) -> AppResult<&str> {
    let trimmed = href.trim();
    if !trimmed.starts_with("/pulp/")
        || trimmed.contains("..")
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(AppError::BadRequest("Invalid Pulp content href".into()));
    }
    Ok(trimmed)
}

pub async fn browse_index(
    State(state): State<AppState>,
    OptionalWebUser(maybe_user): OptionalWebUser,
    headers: HeaderMap,
    Query(q): Query<BrowseIndexQuery>,
) -> Response {
    let Some(user) = maybe_user else {
        state.security.maybe_refresh(&state.store).await;
        let mut resp = if !state.security.current().auth_allow_anonymous_browse {
            Redirect::to("/login?next=%2Fbrowse").into_response()
        } else {
            let mut target = "/".to_string();
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            let mut has_params = false;
            if let Some(fmt) = q
                .format
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "all")
            {
                serializer.append_pair("format", fmt);
                has_params = true;
            }
            if let Some(search) = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                serializer.append_pair("q", search);
                has_params = true;
            }
            if has_params {
                target = format!("/?{}", serializer.finish());
            }
            Redirect::to(&target).into_response()
        };
        maybe_clear_stale_session_cookie(&state, &headers, &mut resp);
        return resp;
    };
    let nav = build_nav_context(&state, &user, "browse", None).await;
    let auth = user.upstream_auth();

    let selected_format = q.format.clone().unwrap_or_else(|| "all".to_string());
    let search = q.q.clone().unwrap_or_default();

    let all_plugins = state.pulp.plugins(&auth).await;
    // Allow filtering either by plugin id (e.g. "deb") or Nexus format name (e.g. "apt").
    let filter_plugin = if selected_format == "all" || selected_format.is_empty() {
        None
    } else {
        all_plugins
            .iter()
            .find(|p| {
                p.id.eq_ignore_ascii_case(&selected_format)
                    || format_name_for_plugin(&p.id).eq_ignore_ascii_case(&selected_format)
            })
            .map(|p| p.id.clone())
            .or_else(|| Some(selected_format.clone()))
    };

    let repos = state
        .pulp
        .cached_enriched_repos(user.domain_opt(), &auth, &nav.public_url, &nav.docker_host)
        .await;

    // Filter in memory (cache returns all repos).
    let search_lc = if search.is_empty() { None } else { Some(search.to_ascii_lowercase()) };
    let repos: Vec<RepositorySummary> = repos
        .into_iter()
        .filter(|r| {
            if let Some(ref f) = filter_plugin {
                if !r.plugin_id.eq_ignore_ascii_case(f)
                    && !format_name_for_plugin(&r.plugin_id).eq_ignore_ascii_case(f)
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
        .collect();

    HtmlTemplate(BrowseIndexTemplate {
        nav,
        repos,
        all_plugins,
        selected_format,
        search,
    })
    .into_response()
}

pub async fn browse_repository(
    State(state): State<AppState>,
    OptionalWebUser(maybe_user): OptionalWebUser,
    headers: HeaderMap,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    Query(q): Query<BrowseRepoQuery>,
) -> AppResult<Response> {
    let Some(user) = maybe_user else {
        let mut resp = browse_public_repository(&state, plugin_id, flavor, id, q).await?;
        maybe_clear_stale_session_cookie(&state, &headers, &mut resp);
        return Ok(resp);
    };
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
    let nav = build_nav_context(&state, &user, "browse", flash).await;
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

    let page = q.page.unwrap_or(1).max(1);
    let offset = (page - 1) * BROWSE_PAGE_SIZE;

    let mut content_items = Vec::new();
    let mut total_count = 0usize;
    if !selected_version_href.is_empty() {
        if let Some(ct_spec) = plugin
            .content_types
            .iter()
            .find(|c| c.slug == selected_content_type)
            .or_else(|| plugin.content_types.first())
        {
            if let Ok(paged) = state
                .pulp
                .list_repo_content_paged(
                    &ct_spec.path,
                    &selected_version_href,
                    BROWSE_PAGE_SIZE,
                    offset,
                    domain,
                    &auth,
                )
                .await
            {
                total_count = paged.count;
                content_items = paged
                    .results
                    .iter()
                    .map(|v| content_to_view(&ct_spec.slug, v))
                    .collect();
            }
        }
    }

    let item_count = content_items.len();
    let tree_rows = build_content_tree(&plugin_id, &selected_content_type, &content_items);
    let total_pages = total_count.div_ceil(BROWSE_PAGE_SIZE).max(1);

    let (raw_versions, all_dists, all_pubs) = tokio::join!(
        state.pulp.list_repo_versions(&repo_href, &auth),
        state.pulp.list_all_distributions(domain, &auth, Some(&plugin_id)),
        state.pulp.list_all_publications(domain, &auth, Some(&plugin_id)),
    );

    let versions: Vec<BrowseVersionOption> = raw_versions
        .unwrap_or_default()
        .iter()
        .map(|v| {
            let href = str_field(v, "pulp_href");
            let num = v
                .get("number")
                .map(|n| n.to_string())
                .unwrap_or_else(|| crate::pulp::id_from_href(&href));
            let present_count = v
                .get("content_summary")
                .and_then(|s| s.get("present"))
                .and_then(Value::as_object)
                .map(|m| {
                    m.values()
                        .filter_map(|item| item.get("count").and_then(Value::as_u64))
                        .sum::<u64>() as usize
                })
                .unwrap_or(0);
            BrowseVersionOption {
                number: num,
                pulp_href: href,
                present_count,
            }
        })
        .collect();

    let matching_dist = all_dists.iter().find(|d| {
        d.target == repo_href
            || all_pubs
                .iter()
                .any(|p| p.pulp_href == d.target && p.repository == repo_href)
            || d.name == repo_name
    });

    let (distribution_base_path, distribution_url) = match matching_dist {
        Some(d) => (
            d.base_path.clone(),
            compute_distribution_url(
                &plugin_id,
                &d.base_path,
                &d.base_url,
                &nav.public_url,
                &nav.docker_host,
            ),
        ),
        None => (String::new(), String::new()),
    };

    let is_push_repo = plugin
        .repo_flavor_spec(&flavor)
        .map(|f| f.is_push_repo)
        .unwrap_or(false);
    let initial_filter = q.filter.unwrap_or_default();
    let repo_type = if is_push_repo {
        "push"
    } else if !repo_remote.is_empty() {
        "proxy"
    } else {
        "hosted"
    }
    .to_string();

    Ok(HtmlTemplate(BrowseRepoTemplate {
        nav,
        format_name: format_name_for_plugin(&plugin.id).to_string(),
        plugin,
        flavor,
        repo_id: id,
        repo_href,
        repo_name,
        repo_description,
        repo_type,
        distribution_url,
        distribution_base_path,
        selected_version_href,
        selected_content_type,
        initial_filter,
        versions,
        tree_rows,
        item_count,
        total_count,
        page,
        total_pages,
        has_prev: page > 1,
        has_next: page < total_pages,
        prev_page: page.saturating_sub(1).max(1),
        next_page: page + 1,
    })
    .into_response())
}

pub async fn inspect_repo_asset(
    State(state): State<AppState>,
    OptionalWebUser(maybe_user): OptionalWebUser,
    headers: HeaderMap,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    Query(q): Query<InspectQuery>,
) -> AppResult<Response> {
    let href = validate_pulp_href(&q.href)?;
    let ct = q.ct.unwrap_or_default();
    let return_to = q
        .return_to
        .filter(|s| s.starts_with('/') && !s.starts_with("//"))
        .unwrap_or_else(|| format!("/browse/{plugin_id}/{flavor}/{id}"));

    if let Some(user) = maybe_user {
        let item = build_asset_inspector(
            &state,
            &user,
            href,
            &plugin_id,
            &ct,
            &plugin_id,
            &flavor,
            &id,
            &return_to,
        )
        .await?;

        return Ok(HtmlTemplate(AssetInspectorTemplate {
            item,
            csrf_token: user.csrf_token,
            is_anonymous: false,
        })
        .into_response());
    }

    state.security.maybe_refresh(&state.store).await;
    if !state.security.current().auth_allow_anonymous_browse {
        let mut resp = if headers.get("hx-request").is_some() {
            let mut r = (StatusCode::UNAUTHORIZED, "").into_response();
            r.headers_mut()
                .insert("hx-redirect", "/login".parse().unwrap());
            r
        } else {
            Redirect::to("/login").into_response()
        };
        maybe_clear_stale_session_cookie(&state, &headers, &mut resp);
        return Ok(resp);
    }

    let docker_host = state.config.docker_registry_host();
    let pub_repo = state
        .pulp
        .find_public_repository(
            &plugin_id,
            &flavor,
            &id,
            &state.config.public_url,
            &docker_host,
        )
        .await
        .ok_or_else(|| AppError::NotFound("Repository not found".into()))?;

    let expected_prefix = format!("/content/{plugin_id}/");
    if !href.contains(&expected_prefix) {
        return Err(AppError::NotFound("Asset not found in public repository".into()));
    }

    let auth = state.pulp.anonymous_browse_auth();
    let all_plugins = state.pulp.plugins(&auth).await;
    let plugin = all_plugins
        .into_iter()
        .find(|p| p.id == plugin_id)
        .ok_or_else(|| AppError::NotFound(format!("Unknown plugin '{plugin_id}'")))?;

    let ct_spec = plugin
        .content_types
        .iter()
        .find(|c| c.slug == ct)
        .or_else(|| plugin.content_types.first())
        .ok_or_else(|| AppError::NotFound("Unknown content type".into()))?;

    let versions_prefix = format!("{}versions/", pub_repo.pulp_href);
    let selected_version_href = q
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| {
            !v.is_empty()
                && v.starts_with(&versions_prefix)
                && !v.contains("..")
                && !v.contains('\\')
                && !v.contains('\0')
        })
        .map(ToString::to_string)
        .or_else(|| pub_repo.latest_version_href.clone())
        .unwrap_or_default();

    let in_repo = state
        .pulp
        .verify_content_in_repo_version(
            &ct_spec.path,
            &selected_version_href,
            href,
            None,
            &auth,
        )
        .await;
    if !in_repo {
        return Err(AppError::NotFound("Asset not found in public repository".into()));
    }

    let item = build_asset_inspector_with_auth(
        &state,
        &auth,
        None,
        href,
        &plugin_id,
        &ct_spec.slug,
        &plugin_id,
        &flavor,
        &id,
        &return_to,
        false,
    )
    .await?;

    let mut resp = HtmlTemplate(AssetInspectorTemplate {
        item,
        csrf_token: String::new(),
        is_anonymous: true,
    })
    .into_response();
    maybe_clear_stale_session_cookie(&state, &headers, &mut resp);
    Ok(resp)
}

async fn browse_public_repository(
    state: &AppState,
    plugin_id: String,
    flavor: String,
    id: String,
    q: BrowseRepoQuery,
) -> AppResult<Response> {
    state.security.maybe_refresh(&state.store).await;
    if !state.security.current().auth_allow_anonymous_browse {
        let next = format!("/browse/{plugin_id}/{flavor}/{id}");
        return Ok(Redirect::to(&format!("/login?next={}", urlencoding::encode(&next))).into_response());
    }

    let docker_host = state.config.docker_registry_host();
    let pub_repo = state
        .pulp
        .find_public_repository(
            &plugin_id,
            &flavor,
            &id,
            &state.config.public_url,
            &docker_host,
        )
        .await
        .ok_or_else(|| AppError::NotFound("Repository not found".into()))?;

    let auth = state.pulp.anonymous_browse_auth();
    let all_plugins = state.pulp.plugins(&auth).await;
    let plugin = all_plugins
        .into_iter()
        .find(|p| p.id == plugin_id)
        .ok_or_else(|| AppError::NotFound(format!("Unknown plugin '{plugin_id}'")))?;

    let latest_version_href = pub_repo.latest_version_href.clone().unwrap_or_default();
    let versions_prefix = format!("{}versions/", pub_repo.pulp_href);
    let selected_version_href = q
        .version
        .clone()
        .filter(|v| {
            !v.is_empty()
                && v.starts_with(&versions_prefix)
                && !v.contains("..")
                && !v.contains('\\')
                && !v.contains('\0')
        })
        .unwrap_or_else(|| latest_version_href.clone());

    let selected_content_type = q
        .content_type
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| plugin.content_types.first().map(|c| c.slug.clone()))
        .unwrap_or_default();

    let page = q.page.unwrap_or(1).max(1);
    let offset = (page - 1) * BROWSE_PAGE_SIZE;

    let mut content_items = Vec::new();
    let mut total_count = 0usize;
    if !selected_version_href.is_empty() {
        if let Some(ct_spec) = plugin
            .content_types
            .iter()
            .find(|c| c.slug == selected_content_type)
            .or_else(|| plugin.content_types.first())
        {
            if let Ok(paged) = state
                .pulp
                .list_repo_content_paged(
                    &ct_spec.path,
                    &selected_version_href,
                    BROWSE_PAGE_SIZE,
                    offset,
                    None,
                    &auth,
                )
                .await
            {
                total_count = paged.count;
                content_items = paged
                    .results
                    .iter()
                    .map(|v| content_to_view(&ct_spec.slug, v))
                    .collect();
            }
        }
    }

    let item_count = content_items.len();
    let tree_rows = build_content_tree(&plugin_id, &selected_content_type, &content_items);
    let total_pages = total_count.div_ceil(BROWSE_PAGE_SIZE).max(1);

    let raw_versions = state
        .pulp
        .list_repo_versions(&pub_repo.pulp_href, &auth)
        .await
        .unwrap_or_default();
    let versions: Vec<BrowseVersionOption> = raw_versions
        .iter()
        .map(|v| {
            let href = str_field(v, "pulp_href");
            let num = v
                .get("number")
                .map(|n| n.to_string())
                .unwrap_or_else(|| crate::pulp::id_from_href(&href));
            let present_count = v
                .get("content_summary")
                .and_then(|s| s.get("present"))
                .and_then(Value::as_object)
                .map(|m| {
                    m.values()
                        .filter_map(|item| item.get("count").and_then(Value::as_u64))
                        .sum::<u64>() as usize
                })
                .unwrap_or(0);
            BrowseVersionOption {
                number: num,
                pulp_href: href,
                present_count,
            }
        })
        .collect();

    Ok(HtmlTemplate(PublicBrowseRepoTemplate {
        format_name: format_name_for_plugin(&plugin.id).to_string(),
        plugin,
        flavor,
        repo_id: id,
        repo_name: pub_repo.name.clone(),
        repo_description: pub_repo.description.clone().unwrap_or_default(),
        repo_type: pub_repo.type_label().to_string(),
        distribution_url: pub_repo.distribution_url,
        distribution_base_path: pub_repo.distribution_base_path,
        selected_version_href,
        selected_content_type,
        initial_filter: q.filter.unwrap_or_default(),
        versions,
        tree_rows,
        item_count,
        total_count,
        page,
        total_pages,
        has_prev: page > 1,
        has_next: page < total_pages,
        prev_page: page.saturating_sub(1).max(1),
        next_page: page + 1,
    })
    .into_response())
}

#[allow(clippy::too_many_arguments)]
pub async fn build_asset_inspector(
    state: &AppState,
    user: &AuthenticatedUser,
    href: &str,
    plugin_id: &str,
    content_type: &str,
    repo_plugin: &str,
    repo_flavor: &str,
    repo_id: &str,
    return_to: &str,
) -> AppResult<AssetInspectorView> {
    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    build_asset_inspector_with_auth(
        state,
        &auth,
        domain,
        href,
        plugin_id,
        content_type,
        repo_plugin,
        repo_flavor,
        repo_id,
        return_to,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_asset_inspector_with_auth(
    state: &AppState,
    auth: &UpstreamAuth,
    domain: Option<&str>,
    href: &str,
    plugin_id: &str,
    content_type: &str,
    repo_plugin: &str,
    repo_flavor: &str,
    repo_id: &str,
    return_to: &str,
    allow_delete: bool,
) -> AppResult<AssetInspectorView> {

    let raw: Value = state.pulp.get_href_json(href, auth).await?;
    let mut view = content_to_view(content_type, &raw);

    let all_plugins = state.pulp.plugins(auth).await;
    let spec = all_plugins.iter().find(|p| p.id == plugin_id);
    let badge_color = spec.map(|p| p.color.clone()).unwrap_or_else(|| "slate".into());
    let format_name = format_name_for_plugin(plugin_id).to_string();

    // Enrich size and checksums from the linked Artifact if present.
    let mut size_human = view.size_human.clone();
    let mut md5 = view.md5.clone();
    let mut sha1 = view.sha1.clone();
    let mut sha256 = if view.sha256 == "—" { String::new() } else { view.sha256.clone() };
    let mut sha512 = view.sha512.clone();
    let mut created = view.created.clone();

    if !view.artifact_href.is_empty() && view.artifact_href.starts_with("/pulp/") {
        if let Ok(art) = state.pulp.get_artifact_by_href(&view.artifact_href, auth).await {
            size_human = art.size_human();
            if md5.is_empty() {
                md5 = art.md5.unwrap_or_default();
            }
            if sha1.is_empty() {
                sha1 = art.sha1.unwrap_or_default();
            }
            if sha256.is_empty() {
                sha256 = art.sha256.unwrap_or_default();
            }
            if sha512.is_empty() {
                sha512 = art.sha512.unwrap_or_default();
            }
            if created.is_empty() {
                created = art.pulp_created.unwrap_or_default();
            }
        }
    }

    // Build structured coordinates & attributes.
    let mut attributes: Vec<KeyValue> = Vec::new();
    let mut manifest_digest = String::new();

    if plugin_id == "maven" {
        push_attr(&mut attributes, "Group ID", &view.group);
        push_attr(&mut attributes, "Artifact ID", &view.name);
        push_attr(&mut attributes, "Version", &view.version);
        push_attr(&mut attributes, "Filename", &view.filename);
    } else if plugin_id == "deb" {
        push_attr(&mut attributes, "Package", &str_field(&raw, "package"));
        push_attr(&mut attributes, "Version", &str_field(&raw, "version"));
        push_attr(&mut attributes, "Architecture", &str_field(&raw, "architecture"));
        push_attr(&mut attributes, "Section", &str_field(&raw, "section"));
        push_attr(&mut attributes, "Priority", &str_field(&raw, "priority"));
        push_attr(&mut attributes, "Maintainer", &str_field(&raw, "maintainer"));
        push_attr(&mut attributes, "Homepage", &str_field(&raw, "homepage"));
        push_attr(&mut attributes, "Description", &str_field(&raw, "description"));
    } else if plugin_id == "container" {
        if content_type == "tags" || !view.extra_href.is_empty() {
            push_attr(&mut attributes, "Tag", &view.display_name);
            if view.extra_href.starts_with("/pulp/") {
                if let Ok(manifest) = state.pulp.get_href_json::<Value>(&view.extra_href, auth).await {
                    manifest_digest = str_field(&manifest, "digest");
                    if sha256.is_empty() && !manifest_digest.is_empty() {
                        sha256 = manifest_digest.clone();
                    }
                    push_attr(&mut attributes, "Manifest Digest", &manifest_digest);
                    push_attr(&mut attributes, "Manifest Type", &str_field(&manifest, "type"));
                    push_attr(&mut attributes, "Media Type", &str_field(&manifest, "media_type"));
                    if let Some(sv) = manifest.get("schema_version") {
                        push_attr(&mut attributes, "Schema Version", &sv.to_string());
                    }
                    let os = str_field(&manifest, "os");
                    let arch = str_field(&manifest, "architecture");
                    if !os.is_empty() || !arch.is_empty() {
                        push_attr(&mut attributes, "Platform", &format!("{os}/{arch}"));
                    }
                    if let Some(cs) = manifest.get("compressed_image_size").and_then(Value::as_u64) {
                        size_human = format_bytes(cs);
                    }
                    if let Some(listed) = manifest.get("listed_manifests").and_then(Value::as_array) {
                        if !listed.is_empty() {
                            push_attr(&mut attributes, "Child Manifests", &listed.len().to_string());
                        }
                    }
                    if let Some(blobs) = manifest.get("blobs").and_then(Value::as_array) {
                        if !blobs.is_empty() {
                            push_attr(&mut attributes, "Layers", &blobs.len().to_string());
                        }
                    }
                    if let Some(anns) = manifest.get("annotations").and_then(Value::as_object) {
                        for (k, val) in anns.iter().take(6) {
                            if let Some(s) = val.as_str() {
                                push_attr(&mut attributes, k, s);
                            }
                        }
                    }
                    view.raw_json = serde_json::to_string_pretty(&json_merge_tag_manifest(&raw, &manifest))
                        .unwrap_or_else(|_| view.raw_json.clone());
                }
            }
        } else {
            manifest_digest = str_field(&raw, "digest");
            push_attr(&mut attributes, "Digest", &manifest_digest);
            push_attr(&mut attributes, "Type", &str_field(&raw, "type"));
            push_attr(&mut attributes, "Media Type", &str_field(&raw, "media_type"));
            let os = str_field(&raw, "os");
            let arch = str_field(&raw, "architecture");
            if !os.is_empty() || !arch.is_empty() {
                push_attr(&mut attributes, "Platform", &format!("{os}/{arch}"));
            }
            if let Some(blobs) = raw.get("blobs").and_then(Value::as_array) {
                push_attr(&mut attributes, "Layers", &blobs.len().to_string());
            }
        }
    } else {
        push_attr(&mut attributes, "Name", &view.name);
        push_attr(&mut attributes, "Version", &view.version);
        push_attr(&mut attributes, "Architecture", &str_field(&raw, "arch"));
        push_attr(&mut attributes, "Release", &str_field(&raw, "release"));
        push_attr(&mut attributes, "Epoch", &str_field(&raw, "epoch"));
        push_attr(&mut attributes, "Summary", &str_field(&raw, "summary"));
    }

    // Resolve repository distribution URL if we know the repo.
    let mut dist_url = String::new();
    let mut dist_base_path = String::new();
    if !repo_plugin.is_empty() && !repo_flavor.is_empty() && !repo_id.is_empty() {
        let repo_href = format!("/pulp/api/v3/repositories/{repo_plugin}/{repo_flavor}/{repo_id}/");
        let (dists, pubs) = tokio::join!(
            state.pulp.list_all_distributions(domain, auth, Some(repo_plugin)),
            state.pulp.list_all_publications(domain, auth, Some(repo_plugin)),
        );
        if let Some(d) = dists.iter().find(|d| {
            d.target == repo_href
                || pubs
                    .iter()
                    .any(|p| p.pulp_href == d.target && p.repository == repo_href)
        }) {
            dist_base_path = d.base_path.clone();
            dist_url = compute_distribution_url(
                repo_plugin,
                &d.base_path,
                &d.base_url,
                &state.config.public_url,
                &state.config.docker_registry_host(),
            );
        }
    }

    let clean_path = if view.relative_path == "—" {
        String::new()
    } else {
        view.relative_path.trim_start_matches('/').to_string()
    };

    let download_url = if !dist_url.is_empty() && plugin_id != "container" && !clean_path.is_empty() {
        format!("{}{}", ensure_trailing_slash(&dist_url), clean_path)
    } else {
        String::new()
    };

    let docker_host = state.config.docker_registry_host();
    let (usage_label, usage_snippet) = build_usage_snippet(
        plugin_id,
        content_type,
        &view,
        &dist_url,
        &dist_base_path,
        &download_url,
        &docker_host,
        &manifest_digest,
    );

    let title = if !view.filename.is_empty() && view.filename != "—" {
        view.filename.clone()
    } else {
        view.display_name.clone()
    };
    let subtitle = if plugin_id == "maven" && !view.group.is_empty() {
        format!("{}:{}:{}", view.group, view.name, view.version)
    } else if !view.version.is_empty() && view.version != "—" && view.version != title {
        format!("{} · {}", view.name, view.version)
    } else {
        format!("{format_name} / {content_type}")
    };

    let badge = file_badge(&title, content_type, plugin_id);
    let can_delete =
        allow_delete && !repo_plugin.is_empty() && !repo_flavor.is_empty() && !repo_id.is_empty();

    Ok(AssetInspectorView {
        title,
        subtitle,
        badge,
        badge_color,
        format_name,
        content_type: content_type.to_string(),
        content_href: view.pulp_href,
        artifact_href: view.artifact_href,
        download_url,
        path: clean_path,
        size_human,
        created,
        md5,
        sha1,
        sha256,
        sha512,
        attributes,
        usage_label,
        usage_snippet,
        raw_json: view.raw_json,
        repo_plugin: repo_plugin.to_string(),
        repo_flavor: repo_flavor.to_string(),
        repo_id: repo_id.to_string(),
        can_delete,
        return_to: return_to.to_string(),
    })
}

fn push_attr(attrs: &mut Vec<KeyValue>, key: &str, value: &str) {
    let v = value.trim();
    if !v.is_empty() && v != "—" {
        attrs.push(KeyValue {
            key: key.to_string(),
            value: v.to_string(),
        });
    }
}

fn ensure_trailing_slash(s: &str) -> String {
    if s.ends_with('/') {
        s.to_string()
    } else {
        format!("{s}/")
    }
}

fn json_merge_tag_manifest(tag: &Value, manifest: &Value) -> Value {
    serde_json::json!({
        "tag": tag,
        "manifest": manifest
    })
}

#[allow(clippy::too_many_arguments)]
fn build_usage_snippet(
    plugin_id: &str,
    content_type: &str,
    view: &crate::pulp::ContentItemView,
    dist_url: &str,
    dist_base_path: &str,
    download_url: &str,
    docker_host: &str,
    manifest_digest: &str,
) -> (String, String) {
    match plugin_id {
        "maven" => {
            let mut extra = String::new();
            let prefix = format!("{}-{}", view.name, view.version);
            let (classifier, ext) = if !view.filename.is_empty() && view.filename.starts_with(&prefix) {
                let rest = &view.filename[prefix.len()..];
                let inferred_ext = infer_extension_from_filename(&view.filename);
                if let Some(after_dash) = rest.strip_prefix('-') {
                    if let Some(ref ext) = inferred_ext {
                        let suffix = format!(".{ext}");
                        let cls = after_dash.strip_suffix(&suffix).filter(|s| !s.is_empty());
                        (cls.map(ToString::to_string), Some(ext.clone()))
                    } else {
                        (None, inferred_ext)
                    }
                } else {
                    (None, inferred_ext)
                }
            } else {
                (None, infer_extension_from_filename(&view.filename))
            };
            if let Some(cls) = classifier {
                extra.push_str(&format!("\n  <classifier>{cls}</classifier>"));
            }
            if let Some(ext) = ext.filter(|e| e != "jar") {
                extra.push_str(&format!("\n  <type>{ext}</type>"));
            }
            (
                "Maven Dependency".to_string(),
                format!(
                    "<dependency>\n  <groupId>{}</groupId>\n  <artifactId>{}</artifactId>\n  <version>{}</version>{extra}\n</dependency>",
                    view.group, view.name, view.version
                ),
            )
        }
        "container" => {
            let repo_ref = if dist_base_path.is_empty() {
                format!("{docker_host}/<repo>")
            } else {
                format!("{docker_host}/{dist_base_path}")
            };
            if content_type == "tags" {
                (
                    "Docker Pull".to_string(),
                    format!("docker pull {repo_ref}:{}", view.display_name),
                )
            } else {
                let dig = if manifest_digest.is_empty() {
                    &view.sha256
                } else {
                    manifest_digest
                };
                ("Docker Pull (Digest)".to_string(), format!("docker pull {repo_ref}@{dig}"))
            }
        }
        "deb" => (
            "APT Install".to_string(),
            format!("sudo apt update && sudo apt install {}={}", view.name, view.version),
        ),
        "python" => {
            let idx = if dist_url.is_empty() { "<pypi-simple-url>" } else { dist_url };
            (
                "pip Install".to_string(),
                format!("pip install --index-url {idx} {}=={}", view.name, view.version),
            )
        }
        "rust" => (
            "Cargo Add".to_string(),
            format!("cargo add --registry pulp {}@{}", view.name, view.version),
        ),
        _ => {
            if !download_url.is_empty() {
                ("Download (curl)".to_string(), format!("curl -LO \"{download_url}\""))
            } else {
                ("Pulp Content Href".to_string(), view.pulp_href.clone())
            }
        }
    }
}
