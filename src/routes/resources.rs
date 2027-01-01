use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::verify_csrf;
use crate::auth::RequireWebUser;
use crate::error::{AppError, AppResult};
use crate::pulp::{
    str_field, DistributionSummary, PluginSpec, PublicationSummary, RemoteSummary,
    RepositorySummary,
};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct FilterQuery {
    pub plugin: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Deserialize)]
pub struct DeleteForm {
    pub _csrf: Option<String>,
    pub href: String,
    pub return_to: Option<String>,
}

#[derive(Template)]
#[template(path = "remotes.html")]
struct RemotesTemplate {
    nav: NavContext,
    remotes: Vec<RemoteSummary>,
    plugins: Vec<PluginSpec>,
    selected_plugin: String,
}

#[derive(Template)]
#[template(path = "publications.html")]
struct PublicationsTemplate {
    nav: NavContext,
    publications: Vec<PublicationSummary>,
    repos: Vec<RepositorySummary>,
    plugins: Vec<PluginSpec>,
}

#[derive(Template)]
#[template(path = "distributions.html")]
struct DistributionsTemplate {
    nav: NavContext,
    distributions: Vec<DistributionSummary>,
    repos: Vec<RepositorySummary>,
    publications: Vec<PublicationSummary>,
    plugins: Vec<PluginSpec>,
}

#[derive(Deserialize)]
pub struct CreateRemoteForm {
    pub _csrf: Option<String>,
    pub plugin_flavor: String, // "plugin::flavor"
    pub name: String,
    pub url: String,
    pub upstream_name: Option<String>,
    pub policy: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls_validation: Option<String>,
    // APT-specific
    pub distributions: Option<String>,
    pub components: Option<String>,
    pub architectures: Option<String>,
}

#[derive(Deserialize)]
pub struct CreatePublicationForm {
    pub _csrf: Option<String>,
    pub plugin_flavor: String,
    pub repository: String,
}

#[derive(Deserialize)]
pub struct CreateDistributionForm {
    pub _csrf: Option<String>,
    pub plugin_flavor: String,
    pub name: String,
    pub base_path: String,
    pub target_kind: String, // "repository" | "publication"
    pub target_href: String,
    pub content_guard: Option<String>,
    pub private: Option<String>,
}

// ---- Remotes ----

pub async fn list_remotes(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<FilterQuery>,
) -> Response {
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
    let nav = build_nav_context(&state, &user, "remotes", flash).await;
    let auth = user.upstream_auth();
    let selected_plugin = q.plugin.clone().unwrap_or_else(|| "all".to_string());
    let plugins = state.pulp.plugins(&auth).await;
    let remotes = state
        .pulp
        .list_all_remotes(user.domain_opt(), &auth, Some(&selected_plugin))
        .await;
    HtmlTemplate(RemotesTemplate {
        nav,
        remotes,
        plugins,
        selected_plugin,
    })
    .into_response()
}

pub async fn create_remote(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateRemoteForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let (plugin_id, flavor) = form
        .plugin_flavor
        .split_once("::")
        .ok_or_else(|| AppError::BadRequest("Invalid remote plugin/flavor".into()))?;

    let mut payload = json!({
        "name": form.name.trim(),
        "url": form.url.trim(),
    });
    if (plugin_id, flavor) == ("container", "container") {
        let upstream_name = form
            .upstream_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                AppError::BadRequest(
                    "Enter the upstream image repository, such as owner/image for ghcr.io.".into(),
                )
            })?;
        payload["upstream_name"] = json!(upstream_name);
    }
    // Pulp uses its fixed on-demand policy for registry-wide pull-through remotes.
    if (plugin_id, flavor) != ("container", "pull-through") {
        if let Some(policy) = form.policy.as_deref().map(str::trim).filter(|policy| !policy.is_empty()) {
            payload["policy"] = json!(policy);
        }
    }
    if let Some(u) = form.username.as_deref().filter(|s| !s.trim().is_empty()) {
        payload["username"] = json!(u.trim());
    }
    if let Some(pw) = form.password.as_deref().filter(|s| !s.is_empty()) {
        payload["password"] = json!(pw);
    }
    let tls_val = matches!(form.tls_validation.as_deref(), Some("on") | Some("true"));
    payload["tls_validation"] = json!(tls_val);

    if plugin_id == "deb" {
        if let Some(d) = form.distributions.as_deref().filter(|s| !s.trim().is_empty()) {
            payload["distributions"] = json!(d.trim());
        }
        if let Some(c) = form.components.as_deref().filter(|s| !s.trim().is_empty()) {
            payload["components"] = json!(c.trim());
        }
        if let Some(a) = form.architectures.as_deref().filter(|s| !s.trim().is_empty()) {
            payload["architectures"] = json!(a.trim());
        }
    }

    let path = format!("remotes/{plugin_id}/{flavor}/");
    let auth = user.upstream_auth();
    state
        .pulp
        .post_json::<Value>(&path, user.domain_opt(), &auth, &payload)
        .await?;
    record_audit_bg(&state, &user, "remote:create", &format!("{path}{}", form.name.trim()), "ok", None).await;
    Ok(Redirect::to("/remotes?msg=Remote+created").into_response())
}

pub async fn delete_resource(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let href = form.href.trim();
    if !href.starts_with("/pulp/") {
        return Err(AppError::BadRequest("Invalid Pulp resource href".into()));
    }
    let auth = user.upstream_auth();
    state.pulp.delete_href(href, &auth).await?;
    record_audit_bg(&state, &user, "resource:delete", href, "ok", None).await;
    let target = form
        .return_to
        .as_deref()
        .filter(|s| s.starts_with('/') && !s.starts_with("//"))
        .unwrap_or("/");
    let sep = if target.contains('?') { '&' } else { '?' };
    Ok(Redirect::to(&format!("{target}{sep}msg=Deleted")).into_response())
}

// ---- Publications ----

pub async fn list_publications(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<FilterQuery>,
) -> Response {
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
    let nav = build_nav_context(&state, &user, "publications", flash).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    let selected_plugin = q.plugin.clone().unwrap_or_else(|| "all".to_string());
    let (plugins, publications, repos) = tokio::join!(
        state.pulp.plugins(&auth),
        state
            .pulp
            .list_all_publications(domain, &auth, Some(&selected_plugin)),
        state.pulp.list_all_repositories(domain, &auth, None, None),
    );
    HtmlTemplate(PublicationsTemplate {
        nav,
        publications,
        repos,
        plugins,
    })
    .into_response()
}

pub async fn create_publication(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreatePublicationForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let (plugin_id, flavor) = form
        .plugin_flavor
        .split_once("::")
        .ok_or_else(|| AppError::BadRequest("Invalid publication plugin/flavor".into()))?;
    let path = format!("publications/{plugin_id}/{flavor}/");
    let auth = user.upstream_auth();
    state
        .pulp
        .post_json::<Value>(
            &path,
            user.domain_opt(),
            &auth,
            &json!({ "repository": form.repository.trim() }),
        )
        .await?;
    record_audit_bg(&state, &user, "publication:create", &path, "ok", Some(form.repository)).await;
    Ok(Redirect::to("/publications?msg=Publication+queued").into_response())
}

// ---- Distributions ----

pub async fn list_distributions(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<FilterQuery>,
) -> Response {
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
    let nav = build_nav_context(&state, &user, "distributions", flash).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    let selected_plugin = q.plugin.clone().unwrap_or_else(|| "all".to_string());
    let (plugins, distributions, repos, publications) = tokio::join!(
        state.pulp.plugins(&auth),
        state
            .pulp
            .list_all_distributions(domain, &auth, Some(&selected_plugin)),
        state.pulp.list_all_repositories(domain, &auth, None, None),
        state.pulp.list_all_publications(domain, &auth, None),
    );
    HtmlTemplate(DistributionsTemplate {
        nav,
        distributions,
        repos,
        publications,
        plugins,
    })
    .into_response()
}

pub async fn create_distribution(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateDistributionForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let (plugin_id, flavor) = form
        .plugin_flavor
        .split_once("::")
        .ok_or_else(|| AppError::BadRequest("Invalid distribution plugin/flavor".into()))?;
    let mut payload = json!({
        "name": form.name.trim(),
        "base_path": form.base_path.trim().trim_matches('/'),
    });
    if !form.target_href.trim().is_empty() {
        if form.target_kind == "publication" {
            payload["publication"] = json!(form.target_href.trim());
        } else {
            payload["repository"] = json!(form.target_href.trim());
        }
    }
    if let Some(cg) = form.content_guard.as_deref().filter(|s| !s.trim().is_empty()) {
        payload["content_guard"] = json!(cg.trim());
    }
    if plugin_id == "container" {
        let is_priv = matches!(form.private.as_deref(), Some("on") | Some("true"));
        payload["private"] = json!(is_priv);
    }

    let path = format!("distributions/{plugin_id}/{flavor}/");
    let auth = user.upstream_auth();
    state
        .pulp
        .post_json::<Value>(&path, user.domain_opt(), &auth, &payload)
        .await?;
    record_audit_bg(&state, &user, "distribution:create", &format!("{path}{}", form.name.trim()), "ok", None).await;
    Ok(Redirect::to("/distributions?msg=Distribution+queued").into_response())
}

pub async fn delete_remote(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((plugin_id, flavor, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(form): Form<DeleteForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let href = format!("/pulp/api/v3/remotes/{plugin_id}/{flavor}/{id}/");
    let _ = str_field(&json!({}), "");
    state.pulp.delete_href(&href, &user.upstream_auth()).await?;
    Ok(Redirect::to("/remotes?msg=Remote+deleted").into_response())
}
