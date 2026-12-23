use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use serde::Deserialize;

use crate::auth::oidc::sanitize_redirect_path;
use crate::auth::{
    build_clear_named_cookie, build_clear_session_cookie, build_session_cookie,
    create_user_session, extract_cookie_names_with_prefixes, load_user_from_session, verify_csrf,
    EffectiveSecuritySettings, RequireWebUser,
};
use crate::db::NewAuditLog;
use crate::error::AppResult;
use crate::routes::HtmlTemplate;
use crate::AppState;

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    notice: Option<String>,
    error: Option<String>,
    oidc_enabled: bool,
    oidc_button_label: String,
    proxy_login_url: Option<String>,
    basic_enabled: bool,
    allow_anonymous_browse: bool,
    next: String,
    pulp_url: String,
}

#[derive(Deserialize)]
pub struct LoginQuery {
    pub next: Option<String>,
    pub error: Option<String>,
    pub logged_out: Option<String>,
}

#[derive(Deserialize)]
pub struct BasicLoginForm {
    pub username: String,
    pub password: String,
    pub next: Option<String>,
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Deserialize)]
pub struct LogoutForm {
    pub _csrf: Option<String>,
}

#[derive(Deserialize)]
pub struct DomainSwitchForm {
    pub _csrf: Option<String>,
    pub domain: String,
    pub redirect_to: Option<String>,
}

pub async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Response {
    let _ = state.security.refresh_from_store(&state.store).await;
    let sec = state.security.current();
    if let Ok(Some(_)) = load_user_from_session(&state, &headers).await {
        return Redirect::to("/").into_response();
    }
    let next = sanitize_redirect_path(q.next).unwrap_or_else(|| "/".to_string());
    let notice = q
        .logged_out
        .as_deref()
        .filter(|v| !v.is_empty())
        .map(|_| "You have been signed out.".to_string());
    let proxy_login_url = derive_proxy_login_url(&sec, &next);
    HtmlTemplate(LoginTemplate {
        notice,
        error: q.error,
        oidc_enabled: sec.oidc_enabled,
        oidc_button_label: sec.oidc_button_label.clone(),
        proxy_login_url,
        basic_enabled: sec.auth_enable_basic_login,
        allow_anonymous_browse: sec.auth_allow_anonymous_browse,
        next,
        pulp_url: state.config.pulp_url.clone(),
    })
    .into_response()
}

pub async fn basic_login_submit(
    State(state): State<AppState>,
    jar: CookieJar,
    Form(form): Form<BasicLoginForm>,
) -> Response {
    let _ = state.security.refresh_from_store(&state.store).await;
    let sec = state.security.current();
    let next = sanitize_redirect_path(form.next).unwrap_or_else(|| "/".to_string());
    let proxy_login_url = derive_proxy_login_url(&sec, &next);
    if !sec.auth_enable_basic_login {
        return HtmlTemplate(LoginTemplate {
            notice: None,
            error: Some("Local username/password login is disabled. Use OIDC / SSO.".into()),
            oidc_enabled: sec.oidc_enabled,
            oidc_button_label: sec.oidc_button_label.clone(),
            proxy_login_url: derive_proxy_login_url(&sec, "/"),
            basic_enabled: false,
            allow_anonymous_browse: sec.auth_allow_anonymous_browse,
            next: "/".to_string(),
            pulp_url: state.config.pulp_url.clone(),
        })
        .into_response();
    }

    let username = form.username.trim();
    if username.is_empty() || form.password.is_empty() {
        return Redirect::to("/login?error=Please+enter+both+username+and+password").into_response();
    }

    let verified = match state
        .pulp
        .verify_basic_credentials(username, &form.password)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => {
            let _ = state
                .store
                .record_audit(NewAuditLog {
                    actor_username: username.to_string(),
                    auth_source: "basic".to_string(),
                    action: "auth:login".to_string(),
                    resource: "/login/basic".to_string(),
                    status: "denied".to_string(),
                    details: None,
                })
                .await;
            return HtmlTemplate(LoginTemplate {
                notice: None,
                error: Some("Invalid Pulp username or password.".into()),
                oidc_enabled: sec.oidc_enabled,
                oidc_button_label: sec.oidc_button_label.clone(),
                proxy_login_url,
                basic_enabled: sec.auth_enable_basic_login,
                allow_anonymous_browse: sec.auth_allow_anonymous_browse,
                next,
                pulp_url: state.config.pulp_url.clone(),
            })
            .into_response();
        }
        Err(e) => {
            return HtmlTemplate(LoginTemplate {
                notice: None,
                error: Some(format!("Unable to verify credentials against Pulp: {e}")),
                oidc_enabled: sec.oidc_enabled,
                oidc_button_label: sec.oidc_button_label.clone(),
                proxy_login_url,
                basic_enabled: sec.auth_enable_basic_login,
                allow_anonymous_browse: sec.auth_allow_anonymous_browse,
                next,
                pulp_url: state.config.pulp_url.clone(),
            })
            .into_response();
        }
    };

    let display_name = {
        let full = verified.full_name();
        if full == "—" {
            None
        } else {
            Some(full)
        }
    };
    let is_admin = verified.is_staff || verified.is_superuser || username == "admin";
    let session = match create_user_session(
        &state,
        verified.username.clone(),
        if verified.email.is_empty() {
            None
        } else {
            Some(verified.email)
        },
        display_name,
        is_admin,
        "basic",
        Some(&form.password),
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };

    let _ = state
        .store
        .record_audit(NewAuditLog {
            actor_username: session.pulp_username.clone(),
            auth_source: "basic".to_string(),
            action: "auth:login".to_string(),
            resource: "/login/basic".to_string(),
            status: "ok".to_string(),
            details: None,
        })
        .await;

    let cookie = build_session_cookie(&state, session.id);
    (jar.add(cookie), Redirect::to(&next)).into_response()
}

pub async fn oidc_login_start(
    State(state): State<AppState>,
    Query(q): Query<LoginQuery>,
) -> Response {
    let _ = state.security.refresh_from_store(&state.store).await;
    if !state.oidc.is_enabled() {
        return Redirect::to("/login?error=OIDC+is+not+enabled+on+this+server").into_response();
    }
    match state.oidc.begin_login(&state.store, q.next).await {
        Ok(auth_url) => Redirect::to(&auth_url).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "Failed to initiate OIDC login");
            let formatted = format!("OIDC login error: {e}");
            let msg = urlencoding::encode(&formatted);
            Redirect::to(&format!("/login?error={msg}")).into_response()
        }
    }
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    let _ = state.security.refresh_from_store(&state.store).await;
    if let Some(err) = q.error {
        let desc = q.error_description.unwrap_or(err);
        return Redirect::to(&format!("/login?error={}", urlencoding::encode(&desc))).into_response();
    }

    let (Some(code), Some(state_param)) = (q.code.as_deref(), q.state.as_deref()) else {
        return Redirect::to("/login?error=Missing+OIDC+code+or+state+parameter").into_response();
    };

    let (identity, redirect_after) = match state
        .oidc
        .complete_callback(&state.store, code, state_param)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            tracing::warn!(error = %e, "OIDC callback failed");
            return Redirect::to(&format!(
                "/login?error={}",
                urlencoding::encode(&format!("OIDC authentication failed: {e}"))
            ))
            .into_response();
        }
    };

    // Attempt to auto-provision the user inside Pulp (best-effort if admin credentials are set).
    if let Err(e) = state
        .pulp
        .ensure_oidc_user(
            &identity.pulp_username,
            identity.email.as_deref(),
            identity.display_name.as_deref(),
            identity.is_admin,
        )
        .await
    {
        tracing::warn!(
            username = %identity.pulp_username,
            error = %e,
            "OIDC user auto-provisioning in Pulp failed (continuing with REMOTE_USER session)"
        );
    }

    let session = match create_user_session(
        &state,
        identity.pulp_username.clone(),
        identity.email.clone(),
        identity.display_name.clone(),
        identity.is_admin,
        "oidc",
        None,
        Some(identity.id_token.clone()),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };

    let _ = state
        .store
        .record_audit(NewAuditLog {
            actor_username: identity.pulp_username,
            auth_source: "oidc".to_string(),
            action: "auth:login".to_string(),
            resource: "/auth/oidc/callback".to_string(),
            status: "ok".to_string(),
            details: if identity.groups.is_empty() {
                None
            } else {
                Some(format!("groups={}", identity.groups.join(",")))
            },
        })
        .await;

    let cookie = build_session_cookie(&state, session.id);
    (jar.add(cookie), Redirect::to(&redirect_after)).into_response()
}

pub fn normalize_proxy_logout_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "/login?logged_out=1".to_string();
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        if let Ok(parsed) = url::Url::parse(&format!("http://local.invalid{trimmed}")) {
            if parsed.path().eq_ignore_ascii_case("/oauth2/sign_out")
                || parsed.path().ends_with("/sign_out")
            {
                let mut pairs: Vec<(String, String)> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                let mut replaced = false;
                let mut has_rd = false;
                for (k, v) in &mut pairs {
                    if k == "rd" {
                        has_rd = true;
                        let val = v.trim();
                        if val.is_empty() || val == "/" {
                            *v = "/login?logged_out=1".to_string();
                            replaced = true;
                        }
                    }
                }
                if !has_rd {
                    pairs.push(("rd".to_string(), "/login?logged_out=1".to_string()));
                    replaced = true;
                }
                if replaced {
                    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                    for (k, v) in pairs {
                        serializer.append_pair(&k, &v);
                    }
                    return format!("{}?{}", parsed.path(), serializer.finish());
                }
            }
        }
    }
    trimmed.to_string()
}

fn derive_proxy_login_url(sec: &EffectiveSecuritySettings, next: &str) -> Option<String> {
    if !sec.auth_trust_proxy_headers {
        return None;
    }
    let logout_url = sec.auth_proxy_logout_url.as_deref()?;
    if logout_url.starts_with("/oauth2/") || logout_url.contains("/oauth2/sign_out") {
        Some(format!("/oauth2/start?rd={}", urlencoding::encode(next)))
    } else {
        None
    }
}

pub async fn logout(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    mut jar: CookieJar,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    let _ = state.security.refresh_from_store(&state.store).await;
    let sec = state.security.current();

    let mut redirect_target = "/login?logged_out=1".to_string();
    let mut using_proxy_logout = false;
    if user.auth_source == "oidc" {
        if let Some(end_url) = state
            .oidc
            .end_session_url(user.oidc_id_token.as_deref())
            .await
        {
            redirect_target = end_url;
        } else if sec.auth_trust_proxy_headers {
            if let Some(ref proxy_logout) = sec.auth_proxy_logout_url {
                redirect_target = normalize_proxy_logout_url(proxy_logout);
                using_proxy_logout = true;
            }
        }
    } else if user.auth_source == "proxy" || sec.auth_trust_proxy_headers {
        if let Some(ref proxy_logout) = sec.auth_proxy_logout_url {
            redirect_target = normalize_proxy_logout_url(proxy_logout);
            using_proxy_logout = true;
        }
    }

    if let Some(sid) = user.session_id.as_deref() {
        state.store.delete_session(sid).await?;
    }

    let _ = state
        .store
        .record_audit(NewAuditLog {
            actor_username: user.pulp_username,
            auth_source: user.auth_source,
            action: "auth:logout".to_string(),
            resource: "/logout".to_string(),
            status: "ok".to_string(),
            details: None,
        })
        .await;

    jar = jar
        .add(build_clear_session_cookie(&state))
        .add(build_clear_named_cookie(&state, "sessionid".to_string(), true))
        .add(build_clear_named_cookie(&state, "csrftoken".to_string(), false));

    // When not redirecting through oauth2-proxy's sign_out endpoint, proactively clear any
    // reverse-proxy session cookies so returning to `/` will not silently re-authenticate.
    if !using_proxy_logout {
        for name in extract_cookie_names_with_prefixes(&headers, &["_pulp_oidc", "_oauth2_proxy"]) {
            jar = jar.add(build_clear_named_cookie(&state, name, true));
        }
    }

    Ok((jar, Redirect::to(&redirect_target)).into_response())
}

pub async fn switch_domain(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<DomainSwitchForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let domain = form.domain.trim();
    if !domain.is_empty() {
        if let Some(sid) = user.session_id.as_deref() {
            state.store.update_session_domain(sid, domain).await?;
        }
    }
    let next = sanitize_redirect_path(form.redirect_to).unwrap_or_else(|| "/".to_string());
    Ok(Redirect::to(&next).into_response())
}
