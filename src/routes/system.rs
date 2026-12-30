use askama::Template;
use axum::extract::{Form, Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{
    normalize_realm_order, validate_header_name, verify_csrf, EffectiveSecuritySettings, RealmInfo,
    RequireWebUser,
};
use crate::config::{DockerTokenMode, PulpAuthMode};
use crate::db::AuditLogRecord;
use crate::error::{AppError, AppResult};
use crate::pulp::{str_field, PulpVersion};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

pub struct SimpleRow {
    pub name: String,
    pub detail: String,
    pub href: String,
}

pub struct SecuritySettingsView {
    pub can_edit: bool,
    pub has_db_override: bool,
    pub updated_by: String,
    pub updated_at_display: String,
    pub realms: Vec<RealmInfo>,
    pub realm_order_csv: String,
    pub api_keys_enabled: bool,
    pub pulp_auth_mode: String,
    pub pulp_remote_user_header: String,
    pub pulp_proxy_shared_secret_header: String,
    pub has_pulp_proxy_secret: bool,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub auth_enable_basic_login: bool,
    pub auth_trust_proxy_headers: bool,
    pub auth_trust_proxy_user_header: String,
    pub auth_trust_proxy_email_header: String,
    pub auth_trust_proxy_groups_header: String,
    pub auth_trust_proxy_secret_header: String,
    pub has_trust_proxy_secret: bool,
    pub auth_proxy_logout_url: String,
    pub auth_allow_anonymous_browse: bool,
    pub oidc_enabled: bool,
    pub oidc_issuer_url: String,
    pub oidc_client_id: String,
    pub has_oidc_client_secret: bool,
    pub oidc_redirect_url: String,
    pub oidc_scopes: String,
    pub oidc_username_claim: String,
    pub oidc_groups_claim: String,
    pub oidc_admin_groups: String,
    pub oidc_auto_provision_user: bool,
    pub oidc_button_label: String,
    pub docker_gateway_enabled: bool,
    pub docker_service_name: String,
    pub docker_token_mode: String,
    pub docker_token_issuer: String,
    pub docker_token_ttl_seconds: u64,
    pub docker_local_sign_key_configured: bool,
}

impl SecuritySettingsView {
    fn from_effective(sec: &EffectiveSecuritySettings, can_edit: bool, has_local_key: bool) -> Self {
        Self {
            can_edit,
            has_db_override: sec.has_db_override,
            updated_by: sec.updated_by.clone().unwrap_or_default(),
            updated_at_display: sec
                .updated_at
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_default(),
            realms: sec.realms(),
            realm_order_csv: sec.realm_order_csv(),
            api_keys_enabled: sec.api_keys_enabled,
            pulp_auth_mode: sec.pulp_auth_mode.as_str().to_string(),
            pulp_remote_user_header: sec.pulp_remote_user_header.clone(),
            pulp_proxy_shared_secret_header: sec
                .pulp_proxy_shared_secret_header
                .clone()
                .unwrap_or_default(),
            has_pulp_proxy_secret: sec.has_pulp_proxy_secret(),
            session_ttl_hours: sec.session_ttl_hours,
            cookie_secure: sec.cookie_secure,
            auth_enable_basic_login: sec.auth_enable_basic_login,
            auth_trust_proxy_headers: sec.auth_trust_proxy_headers,
            auth_trust_proxy_user_header: sec.auth_trust_proxy_user_header.clone(),
            auth_trust_proxy_email_header: sec.auth_trust_proxy_email_header.clone(),
            auth_trust_proxy_groups_header: sec.auth_trust_proxy_groups_header.clone(),
            auth_trust_proxy_secret_header: sec
                .auth_trust_proxy_secret_header
                .clone()
                .unwrap_or_default(),
            has_trust_proxy_secret: sec.has_trust_proxy_secret(),
            auth_proxy_logout_url: sec.auth_proxy_logout_url.clone().unwrap_or_default(),
            auth_allow_anonymous_browse: sec.auth_allow_anonymous_browse,
            oidc_enabled: sec.oidc_enabled,
            oidc_issuer_url: sec.oidc_issuer_url.clone().unwrap_or_default(),
            oidc_client_id: sec.oidc_client_id.clone().unwrap_or_default(),
            has_oidc_client_secret: sec.has_oidc_client_secret(),
            oidc_redirect_url: sec.oidc_redirect_url.clone(),
            oidc_scopes: sec.scopes_string(),
            oidc_username_claim: sec.oidc_username_claim.clone(),
            oidc_groups_claim: sec.oidc_groups_claim.clone(),
            oidc_admin_groups: sec.admin_groups_string(),
            oidc_auto_provision_user: sec.oidc_auto_provision_user,
            oidc_button_label: sec.oidc_button_label.clone(),
            docker_gateway_enabled: sec.docker_gateway_enabled,
            docker_service_name: sec.docker_service_name.clone(),
            docker_token_mode: sec.docker_token_mode.as_str().to_string(),
            docker_token_issuer: sec.docker_token_issuer.clone(),
            docker_token_ttl_seconds: sec.docker_token_ttl_seconds,
            docker_local_sign_key_configured: has_local_key,
        }
    }
}

#[derive(Template)]
#[template(path = "system.html")]
struct SystemTemplate {
    nav: NavContext,
    active_section: String,
    versions: Vec<PulpVersion>,
    worker_count: usize,
    content_app_count: usize,
    db_connected: bool,
    redis_connected: bool,
    storage_used_human: String,
    domains: Vec<SimpleRow>,
    content_guards: Vec<SimpleRow>,
    signing_services: Vec<SimpleRow>,
    audits: Vec<AuditLogRecord>,
    auth_mode: String,
    remote_user_header: String,
    oidc_enabled: bool,
    oidc_issuer: String,
    docker_gateway_enabled: bool,
    docker_token_mode: String,
    db_backend: String,
    security: SecuritySettingsView,
    api_result: Option<String>,
    api_path: String,
}

#[derive(Template)]
#[template(path = "client_setup.html")]
struct ClientSetupTemplate {
    nav: NavContext,
    docker_service: String,
    oidc_enabled: bool,
}

#[derive(Deserialize)]
pub struct SystemQuery {
    pub section: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
    pub api_path: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateDomainForm {
    pub _csrf: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub storage_class: Option<String>,
    pub storage_settings: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateGuardForm {
    pub _csrf: Option<String>,
    pub guard_type: String, // "rbac" | "header" | "content_redirect"
    pub name: String,
    pub header_name: Option<String>,
    pub header_value: Option<String>,
}

#[derive(Deserialize)]
pub struct RawApiForm {
    pub _csrf: Option<String>,
    pub method: String,
    pub path: String,
    pub body: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateSecurityForm {
    pub _csrf: Option<String>,
    pub realm_order: Option<String>,
    pub api_keys_enabled: Option<String>,
    pub pulp_auth_mode: String,
    pub pulp_remote_user_header: String,
    pub pulp_proxy_shared_secret_header: Option<String>,
    pub pulp_proxy_shared_secret: Option<String>,
    pub clear_pulp_proxy_shared_secret: Option<String>,
    pub session_ttl_hours: String,
    pub cookie_secure: Option<String>,
    pub auth_enable_basic_login: Option<String>,
    pub auth_trust_proxy_headers: Option<String>,
    pub auth_trust_proxy_user_header: String,
    pub auth_trust_proxy_email_header: String,
    pub auth_trust_proxy_groups_header: String,
    pub auth_trust_proxy_secret_header: Option<String>,
    pub auth_trust_proxy_secret: Option<String>,
    pub clear_auth_trust_proxy_secret: Option<String>,
    pub auth_proxy_logout_url: Option<String>,
    pub auth_allow_anonymous_browse: Option<String>,
    pub oidc_enabled: Option<String>,
    pub oidc_issuer_url: Option<String>,
    pub oidc_client_id: Option<String>,
    pub oidc_client_secret: Option<String>,
    pub clear_oidc_client_secret: Option<String>,
    pub oidc_redirect_url: Option<String>,
    pub oidc_scopes: Option<String>,
    pub oidc_username_claim: Option<String>,
    pub oidc_groups_claim: Option<String>,
    pub oidc_admin_groups: Option<String>,
    pub oidc_auto_provision_user: Option<String>,
    pub oidc_button_label: Option<String>,
    pub docker_gateway_enabled: Option<String>,
    pub docker_token_mode: String,
    pub docker_service_name: String,
    pub docker_token_issuer: String,
    pub docker_token_ttl_seconds: String,
}

#[derive(Deserialize)]
pub struct TestOidcForm {
    pub _csrf: Option<String>,
    pub oidc_issuer_url: Option<String>,
}

#[derive(Deserialize)]
pub struct ResetSecurityForm {
    pub _csrf: Option<String>,
}

pub async fn system_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<SystemQuery>,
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
    let section = q.section.unwrap_or_else(|| "all".to_string());
    render_system(
        state,
        user,
        &section,
        flash,
        None,
        q.api_path.unwrap_or_else(|| "status/".into()),
    )
    .await
}

async fn render_system(
    state: AppState,
    user: crate::auth::AuthenticatedUser,
    section: &str,
    flash: Option<(String, &str)>,
    api_result: Option<String>,
    api_path: String,
) -> Response {
    if let Err(e) = state.security.refresh_from_store(&state.store).await {
        tracing::warn!(error = %e, "Failed refreshing security settings before rendering /system");
    }
    let active_nav = match section {
        "guards" => "system_guards",
        "security" => "system_security",
        "domains" => "system_domains",
        "api" => "system_api",
        "audit" => "system_audit",
        _ => "system",
    };
    let nav = build_nav_context(&state, &user, active_nav, flash).await;
    let auth = user.upstream_auth();
    let domain = user.domain_opt();

    let (status_res, domains_res, guards_res, signing_res, audits_res) = tokio::join!(
        state.pulp.get_status_cached(&auth),
        state.pulp.list_domains(&auth),
        state.pulp.list_content_guards(domain, &auth),
        state.pulp.list_signing_services(domain, &auth),
        state.store.list_recent_audits(50),
    );
    let status = status_res.ok();
    let worker_count = status.as_ref().map(|s| s.online_workers.len()).unwrap_or(0);
    let content_app_count = status
        .as_ref()
        .map(|s| s.online_content_apps.len())
        .unwrap_or(0);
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
    let storage_used_human = status
        .as_ref()
        .map(|s| s.storage_used_human())
        .unwrap_or_else(|| "—".to_string());
    let versions = status.map(|s| s.versions).unwrap_or_default();
    let domains = domains_res
        .unwrap_or_default()
        .into_iter()
        .map(|d| SimpleRow {
            name: str_field(&d, "name"),
            detail: str_field(&d, "storage_class"),
            href: str_field(&d, "pulp_href"),
        })
        .collect();

    let content_guards = guards_res
        .unwrap_or_default()
        .into_iter()
        .map(|g| SimpleRow {
            name: str_field(&g, "name"),
            detail: str_field(&g, "description"),
            href: str_field(&g, "pulp_href"),
        })
        .collect();

    let signing_services = signing_res
        .unwrap_or_default()
        .into_iter()
        .map(|s| SimpleRow {
            name: str_field(&s, "name"),
            detail: str_field(&s, "pubkey_fingerprint"),
            href: str_field(&s, "pulp_href"),
        })
        .collect();

    let audits = audits_res.unwrap_or_default();
    let sec = state.security.current();
    let oidc_issuer = state.oidc.issuer_url().await.unwrap_or_default();
    let security = SecuritySettingsView::from_effective(
        &sec,
        user.is_admin,
        state.config.docker_token_private_key_path.is_some(),
    );

    HtmlTemplate(SystemTemplate {
        nav,
        active_section: section.to_string(),
        versions,
        worker_count,
        content_app_count,
        db_connected,
        redis_connected,
        storage_used_human,
        domains,
        content_guards,
        signing_services,
        audits,
        auth_mode: sec.pulp_auth_mode.as_str().to_string(),
        remote_user_header: sec.pulp_remote_user_header.clone(),
        oidc_enabled: sec.oidc_enabled,
        oidc_issuer,
        docker_gateway_enabled: sec.docker_gateway_enabled,
        docker_token_mode: sec.docker_token_mode.as_str().to_string(),
        db_backend: state.store.backend_name().to_string(),
        security,
        api_result,
        api_path,
    })
    .into_response()
}

pub async fn update_security_settings(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<UpdateSecurityForm>,
) -> AppResult<Response> {
    if !user.is_admin {
        return Err(AppError::Forbidden(
            "Administrator privileges are required to modify Realms & Auth settings.".into(),
        ));
    }
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    let auth_enable_basic_login = is_checked(form.auth_enable_basic_login.as_deref());
    let oidc_enabled = is_checked(form.oidc_enabled.as_deref());
    let auth_trust_proxy_headers = is_checked(form.auth_trust_proxy_headers.as_deref());
    let api_keys_enabled = is_checked(form.api_keys_enabled.as_deref());
    let docker_gateway_enabled = is_checked(form.docker_gateway_enabled.as_deref());
    let cookie_secure = is_checked(form.cookie_secure.as_deref());
    let oidc_auto_provision_user = is_checked(form.oidc_auto_provision_user.as_deref());
    let auth_allow_anonymous_browse = is_checked(form.auth_allow_anonymous_browse.as_deref());

    // Prevent accidental full admin lockout.
    if !auth_enable_basic_login && !oidc_enabled && !auth_trust_proxy_headers {
        return Ok(security_error_redirect(
            "At least one interactive login realm (Local Basic, OIDC, or Trusted Proxy SSO) must remain enabled to prevent admin lockout.",
        ));
    }

    let pulp_auth_mode = match PulpAuthMode::parse(&form.pulp_auth_mode) {
        Ok(m) => m,
        Err(e) => return Ok(security_error_redirect(&e.to_string())),
    };
    let docker_token_mode = match DockerTokenMode::parse(&form.docker_token_mode) {
        Ok(m) => m,
        Err(e) => return Ok(security_error_redirect(&e.to_string())),
    };

    let pulp_remote_user_header =
        match validate_header_name("Remote User Header", &form.pulp_remote_user_header) {
            Ok(h) => h,
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        };
    let pulp_proxy_shared_secret_header = match clean_opt(form.pulp_proxy_shared_secret_header) {
        Some(raw) => match validate_header_name("Pulp Shared Secret Header", &raw) {
            Ok(h) => Some(h),
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        },
        None => None,
    };

    let auth_trust_proxy_user_header =
        match validate_header_name("Proxy User Header", &form.auth_trust_proxy_user_header) {
            Ok(h) => h,
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        };
    let auth_trust_proxy_email_header =
        match validate_header_name("Proxy Email Header", &form.auth_trust_proxy_email_header) {
            Ok(h) => h,
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        };
    let auth_trust_proxy_groups_header =
        match validate_header_name("Proxy Groups Header", &form.auth_trust_proxy_groups_header) {
            Ok(h) => h,
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        };
    let auth_trust_proxy_secret_header = match clean_opt(form.auth_trust_proxy_secret_header) {
        Some(raw) => match validate_header_name("Proxy Shared Secret Header", &raw) {
            Ok(h) => Some(h),
            Err(e) => return Ok(security_error_redirect(&e.public_message())),
        },
        None => None,
    };

    let session_ttl_hours = match form.session_ttl_hours.trim().parse::<i64>() {
        Ok(v) if (1..=720).contains(&v) => v,
        _ => {
            return Ok(security_error_redirect(
                "Session TTL hours must be a whole number between 1 and 720.",
            ))
        }
    };
    let docker_token_ttl_seconds = match form.docker_token_ttl_seconds.trim().parse::<u64>() {
        Ok(v) if (60..=86_400).contains(&v) => v,
        _ => {
            return Ok(security_error_redirect(
                "Docker token TTL seconds must be between 60 and 86400.",
            ))
        }
    };

    let auth_proxy_logout_url = clean_opt(form.auth_proxy_logout_url);
    if let Some(ref u) = auth_proxy_logout_url {
        if !(u.starts_with('/') || u.starts_with("http://") || u.starts_with("https://")) {
            return Ok(security_error_redirect(
                "Proxy Logout URL must start with '/', 'http://', or 'https://'.",
            ));
        }
    }

    let _ = state.security.refresh_from_store(&state.store).await;
    let current = state.security.current();

    let oidc_issuer_url =
        clean_opt(form.oidc_issuer_url).map(|s| s.trim_end_matches('/').to_string());
    let oidc_client_id = clean_opt(form.oidc_client_id);
    let oidc_redirect_url = clean_opt(form.oidc_redirect_url)
        .unwrap_or_else(|| format!("{}/auth/oidc/callback", state.config.public_url));

    if oidc_enabled {
        let Some(ref iss) = oidc_issuer_url else {
            return Ok(security_error_redirect(
                "OIDC Issuer URL is required when OpenID Connect is enabled.",
            ));
        };
        match url::Url::parse(iss) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
            _ => {
                return Ok(security_error_redirect(
                    "OIDC Issuer URL must be a valid http:// or https:// URL.",
                ))
            }
        }
        if oidc_client_id.is_none() {
            return Ok(security_error_redirect(
                "OIDC Client ID is required when OpenID Connect is enabled.",
            ));
        }
        match url::Url::parse(&oidc_redirect_url) {
            Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => {}
            _ => {
                return Ok(security_error_redirect(
                    "OIDC Redirect URL must be a valid http:// or https:// URL.",
                ))
            }
        }
    }

    let pulp_proxy_shared_secret = resolve_secret(
        form.pulp_proxy_shared_secret,
        is_checked(form.clear_pulp_proxy_shared_secret.as_deref()),
        &current.pulp_proxy_shared_secret,
    );
    let auth_trust_proxy_secret = resolve_secret(
        form.auth_trust_proxy_secret,
        is_checked(form.clear_auth_trust_proxy_secret.as_deref()),
        &current.auth_trust_proxy_secret,
    );
    let oidc_client_secret = resolve_secret(
        form.oidc_client_secret,
        is_checked(form.clear_oidc_client_secret.as_deref()),
        &current.oidc_client_secret,
    );

    let mut oidc_scopes: Vec<String> = form
        .oidc_scopes
        .unwrap_or_default()
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if oidc_scopes.is_empty() {
        oidc_scopes = vec!["openid".into(), "profile".into(), "email".into()];
    } else if !oidc_scopes.iter().any(|s| s == "openid") {
        oidc_scopes.insert(0, "openid".to_string());
    }

    let oidc_admin_groups: Vec<String> = form
        .oidc_admin_groups
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();

    let realm_order = match form.realm_order.as_deref() {
        Some(raw) => normalize_realm_order(raw),
        None => current.realm_order.clone(),
    };

    let docker_service_name = clean_opt(Some(form.docker_service_name))
        .unwrap_or_else(|| state.config.docker_service_name.clone());
    let docker_token_issuer = clean_opt(Some(form.docker_token_issuer))
        .unwrap_or_else(|| state.config.docker_token_issuer.clone());

    let next = EffectiveSecuritySettings {
        realm_order,
        api_keys_enabled,
        pulp_auth_mode,
        pulp_remote_user_header,
        pulp_proxy_shared_secret_header,
        pulp_proxy_shared_secret,
        session_ttl_hours,
        cookie_secure,
        auth_enable_basic_login,
        auth_trust_proxy_headers,
        auth_trust_proxy_user_header,
        auth_trust_proxy_email_header,
        auth_trust_proxy_groups_header,
        auth_trust_proxy_secret_header,
        auth_trust_proxy_secret,
        auth_proxy_logout_url,
        auth_allow_anonymous_browse,
        oidc_enabled,
        oidc_issuer_url,
        oidc_client_id,
        oidc_client_secret,
        oidc_redirect_url,
        oidc_scopes,
        oidc_username_claim: clean_opt(form.oidc_username_claim)
            .unwrap_or_else(|| "preferred_username".to_string()),
        oidc_groups_claim: clean_opt(form.oidc_groups_claim)
            .unwrap_or_else(|| "groups".to_string()),
        oidc_admin_groups,
        oidc_auto_provision_user,
        oidc_button_label: clean_opt(form.oidc_button_label)
            .unwrap_or_else(|| "Sign in with OIDC / SSO".to_string()),
        docker_gateway_enabled,
        docker_service_name,
        docker_token_mode,
        docker_token_issuer,
        docker_token_ttl_seconds,
        has_db_override: true,
        updated_by: None,
        updated_at: None,
    };

    state
        .security
        .save_override(&state.store, next.clone(), &user.pulp_username)
        .await?;
    state.oidc.invalidate_cache().await;

    record_audit_bg(
        &state,
        &user,
        "security:update",
        "/system?section=security",
        "ok",
        Some(format!(
            "auth_mode={} oidc={} proxy={} basic={} api_keys={} docker={} anon={}",
            next.pulp_auth_mode.as_str(),
            next.oidc_enabled,
            next.auth_trust_proxy_headers,
            next.auth_enable_basic_login,
            next.api_keys_enabled,
            next.docker_gateway_enabled,
            next.auth_allow_anonymous_browse
        )),
    )
    .await;

    Ok(Redirect::to(
        "/system?section=security&msg=Realms+and+authentication+settings+saved",
    )
    .into_response())
}

pub async fn test_oidc_discovery(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<TestOidcForm>,
) -> AppResult<Response> {
    if !user.is_admin {
        return Err(AppError::Forbidden(
            "Administrator privileges are required to test OIDC discovery.".into(),
        ));
    }
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    let is_htmx = headers.get("hx-request").is_some();
    let issuer = match form.oidc_issuer_url {
        Some(raw) => raw.trim().to_string(),
        None => {
            let _ = state.security.refresh_from_store(&state.store).await;
            state
                .security
                .current()
                .oidc_issuer_url
                .clone()
                .unwrap_or_default()
        }
    };

    match state.oidc.test_discovery(&issuer).await {
        Ok(msg) => {
            if is_htmx {
                Ok(Html(format!(
                    r#"<div class="alert alert-success" style="margin-bottom:0;">{}</div>"#,
                    html_escape(&msg)
                ))
                .into_response())
            } else {
                Ok(Redirect::to(&format!(
                    "/system?section=security&msg={}",
                    urlencoding::encode(&msg)
                ))
                .into_response())
            }
        }
        Err(e) => {
            let msg = e.public_message();
            if is_htmx {
                Ok(Html(format!(
                    r#"<div class="alert alert-error" style="margin-bottom:0;">{}</div>"#,
                    html_escape(&msg)
                ))
                .into_response())
            } else {
                Ok(security_error_redirect(&msg))
            }
        }
    }
}

pub async fn reset_security_settings(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<ResetSecurityForm>,
) -> AppResult<Response> {
    if !user.is_admin {
        return Err(AppError::Forbidden(
            "Administrator privileges are required to reset Realms & Auth settings.".into(),
        ));
    }
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;

    state.security.reset_to_defaults(&state.store).await?;
    state.oidc.invalidate_cache().await;

    record_audit_bg(
        &state,
        &user,
        "security:reset",
        "/system?section=security",
        "ok",
        Some("restored env defaults".to_string()),
    )
    .await;

    Ok(Redirect::to(
        "/system?section=security&msg=Restored+environment+default+security+settings",
    )
    .into_response())
}

pub async fn create_domain(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateDomainForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let storage_class = form
        .storage_class
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("pulpcore.app.models.storage.FileSystem");
    let storage_settings: Value = match form.storage_settings.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(raw) => serde_json::from_str(raw)
            .map_err(|e| AppError::BadRequest(format!("Invalid storage_settings JSON: {e}")))?,
        None => json!({ "location": format!("/var/lib/pulp/media/{}", form.name.trim()) }),
    };
    let payload = json!({
        "name": form.name.trim(),
        "description": form.description.as_deref().unwrap_or("").trim(),
        "storage_class": storage_class,
        "storage_settings": storage_settings,
    });
    state
        .pulp
        .post_json::<Value>("domains/", None, &user.upstream_auth(), &payload)
        .await?;
    record_audit_bg(&state, &user, "domain:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/system?msg=Domain+created").into_response())
}

pub async fn create_content_guard(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateGuardForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let mut payload = json!({ "name": form.name.trim() });
    let path = match form.guard_type.as_str() {
        "header" => {
            if let Some(hn) = form.header_name.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["header_name"] = json!(hn.trim());
            }
            if let Some(hv) = form.header_value.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["header_value"] = json!(hv.trim());
            }
            "contentguards/core/header/"
        }
        "content_redirect" => "contentguards/core/content_redirect/",
        _ => "contentguards/core/rbac/",
    };
    state
        .pulp
        .post_json::<Value>(path, user.domain_opt(), &user.upstream_auth(), &payload)
        .await?;
    record_audit_bg(&state, &user, "contentguard:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/system?msg=Content+guard+created").into_response())
}

#[derive(Deserialize)]
pub struct RefreshPluginsForm {
    pub _csrf: Option<String>,
}

pub async fn refresh_plugins(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<RefreshPluginsForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state.pulp.invalidate_plugin_cache().await;
    state.pulp.invalidate_enriched_cache().await;
    let auth = user.upstream_auth();
    let _ = state.pulp.plugins(&auth).await;
    // Re-warm the enriched cache
    tokio::spawn({
        let pulp = state.pulp.clone();
        let public_url = state.config.public_url.clone();
        let docker_host = state.config.docker_registry_host();
        async move {
            let _ = pulp.cached_enriched_repos(&public_url, &docker_host).await;
        }
    });
    Ok(Redirect::to("/system?msg=Plugin+discovery+cache+refreshed").into_response())
}

pub async fn raw_api_console(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<RawApiForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let path = form.path.trim().trim_start_matches('/');
    if path.contains("..") {
        return Err(AppError::BadRequest("Invalid API path".into()));
    }
    let auth = user.upstream_auth();
    let domain = user.domain_opt();
    let result = match form.method.to_ascii_uppercase().as_str() {
        "POST" => {
            let body: Value = match form.body.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(s) => serde_json::from_str(s)
                    .map_err(|e| AppError::BadRequest(format!("Invalid JSON body: {e}")))?,
                None => json!({}),
            };
            state.pulp.post_json::<Value>(path, domain, &auth, &body).await
        }
        "DELETE" => state
            .pulp
            .delete_path(path, domain, &auth)
            .await
            .map(|t| json!({ "deleted": true, "task": t })),
        _ => state.pulp.get_json::<Value>(path, domain, &auth).await,
    };

    let formatted = match result {
        Ok(val) => serde_json::to_string_pretty(&val).unwrap_or_default(),
        Err(e) => format!("ERROR: {e}"),
    };
    Ok(render_system(state, user, "api", None, Some(formatted), path.to_string()).await)
}

pub async fn client_setup_page(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
) -> Response {
    let nav = build_nav_context(&state, &user, "client_setup", None).await;
    let sec = state.security.current();
    HtmlTemplate(ClientSetupTemplate {
        nav,
        docker_service: sec.docker_service_name.clone(),
        oidc_enabled: sec.oidc_enabled,
    })
    .into_response()
}

fn is_checked(val: Option<&str>) -> bool {
    matches!(
        val.map(str::trim),
        Some("on") | Some("true") | Some("1") | Some("yes")
    )
}

fn clean_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn resolve_secret(
    submitted: Option<String>,
    clear: bool,
    existing: &Option<String>,
) -> Option<String> {
    if clear {
        return None;
    }
    match clean_opt(submitted) {
        Some(new_val) => Some(new_val),
        None => existing.clone(),
    }
}

fn security_error_redirect(msg: &str) -> Response {
    Redirect::to(&format!(
        "/system?section=security&kind=error&msg={}",
        urlencoding::encode(msg)
    ))
    .into_response()
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}
