use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;

use crate::auth::{resolve_api_caller, Scope};
use crate::db::NewAuditLog;
use crate::error::AppError;
use crate::pulp::auth_strategy::apply_upstream_auth;
use crate::AppState;

pub async fn proxy_pulp_api(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    let target_path = format!("pulp/api/v3/{path}");
    handle_api_proxy(state, target_path, req).await
}

pub async fn proxy_pulp_domain_api(
    State(state): State<AppState>,
    Path((domain, path)): Path<(String, String)>,
    req: Request,
) -> Response {
    if !is_safe_path_segment(&domain) {
        return AppError::BadRequest("Invalid domain segment".into()).into_json_response();
    }
    let target_path = format!("pulp/{domain}/api/v3/{path}");
    handle_api_proxy(state, target_path, req).await
}

pub async fn proxy_api_pulp_alias(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    let target_path = format!("pulp/api/v3/{path}");
    handle_api_proxy(state, target_path, req).await
}

async fn handle_api_proxy(state: AppState, target_path: String, req: Request) -> Response {
    if has_path_traversal(&target_path) {
        return AppError::BadRequest("Path traversal is not allowed".into()).into_json_response();
    }

    let method = req.method().clone();
    let required_scope = if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        Scope::ApiRead
    } else {
        Scope::ApiWrite
    };

    let caller = match resolve_api_caller(&state, req.headers(), Some(required_scope)).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            return AppError::Unauthorized(
                "Authenticate with a Bearer/X-API-Key token, Basic credentials, or UI session".into(),
            )
            .into_json_response();
        }
        Err(err) => return err.into_json_response(),
    };

    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let upstream_url = format!("{}/{}{}", state.config.pulp_url, target_path, query);

    let (parts, body) = req.into_parts();
    let mut upstream_req = state
        .pulp
        .http_client()
        .request(method.clone(), &upstream_url);

    // Copy safe headers except hop-by-hop, host, cookie, and authorization (replaced by upstream auth strategy).
    copy_proxy_request_headers(&parts.headers, &mut upstream_req, false);

    let sec = state.security.current();
    let upstream_auth = caller.upstream_auth();
    upstream_req = apply_upstream_auth(&state.config, &sec, upstream_req, &upstream_auth);

    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let stream = body
            .into_data_stream()
            .map_err(std::io::Error::other);
        upstream_req = upstream_req.body(reqwest::Body::wrap_stream(stream));
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(e) => {
            return AppError::Upstream(502, format!("Upstream Pulp request failed: {e}"))
                .into_json_response();
        }
    };

    let status = upstream_resp.status();

    // Audit mutating API proxy calls asynchronously.
    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let store = state.store.clone();
        let actor = caller.pulp_username.clone();
        let source = caller.auth_source.clone();
        let action = format!("proxy:{}", method.as_str());
        let resource = format!("/{target_path}");
        let st_str = status.as_u16().to_string();
        tokio::spawn(async move {
            let _ = store
                .record_audit(NewAuditLog {
                    actor_username: actor,
                    auth_source: source,
                    action,
                    resource,
                    status: st_str,
                    details: None,
                })
                .await;
        });
    }

    build_streaming_response(upstream_resp, &state.config.pulp_url, &state.config.public_url)
}

pub fn has_path_traversal(path: &str) -> bool {
    path.contains('\0')
        || path.contains('\\')
        || path.split('/').any(|seg| seg == "..")
        || path.to_ascii_lowercase().contains("%2e%2e")
}

pub fn is_safe_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.contains('/')
        && !seg.contains('\\')
        && seg != "."
        && seg != ".."
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn copy_proxy_request_headers(
    incoming: &HeaderMap,
    outgoing: &mut reqwest::RequestBuilder,
    keep_authorization: bool,
) {
    let mut req_builder = std::mem::replace(
        outgoing,
        reqwest::Client::new().get("http://localhost"), // overwritten below
    );
    for (name, value) in incoming.iter() {
        if is_hop_by_hop(name) || name == HOST || name == COOKIE {
            continue;
        }
        if name == AUTHORIZATION && !keep_authorization {
            continue;
        }
        // Never let external callers spoof the trusted remote user header.
        if name.as_str().eq_ignore_ascii_case("x-remote-user")
            || name.as_str().eq_ignore_ascii_case("remote-user")
        {
            continue;
        }
        req_builder = req_builder.header(name.clone(), value.clone());
    }
    *outgoing = req_builder;
}

pub fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str().to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

pub fn build_streaming_response(
    upstream: reqwest::Response,
    pulp_url: &str,
    public_url: &str,
) -> Response {
    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);

    for (name, value) in upstream.headers().iter() {
        if is_hop_by_hop(name) {
            continue;
        }
        if name.as_str().eq_ignore_ascii_case("location") {
            if let Ok(loc) = value.to_str() {
                let rewritten = rewrite_origin(loc, pulp_url, public_url);
                if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                    builder = builder.header(name.clone(), hv);
                    continue;
                }
            }
        }
        if name.as_str().eq_ignore_ascii_case("www-authenticate") {
            if let Ok(val) = value.to_str() {
                let rewritten = rewrite_www_authenticate_realm(val, pulp_url, public_url);
                if let Ok(hv) = HeaderValue::from_str(&rewritten) {
                    builder = builder.header(name.clone(), hv);
                    continue;
                }
            }
        }
        builder = builder.header(name.clone(), value.clone());
    }

    // Ensure Content-Type is preserved nicely when upstream sends it
    let _ = CONTENT_TYPE;

    let stream = upstream
        .bytes_stream()
        .map_err(std::io::Error::other);
    let body = Body::from_stream(stream);
    builder
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub fn rewrite_origin(location: &str, pulp_url: &str, public_url: &str) -> String {
    let pulp_trimmed = pulp_url.trim_end_matches('/');
    let pub_trimmed = public_url.trim_end_matches('/');
    if let Some(rest) = location.strip_prefix(pulp_trimmed) {
        format!("{pub_trimmed}{rest}")
    } else {
        location.to_string()
    }
}

pub fn rewrite_www_authenticate_realm(header: &str, _pulp_url: &str, public_url: &str) -> String {
    let target_realm = format!("{}/token/", public_url.trim_end_matches('/'));
    if let Some(start) = header.find("realm=\"") {
        let after_key = start + "realm=\"".len();
        if let Some(end_rel) = header[after_key..].find('"') {
            let end = after_key + end_rel;
            return format!("{}realm=\"{target_realm}\"{}", &header[..start], &header[end + 1..]);
        }
    }
    header.to_string()
}
