use axum::extract::{Path, Request, State};
use axum::http::Method;
use axum::response::Response;
use futures_util::TryStreamExt;

use crate::auth::{resolve_api_caller, Scope};
use crate::error::AppError;
use crate::proxy::api_proxy::{
    build_streaming_response, copy_proxy_request_headers, has_path_traversal,
};
use crate::pulp::auth_strategy::apply_upstream_auth;
use crate::AppState;

pub async fn proxy_pulp_content(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    proxy_content_prefix(state, format!("pulp/content/{path}"), req).await
}

pub async fn proxy_pulp_cargo(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    proxy_content_prefix(state, format!("pulp/cargo/{path}"), req).await
}

pub async fn proxy_pulp_pypi(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    proxy_content_prefix(state, format!("pypi/{path}"), req).await
}

async fn proxy_content_prefix(state: AppState, target_path: String, req: Request) -> Response {
    if has_path_traversal(&target_path) {
        return AppError::BadRequest("Path traversal is not allowed".into()).into_json_response();
    }

    let method = req.method().clone();
    let required_scope = if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        Scope::ContentRead
    } else {
        Scope::ContentWrite
    };

    // Content routes allow anonymous requests (for public APT/PyPI/Maven/Cargo repos),
    // while validating and translating any supplied API key, session cookie, or Basic auth.
    let maybe_caller = match resolve_api_caller(&state, req.headers(), Some(required_scope)).await {
        Ok(c) => c,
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

    if let Some(caller) = maybe_caller {
        let sec = state.security.current();
        copy_proxy_request_headers(&parts.headers, &mut upstream_req, false);
        upstream_req = apply_upstream_auth(&state.config, &sec, upstream_req, &caller.upstream_auth());
    } else {
        // Keep Authorization header intact in case a native Cargo/token header is sent directly to Pulp.
        copy_proxy_request_headers(&parts.headers, &mut upstream_req, true);
    }

    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let stream = body
            .into_data_stream()
            .map_err(std::io::Error::other);
        upstream_req = upstream_req.body(reqwest::Body::wrap_stream(stream));
    }

    match upstream_req.send().await {
        Ok(resp) => build_streaming_response(resp, &state.config.pulp_url, &state.config.public_url),
        Err(e) => AppError::Upstream(502, format!("Content proxy error: {e}")).into_json_response(),
    }
}
