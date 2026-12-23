use std::collections::HashMap;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use futures_util::TryStreamExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::auth::{
    authenticate_api_key, check_docker_scopes, looks_like_api_key, parse_basic_auth,
};
use crate::config::DockerTokenMode;
use crate::db::NewAuditLog;
use crate::proxy::api_proxy::{
    build_streaming_response, copy_proxy_request_headers, has_path_traversal,
};
use crate::pulp::auth_strategy::apply_upstream_auth;
use crate::pulp::UpstreamAuth;
use crate::AppState;

const DOCKER_API_VERSION_HEADER: &str = "docker-distribution-api-version";
const DOCKER_API_VERSION_VALUE: &str = "registry/2.0";

/// Docker Registry V2 ping/version check endpoint (`GET /v2/`).
pub async fn docker_v2_base(State(state): State<AppState>, req: Request) -> Response {
    state.security.maybe_refresh(&state.store).await;
    let sec = state.security.current();
    if !sec.docker_gateway_enabled {
        return (StatusCode::NOT_FOUND, "Docker gateway is disabled").into_response();
    }

    let auth_header = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    // If no Authorization header was sent, immediately issue the standard Bearer challenge
    // pointing Docker clients to our middleware `/token/` endpoint.
    let Some(auth_val) = auth_header else {
        return docker_unauthorized_challenge(&state);
    };

    // Forward the Bearer token check to Pulp `/v2/`
    let upstream_url = format!("{}/v2/", state.config.pulp_url);
    let mut upstream_req = state
        .pulp
        .http_client()
        .get(&upstream_url)
        .header(AUTHORIZATION, auth_val);

    // If caller sent Basic auth with a `pui_` API key directly to `/v2/`, validate and translate.
    if let Some((username, password)) = parse_basic_auth(req.headers()) {
        if looks_like_api_key(&password) {
            if !sec.api_keys_enabled {
                return docker_unauthorized_challenge(&state);
            }
            match authenticate_api_key(&state.store, &password, None, Some(&username)).await {
                Ok(key) => {
                    // Build upstream request without the raw API key Authorization header.
                    upstream_req = state.pulp.http_client().get(&upstream_url);
                    upstream_req = apply_upstream_auth(
                        &state.config,
                        &sec,
                        upstream_req,
                        &UpstreamAuth::UserContext {
                            username: key.pulp_username,
                            basic_password: None,
                        },
                    );
                }
                Err(_) => return docker_unauthorized_challenge(&state),
            }
        }
    }

    match upstream_req.send().await {
        Ok(resp) => {
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                return docker_unauthorized_challenge(&state);
            }
            let mut out = build_streaming_response(resp, &state.config.pulp_url, &state.config.public_url);
            out.headers_mut().insert(
                DOCKER_API_VERSION_HEADER,
                HeaderValue::from_static(DOCKER_API_VERSION_VALUE),
            );
            out
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "errors": [{ "code": "UNAVAILABLE", "message": format!("Upstream Pulp registry unreachable: {e}") }] })),
        )
            .into_response(),
    }
}

/// Docker Registry V2 wildcard proxy (`/v2/{*path}`), streaming blobs & manifests with zero buffering.
pub async fn docker_v2_proxy(
    State(state): State<AppState>,
    Path(path): Path<String>,
    req: Request,
) -> Response {
    state.security.maybe_refresh(&state.store).await;
    let sec = state.security.current();
    if !sec.docker_gateway_enabled {
        return (StatusCode::NOT_FOUND, "Docker gateway is disabled").into_response();
    }
    if has_path_traversal(&path) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "errors": [{ "code": "NAME_INVALID", "message": "Invalid registry path" }] })),
        )
            .into_response();
    }

    let method = req.method().clone();
    let query = req
        .uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let upstream_url = format!("{}/v2/{}{}", state.config.pulp_url, path, query);

    let (parts, body) = req.into_parts();
    let mut upstream_req = state
        .pulp
        .http_client()
        .request(method.clone(), &upstream_url);

    // Check if caller accidentally passed a `pui_` API key as Basic Auth instead of Bearer token.
    let mut translated_basic = false;
    if let Some((username, password)) = parse_basic_auth(&parts.headers) {
        if looks_like_api_key(&password) {
            if !sec.api_keys_enabled {
                return docker_unauthorized_challenge(&state);
            }
            match authenticate_api_key(&state.store, &password, None, Some(&username)).await {
                Ok(key) => {
                    copy_proxy_request_headers(&parts.headers, &mut upstream_req, false);
                    upstream_req = apply_upstream_auth(
                        &state.config,
                        &sec,
                        upstream_req,
                        &UpstreamAuth::UserContext {
                            username: key.pulp_username,
                            basic_password: None,
                        },
                    );
                    translated_basic = true;
                }
                Err(_) => return docker_unauthorized_challenge(&state),
            }
        }
    }

    if !translated_basic {
        // Preserve Bearer JWT issued by `/token/` (or native Basic auth).
        copy_proxy_request_headers(&parts.headers, &mut upstream_req, true);
    }

    if !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let stream = body
            .into_data_stream()
            .map_err(std::io::Error::other);
        upstream_req = upstream_req.body(reqwest::Body::wrap_stream(stream));
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "errors": [{ "code": "UNAVAILABLE", "message": format!("Registry upstream error: {e}") }] })),
            )
                .into_response();
        }
    };

    if upstream_resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        let mut resp = build_streaming_response(upstream_resp, &state.config.pulp_url, &state.config.public_url);
        let challenge = format!(
            "Bearer realm=\"{}/token/\",service=\"{}\"",
            state.config.public_url.trim_end_matches('/'),
            sec.docker_service_name
        );
        if let Ok(hv) = HeaderValue::from_str(&challenge) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, hv);
        }
        resp.headers_mut().insert(
            DOCKER_API_VERSION_HEADER,
            HeaderValue::from_static(DOCKER_API_VERSION_VALUE),
        );
        return resp;
    }

    let mut resp = build_streaming_response(upstream_resp, &state.config.pulp_url, &state.config.public_url);
    resp.headers_mut().insert(
        DOCKER_API_VERSION_HEADER,
        HeaderValue::from_static(DOCKER_API_VERSION_VALUE),
    );
    resp
}

/// Docker Registry V2 Token Authentication endpoint (`GET /token/` & `POST /token/`).
/// Supports:
/// - `docker login -u <pulp_username> -p <pui_api_key>` (or `-u _token -p <pui_api_key>`)
/// - `docker login -u <pulp_username> -p <pulp_password>` (forwarded to Pulp)
/// - Anonymous token requests for public repositories
pub async fn docker_token_endpoint(State(state): State<AppState>, req: Request) -> Response {
    state.security.maybe_refresh(&state.store).await;
    let sec = state.security.current();
    if !sec.docker_gateway_enabled {
        return (StatusCode::NOT_FOUND, "Docker gateway is disabled").into_response();
    }

    let query_raw = req.uri().query().unwrap_or("").to_string();
    let mut scopes = parse_multi_query_param(&query_raw, "scope");
    let mut service = parse_single_query_param(&query_raw, "service")
        .unwrap_or_else(|| sec.docker_service_name.clone());
    let mut account = parse_single_query_param(&query_raw, "account");

    let mut creds = parse_basic_auth(req.headers());
    let is_post = req.method() == Method::POST;

    // Parse OAuth2 POST form payload (`docker login` / `buildx` / `skopeo` sometimes POST to `/token/`).
    if is_post {
        if let Ok(bytes) = axum::body::to_bytes(req.into_body(), 64 * 1024).await {
            if let Ok(form_str) = std::str::from_utf8(&bytes) {
                let extra_scopes = parse_multi_query_param(form_str, "scope");
                scopes.extend(extra_scopes);
                if let Some(svc) = parse_single_query_param(form_str, "service") {
                    service = svc;
                }
                if let (Some(u), Some(p)) = (
                    parse_single_query_param(form_str, "username"),
                    parse_single_query_param(form_str, "password"),
                ) {
                    creds = Some((u, p));
                } else if let Some(refresh) = parse_single_query_param(form_str, "refresh_token") {
                    if looks_like_api_key(&refresh) {
                        creds = Some(("_token".to_string(), refresh));
                    }
                }
                if account.is_none() {
                    account = parse_single_query_param(form_str, "username");
                }
            }
        }
    }

    let mut resolved_username: Option<String> = None;
    let mut auth_source = "anonymous";
    let mut native_basic: Option<(String, String)> = None;

    if let Some((user, pass)) = creds {
        if looks_like_api_key(&pass) {
            if !sec.api_keys_enabled {
                audit_docker_token(&state, &user, "api_key", &scopes, "disabled").await;
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "errors": [{
                            "code": "UNAUTHORIZED",
                            "message": "API Key authentication realm is disabled"
                        }]
                    })),
                )
                    .into_response();
            }
            let key = match authenticate_api_key(&state.store, &pass, None, Some(&user)).await {
                Ok(k) => k,
                Err(err) => {
                    audit_docker_token(&state, &user, "api_key", &scopes, "denied").await;
                    return (
                        err.status_code(),
                        Json(json!({
                            "errors": [{
                                "code": "UNAUTHORIZED",
                                "message": err.public_message()
                            }]
                        })),
                    )
                        .into_response();
                }
            };

            if !check_docker_scopes(&key, &scopes) {
                audit_docker_token(&state, &key.pulp_username, "api_key", &scopes, "forbidden")
                    .await;
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "errors": [{
                            "code": "DENIED",
                            "message": "API key does not have required docker scope (docker:pull / docker:push)"
                        }]
                    })),
                )
                    .into_response();
            }

            resolved_username = Some(key.pulp_username);
            auth_source = "api_key";
        } else {
            native_basic = Some((user.clone(), pass));
            resolved_username = Some(user);
            auth_source = "basic";
        }
    }

    let actor_label = resolved_username
        .as_deref()
        .or(account.as_deref())
        .unwrap_or("anonymous")
        .to_string();

    // Local JWT signing mode (useful when middleware owns the ES256/RS256 token keypair).
    if sec.docker_token_mode == DockerTokenMode::LocalSign {
        match sign_local_docker_token(&state, &actor_label, &service, &scopes) {
            Ok(token_resp) => {
                audit_docker_token(&state, &actor_label, auth_source, &scopes, "ok:local").await;
                return (StatusCode::OK, Json(token_resp)).into_response();
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to locally sign Docker JWT token");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "errors": [{ "code": "UNKNOWN", "message": "Token signing failed" }] })),
                )
                    .into_response();
            }
        }
    }

    // Default: proxy token request to Pulp `/token/` under the resolved Pulp identity.
    let mut token_url = format!("{}/token/", state.config.pulp_url);
    if !query_raw.is_empty() {
        token_url.push('?');
        token_url.push_str(&query_raw);
    } else if !service.is_empty() || !scopes.is_empty() {
        let mut qs = vec![format!("service={}", urlencoding::encode(&service))];
        for sc in &scopes {
            qs.push(format!("scope={}", urlencoding::encode(sc)));
        }
        if let Some(ref u) = resolved_username {
            qs.push(format!("account={}", urlencoding::encode(u)));
        }
        token_url.push('?');
        token_url.push_str(&qs.join("&"));
    }

    let mut upstream_req = state.pulp.http_client().get(&token_url);
    if let Some((u, p)) = native_basic {
        upstream_req = upstream_req.basic_auth(u, Some(p));
    } else if let Some(ref u) = resolved_username {
        upstream_req = apply_upstream_auth(
            &state.config,
            &sec,
            upstream_req,
            &UpstreamAuth::UserContext {
                username: u.clone(),
                basic_password: None,
            },
        );
    }

    let upstream_resp = match upstream_req.send().await {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "errors": [{ "code": "UNAVAILABLE", "message": format!("Pulp token server unreachable: {e}") }] })),
            )
                .into_response();
        }
    };

    let status = upstream_resp.status();
    audit_docker_token(
        &state,
        &actor_label,
        auth_source,
        &scopes,
        &status.as_u16().to_string(),
    )
    .await;

    let body_bytes = upstream_resp.bytes().await.unwrap_or_default();
    Response::builder()
        .status(StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY))
        .header("content-type", "application/json")
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn docker_unauthorized_challenge(state: &AppState) -> Response {
    let sec = state.security.current();
    let challenge = format!(
        "Bearer realm=\"{}/token/\",service=\"{}\"",
        state.config.public_url.trim_end_matches('/'),
        sec.docker_service_name
    );
    (
        StatusCode::UNAUTHORIZED,
        [
            (DOCKER_API_VERSION_HEADER, DOCKER_API_VERSION_VALUE.to_string()),
            ("www-authenticate", challenge),
        ],
        Json(json!({
            "errors": [{
                "code": "UNAUTHORIZED",
                "message": "authentication required"
            }]
        })),
    )
        .into_response()
}

async fn audit_docker_token(
    state: &AppState,
    actor: &str,
    auth_source: &str,
    scopes: &[String],
    status: &str,
) {
    let store = state.store.clone();
    let actor = actor.to_string();
    let source = auth_source.to_string();
    let scope_str = if scopes.is_empty() {
        "login".to_string()
    } else {
        scopes.join(" ")
    };
    let st = status.to_string();
    tokio::spawn(async move {
        let _ = store
            .record_audit(NewAuditLog {
                actor_username: actor,
                auth_source: source,
                action: "docker:token".to_string(),
                resource: scope_str,
                status: st,
                details: None,
            })
            .await;
    });
}

#[derive(Serialize)]
struct DockerAccessEntry {
    #[serde(rename = "type")]
    resource_type: String,
    name: String,
    actions: Vec<String>,
}

#[derive(Serialize)]
struct DockerJwtClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    nbf: i64,
    iat: i64,
    jti: String,
    access: Vec<DockerAccessEntry>,
}

#[derive(Serialize, Deserialize)]
pub struct DockerTokenResponse {
    pub token: String,
    pub access_token: String,
    pub expires_in: u64,
    pub issued_at: String,
}

fn sign_local_docker_token(
    state: &AppState,
    subject: &str,
    service: &str,
    scopes: &[String],
) -> anyhow::Result<DockerTokenResponse> {
    let key_path = state
        .config
        .docker_token_private_key_path
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("DOCKER_TOKEN_PRIVATE_KEY_PATH is not configured"))?;
    let pem_bytes = std::fs::read(key_path)?;

    let (alg, encoding_key) = if let Ok(k) = EncodingKey::from_ec_pem(&pem_bytes) {
        (Algorithm::ES256, k)
    } else {
        (Algorithm::RS256, EncodingKey::from_rsa_pem(&pem_bytes)?)
    };

    let sec = state.security.current();
    let now = Utc::now();
    let ttl = sec.docker_token_ttl_seconds;
    let exp = now + Duration::seconds(ttl as i64);

    let access = scopes
        .iter()
        .filter_map(|raw| {
            let mut it = raw.splitn(2, ':');
            let resource_type = it.next()?.to_string();
            let rest = it.next()?;
            let (name, actions_str) = rest.rsplit_once(':')?;
            let actions = actions_str
                .split(',')
                .map(|a| a.trim().to_string())
                .filter(|a| !a.is_empty())
                .collect();
            Some(DockerAccessEntry {
                resource_type,
                name: name.to_string(),
                actions,
            })
        })
        .collect();

    let claims = DockerJwtClaims {
        iss: sec.docker_token_issuer.clone(),
        sub: subject.to_string(),
        aud: service.to_string(),
        exp: exp.timestamp(),
        nbf: now.timestamp(),
        iat: now.timestamp(),
        jti: Uuid::new_v4().to_string(),
        access,
    };

    let mut header = Header::new(alg);
    header.typ = Some("JWT".to_string());
    let token = encode(&header, &claims, &encoding_key)?;

    Ok(DockerTokenResponse {
        token: token.clone(),
        access_token: token,
        expires_in: ttl,
        issued_at: now.to_rfc3339(),
    })
}

fn parse_multi_query_param(qs: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                if let Ok(decoded) = urlencoding::decode(&v.replace('+', " ")) {
                    if !decoded.is_empty() {
                        out.push(decoded.into_owned());
                    }
                }
            }
        }
    }
    out
}

fn parse_single_query_param(qs: &str, key: &str) -> Option<String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if let Ok(decoded) = urlencoding::decode(&v.replace('+', " ")) {
                map.entry(k.to_string()).or_insert_with(|| decoded.into_owned());
            }
        }
    }
    map.remove(key).filter(|s| !s.is_empty())
}
