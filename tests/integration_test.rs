use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use pulp_ui::auth::crypto::{decrypt_string, encrypt_string};
use pulp_ui::auth::api_keys::verify_api_key_hash;
use pulp_ui::auth::{extract_prefix, generate_api_key};
use pulp_ui::config::{Config, PulpAuthMode};
use pulp_ui::db::Store;
use pulp_ui::pulp::{
    build_content_tree, content_to_view, discover_plugins, generate_maven_pom_xml,
    infer_extension_from_filename, maven_asset_filename, maven_asset_relative_path,
    maven_relative_path, parse_pom_coordinates,
};
use pulp_ui::{build_router, AppState};
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

fn init_crypto() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

// =========================================================================
// Mock Pulp 3 Server
// =========================================================================

#[derive(Default)]
struct MockPulpState {
    base_url: String,
    users: Vec<Value>,
    user_roles: HashMap<String, Vec<Value>>,
    groups: Vec<Value>,
    group_users: HashMap<String, Vec<String>>,
    roles: Vec<Value>,
    repos: Vec<Value>,
    remotes: Vec<Value>,
    distributions: Vec<Value>,
    artifacts: Vec<Value>,
    content_units: Vec<Value>,
    uploads: HashMap<String, Vec<u8>>,
    tasks: HashMap<String, Value>,
    seen_remote_users: Vec<String>,
    seen_proxy_secrets: Vec<String>,
    chunked_upload_count: usize,
    modify_repo_calls: Vec<Vec<String>>,
    status_calls: usize,
    openapi_calls: usize,
    repo_list_calls: usize,
    dist_list_calls: usize,
    fail_openapi_500: bool,
    restrict_maven_list: bool,
    sync_calls: Vec<(String, Value, Option<String>)>,
}

async fn start_mock_pulp() -> (String, Arc<Mutex<MockPulpState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let state = Arc::new(Mutex::new(MockPulpState {
        base_url: base_url.clone(),
        users: vec![json!({
            "pulp_href": "/pulp/api/v3/users/1/",
            "id": 1,
            "username": "admin",
            "first_name": "Pulp",
            "last_name": "Admin",
            "email": "admin@example.com",
            "is_staff": true,
            "is_active": true,
            "is_superuser": true
        })],
        roles: vec![json!({
            "pulp_href": "/pulp/api/v3/roles/r-admin/",
            "name": "core.admin",
            "description": "Full admin",
            "permissions": ["core.view_user"],
            "locked": true
        })],
        groups: vec![json!({
            "pulp_href": "/pulp/api/v3/groups/g-1/",
            "name": "engineers"
        })],
        repos: vec![
            json!({
                "pulp_href": "/pulp/api/v3/repositories/file/file/repo-1/",
                "name": "starter-files",
                "description": "Initial file repo",
                "latest_version_href": "/pulp/api/v3/repositories/file/file/repo-1/versions/1/"
            }),
            json!({
                "pulp_href": "/pulp/api/v3/repositories/maven/maven/mvn-1/",
                "name": "maven-releases",
                "description": "Hosted Maven releases",
                "latest_version_href": "/pulp/api/v3/repositories/maven/maven/mvn-1/versions/1/"
            }),
        ],
        distributions: vec![json!({
            "pulp_href": "/pulp/api/v3/distributions/maven/maven/dist-mvn-1/",
            "name": "maven-releases",
            "base_path": "maven-releases",
            "base_url": format!("{base_url}/pulp/content/maven-releases/"),
            "repository": "/pulp/api/v3/repositories/maven/maven/mvn-1/",
            "private": false
        })],
        artifacts: vec![json!({
            "pulp_href": "/pulp/api/v3/artifacts/art-1/",
            "size": 4096,
            "md5": "098f6bcd4621d373cade4e832627b4f6",
            "sha1": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
            "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "sha512": "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
            "pulp_created": "2026-12-20T00:00:00Z"
        })],
        content_units: vec![
            json!({
                "pulp_href": "/pulp/api/v3/content/file/files/c-1/",
                "relative_path": "hello.txt",
                "sha256": "deadbeef",
                "artifact": "/pulp/api/v3/artifacts/art-1/",
                "size": 12
            }),
            json!({
                "pulp_href": "/pulp/api/v3/content/maven/artifact/mvn-art-1/",
                "group_id": "com.acme",
                "artifact_id": "demo",
                "version": "1.0.0",
                "filename": "demo-1.0.0.jar",
                "artifact": "/pulp/api/v3/artifacts/art-1/",
                "pulp_created": "2026-12-20T01:00:00Z"
            }),
        ],
        ..Default::default()
    }));

    let app = Router::new()
        .route("/pulp/api/v3/status/", get(mock_status))
        .route("/pulp/api/v3/docs/api.json", get(mock_openapi))
        .route("/pulp/api/v3/users/", get(mock_list_users).post(mock_create_user))
        .route(
            "/pulp/api/v3/users/{id}/",
            get(mock_get_user).patch(mock_patch_user).delete(mock_delete_user),
        )
        .route(
            "/pulp/api/v3/users/{id}/roles/",
            get(mock_list_user_roles).post(mock_add_user_role),
        )
        .route(
            "/pulp/api/v3/users/{id}/roles/{rid}/",
            axum::routing::delete(mock_delete_user_role),
        )
        .route("/pulp/api/v3/groups/", get(mock_list_groups).post(mock_create_group))
        .route("/pulp/api/v3/groups/{id}/", get(mock_get_group))
        .route(
            "/pulp/api/v3/groups/{id}/users/",
            get(mock_list_group_users).post(mock_add_group_user),
        )
        .route(
            "/pulp/api/v3/groups/{id}/users/{uid}/",
            axum::routing::delete(mock_remove_group_user),
        )
        .route("/pulp/api/v3/roles/", get(mock_list_roles).post(mock_create_role))
        .route(
            "/pulp/api/v3/repositories/{plugin}/{flavor}/",
            get(mock_list_repos).post(mock_create_repo),
        )
        .route(
            "/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/",
            get(mock_get_repo).patch(mock_patch_repo).delete(mock_delete_repo),
        )
        .route(
            "/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/versions/",
            get(mock_repo_versions),
        )
        .route(
            "/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/modify/",
            post(mock_modify_repo),
        )
        .route(
            "/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/sync/",
            post(mock_sync_repo),
        )
        .route(
            "/pulp/api/v3/distributions/{plugin}/{flavor}/",
            get(mock_list_distributions).post(mock_create_distribution),
        )
        .route(
            "/pulp/api/v3/content/maven/artifact/upload/",
            post(mock_upload_maven_content),
        )
        .route(
            "/pulp/api/v3/content/{plugin}/{ctype}/",
            get(mock_list_content).post(mock_create_content),
        )
        .route(
            "/pulp/api/v3/content/{plugin}/{ctype}/{id}/",
            get(mock_get_content),
        )
        .route(
            "/pulp/api/v3/artifacts/",
            get(mock_list_artifacts).post(mock_create_artifact),
        )
        .route("/pulp/api/v3/artifacts/{id}/", get(mock_get_artifact))
        .route("/pulp/api/v3/uploads/", post(mock_init_upload))
        .route("/pulp/api/v3/uploads/{id}/", put(mock_put_upload_chunk))
        .route("/pulp/api/v3/uploads/{id}/commit/", post(mock_commit_upload))
        .route(
            "/pulp/api/v3/remotes/{plugin}/{flavor}/",
            get(mock_list_remotes).post(mock_create_remote),
        )
        .route("/pulp/api/v3/remotes/{plugin}/{flavor}/{id}/", get(mock_get_remote))
        .route("/pulp/team/api/v3/remotes/{plugin}/{flavor}/", get(mock_list_remotes))
        .route("/pulp/team/api/v3/remotes/{plugin}/{flavor}/{id}/", get(mock_get_remote))
        .route("/pulp/team/api/v3/repositories/{plugin}/{flavor}/", post(mock_create_repo))
        .route(
            "/pulp/team/api/v3/repositories/{plugin}/{flavor}/{id}/",
            get(mock_get_repo).patch(mock_patch_repo),
        )
        .route("/pulp/team/api/v3/repositories/{plugin}/{flavor}/{id}/sync/", post(mock_sync_repo))
        .route("/pulp/api/v3/tasks/", get(mock_list_tasks))
        .route("/pulp/api/v3/tasks/{id}/", get(mock_get_task))
        .route("/pulp/api/v3/domains/", get(mock_empty_page))
        .route("/pulp/api/v3/contentguards/", get(mock_empty_page))
        .route("/pulp/api/v3/signing-services/", get(mock_empty_page))
        .route("/pulp/api/v3/cargo/tokens/", get(mock_empty_page))
        .route("/token/", get(mock_docker_token))
        .route("/v2/", get(mock_docker_v2_base))
        .route("/v2/{*path}", any(mock_docker_v2_any))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (base_url, state)
}

async fn mock_list_remotes(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
) -> Json<Value> {
    let st = s.lock().unwrap();
    let results: Vec<_> = st.remotes.iter().filter(|remote| {
        remote["pulp_href"].as_str().is_some_and(|href| href.starts_with(uri.path()))
    }).collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_get_remote(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let st = s.lock().unwrap();
    match st.remotes.iter().find(|remote| remote["pulp_href"] == uri.path()) {
        Some(remote) => Json(remote).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn mock_create_remote(
    Path((plugin, flavor)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if (plugin.as_str(), flavor.as_str()) == ("container", "container") {
        assert_eq!(body["upstream_name"], "owner/image");
        assert_eq!(body["url"], "https://ghcr.io");
    } else {
        assert!(body.get("upstream_name").is_none());
    }
    if (plugin.as_str(), flavor.as_str()) == ("container", "pull-through") {
        assert!(body.get("policy").is_none());
    }
    if body["name"] == "rejected" {
        return (StatusCode::BAD_REQUEST, Json(json!({"detail": "Remote already exists."})));
    }
    (StatusCode::CREATED, Json(body))
}

fn record_headers(st: &mut MockPulpState, headers: &HeaderMap) {
    if let Some(u) = headers.get("x-remote-user").and_then(|v| v.to_str().ok()) {
        st.seen_remote_users.push(u.to_string());
    }
    if let Some(s) = headers.get("x-proxy-secret").and_then(|v| v.to_str().ok()) {
        st.seen_proxy_secrets.push(s.to_string());
    }
}

async fn mock_status(State(s): State<Arc<Mutex<MockPulpState>>>, headers: HeaderMap) -> Json<Value> {
    let mut st = s.lock().unwrap();
    st.status_calls += 1;
    record_headers(&mut st, &headers);
    Json(json!({
        "versions": [
            { "component": "core", "version": "3.60.0" },
            { "component": "container", "version": "2.22.0" },
            { "component": "deb", "version": "3.4.0" },
            { "component": "rust", "version": "0.1.0" },
            { "component": "maven", "version": "0.9.0" },
            { "component": "rpm", "version": "3.27.0" },
            { "component": "python", "version": "3.12.0" },
            { "component": "file", "version": "1.16.0" }
        ],
        "online_workers": [{ "name": "worker-1" }],
        "online_content_apps": [{ "name": "content-1" }],
        "database_connection": { "connected": true },
        "redis_connection": { "connected": true },
        "storage": { "used": 1073741824 },
        "domain_enabled": false
    }))
}

async fn mock_openapi(State(s): State<Arc<Mutex<MockPulpState>>>) -> Response {
    let fail = {
        let mut st = s.lock().unwrap();
        st.openapi_calls += 1;
        st.fail_openapi_500
    };
    if fail {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "detail": "AutoSchema.get_operation() error" })),
        )
            .into_response();
    }
    Json(json!({
        "paths": {
            "/pulp/api/v3/repositories/custompkg/custom/": {},
            "/pulp/api/v3/remotes/custompkg/source/": {},
            "/pulp/api/v3/content/custompkg/items/": {},
            "/pulp/api/v3/remotes/container/pull-through/": {}
        }
    }))
    .into_response()
}

async fn mock_empty_page() -> Json<Value> {
    Json(json!({ "count": 0, "results": [] }))
}

async fn mock_list_users(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);

    // Reject wrong Basic password during login verification tests.
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(enc) = auth.strip_prefix("Basic ") {
            let decoded = String::from_utf8(B64_STD.decode(enc).unwrap_or_default()).unwrap_or_default();
            if decoded == "admin:wrong-pass" {
                return (StatusCode::UNAUTHORIZED, Json(json!({ "detail": "Invalid credentials" }))).into_response();
            }
        }
    }

    let results: Vec<Value> = st
        .users
        .iter()
        .filter(|u| {
            if let Some(exact) = q.get("username") {
                u.get("username").and_then(Value::as_str) == Some(exact.as_str())
            } else {
                true
            }
        })
        .cloned()
        .collect();
    (StatusCode::OK, Json(json!({ "count": results.len(), "results": results }))).into_response()
}

async fn mock_create_user(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    let id = Uuid::new_v4().to_string();
    body["pulp_href"] = json!(format!("/pulp/api/v3/users/{id}/"));
    body["id"] = json!(id);
    if let Some(map) = body.as_object_mut() {
        map.remove("password");
    }
    st.users.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_get_user(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> Response {
    let st = s.lock().unwrap();
    let suffix = format!("/{id}/");
    if let Some(u) = st.users.iter().find(|u| {
        u.get("pulp_href")
            .and_then(Value::as_str)
            .map(|h| h.ends_with(&suffix))
            .unwrap_or(false)
    }) {
        (StatusCode::OK, Json(u.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_patch_user(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
    Json(patch): Json<Value>,
) -> Json<Value> {
    let mut st = s.lock().unwrap();
    let suffix = format!("/{id}/");
    if let Some(u) = st.users.iter_mut().find(|u| {
        u.get("pulp_href")
            .and_then(Value::as_str)
            .map(|h| h.ends_with(&suffix))
            .unwrap_or(false)
    }) {
        if let (Some(base), Some(p)) = (u.as_object_mut(), patch.as_object()) {
            for (k, v) in p {
                if k != "password" {
                    base.insert(k.clone(), v.clone());
                }
            }
        }
        return Json(u.clone());
    }
    Json(json!({}))
}

async fn mock_delete_user(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> StatusCode {
    let mut st = s.lock().unwrap();
    let suffix = format!("/{id}/");
    st.users.retain(|u| {
        !u.get("pulp_href")
            .and_then(Value::as_str)
            .map(|h| h.ends_with(&suffix))
            .unwrap_or(false)
    });
    StatusCode::NO_CONTENT
}

async fn mock_list_user_roles(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> Json<Value> {
    let st = s.lock().unwrap();
    let roles = st.user_roles.get(&id).cloned().unwrap_or_default();
    Json(json!({ "count": roles.len(), "results": roles }))
}

async fn mock_add_user_role(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let rid = Uuid::new_v4().to_string();
    let entry = json!({
        "pulp_href": format!("/pulp/api/v3/users/{id}/roles/{rid}/"),
        "role": body["role"],
        "content_object": body["content_object"]
    });
    st.user_roles.entry(id).or_default().push(entry.clone());
    (StatusCode::CREATED, Json(entry))
}

async fn mock_delete_user_role(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((id, rid)): Path<(String, String)>,
) -> StatusCode {
    let mut st = s.lock().unwrap();
    let suffix = format!("/{rid}/");
    if let Some(list) = st.user_roles.get_mut(&id) {
        list.retain(|r| {
            !r.get("pulp_href")
                .and_then(Value::as_str)
                .map(|h| h.ends_with(&suffix))
                .unwrap_or(false)
        });
    }
    StatusCode::NO_CONTENT
}

async fn mock_list_groups(State(s): State<Arc<Mutex<MockPulpState>>>) -> Json<Value> {
    let st = s.lock().unwrap();
    Json(json!({ "count": st.groups.len(), "results": st.groups }))
}

async fn mock_create_group(State(s): State<Arc<Mutex<MockPulpState>>>, Json(body): Json<Value>) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let id = Uuid::new_v4().to_string();
    let entry = json!({ "pulp_href": format!("/pulp/api/v3/groups/{id}/"), "name": body["name"] });
    st.groups.push(entry.clone());
    (StatusCode::CREATED, Json(entry))
}

async fn mock_get_group(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> Response {
    let st = s.lock().unwrap();
    let href = format!("/pulp/api/v3/groups/{id}/");
    if let Some(g) = st.groups.iter().find(|g| g["pulp_href"].as_str() == Some(&href)) {
        (StatusCode::OK, Json(g.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_list_group_users(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> Json<Value> {
    let st = s.lock().unwrap();
    let usernames = st.group_users.get(&id).cloned().unwrap_or_default();
    let results: Vec<Value> = st
        .users
        .iter()
        .filter(|u| {
            u["username"]
                .as_str()
                .is_some_and(|n| usernames.iter().any(|x| x == n))
        })
        .cloned()
        .collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_add_group_user(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let uname = body["username"].as_str().unwrap_or("").to_string();
    let entry = st.group_users.entry(id).or_default();
    if !entry.contains(&uname) {
        entry.push(uname.clone());
    }
    (StatusCode::CREATED, Json(json!({ "username": uname })))
}

async fn mock_remove_group_user(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((id, uid)): Path<(String, String)>,
) -> StatusCode {
    let mut st = s.lock().unwrap();
    let suffix = format!("/{uid}/");
    let target_uname = st
        .users
        .iter()
        .find(|u| u["pulp_href"].as_str().is_some_and(|h| h.ends_with(&suffix)))
        .and_then(|u| u["username"].as_str())
        .map(ToString::to_string);
    if let (Some(list), Some(uname)) = (st.group_users.get_mut(&id), target_uname) {
        list.retain(|x| x != &uname);
    }
    StatusCode::NO_CONTENT
}

async fn mock_list_roles(State(s): State<Arc<Mutex<MockPulpState>>>) -> Json<Value> {
    let st = s.lock().unwrap();
    Json(json!({ "count": st.roles.len(), "results": st.roles }))
}

async fn mock_create_role(State(s): State<Arc<Mutex<MockPulpState>>>, Json(mut body): Json<Value>) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let id = Uuid::new_v4().to_string();
    body["pulp_href"] = json!(format!("/pulp/api/v3/roles/{id}/"));
    body["locked"] = json!(false);
    st.roles.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_list_repos(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, flavor)): Path<(String, String)>,
    headers: HeaderMap,
) -> Json<Value> {
    let mut st = s.lock().unwrap();
    st.repo_list_calls += 1;
    record_headers(&mut st, &headers);
    let prefix = format!("/pulp/api/v3/repositories/{plugin}/{flavor}/");
    if st.restrict_maven_list
        && plugin == "maven"
        && headers.get("x-remote-user").and_then(|value| value.to_str().ok()) != Some("admin")
        && !headers.contains_key(AUTHORIZATION)
    {
        return Json(json!({"count": 0, "results": []}));
    }
    let results: Vec<Value> = st
        .repos
        .iter()
        .filter(|r| {
            r.get("pulp_href")
                .and_then(Value::as_str)
                .map(|h| h.starts_with(&prefix))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_create_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    let id = Uuid::new_v4().to_string();
    let href = format!("{}{id}/", uri.path());
    body["pulp_href"] = json!(href);
    body["latest_version_href"] = json!(format!("{href}versions/0/"));
    st.repos.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_get_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let st = s.lock().unwrap();
    if let Some(r) = st.repos.iter().find(|r| r["pulp_href"] == uri.path()) {
        (StatusCode::OK, Json(r.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_patch_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
    Json(patch): Json<Value>,
) -> Response {
    let mut st = s.lock().unwrap();
    if let Some(r) = st.repos.iter_mut().find(|r| r["pulp_href"] == uri.path()) {
        if let (Some(base), Some(p)) = (r.as_object_mut(), patch.as_object()) {
            for (k, v) in p {
                base.insert(k.clone(), v.clone());
            }
        }
        (StatusCode::OK, Json(r.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_delete_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, flavor, id)): Path<(String, String, String)>,
) -> StatusCode {
    let mut st = s.lock().unwrap();
    let href = format!("/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/");
    st.repos.retain(|r| r.get("pulp_href").and_then(Value::as_str) != Some(&href));
    StatusCode::NO_CONTENT
}

async fn mock_repo_versions(Path((plugin, flavor, id)): Path<(String, String, String)>) -> Json<Value> {
    let href = format!("/pulp/api/v3/repositories/{plugin}/{flavor}/{id}/versions/1/");
    Json(json!({
        "count": 1,
        "results": [{
            "pulp_href": href,
            "number": 1,
            "pulp_created": "2026-12-20T00:00:00Z",
            "content_summary": { "added": { "items": { "count": 1 } }, "removed": {}, "present": { "items": { "count": 1 } } }
        }]
    }))
}

async fn mock_sync_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let mut st = s.lock().unwrap();
    let href = uri.path().strip_suffix("sync/").unwrap().to_string();
    if !st.repos.iter().any(|r| r.get("pulp_href").and_then(Value::as_str) == Some(&href)) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let user = headers
        .get("x-remote-user")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    st.sync_calls.push((href, body, user));
    let tid = Uuid::new_v4().to_string();
    let thref = format!("/pulp/api/v3/tasks/{tid}/");
    st.tasks.insert(
        tid,
        json!({ "pulp_href": thref, "name": "pulp_file.app.tasks.synchronizing.synchronize", "state": "running" }),
    );
    (StatusCode::ACCEPTED, Json(json!({ "task": thref }))).into_response()
}

async fn mock_modify_repo(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let added: Vec<String> = body
        .get("add_content_units")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    st.modify_repo_calls.push(added);
    let tid = Uuid::new_v4().to_string();
    let thref = format!("/pulp/api/v3/tasks/{tid}/");
    st.tasks.insert(
        tid,
        json!({
            "pulp_href": thref,
            "name": "pulpcore.app.tasks.repository.add_and_remove",
            "state": "completed",
            "created_resources": []
        }),
    );
    (StatusCode::ACCEPTED, Json(json!({ "task": thref })))
}

async fn mock_list_distributions(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, flavor)): Path<(String, String)>,
) -> Json<Value> {
    let mut st = s.lock().unwrap();
    st.dist_list_calls += 1;
    let prefix = format!("/pulp/api/v3/distributions/{plugin}/{flavor}/");
    let results: Vec<Value> = st
        .distributions
        .iter()
        .filter(|d| d["pulp_href"].as_str().is_some_and(|h| h.starts_with(&prefix)))
        .cloned()
        .collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_create_distribution(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, flavor)): Path<(String, String)>,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let id = Uuid::new_v4().to_string();
    let bp = body["base_path"].as_str().unwrap_or("").to_string();
    body["pulp_href"] = json!(format!("/pulp/api/v3/distributions/{plugin}/{flavor}/{id}/"));
    body["base_url"] = json!(format!("{}/pulp/content/{bp}/", st.base_url));
    st.distributions.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_list_content(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, ctype)): Path<(String, String)>,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let st = s.lock().unwrap();
    let prefix = format!("/pulp/api/v3/content/{plugin}/{ctype}/");
    let href_filter: Option<Vec<String>> = q
        .get("pulp_href__in")
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.split(',').map(|p| p.trim().to_string()).collect());
    let results: Vec<Value> = st
        .content_units
        .iter()
        .filter(|c| {
            let Some(href) = c["pulp_href"].as_str() else {
                return false;
            };
            if !href.starts_with(&prefix) {
                return false;
            }
            if let Some(ref allow) = href_filter {
                allow.iter().any(|a| a == href)
            } else {
                true
            }
        })
        .cloned()
        .collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_get_content(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, ctype, id)): Path<(String, String, String)>,
) -> Response {
    let st = s.lock().unwrap();
    let href = format!("/pulp/api/v3/content/{plugin}/{ctype}/{id}/");
    if let Some(c) = st.content_units.iter().find(|c| c["pulp_href"].as_str() == Some(&href)) {
        (StatusCode::OK, Json(c.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_get_artifact(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
) -> Response {
    let st = s.lock().unwrap();
    let href = format!("/pulp/api/v3/artifacts/{id}/");
    if let Some(a) = st.artifacts.iter().find(|a| a["pulp_href"].as_str() == Some(&href)) {
        (StatusCode::OK, Json(a.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

fn populate_maven_fields_from_relative_path(body: &mut Value) {
    if let Some(rel) = body.get("relative_path").and_then(Value::as_str).map(str::to_string) {
        let parts: Vec<&str> = rel.trim_start_matches('/').split('/').collect();
        if parts.len() >= 4 {
            let filename = parts[parts.len() - 1];
            let version = parts[parts.len() - 2];
            let artifact_id = parts[parts.len() - 3];
            let group_id = parts[..parts.len() - 3].join(".");
            body["group_id"] = json!(group_id);
            body["artifact_id"] = json!(artifact_id);
            body["version"] = json!(version);
            body["filename"] = json!(filename);
        }
    }
}

async fn mock_upload_maven_content(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    populate_maven_fields_from_relative_path(&mut body);
    let id = Uuid::new_v4().to_string();
    let href = format!("/pulp/api/v3/content/maven/artifact/{id}/");
    body["pulp_href"] = json!(href);
    st.content_units.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_create_content(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path((plugin, ctype)): Path<(String, String)>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    if plugin == "maven" {
        populate_maven_fields_from_relative_path(&mut body);
    }
    let id = Uuid::new_v4().to_string();
    let href = format!("/pulp/api/v3/content/{plugin}/{ctype}/{id}/");
    body["pulp_href"] = json!(href);
    st.content_units.push(body.clone());
    (StatusCode::CREATED, Json(body))
}

async fn mock_list_artifacts(State(s): State<Arc<Mutex<MockPulpState>>>) -> Json<Value> {
    let st = s.lock().unwrap();
    Json(json!({ "count": st.artifacts.len(), "results": st.artifacts }))
}

async fn mock_create_artifact(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    headers: HeaderMap,
    mut multipart: axum::extract::Multipart,
) -> (StatusCode, Json<Value>) {
    let mut size: u64 = 0;
    let mut sha = String::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        match field.name() {
            Some("file") => {
                let bytes = field.bytes().await.unwrap_or_default();
                size = bytes.len() as u64;
            }
            Some("sha256") => sha = field.text().await.unwrap_or_default(),
            _ => {}
        }
    }
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    let id = Uuid::new_v4().to_string();
    let art = json!({
        "pulp_href": format!("/pulp/api/v3/artifacts/{id}/"),
        "size": size,
        "sha256": sha
    });
    st.artifacts.push(art.clone());
    (StatusCode::CREATED, Json(art))
}

async fn mock_init_upload(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    st.chunked_upload_count += 1;
    let id = Uuid::new_v4().to_string();
    st.uploads.insert(id.clone(), Vec::new());
    (
        StatusCode::CREATED,
        Json(json!({
            "pulp_href": format!("/pulp/api/v3/uploads/{id}/"),
            "size": body["size"]
        })),
    )
}

async fn mock_put_upload_chunk(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
    mut multipart: axum::extract::Multipart,
) -> Json<Value> {
    let mut chunk = Vec::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        if field.name() == Some("file") {
            chunk = field.bytes().await.unwrap_or_default().to_vec();
        }
    }
    let mut st = s.lock().unwrap();
    st.uploads.entry(id.clone()).or_default().extend(chunk);
    Json(json!({ "pulp_href": format!("/pulp/api/v3/uploads/{id}/") }))
}

async fn mock_commit_upload(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let mut st = s.lock().unwrap();
    let bytes = st.uploads.remove(&id).unwrap_or_default();
    let aid = Uuid::new_v4().to_string();
    let ahref = format!("/pulp/api/v3/artifacts/{aid}/");
    st.artifacts.push(json!({
        "pulp_href": ahref,
        "size": bytes.len(),
        "sha256": body["sha256"]
    }));
    let tid = Uuid::new_v4().to_string();
    let thref = format!("/pulp/api/v3/tasks/{tid}/");
    st.tasks.insert(
        tid,
        json!({
            "pulp_href": thref,
            "name": "pulpcore.app.tasks.upload.commit",
            "state": "completed",
            "created_resources": [ahref]
        }),
    );
    (StatusCode::ACCEPTED, Json(json!({ "task": thref })))
}

async fn mock_list_tasks(State(s): State<Arc<Mutex<MockPulpState>>>) -> Json<Value> {
    let st = s.lock().unwrap();
    let results: Vec<Value> = st.tasks.values().cloned().collect();
    Json(json!({ "count": results.len(), "results": results }))
}

async fn mock_get_task(State(s): State<Arc<Mutex<MockPulpState>>>, Path(id): Path<String>) -> Response {
    let st = s.lock().unwrap();
    if let Some(t) = st.tasks.get(&id) {
        (StatusCode::OK, Json(t.clone())).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

async fn mock_docker_token(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Json<Value> {
    let mut st = s.lock().unwrap();
    record_headers(&mut st, &headers);
    let user = headers
        .get("x-remote-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("anonymous");
    let token = format!("mock-docker-jwt-for-{user}");
    Json(json!({
        "token": token,
        "access_token": token,
        "service": q.get("service").cloned().unwrap_or_default(),
        "expires_in": 900
    }))
}

async fn mock_docker_v2_base(headers: HeaderMap) -> Response {
    if headers.get(AUTHORIZATION).is_some() {
        (StatusCode::OK, Json(json!({}))).into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, r#"Bearer realm="http://internal-pulp/token/",service="internal""#)],
            Json(json!({})),
        )
            .into_response()
    }
}

async fn mock_docker_v2_any(
    State(s): State<Arc<Mutex<MockPulpState>>>,
    Path(path): Path<String>,
) -> Response {
    let base_url = s.lock().unwrap().base_url.clone();
    if path.ends_with("/blobs/uploads/") {
        let loc = format!("{base_url}/v2/demo/app/blobs/uploads/upload-123");
        return (StatusCode::ACCEPTED, [(LOCATION, loc)], Body::empty()).into_response();
    }
    if path.ends_with("/manifests/latest") {
        return (
            StatusCode::OK,
            [(CONTENT_TYPE, "application/vnd.docker.distribution.manifest.v2+json")],
            Json(json!({ "schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({ "path": path }))).into_response()
}

// =========================================================================
// Mock OIDC Provider (RSA256 + Discovery + JWKS + Signed ID Token)
// =========================================================================

struct MockOidcState {
    issuer: String,
    encoding_key: EncodingKey,
    jwks: Value,
    last_nonce: Mutex<Option<String>>,
}

async fn start_mock_oidc() -> (String, Arc<MockOidcState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");

    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = priv_key.to_public_key();
    let pem = priv_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
    let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();

    let n = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "test-key-1",
            "n": n,
            "e": e
        }]
    });

    let state = Arc::new(MockOidcState {
        issuer: issuer.clone(),
        encoding_key,
        jwks,
        last_nonce: Mutex::new(None),
    });

    let app = Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route("/jwks.json", get(oidc_jwks))
        .route("/token", post(oidc_token))
        .with_state(Arc::clone(&state));

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (issuer, state)
}

async fn oidc_discovery(State(s): State<Arc<MockOidcState>>) -> Json<Value> {
    Json(json!({
        "issuer": s.issuer,
        "authorization_endpoint": format!("{}/auth", s.issuer),
        "token_endpoint": format!("{}/token", s.issuer),
        "jwks_uri": format!("{}/jwks.json", s.issuer),
        "end_session_endpoint": format!("{}/logout", s.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"]
    }))
}

async fn oidc_jwks(State(s): State<Arc<MockOidcState>>) -> Json<Value> {
    Json(s.jwks.clone())
}

async fn oidc_token(State(s): State<Arc<MockOidcState>>) -> Json<Value> {
    let nonce = s.last_nonce.lock().unwrap().clone().unwrap_or_default();
    let now = Utc::now();
    let claims = json!({
        "iss": s.issuer,
        "sub": "oidc-sub-alice",
        "aud": "pulp-ui-test",
        "exp": (now + Duration::minutes(10)).timestamp(),
        "iat": now.timestamp(),
        "nonce": nonce,
        "preferred_username": "alice",
        "email": "alice@example.com",
        "name": "Alice OIDC",
        "groups": ["pulp-admins"]
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("test-key-1".to_string());
    let id_token = encode(&header, &claims, &s.encoding_key).unwrap();
    Json(json!({
        "access_token": "mock-access-token",
        "token_type": "Bearer",
        "expires_in": 600,
        "id_token": id_token
    }))
}

// =========================================================================
// Helper to build app + perform Basic login and extract cookie + CSRF
// =========================================================================

async fn build_test_app(config: Config) -> (Router, AppState) {
    init_crypto();
    let store = Store::connect(&config.database_url).await.unwrap();
    let state = AppState::new(Arc::new(config), store).unwrap();
    let router = build_router(state.clone());
    (router, state)
}

async fn login_and_get_cookie_csrf(app: &Router, state: &AppState) -> (String, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/login/basic")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("username=admin&password=admin-pass"))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let set_cookie = resp
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let session_id = cookie_pair.split_once('=').unwrap().1;
    let sess = state.store.get_session(session_id).await.unwrap().unwrap();
    (cookie_pair, sess.csrf_token)
}

#[tokio::test]
async fn test_container_remote_forwards_required_upstream_name() {
    let (pulp_url, _) = start_mock_pulp().await;
    let config = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(config).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;

    let page = app
        .clone()
        .oneshot(Request::get("/remotes").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&html).unwrap().contains(r#"name="upstream_name""#));

    for (format, image, policy, name, enhanced, status) in [
        ("container::container", "  ", "", "my-remote", true, StatusCode::BAD_REQUEST),
        ("container::container", " owner/image ", "", "my-remote", true, StatusCode::OK),
        ("container::container", "owner/image", "", "rejected", true, StatusCode::BAD_REQUEST),
        ("container::pull-through", "", "immediate", "my-remote", false, StatusCode::SEE_OTHER),
        ("file::file", "owner/image", "immediate", "my-remote", false, StatusCode::SEE_OTHER),
    ] {
        let body = serde_urlencoded::to_string([
            ("_csrf", csrf.as_str()),
            ("plugin_flavor", format),
            ("name", name),
            ("url", "https://ghcr.io"),
            ("upstream_name", image),
            ("policy", policy),
        ])
        .unwrap();
        let mut request = Request::post("/remotes")
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if enhanced {
            request = request.header("x-pulp-form", "true");
        }
        let response = app.clone().oneshot(request.body(Body::from(body)).unwrap()).await.unwrap();
        assert_eq!(response.status(), status, "{format}, image {image:?}");
        if status == StatusCode::OK {
            assert_eq!(response.headers()["x-pulp-location"], "/remotes?msg=Remote+created");
            assert!(!response.headers().contains_key(LOCATION));
        } else if status == StatusCode::BAD_REQUEST {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains("data-form-error"));
            if name == "rejected" {
                assert!(html.contains("Remote already exists."));
            }
        }
    }
}

// =========================================================================
// Unit Tests
// =========================================================================

#[test]
fn unit_crypto_roundtrip_and_api_keys() {
    let secret = "super-secret-session-key-1234567890";
    let enc = encrypt_string(secret, "pulp-password-!@#").unwrap();
    assert_ne!(enc, "pulp-password-!@#");
    let dec = decrypt_string(secret, &enc).unwrap();
    assert_eq!(dec, "pulp-password-!@#");

    let (raw, prefix, hash) = generate_api_key().unwrap();
    assert!(raw.starts_with("pui_"));
    assert_eq!(extract_prefix(&raw), Some(prefix.as_str()));
    assert!(verify_api_key_hash(&raw, &hash));
    assert!(!verify_api_key_hash("pui_deadbeef_wrongsecret0000000000000000000000", &hash));
}

#[test]
fn unit_maven_gav_and_dynamic_plugin_discovery() {
    assert_eq!(
        maven_relative_path("lib-1.0.pom", None, Some("com.example.core"), Some("lib"), Some("1.0")),
        "com/example/core/lib/1.0/lib-1.0.pom"
    );
    assert_eq!(
        maven_relative_path("lib-1.0.jar", Some("/custom/path/lib.jar"), Some("a"), Some("b"), Some("1")),
        "custom/path/lib.jar"
    );

    let versions = vec![
        ("container".to_string(), "2.22.0".to_string()),
        ("deb".to_string(), "3.4.0".to_string()),
    ];
    let schema = json!({
        "paths": {
            "/pulp/api/v3/repositories/mycustom/v1/": {}
        }
    });
    let plugins = discover_plugins(&versions, Some(&schema));
    assert!(plugins.iter().any(|p| p.id == "container" && p.installed));
    assert!(plugins.iter().any(|p| p.id == "deb" && p.installed));
    assert!(plugins.iter().any(|p| p.id == "mycustom" && p.installed));

    // Verify both SQLite and PostgreSQL migration SQL files exist and are non-empty.
    let sqlite_sql = std::fs::read_to_string("migrations/sqlite/0001_initial.sql").unwrap();
    let pg_sql = std::fs::read_to_string("migrations/postgres/0001_initial.sql").unwrap();
    assert!(sqlite_sql.contains("CREATE TABLE IF NOT EXISTS api_keys"));
    assert!(pg_sql.contains("TIMESTAMPTZ"));
}

#[test]
fn unit_content_tree_builder() {
    let mvn_jar = content_to_view(
        "artifact",
        &json!({
            "pulp_href": "/pulp/api/v3/content/maven/artifact/1/",
            "group_id": "com.acme",
            "artifact_id": "demo",
            "version": "1.0.0",
            "filename": "demo-1.0.0.jar"
        }),
    );
    let mvn_pom = content_to_view(
        "artifact",
        &json!({
            "pulp_href": "/pulp/api/v3/content/maven/artifact/2/",
            "group_id": "com.acme",
            "artifact_id": "demo",
            "version": "1.0.0",
            "filename": "demo-1.0.0.pom"
        }),
    );
    let rows = build_content_tree("maven", "artifact", &[mvn_jar, mvn_pom]);
    assert_eq!(rows.len(), 6); // com, acme, demo, 1.0.0, jar, pom
    assert!(rows[0].is_folder && rows[0].label == "com" && rows[0].child_count == 2);
    assert!(rows[3].is_folder && rows[3].label == "1.0.0" && rows[3].child_count == 2);
    assert!(!rows[4].is_folder && rows[4].label == "demo-1.0.0.jar" && rows[4].badge == "JAR");
    assert!(!rows[5].is_folder && rows[5].label == "demo-1.0.0.pom" && rows[5].badge == "POM");

    let deb_pkg = content_to_view(
        "packages",
        &json!({
            "pulp_href": "/pulp/api/v3/content/deb/packages/1/",
            "relative_path": "pool/h/headscale/headscale_0.30.deb",
            "package": "headscale",
            "version": "0.30"
        }),
    );
    let deb_rows = build_content_tree("deb", "packages", &[deb_pkg]);
    assert_eq!(deb_rows.len(), 4); // pool, h, headscale, .deb
    assert_eq!(deb_rows[3].badge, "DEB");

    let tag1 = content_to_view("tags", &json!({ "pulp_href": "/pulp/api/v3/content/container/tags/1/", "name": "latest" }));
    let tag2 = content_to_view("tags", &json!({ "pulp_href": "/pulp/api/v3/content/container/tags/2/", "name": "v1.0.0" }));
    let tag_rows = build_content_tree("container", "tags", &[tag2, tag1]);
    assert_eq!(tag_rows.len(), 2);
    assert_eq!(tag_rows[0].label, "latest");
    assert_eq!(tag_rows[0].badge, "TAG");
}

#[tokio::test]
async fn test_nexus_browse_tree_inspector_search_and_admin_features() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let config = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(config).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;

    // 1. /browse shows enriched repos with Copy URL button and distribution URL
    let r = app
        .clone()
        .oneshot(Request::get("/browse").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("maven-releases"));
    assert!(html.contains("Copy URL"));
    assert!(html.contains("http://pulp-ui.test:8080/pulp/content/maven-releases/"));

    // 2. /browse/maven/maven/mvn-1 renders hierarchical Maven GAV tree
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tree_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    for seg in ["com", "acme", "demo", "1.0.0", "demo-1.0.0.jar"] {
        assert!(tree_html.contains(seg), "Tree HTML missing '{seg}'");
    }

    // 3. Asset inspector enriches checksums from linked artifact and returns Maven XML snippet
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1/inspect?href=%2Fpulp%2Fapi%2Fv3%2Fcontent%2Fmaven%2Fartifact%2Fmvn-art-1%2F&ct=artifact")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let insp = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(insp.contains("098f6bcd4621d373cade4e832627b4f6")); // MD5
    assert!(insp.contains("a94a8fe5ccb19ba61c4c0873d391e987982fbbd3")); // SHA-1
    assert!(insp.contains("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")); // SHA-256
    assert!(insp.contains("&lt;dependency&gt;"));
    assert!(insp.contains("com/acme/demo/1.0.0/demo-1.0.0.jar"));

    // 4. Reject invalid / SSRF href on inspector
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1/inspect?href=http%3A%2F%2Fevil.test%2Fsecret")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 5. /search finds Maven artifact across plugins
    let r = app
        .clone()
        .oneshot(
            Request::get("/search?q=demo&format=maven")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let s_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(s_html.contains("com.acme"));
    assert!(s_html.contains("demo"));

    // 6. Repository PATCH update enforces CSRF and persists description
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/maven/maven/mvn-1/update")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("description=NoCsrf"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/maven/maven/mvn-1/update")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&description=Updated+Nexus+Description")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    {
        let st = pulp_state.lock().unwrap();
        let mvn = st.repos.iter().find(|x| x["name"] == "maven-releases").unwrap();
        assert_eq!(mvn["description"], "Updated Nexus Description");
    }

    // 7. Group detail + add/remove member
    let r = app
        .clone()
        .oneshot(Request::get("/groups/g-1").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/groups/g-1/users/add")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&username=admin")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(pulp_state.lock().unwrap().group_users.get("g-1").map(|v| v.len()), Some(1));

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/groups/g-1/users/1/remove")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(pulp_state.lock().unwrap().group_users.get("g-1").map(|v| v.len()), Some(0));
}

// =========================================================================
// End-to-End Integration Tests
// =========================================================================

#[tokio::test]
async fn test_health_login_dashboard_and_csrf() {
    let (pulp_url, _pulp_state) = start_mock_pulp().await;
    let config = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(config).await;

    // Health & ready endpoints
    let r = app.clone().oneshot(Request::get("/healthz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = app.clone().oneshot(Request::get("/readyz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Unauthenticated `/` redirects to `/login`
    let r = app.clone().oneshot(Request::get("/").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");

    // Login & dashboard renders all installed plugins
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let r = app
        .clone()
        .oneshot(Request::get("/").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    for expected in ["Docker / OCI", "Debian / APT", "Cargo / Rust", "Maven", "RPM", "Python / PyPI"] {
        assert!(html.contains(expected), "Dashboard missing plugin '{expected}'");
    }

    // Mutating POST without CSRF token must be rejected with 403
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/groups")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("name=bad-group"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // With CSRF token succeeds
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/groups")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&name=good-group")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn test_oidc_login_autoprovision_and_remote_user_header() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let (oidc_issuer, oidc_state) = start_mock_oidc().await;

    let mut config = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    config.pulp_auth_mode = PulpAuthMode::RemoteUser;
    config.oidc_enabled = true;
    config.oidc_issuer_url = Some(oidc_issuer);
    config.oidc_client_id = Some("pulp-ui-test".into());
    config.oidc_client_secret = Some("secret".into());

    let (app, state) = build_test_app(config).await;

    // Step 1: start OIDC login -> redirects to mock IdP with state, nonce, PKCE
    let r = app
        .clone()
        .oneshot(Request::get("/auth/oidc/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let auth_url = url::Url::parse(r.headers().get(LOCATION).unwrap().to_str().unwrap()).unwrap();
    let params: HashMap<String, String> = auth_url.query_pairs().into_owned().collect();
    let state_val = params["state"].clone();
    let nonce_val = params["nonce"].clone();
    assert!(params.contains_key("code_challenge"));

    // Teach mock IdP the nonce expected in the signed ID token
    *oidc_state.last_nonce.lock().unwrap() = Some(nonce_val);

    // Step 2: complete callback -> creates session & auto-provisions `alice` in Pulp
    let cb_uri = format!("/auth/oidc/callback?code=mock-code&state={state_val}");
    let r = app
        .clone()
        .oneshot(Request::get(&cb_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let cookie = r
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Verify `alice` was auto-provisioned in Pulp & session is admin (group `pulp-admins`)
    {
        let st = pulp_state.lock().unwrap();
        assert!(st.users.iter().any(|u| u["username"] == "alice"));
    }
    let session_id = cookie.split_once('=').unwrap().1;
    let sess = state.store.get_session(session_id).await.unwrap().unwrap();
    assert_eq!(sess.pulp_username, "alice");
    assert!(sess.is_admin);

    // Subsequent UI call sends `X-Remote-User: alice` + shared proxy secret
    let r = app
        .clone()
        .oneshot(Request::get("/").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let st = pulp_state.lock().unwrap();
    assert!(st.seen_remote_users.iter().any(|u| u == "alice"));
    assert!(st.seen_proxy_secrets.iter().any(|s| s == "test-shared-secret"));
}

#[tokio::test]
async fn test_api_keys_proxy_docker_gateway_and_chunked_upload() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let public_url = "http://registry.example.test:8080".to_string();
    let mut config = Config::test_default(pulp_url, public_url.clone());
    config.pulp_auth_mode = PulpAuthMode::RemoteUser;
    config.chunk_upload_threshold_mb = 1;
    config.chunk_size_mb = 1;

    let (app, state) = build_test_app(config).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;

    // 1. Create a read-only API key via JSON API (bound to alice)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/api-keys")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "ro-key",
                        "pulp_username": "alice",
                        "scopes": ["api:read", "docker:pull"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let ro_json: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ro_token = ro_json["token"].as_str().unwrap().to_string();
    let ro_id = ro_json["id"].as_str().unwrap().to_string();
    assert!(ro_token.starts_with("pui_"));

    // Verify only Argon2id hash is stored in DB (never raw key)
    let stored = state.store.get_api_key(&ro_id).await.unwrap().unwrap();
    assert!(stored.key_hash.starts_with("$argon2"));
    assert_ne!(stored.key_hash, ro_token);

    // 2. Proxy GET with Bearer API key succeeds & propagates `X-Remote-User: alice`
    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header(AUTHORIZATION, format!("Bearer {ro_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(pulp_state.lock().unwrap().seen_remote_users.iter().any(|u| u == "alice"));

    // 3. Proxy GET with X-API-Key also works
    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header("x-api-key", &ro_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 4. Read-only key rejected on mutating POST with 403
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/pulp/api/v3/groups/")
                .header(AUTHORIZATION, format!("Bearer {ro_token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"nope"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 5. Docker Registry V2 unauthenticated challenge points to middleware `/token/`
    let r = app.clone().oneshot(Request::get("/v2/").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let www = r.headers().get(WWW_AUTHENTICATE).unwrap().to_str().unwrap();
    assert!(www.contains(&format!("realm=\"{public_url}/token/\"")), "Unexpected WWW-Authenticate: {www}");

    // 6. Docker /token/ with pull-only API key succeeds for pull, rejected (403) for push
    let basic_ro = B64_STD.encode(format!("alice:{ro_token}"));
    let r = app
        .clone()
        .oneshot(
            Request::get("/token/?service=registry.example.test:8080&scope=repository:demo/app:pull")
                .header(AUTHORIZATION, format!("Basic {basic_ro}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tok_json: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(tok_json["token"], "mock-docker-jwt-for-alice");

    let r = app
        .clone()
        .oneshot(
            Request::get("/token/?service=registry.example.test:8080&scope=repository:demo/app:pull,push")
                .header(AUTHORIZATION, format!("Basic {basic_ro}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 7. Docker blob upload `Location` header is rewritten from Pulp URL to middleware PUBLIC_URL
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v2/demo/app/blobs/uploads/")
                .header(AUTHORIZATION, "Bearer mock-docker-jwt-for-alice")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert_eq!(loc, format!("{public_url}/v2/demo/app/blobs/uploads/upload-123"));

    // 8. Revoking the API key immediately invalidates it (401)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api-keys/{ro_id}/revoke"))
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header(AUTHORIZATION, format!("Bearer {ro_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 9. Multi-plugin repo creation + large chunked upload (>1 MiB threshold)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/new")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&plugin_flavor=maven::maven&name=corp-poms")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);

    let big_payload = vec![b'A'; 1_200_000];
    let boundary = "----PulpTestBoundary";
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"plugin_id\"\r\n\r\nmaven\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"group_id\"\r\n\r\ncom.acme\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"artifact_id\"\r\n\r\nwidget\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n1.2.3\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"widget-1.2.3.pom\"\r\nContent-Type: application/xml\r\n\r\n"
        )
        .as_bytes(),
    );
    mp_body.extend_from_slice(&big_payload);
    mp_body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/artifacts/upload")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(Body::from(mp_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(pulp_state.lock().unwrap().chunked_upload_count, 1);

    // 10. Users CRUD & RBAC role assignment
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/users")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={csrf}&username=bob&password=secret&email=bob@example.com&is_active=on"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let bob_loc = r.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    let bob_id = bob_loc.split('/').nth(2).unwrap().split('?').next().unwrap();

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/users/{bob_id}/roles/add"))
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={csrf}&role=core.admin")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        pulp_state.lock().unwrap().user_roles.get(bob_id).map(|v| v.len()),
        Some(1)
    );
}

#[tokio::test]
async fn test_trusted_proxy_sso_headers() {
    let (pulp_url, _pulp_state) = start_mock_pulp().await;

    // 1. Disabled by default: sending Remote-User header must still redirect to /login.
    let disabled_cfg = Config::test_default(pulp_url.clone(), "http://pulp-ui.test:8080".into());
    let (disabled_app, _) = build_test_app(disabled_cfg).await;
    let r = disabled_app
        .oneshot(
            Request::get("/")
                .header("Remote-User", "dawson")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");

    // 2. Enabled with shared secret: wrong/missing secret still redirects to /login.
    let mut cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    cfg.auth_trust_proxy_headers = true;
    cfg.auth_trust_proxy_secret_header = Some("X-Internal-Proxy-Secret".into());
    cfg.auth_trust_proxy_secret = Some("proxy-secret-value".into());
    cfg.oidc_admin_groups = vec!["admin".into()];
    let (app, state) = build_test_app(cfg).await;

    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header("Remote-User", "dawson")
                .header("X-Remote-Groups", "admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");

    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header("Remote-User", "dawson")
                .header("X-Remote-Groups", "admin")
                .header("X-Internal-Proxy-Secret", "wrong-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");

    // Matching secret + Remote-User creates session, returns 200 OK + Set-Cookie.
    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header("Remote-User", "dawson")
                .header("X-Remote-Email", "dawson@example.com")
                .header("X-Remote-Groups", "admin,developer")
                .header("X-Internal-Proxy-Secret", "proxy-secret-value")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let set_cookie = r
        .headers()
        .get(SET_COOKIE)
        .expect("Expected Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("pulp_ui_session="));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    let session_id = cookie_pair.split_once('=').unwrap().1;
    let sess = state.store.get_session(session_id).await.unwrap().unwrap();
    assert_eq!(sess.pulp_username, "dawson");
    assert_eq!(sess.auth_method, "proxy");
    assert!(sess.is_admin);

    // Subsequent request with cookie + matching proxy headers succeeds without creating a new session.
    let r = app
        .clone()
        .oneshot(
            Request::get("/api-keys")
                .header(COOKIE, &cookie_pair)
                .header("Remote-User", "dawson")
                .header("X-Internal-Proxy-Secret", "proxy-secret-value")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get(SET_COOKIE).is_none());
}

#[test]
fn unit_maven_pom_parsing_and_generation() {
    // 1. Direct coordinates + ignoring dependency groupId/artifactId/version
    let pom_direct = br#"<?xml version="1.0" encoding="UTF-8"?>
    <!-- Leading comment -->
    <project xmlns="http://maven.apache.org/POM/4.0.0">
      <modelVersion>4.0.0</modelVersion>
      <groupId>com.example.app</groupId>
      <artifactId>core-sdk</artifactId>
      <version>2.4.1</version>
      <packaging>jar</packaging>
      <dependencies>
        <dependency>
          <groupId>org.other</groupId>
          <artifactId>wrong-dep</artifactId>
          <version>9.9.9</version>
        </dependency>
      </dependencies>
    </project>"#;
    let parsed = parse_pom_coordinates(pom_direct).expect("should parse direct POM");
    assert_eq!(parsed.group_id.as_deref(), Some("com.example.app"));
    assert_eq!(parsed.artifact_id.as_deref(), Some("core-sdk"));
    assert_eq!(parsed.version.as_deref(), Some("2.4.1"));
    assert_eq!(parsed.packaging.as_deref(), Some("jar"));

    // 2. Parent inheritance + properties resolution
    let pom_parent = br#"<project>
      <parent>
        <groupId>org.acme.platform</groupId>
        <artifactId>parent-pom</artifactId>
        <version>3.1.0</version>
      </parent>
      <artifactId>child-service</artifactId>
      <packaging>${custom.pkg}</packaging>
      <properties>
        <custom.pkg>war</custom.pkg>
      </properties>
    </project>"#;
    let parsed_parent = parse_pom_coordinates(pom_parent).expect("should inherit parent G/V");
    assert_eq!(parsed_parent.group_id.as_deref(), Some("org.acme.platform"));
    assert_eq!(parsed_parent.artifact_id.as_deref(), Some("child-service"));
    assert_eq!(parsed_parent.version.as_deref(), Some("3.1.0"));
    assert_eq!(parsed_parent.packaging.as_deref(), Some("war"));

    // 3. Unresolved property yields None so caller can fall back or require explicit input
    let pom_unresolved = br#"<project>
      <groupId>com.example</groupId>
      <artifactId>ci-friendly</artifactId>
      <version>${revision}</version>
    </project>"#;
    let parsed_unresolved = parse_pom_coordinates(pom_unresolved).unwrap();
    assert_eq!(parsed_unresolved.group_id.as_deref(), Some("com.example"));
    assert_eq!(parsed_unresolved.artifact_id.as_deref(), Some("ci-friendly"));
    assert_eq!(parsed_unresolved.version, None);

    // 4. POM XML generation & escaping
    let generated = generate_maven_pom_xml("com.acme&co", "widget<1>", "1.0.0", Some("jar"));
    assert!(generated.contains("<modelVersion>4.0.0</modelVersion>"));
    assert!(generated.contains("<groupId>com.acme&amp;co</groupId>"));
    assert!(generated.contains("<artifactId>widget&lt;1&gt;</artifactId>"));
    assert!(generated.contains("<version>1.0.0</version>"));
    assert!(generated.contains("<packaging>jar</packaging>"));

    // 5. Extension inference and Maven layout naming
    assert_eq!(infer_extension_from_filename("pom.xml").as_deref(), Some("pom"));
    assert_eq!(infer_extension_from_filename("pkg-1.0.tar.gz").as_deref(), Some("tar.gz"));
    assert_eq!(infer_extension_from_filename("app-1.0.jar.asc").as_deref(), Some("jar.asc"));
    assert_eq!(
        maven_asset_filename("my-lib", "1.0.0", Some("sources"), "jar"),
        "my-lib-1.0.0-sources.jar"
    );
    assert_eq!(
        maven_asset_relative_path("com.example.core", "my-lib", "1.0.0", None, "pom"),
        "com/example/core/my-lib/1.0.0/my-lib-1.0.0.pom"
    );
}

#[tokio::test]
async fn test_nexus_maven_multi_asset_upload_flow() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(cfg).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;

    // 1. GET /artifacts/upload shows Nexus repository picker
    let r = app
        .clone()
        .oneshot(Request::get("/artifacts/upload").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("1. Choose a repository"));
    assert!(html.contains("maven-releases"));
    assert!(html.contains("starter-files"));

    // 2. GET /artifacts/upload?plugin=maven&repo=... shows Nexus 3 Maven multi-asset form
    let r = app
        .clone()
        .oneshot(
            Request::get("/artifacts/upload?plugin=maven&repo=%2Fpulp%2Fapi%2Fv3%2Frepositories%2Fmaven%2Fmaven%2Fmvn-1%2F")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Add another asset"));
    assert!(html.contains("Generate a POM file with these coordinates"));
    assert!(html.contains("Packaging"));

    // 3. Multi-asset upload (.jar + -sources.jar + generate_pom=on) creates 3 assets & 1 atomic modify call
    let boundary = "----NexusMavenMultiAsset";
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"plugin_id\"\r\n\r\nmaven\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"maven_upload_mode\"\r\n\r\n1\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"repository\"\r\n\r\nmaven::/pulp/api/v3/repositories/maven/maven/mvn-1/\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"group_id\"\r\n\r\nio.funkemunky\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"artifact_id\"\r\n\r\nawesome-lib\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n2.1.0\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"generate_pom\"\r\n\r\non\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"packaging\"\r\n\r\njar\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_0\"; filename=\"arbitrary.jar\"\r\nContent-Type: application/java-archive\r\n\r\nPK\x03\x04jarbytes\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_classifier_0\"\r\n\r\n\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_0\"\r\n\r\njar\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_2\"; filename=\"arbitrary-src.jar\"\r\nContent-Type: application/java-archive\r\n\r\nPK\x03\x04srcbytes\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_classifier_2\"\r\n\r\nsources\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_2\"\r\n\r\njar\r\n\
             --{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/artifacts/upload")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(Body::from(mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Uploaded io.funkemunky:awesome-lib:2.1.0 (3 assets, including generated POM)."));
    assert!(html.contains("View it now"));
    assert!(html.contains("io/funkemunky/awesome-lib/2.1.0/awesome-lib-2.1.0.jar"));
    assert!(html.contains("io/funkemunky/awesome-lib/2.1.0/awesome-lib-2.1.0-sources.jar"));
    assert!(html.contains("io/funkemunky/awesome-lib/2.1.0/awesome-lib-2.1.0.pom"));
    assert!(html.contains("Generated"));

    {
        let st = pulp_state.lock().unwrap();
        assert_eq!(st.modify_repo_calls.len(), 1);
        assert_eq!(st.modify_repo_calls[0].len(), 3);
        assert!(st.content_units.iter().any(|c| {
            c["group_id"] == "io.funkemunky"
                && c["artifact_id"] == "awesome-lib"
                && c["version"] == "2.1.0"
                && c["filename"] == "awesome-lib-2.1.0.pom"
        }));
    }

    // 4. Upload with real POM file + blank GAV inputs auto-extracts parent G/V and suppresses POM generation
    let pom_xml = r#"<project>
      <parent><groupId>org.parent</groupId><artifactId>bom</artifactId><version>5.0.0</version></parent>
      <artifactId>extracted-mod</artifactId>
    </project>"#;
    let mut mp_pom = Vec::new();
    mp_pom.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"plugin_id\"\r\n\r\nmaven\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"maven_upload_mode\"\r\n\r\n1\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"repository\"\r\n\r\nmaven::/pulp/api/v3/repositories/maven/maven/mvn-1/\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"generate_pom\"\r\n\r\non\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_0\"; filename=\"pom.xml\"\r\nContent-Type: application/xml\r\n\r\n{pom_xml}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_0\"\r\n\r\npom\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_1\"; filename=\"mod.jar\"\r\nContent-Type: application/java-archive\r\n\r\njarpayload\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_1\"\r\n\r\njar\r\n\
             --{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/artifacts/upload")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(Body::from(mp_pom))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Uploaded org.parent:extracted-mod:5.0.0 (2 assets)."));
    assert_eq!(pulp_state.lock().unwrap().modify_repo_calls.len(), 2);
    assert_eq!(pulp_state.lock().unwrap().modify_repo_calls[1].len(), 2);

    // 5. Duplicate classifier+extension is rejected cleanly
    let mut mp_dup = Vec::new();
    mp_dup.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"plugin_id\"\r\n\r\nmaven\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"maven_upload_mode\"\r\n\r\n1\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"group_id\"\r\n\r\ncom.dup\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"artifact_id\"\r\n\r\ndup\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n1.0.0\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_0\"; filename=\"a.jar\"\r\n\r\na\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_0\"\r\n\r\njar\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_1\"; filename=\"b.jar\"\r\n\r\nb\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_1\"\r\n\r\njar\r\n\
             --{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/artifacts/upload")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(Body::from(mp_dup))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Duplicate Maven asset"));

    // 6. Repository detail Upload tab renders the Nexus Maven partial & POST redirects to /browse/...?filter=...
    let r = app
        .clone()
        .oneshot(
            Request::get("/repositories/maven/maven/mvn-1?tab=upload")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Add another asset"));

    let mut mp_repo = Vec::new();
    mp_repo.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{csrf}\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"group_id\"\r\n\r\ncom.repo\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"artifact_id\"\r\n\r\nstarter\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n1.0.0\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"generate_pom\"\r\n\r\non\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_file_0\"; filename=\"starter.jar\"\r\n\r\nstarterbytes\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"asset_extension_0\"\r\n\r\njar\r\n\
             --{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/maven/maven/mvn-1/upload")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
                .body(Body::from(mp_repo))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(loc.starts_with("/browse/maven/maven/mvn-1?filter=com%2Frepo%2Fstarter%2F1.0.0"));

    // 7. Following the browse URL pre-fills the tree filter input and displays uploaded assets
    let r = app
        .clone()
        .oneshot(Request::get(&loc).header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains(r#"value="com/repo/starter/1.0.0""#));
    assert!(html.contains("starter-1.0.0.jar"));
    assert!(html.contains("starter-1.0.0.pom"));
}

#[tokio::test]
async fn test_security_realms_and_auth_settings_ui() {
    let (pulp_url, _pulp_state) = start_mock_pulp().await;
    let (oidc_issuer, _oidc_state) = start_mock_oidc().await;
    let cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(cfg.clone()).await;
    // Simulate a second Kubernetes replica sharing the same DB with a freshly primed cache (< 5s old).
    let state_b = AppState::new(Arc::new(cfg), state.store.clone()).unwrap();
    state_b.load_runtime_settings().await.unwrap();
    let app_b = build_router(state_b);
    let (admin_cookie, admin_csrf) = login_and_get_cookie_csrf(&app, &state).await;

    // 1. GET /system?section=security renders all 5 realms and form controls
    let r = app
        .clone()
        .oneshot(
            Request::get("/system?section=security")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains(r#"id="nx-realms-table" aria-label="Sign-in methods""#));
    assert!(html.contains("Single sign-on (OIDC)"));
    assert!(html.contains("Reverse proxy sign-in"));
    assert!(html.contains("Username and password"));
    assert!(html.contains("API keys"));
    assert!(html.contains("Docker registry sign-in"));
    assert!(html.contains(">Save changes</button>"));

    // 2. Non-admin session receives 403 Forbidden on POST /system/security
    let user_sess = pulp_ui::auth::create_user_session(
        &state,
        "alice".to_string(),
        None,
        None,
        false,
        "basic",
        Some("secret"),
        None,
    )
    .await
    .unwrap();
    let user_cookie = format!("pulp_ui_session={}", user_sess.id);
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security")
                .header(COOKIE, &user_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={}&pulp_auth_mode=hybrid&pulp_remote_user_header=X-Remote-User&session_ttl_hours=24&auth_enable_basic_login=on&auth_trust_proxy_user_header=Remote-User&auth_trust_proxy_email_header=X-Remote-Email&auth_trust_proxy_groups_header=X-Remote-Groups&docker_token_mode=proxy_pulp&docker_service_name=reg&docker_token_issuer=pulp-ui&docker_token_ttl_seconds=900",
                    urlencoding::encode(&user_sess.csrf_token)
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 3. Lockout protection rejects disabling all 3 interactive login realms
    let lockout_body = serde_urlencoded::to_string([
        ("_csrf", admin_csrf.as_str()),
        ("pulp_auth_mode", "hybrid"),
        ("pulp_remote_user_header", "X-Remote-User"),
        ("session_ttl_hours", "24"),
        ("auth_trust_proxy_user_header", "Remote-User"),
        ("auth_trust_proxy_email_header", "X-Remote-Email"),
        ("auth_trust_proxy_groups_header", "X-Remote-Groups"),
        ("docker_token_mode", "proxy_pulp"),
        ("docker_service_name", "pulp-ui.test:8080"),
        ("docker_token_issuer", "pulp-ui"),
        ("docker_token_ttl_seconds", "900"),
    ])
    .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(lockout_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("kind=error"), "Expected lockout error redirect, got {loc}");

    // 4. Admin saves OIDC config pointing to mock OIDC with a secret
    let oidc_save_body = serde_urlencoded::to_string([
        ("_csrf", admin_csrf.as_str()),
        ("realm_order", "oidc,api_keys,pulp_basic,trusted_proxy,docker_bearer"),
        ("api_keys_enabled", "on"),
        ("pulp_auth_mode", "hybrid"),
        ("pulp_remote_user_header", "X-Remote-User"),
        ("session_ttl_hours", "48"),
        ("auth_enable_basic_login", "on"),
        ("auth_trust_proxy_user_header", "Remote-User"),
        ("auth_trust_proxy_email_header", "X-Remote-Email"),
        ("auth_trust_proxy_groups_header", "X-Remote-Groups"),
        ("oidc_enabled", "on"),
        ("oidc_issuer_url", oidc_issuer.as_str()),
        ("oidc_client_id", "live-client"),
        ("oidc_client_secret", "super-secret-oidc-value"),
        ("oidc_redirect_url", "http://pulp-ui.test:8080/auth/oidc/callback"),
        ("oidc_scopes", "openid profile email groups"),
        ("oidc_username_claim", "preferred_username"),
        ("oidc_groups_claim", "groups"),
        ("oidc_admin_groups", "pulp-admins"),
        ("oidc_auto_provision_user", "on"),
        ("oidc_button_label", "Sign in with Live Mock SSO"),
        ("docker_gateway_enabled", "on"),
        ("docker_token_mode", "proxy_pulp"),
        ("docker_service_name", "pulp-ui.test:8080"),
        ("docker_token_issuer", "pulp-ui"),
        ("docker_token_ttl_seconds", "900"),
    ])
    .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(oidc_save_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("section=security") && !loc.contains("kind=error"), "Unexpected redirect: {loc}");

    // Verify raw secret is encrypted in DB (never plaintext)
    let stored_rec = state
        .store
        .get_app_setting("security_settings")
        .await
        .unwrap()
        .expect("security_settings should be persisted");
    assert!(
        !stored_rec.value_json.contains("super-secret-oidc-value"),
        "Secret must be encrypted in app_settings"
    );

    // Verify live OIDC discovery test succeeds inline via HTMX without page reload/redirect
    let test_body = serde_urlencoded::to_string([("oidc_issuer_url", oidc_issuer.as_str())]).unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security/oidc/test")
                .header(COOKIE, &admin_cookie)
                .header("hx-request", "true")
                .header("x-csrf-token", &admin_csrf)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(test_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let test_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(test_html.contains("alert-success"), "Expected alert-success, got: {test_html}");
    assert!(test_html.contains("OIDC discovery succeeded"));

    // Invalid/empty issuer URL returns inline alert-error via HTMX without clearing form
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security/oidc/test")
                .header(COOKIE, &admin_cookie)
                .header("hx-request", "true")
                .header("x-csrf-token", &admin_csrf)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("oidc_issuer_url="))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let err_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(err_html.contains("alert-error"), "Expected alert-error, got: {err_html}");

    // Verify /login immediately displays custom OIDC button without restart
    // AND verify replica B (whose cache was primed <5s ago) immediately renders newly saved values.
    let r = app_b
        .clone()
        .oneshot(
            Request::get("/system?section=security")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let replica_sec_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(replica_sec_html.contains("Using saved settings."));
    assert!(replica_sec_html.contains("live-client"));
    assert!(replica_sec_html.contains(&oidc_issuer));
    assert!(replica_sec_html.contains("Sign in with Live Mock SSO"));

    let r = app_b
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let login_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(login_html.contains("Sign in with Live Mock SSO"));

    // 5. Create API key, verify it works, disable api_keys_enabled -> 401, re-enable -> 200
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/api-keys")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "realm-test-key", "pulp_username": "admin", "scopes": ["api:read"] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let key_json: Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let token = key_json["token"].as_str().unwrap().to_string();

    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Disable api_keys_enabled while enabling trusted_proxy with secret
    let proxy_and_no_apikey_body = serde_urlencoded::to_string([
        ("_csrf", admin_csrf.as_str()),
        ("pulp_auth_mode", "hybrid"),
        ("pulp_remote_user_header", "X-Remote-User"),
        ("session_ttl_hours", "24"),
        ("auth_enable_basic_login", "on"),
        ("auth_trust_proxy_headers", "on"),
        ("auth_trust_proxy_user_header", "Remote-User"),
        ("auth_trust_proxy_email_header", "X-Remote-Email"),
        ("auth_trust_proxy_groups_header", "X-Remote-Groups"),
        ("auth_trust_proxy_secret_header", "X-Live-Proxy-Secret"),
        ("auth_trust_proxy_secret", "live-proxy-secret"),
        ("oidc_admin_groups", "pulp-admins"),
        ("docker_gateway_enabled", "on"),
        ("docker_token_mode", "proxy_pulp"),
        ("docker_service_name", "pulp-ui.test:8080"),
        ("docker_token_issuer", "pulp-ui"),
        ("docker_token_ttl_seconds", "900"),
    ])
    .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(proxy_and_no_apikey_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);

    // API key is now rejected with 401
    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 6. Trusted proxy SSO with newly configured secret immediately works without restart
    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header("Remote-User", "live-sso-user")
                .header("X-Remote-Groups", "pulp-admins")
                .header("X-Live-Proxy-Secret", "live-proxy-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let set_cookie = r.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(set_cookie.starts_with("pulp_ui_session="));

    // 7. Resetting restores environment defaults (removes DB override & hides OIDC button)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security/reset")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&admin_csrf))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert!(state.store.get_app_setting("security_settings").await.unwrap().is_none());

    // API key works again & /login no longer shows OIDC button
    let r = app
        .clone()
        .oneshot(
            Request::get("/pulp/api/v3/status/")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = app
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let login_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!login_html.contains("Sign in with Live Mock SSO"));
}

#[tokio::test]
async fn test_logout_clears_sessions_and_prevents_relogin_loop() {
    let (pulp_url, _pulp_state) = start_mock_pulp().await;
    let (oidc_issuer, _oidc_state) = start_mock_oidc().await;

    // 1. Proxy SSO logout normalizes `/oauth2/sign_out?rd=/` -> `rd=/login?logged_out=1`,
    //    deletes the DB session, and clears pulp_ui_session + Pulp sessionid/csrftoken cookies.
    let mut cfg = Config::test_default(pulp_url.clone(), "http://pulp-ui.test:8080".into());
    cfg.auth_trust_proxy_headers = true;
    cfg.auth_proxy_logout_url = Some("/oauth2/sign_out?rd=/".into());
    let (app, state) = build_test_app(cfg.clone()).await;

    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header("Remote-User", "dawson")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cookie_pair = r
        .headers()
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let sid = cookie_pair.split_once('=').unwrap().1.to_string();
    let sess = state.store.get_session(&sid).await.unwrap().unwrap();

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(COOKIE, format!("{cookie_pair}; _pulp_oidc=proxy-tok"))
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&sess.csrf_token))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "/oauth2/sign_out?rd=%2Flogin%3Flogged_out%3D1"
    );
    assert!(state.store.get_session(&sid).await.unwrap().is_none());

    let set_cookies: Vec<String> = r
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(set_cookies.iter().any(|c| c.starts_with("pulp_ui_session=;") || c.starts_with("pulp_ui_session=; ") || c.contains("pulp_ui_session=;")));
    assert!(set_cookies.iter().any(|c| c.contains("sessionid=;")));
    assert!(set_cookies.iter().any(|c| c.contains("csrftoken=;")));
    // Do NOT clear `_pulp_oidc` locally when delegating to `/oauth2/sign_out`, so oauth2-proxy clears it.
    assert!(!set_cookies.iter().any(|c| c.starts_with("_pulp_oidc=")));

    // 2. GET /login?logged_out=1 renders signed-out notice and proxy SSO button without auto-login
    let r = app
        .clone()
        .oneshot(
            Request::get("/login?logged_out=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let login_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(login_html.contains("You have been signed out."));
    assert!(login_html.contains("/oauth2/start?rd=%2F"));

    // 3. Basic login session ALSO clears proxy session via normalized proxy logout when trusted proxy is enabled
    let (basic_cookie, basic_csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(COOKIE, &basic_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&basic_csrf))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        r.headers().get(LOCATION).unwrap().to_str().unwrap(),
        "/oauth2/sign_out?rd=%2Flogin%3Flogged_out%3D1"
    );

    // 4. Stale/deleted `pulp_ui_session` cookie on `GET /` redirects to `/login` AND clears the stale cookie
    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header(COOKIE, "pulp_ui_session=deleted-or-expired-id")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");
    let stale_set_cookie = r.headers().get(SET_COOKIE).unwrap().to_str().unwrap();
    assert!(stale_set_cookie.contains("pulp_ui_session=;"));

    // 5. Cold-replica OIDC session logout discovers `end_session_endpoint`, redirects with id_token_hint,
    //    and proactively clears incoming `_pulp_oidc*` cookies.
    let mut oidc_cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    oidc_cfg.oidc_enabled = true;
    oidc_cfg.oidc_issuer_url = Some(oidc_issuer.clone());
    oidc_cfg.oidc_client_id = Some("pulp-ui-test".into());
    oidc_cfg.oidc_client_secret = Some("secret".into());
    let (cold_app, cold_state) = build_test_app(oidc_cfg).await;

    let oidc_sess = pulp_ui::auth::create_user_session(
        &cold_state,
        "alice".to_string(),
        None,
        None,
        false,
        "oidc",
        None,
        Some("raw-id-token-hint".to_string()),
    )
    .await
    .unwrap();
    let r = cold_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/logout")
                .header(
                    COOKIE,
                    format!("pulp_ui_session={}; _pulp_oidc=stale-proxy-cookie", oidc_sess.id),
                )
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&oidc_sess.csrf_token))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let loc = r.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.starts_with(&format!("{oidc_issuer}/logout?")), "Expected IdP end_session_endpoint, got {loc}");
    assert!(loc.contains("id_token_hint=raw-id-token-hint"));
    assert!(loc.contains("post_logout_redirect_uri=http%3A%2F%2Fpulp-ui.test%3A8080%2Flogin"));
    let oidc_clear_cookies: Vec<String> = r
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(oidc_clear_cookies.iter().any(|c| c.contains("_pulp_oidc=;")));
}

#[tokio::test]
async fn test_anonymous_public_repositories_view_and_isolation() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    {
        let mut st = pulp_state.lock().unwrap();
        let base_url = st.base_url.clone();
        st.repos.push(json!({
            "pulp_href": "/pulp/api/v3/repositories/container/container/priv-1/",
            "name": "private-images",
            "description": "Guarded private repo",
            "latest_version_href": "/pulp/api/v3/repositories/container/container/priv-1/versions/1/"
        }));
        st.distributions.push(json!({
            "pulp_href": "/pulp/api/v3/distributions/container/container/dist-priv-1/",
            "name": "private-images",
            "base_path": "private-images",
            "base_url": format!("{base_url}/v2/private-images"),
            "repository": "/pulp/api/v3/repositories/container/container/priv-1/",
            "private": true,
            "content_guard": "/pulp/api/v3/contentguards/core/rbac/g-1/"
        }));
    }

    // 1. Default (disabled): anonymous GET / still redirects 303 -> /login
    let cfg_disabled = Config::test_default(pulp_url.clone(), "http://pulp-ui.test:8080".into());
    let (app_disabled, _) = build_test_app(cfg_disabled).await;
    let r = app_disabled
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");

    // 2. Enabled: anonymous GET / shows ONLY public repos cleanly
    let mut cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    cfg.auth_allow_anonymous_browse = true;
    let (app, state) = build_test_app(cfg).await;

    let r = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Public repositories"));
    assert!(html.contains("Sign in"));
    assert!(html.contains("maven-releases"));
    assert!(!html.contains("private-images"));
    assert!(!html.contains("starter-files"));
    assert!(!html.contains("Recent Pulp Tasks"));
    assert!(!html.contains("Recent Middleware Audit"));
    assert!(!html.contains("Administration"));
    assert!(!html.contains(">Upload<"));

    // Anonymous /login links back to public repos
    let r = app
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let login_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(login_html.contains("Browse public repositories"));

    // Anonymous /browse redirects to /
    let r = app
        .clone()
        .oneshot(Request::get("/browse?format=maven").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/?format=maven");

    // Anonymous read-only browse of public repo succeeds without upload/manage actions
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tree_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(tree_html.contains("demo-1.0.0.jar"));
    assert!(!tree_html.contains("Manage Repo"));
    assert!(!tree_html.contains("/artifacts/upload"));

    // Anonymous inspect of asset belonging to public repo shows checksums/snippets without internal admin controls
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1/inspect?href=%2Fpulp%2Fapi%2Fv3%2Fcontent%2Fmaven%2Fartifact%2Fmvn-art-1%2F&ct=artifact")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let insp_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(insp_html.contains("098f6bcd4621d373cade4e832627b4f6"));
    assert!(insp_html.contains("&lt;dependency&gt;"));
    assert!(!insp_html.contains("Delete Asset"));
    assert!(!insp_html.contains("Blob JSON"));
    assert!(!insp_html.contains("Raw Pulp JSON Metadata"));

    // Private/unguarded/non-repo resources remain blocked or return 404
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/container/container/priv-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/file/file/repo-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // IDOR check: inspecting arbitrary non-content href inside public browse returns 404
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1/inspect?href=%2Fpulp%2Fapi%2Fv3%2Fusers%2F1%2F")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // Protected admin & search routes still redirect to /login
    for protected in [
        "/repositories",
        "/users",
        "/tasks",
        "/system",
        "/search",
        "/artifacts/upload",
    ] {
        let r = app
            .clone()
            .oneshot(Request::get(protected).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::SEE_OTHER,
            "Protected route {protected} must redirect unauthenticated users"
        );
        assert!(r
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("/login"));
    }

    // 3. Authenticated user still receives the full dashboard on GET /
    let (admin_cookie, admin_csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let r = app
        .clone()
        .oneshot(
            Request::get("/")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let auth_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(auth_html.contains("<h1>Overview</h1>"));

    // 4. Disabling auth_allow_anonymous_browse in /system/security immediately locks down GET /
    let disable_body = serde_urlencoded::to_string([
        ("_csrf", admin_csrf.as_str()),
        ("pulp_auth_mode", "hybrid"),
        ("pulp_remote_user_header", "X-Remote-User"),
        ("session_ttl_hours", "24"),
        ("auth_enable_basic_login", "on"),
        ("auth_trust_proxy_user_header", "Remote-User"),
        ("auth_trust_proxy_email_header", "X-Remote-Email"),
        ("auth_trust_proxy_groups_header", "X-Remote-Groups"),
        ("docker_token_mode", "proxy_pulp"),
        ("docker_service_name", "pulp-ui.test:8080"),
        ("docker_token_issuer", "pulp-ui"),
        ("docker_token_ttl_seconds", "900"),
    ])
    .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/security")
                .header(COOKIE, &admin_cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(disable_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);

    let r = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers().get(LOCATION).unwrap(), "/login");
}

#[tokio::test]
async fn test_ui_accessibility_and_hig_compliance() {
    let (pulp_url, _pulp_state) = start_mock_pulp().await;
    let mut cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    cfg.auth_allow_anonymous_browse = true;
    let (app, state) = build_test_app(cfg).await;

    // 1. Login page: color-scheme, OS theme detection, accessible theme toggle, password toggle
    let r = app
        .clone()
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let login_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(login_html.contains(r#"<meta name="color-scheme" content="light dark">"#));
    assert!(login_html.contains("prefers-color-scheme: dark"));
    assert!(login_html.contains(r#"id="nx-theme-toggle""#));
    assert!(login_html.contains(r#"data-password-toggle="password""#));

    // 2. Public index: skip link, main landmark, public topbar, no stray admin controls
    let r = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let pub_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(pub_html.contains(r##"href="#main-content" class="nx-skip-link""##));
    assert!(pub_html.contains(r#"id="main-content""#));
    assert!(pub_html.contains("nx-topbar-public"));

    // 3. Authenticated shell: mobile drawer controls, confirm alertdialog, aria-current, CSRF on /system
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let r = app
        .clone()
        .oneshot(Request::get("/").header(COOKIE, &cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let dash_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(dash_html.contains(r#"id="nx-mobile-menu-btn""#));
    assert!(dash_html.contains(r#"id="nx-sidebar-backdrop""#));
    assert!(dash_html.contains(r#"id="nx-confirm-modal""#));
    assert!(dash_html.contains(r#"role="alertdialog""#));
    assert!(dash_html.contains(r#"aria-current="page""#));

    // 4. Browse repository tree: WAI-ARIA TreeView roles, semantic breadcrumb, live inspector region
    let r = app
        .clone()
        .oneshot(
            Request::get("/browse/maven/maven/mvn-1")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let tree_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(tree_html.contains(r#"<nav class="nx-breadcrumb" aria-label="Breadcrumb">"#));
    assert!(tree_html.contains(r#"role="tree""#));
    assert!(tree_html.contains(r#"role="treeitem""#));
    assert!(tree_html.contains(r#"aria-level="#));
    assert!(tree_html.contains(r#"id="asset-inspector" aria-live="polite""#));

    // 5. Search results: keyboard-focusable rows
    let r = app
        .clone()
        .oneshot(
            Request::get("/search?q=demo")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let search_html = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(search_html.contains(r#"class="nx-clickable nx-search-row""#));
    assert!(search_html.contains(r#"tabindex="0""#));
    assert!(search_html.contains(r#"id="search-inspector" aria-live="polite""#));

    // 6. POST /system/plugins/refresh enforces CSRF
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/plugins/refresh")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/system/plugins/refresh")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&csrf))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);

    // 7. Embedded stylesheet includes HIG/M3 focus, motion, high contrast, and coarse-pointer targets
    let r = app
        .clone()
        .oneshot(Request::get("/static/css/app.css").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-cache");
    let etag = r.headers().get("etag").expect("static assets carry an ETag").clone();
    let css = String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::get("/static/css/app.css")
                .header("if-none-match", etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
    assert!(css.contains(":focus-visible"));
    assert!(css.contains("prefers-reduced-motion: reduce"));
    assert!(css.contains("prefers-contrast: more"));
    assert!(css.contains("pointer: coarse"));
    assert!(css.contains("color-scheme: light"));
    assert!(css.contains("color-scheme: dark"));
}

#[tokio::test]
async fn test_plugin_discovery_singleflight_and_public_catalog_cache() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    pulp_state.lock().unwrap().fail_openapi_500 = true;

    let mut cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    cfg.auth_allow_anonymous_browse = true;
    let (app, state) = build_test_app(cfg).await;

    // 1. Concurrent cold anonymous GET / requests coalesce plugin discovery and do not retry OpenAPI 500s.
    let (r1, r2, r3) = tokio::join!(
        app.clone().oneshot(Request::get("/").body(Body::empty()).unwrap()),
        app.clone().oneshot(Request::get("/").body(Body::empty()).unwrap()),
        app.clone().oneshot(Request::get("/").body(Body::empty()).unwrap()),
    );
    for resp in [r1, r2, r3] {
        let resp = resp.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(html.contains("maven-releases"));
    }

    let (openapi_after_cold, repo_calls_after_cold, dist_calls_after_cold) = {
        let st = pulp_state.lock().unwrap();
        (st.openapi_calls, st.repo_list_calls, st.dist_list_calls)
    };
    assert_eq!(
        openapi_after_cold, 1,
        "Cold concurrent requests must trigger exactly one OpenAPI discovery call and not retry on HTTP 500"
    );
    assert!(repo_calls_after_cold > 0);
    assert!(dist_calls_after_cold > 0);

    // 2. Subsequent public catalog reads & browse hit the in-memory public catalog cache.
    for path in ["/", "/?format=maven&q=maven", "/browse/maven/maven/mvn-1"] {
        let resp = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "Expected 200 for {path}");
    }
    let (openapi_after_warm, repo_calls_after_warm, dist_calls_after_warm) = {
        let st = pulp_state.lock().unwrap();
        (st.openapi_calls, st.repo_list_calls, st.dist_list_calls)
    };
    assert_eq!(openapi_after_warm, openapi_after_cold);
    assert_eq!(repo_calls_after_warm, repo_calls_after_cold);
    assert_eq!(dist_calls_after_warm, dist_calls_after_cold);

    // 3. Creating a new public repo + distribution invalidates the public catalog cache immediately.
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let create_body = serde_urlencoded::to_string([
        ("_csrf", csrf.as_str()),
        ("plugin_flavor", "maven::maven"),
        ("name", "maven-snapshots"),
        ("description", "Fresh snapshots repo"),
        ("distribution_base_path", "maven-snapshots"),
    ])
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/new")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(create_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);

    let resp = app
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(
        html.contains("maven-snapshots"),
        "Newly created public repository must appear after cache invalidation"
    );
    assert!(pulp_state.lock().unwrap().repo_list_calls > repo_calls_after_warm);
}

#[tokio::test]
async fn test_enriched_repo_cache_respects_user_and_domain() {
    use pulp_ui::pulp::UpstreamAuth;

    let (pulp_url, mock) = start_mock_pulp().await;
    mock.lock().unwrap().restrict_maven_list = true;
    let public_url = "http://pulp-ui.test:8080";
    let mut cfg = Config::test_default(pulp_url, public_url.into());
    cfg.pulp_domains_enabled = Some(true);
    let (_, state) = build_test_app(cfg).await;
    let admin = UpstreamAuth::UserContext {
        username: "admin".into(),
        basic_password: None,
    };
    let viewer = UpstreamAuth::UserContext {
        username: "viewer".into(),
        basic_password: None,
    };
    let basic = UpstreamAuth::UserContext {
        username: "viewer".into(),
        basic_password: Some("test-password".into()),
    };

    for (domain, auth, sees_maven) in [
        (None, &admin, true),
        (None, &viewer, false),
        (Some("other"), &admin, false),
        (None, &basic, true),
        (None, &viewer, false),
    ] {
        let repos = state.pulp.cached_enriched_repos(domain, auth, public_url, "reg").await;
        assert_eq!(repos.iter().any(|r| r.name == "maven-releases"), sees_maven);
    }
    let calls = mock.lock().unwrap().repo_list_calls;
    state.pulp.cached_enriched_repos(None, &admin, public_url, "reg").await;
    assert_eq!(mock.lock().unwrap().repo_list_calls, calls);
    state.pulp.cached_enriched_repos(None, &basic, public_url, "reg").await;
    assert!(mock.lock().unwrap().repo_list_calls > calls);
}

#[tokio::test]
async fn test_maven_sync_tab_pull_through_and_sync_guard() {
    // 1. Plugin discovery marks maven as non-syncable (both built-in and OpenAPI-verified).
    let versions = vec![
        ("maven".to_string(), "0.41.0".to_string()),
        ("deb".to_string(), "3.11.1".to_string()),
    ];
    let openapi = json!({
        "paths": {
            "/pulp/api/v3/repositories/maven/maven/": {},
            "/pulp/api/v3/repositories/deb/apt/": {},
            "{deb_apt_repository_href}sync/": {}
        }
    });
    let discovered = discover_plugins(&versions, Some(&openapi));
    let maven = discovered.iter().find(|p| p.id == "maven").unwrap();
    assert!(!maven.primary_repo_flavor().unwrap().supports_sync);
    let deb = discovered.iter().find(|p| p.id == "deb").unwrap();
    assert!(deb.primary_repo_flavor().unwrap().supports_sync);

    // 2. HTML error bodies from Pulp are stripped to readable plain text.
    let html_404 = "<!doctype html><html lang=\"en\"><head><title>Not Found</title></head><body><h1>Not Found</h1><p>The requested resource was not found on this server.</p></body></html>";
    let extracted = pulp_ui::pulp::client::extract_pulp_error(html_404);
    assert!(extracted.contains("Not Found"));
    assert!(extracted.contains("The requested resource was not found"));
    assert!(!extracted.contains("<html"));

    // 3. Maven sync tab shows pull-through cache guidance instead of a broken sync button,
    //    and POST /sync redirects cleanly with an explanatory error flash instead of 404.
    let (pulp_url, _pulp_state) = start_mock_pulp().await;
    let cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(cfg).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;

    let resp = app
        .clone()
        .oneshot(
            Request::get("/repositories/maven/maven/mvn-1?tab=sync")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("On-demand pull-through cache"));
    assert!(!html.contains("Trigger Sync Task"));

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/repositories/maven/maven/mvn-1/sync")
                .header(COOKIE, &cookie)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("_csrf={}", urlencoding::encode(&csrf))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("tab=sync"));
    assert!(loc.contains("kind=error"));
    assert!(loc.contains("pull-through"));
}

#[tokio::test]
async fn test_repository_remote_compatibility_in_active_domain() {
    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let mut cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    cfg.pulp_domains_enabled = Some(true);
    cfg.pulp_default_domain = "team".into();
    let mirror = "/pulp/team/api/v3/remotes/container/container/image/";
    let pull_through = "/pulp/team/api/v3/remotes/container/pull-through/ghcr/";
    let custom = "/pulp/team/api/v3/remotes/custompkg/source/source/";
    let wrong_domain = "/pulp/api/v3/remotes/container/container/image/";
    let missing = "/pulp/team/api/v3/remotes/container/container/deleted/";
    let repo_href = "/pulp/team/api/v3/repositories/container/container/repo-mirror/";
    let repo_path = "/repositories/container/container/repo-mirror";
    {
        let mut upstream = pulp_state.lock().unwrap();
        upstream.remotes = [
            (mirror, "ghcr-image"),
            (pull_through, "ghcr"),
            (custom, "custom-source"),
            (wrong_domain, "other-domain"),
        ].into_iter().map(|(href, name)| {
            json!({ "pulp_href": href, "name": name, "url": "https://ghcr.io" })
        }).collect();
        upstream.repos.push(json!({ "pulp_href": repo_href, "name": "ghcr-mirror", "remote": mirror }));
    }
    let (app, state) = build_test_app(cfg).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let get_html = async |path: String| {
        let response = app.clone().oneshot(Request::get(path)
            .header(COOKIE, &cookie).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        String::from_utf8(response.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    };
    let post = async |path: String, fields: String| {
        app.clone().oneshot(Request::post(path)
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={}&{fields}", urlencoding::encode(&csrf))))
            .unwrap()).await.unwrap()
    };
    let create = |format: &str, remote: &str| {
        format!("plugin_flavor={}&name=example&remote={}", urlencoding::encode(format), urlencoding::encode(remote))
    };

    let html = get_html("/repositories/new?plugin=container".into()).await;
    let remote_select = html.split_once("id=\"remote\"").unwrap().1.split_once("</select>").unwrap().0;
    assert!(remote_select.contains(mirror));
    assert!(!remote_select.contains(custom));
    assert!(!html.contains(pull_through));
    assert!(!html.contains(wrong_domain));
    assert!(html.contains("owner/image") && html.contains("pull-through distribution"));
    let push_options = html.split_once("data-repository-remotes=\"container::container-push\"").unwrap()
        .1.split_once("</template>").unwrap().0;
    assert!(!push_options.contains("<option"));

    let repo_count = pulp_state.lock().unwrap().repos.len();
    for (format, remote) in [
        ("container::container", pull_through),
        ("container::container", custom),
        ("container::container", wrong_domain),
        ("container::container", missing),
        ("container::container-push", mirror),
    ] {
        let response = post("/repositories/new".into(), create(format, remote)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{format}: {remote}");
        if remote == pull_through {
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert!(String::from_utf8_lossy(&body).contains("owner/image"));
        }
    }
    assert_eq!(pulp_state.lock().unwrap().repos.len(), repo_count);
    for (format, remote) in [("container::container", mirror), ("custompkg::custom", custom), ("container::container-push", "")] {
        let response = post("/repositories/new".into(), create(format, remote)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{format}: {remote}");
    }

    for tab in ["settings", "sync"] {
        let html = get_html(format!("{repo_path}?tab={tab}")).await;
        assert!(html.contains(mirror));
        assert!(!html.contains(pull_through));
        assert!(!html.contains(custom));
    }
    let invalid_selection = format!("remote={}", urlencoding::encode(pull_through));
    let response = post(format!("{repo_path}/update"), format!("description=unsaved&{invalid_selection}")).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = post(format!("{repo_path}/sync"), invalid_selection.clone()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = post(format!("{repo_path}/schedules"), format!("template=nightly&{invalid_selection}")).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(response.headers()[LOCATION].to_str().unwrap().contains("kind=error"));
    assert!(state.store.list_sync_schedules_for_repo("container", "container", "repo-mirror").await.unwrap().is_empty());
    {
        let upstream = pulp_state.lock().unwrap();
        assert!(upstream.sync_calls.is_empty());
        let repo = upstream.repos.iter().find(|repo| repo["pulp_href"] == repo_href).unwrap();
        assert_eq!(repo["remote"], mirror);
        assert!(repo.get("description").is_none());
    }

    let response = post(format!("{repo_path}/sync"), "remote=".into()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    {
        let upstream = pulp_state.lock().unwrap();
        assert_eq!(upstream.sync_calls.len(), 1);
        assert_eq!(upstream.sync_calls[0].0, repo_href);
        assert!(upstream.sync_calls[0].1.get("remote").is_none());
    }
    let response = post(format!("{repo_path}/schedules"), "template=nightly&remote=".into()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let schedules = state.store.list_sync_schedules_for_repo("container", "container", "repo-mirror").await.unwrap();
    assert_eq!(schedules.len(), 1);
    assert_eq!(schedules[0].repo_href, repo_href);
    assert!(schedules[0].remote_href.is_none());

    {
        let mut upstream = pulp_state.lock().unwrap();
        let repo = upstream.repos.iter_mut().find(|repo| repo["pulp_href"] == repo_href).unwrap();
        repo["remote"] = json!(pull_through);
    }
    let html = get_html(format!("{repo_path}?tab=settings")).await;
    assert!(html.contains("Keep the current remote"));
    assert!(!html.contains(pull_through));
    let response = post(format!("{repo_path}/sync"), "remote=".into()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(pulp_state.lock().unwrap().sync_calls.len(), 1);

    let response = post(format!("{repo_path}/update"), "remote=".into()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let upstream = pulp_state.lock().unwrap();
    let repo = upstream.repos.iter().find(|repo| repo["pulp_href"] == repo_href).unwrap();
    assert!(repo["remote"].is_null());
}

#[tokio::test]
async fn test_scheduled_sync_templates_and_runner() {
    use pulp_ui::pulp::{CronSchedule, ScheduledRunOutcome, SyncScheduler};

    // Cron parsing, templates and the minimum-interval guard.
    assert!(CronSchedule::parse_for_sync("* * * * *").is_err());
    assert_eq!(CronSchedule::parse("0 2 * * *").unwrap().describe(), "Every night at 02:00 UTC");

    let (pulp_url, pulp_state) = start_mock_pulp().await;
    let cfg = Config::test_default(pulp_url, "http://pulp-ui.test:8080".into());
    let (app, state) = build_test_app(cfg).await;
    let (cookie, csrf) = login_and_get_cookie_csrf(&app, &state).await;
    let remote = "/pulp/api/v3/remotes/file/file/rem-1/";
    pulp_state.lock().unwrap().remotes.push(json!({
        "pulp_href": remote, "name": "file-source", "url": "https://files.example"
    }));

    let post_form = |uri: String, body: String| {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(COOKIE, &cookie)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let csrf_enc = urlencoding::encode(&csrf).into_owned();

    // 1. Without a remote (repo has no default remote) the schedule is rejected.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/file/file/repo-1/schedules".into(),
            format!("_csrf={csrf_enc}&template=nightly&remote="),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(loc.contains("kind=error"), "{loc}");

    // 2. Too-frequent custom cron is rejected.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/file/file/repo-1/schedules".into(),
            format!(
                "_csrf={csrf_enc}&template=custom&cron={}&remote={}",
                urlencoding::encode("*/5 * * * *"),
                urlencoding::encode(remote)
            ),
        ))
        .await
        .unwrap();
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(loc.contains("kind=error") && loc.contains("15"), "{loc}");

    // 3. Missing CSRF is refused.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/file/file/repo-1/schedules".into(),
            format!("template=nightly&remote={}", urlencoding::encode(remote)),
        ))
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::SEE_OTHER);

    // 4. A template-based schedule is saved and shown on the Sync tab.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/file/file/repo-1/schedules".into(),
            format!("_csrf={csrf_enc}&template=nightly&mirror=on&remote={}", urlencoding::encode(remote)),
        ))
        .await
        .unwrap();
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(!loc.contains("kind=error"), "{loc}");
    assert!(loc.contains("Schedule+saved") || loc.contains("Schedule%20saved"), "{loc}");

    let schedules = state.store.list_sync_schedules_for_repo("file", "file", "repo-1").await.unwrap();
    assert_eq!(schedules.len(), 1);
    let sched = schedules[0].clone();
    assert_eq!(sched.cron_expr, "0 2 * * *");
    assert!(sched.mirror && sched.enabled);
    assert_eq!(sched.owner_username, "admin");
    assert_eq!(sched.remote_href.as_deref(), Some(remote));
    assert!(sched.next_run_at.is_some());

    let resp = app
        .clone()
        .oneshot(
            Request::get("/repositories/file/file/repo-1?tab=sync")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html.contains("Scheduled syncs"));
    assert!(html.contains("Every night at 02:00 UTC"));
    assert!(html.contains("Custom (cron expression)"));
    assert!(html.contains(&format!("/schedules/{}/toggle", sched.id)));

    // 5. Identical schedules are refused.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/file/file/repo-1/schedules".into(),
            format!("_csrf={csrf_enc}&template=nightly&remote={}", urlencoding::encode(remote)),
        ))
        .await
        .unwrap();
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(loc.contains("kind=error"), "{loc}");

    // 6. The runner fires due schedules exactly once and runs as the owner.
    let scheduler = SyncScheduler::new(state.store.clone(), state.pulp.clone());
    let not_due = scheduler.run_due(Utc::now()).await;
    assert!(not_due.is_empty());

    let due_at = sched.next_run_at.unwrap() + Duration::minutes(1);
    let outcomes = scheduler.run_due(due_at).await;
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(outcomes[0], ScheduledRunOutcome::Started { .. }));
    // A second pass (or another replica) at the same time does nothing.
    assert!(scheduler.run_due(due_at).await.is_empty());
    {
        let st = pulp_state.lock().unwrap();
        assert_eq!(st.sync_calls.len(), 1);
        let (href, body, user) = &st.sync_calls[0];
        assert_eq!(href, "/pulp/api/v3/repositories/file/file/repo-1/");
        assert_eq!(body["remote"], json!(remote));
        assert_eq!(body["mirror"], json!(true));
        assert_eq!(user.as_deref(), Some("admin"));
    }
    let after = state.store.get_sync_schedule(&sched.id).await.unwrap().unwrap();
    assert_eq!(after.last_status.as_deref(), Some("started"));
    assert!(after.last_task_href.is_some());
    assert!(after.next_run_at.unwrap() > due_at);

    // 7. The next run is skipped while the previous sync task is still running.
    let next_due = after.next_run_at.unwrap() + Duration::minutes(1);
    let outcomes = scheduler.run_due(next_due).await;
    assert!(matches!(outcomes[0], ScheduledRunOutcome::Skipped { .. }));
    assert_eq!(pulp_state.lock().unwrap().sync_calls.len(), 1);

    // Once it finishes, the following run starts a new sync.
    {
        let mut st = pulp_state.lock().unwrap();
        for t in st.tasks.values_mut() {
            t["state"] = json!("completed");
        }
    }
    let skipped = state.store.get_sync_schedule(&sched.id).await.unwrap().unwrap();
    let outcomes = scheduler.run_due(skipped.next_run_at.unwrap() + Duration::minutes(1)).await;
    assert!(matches!(outcomes[0], ScheduledRunOutcome::Started { .. }));
    assert_eq!(pulp_state.lock().unwrap().sync_calls.len(), 2);

    // 8. Pause stops runs; resume and delete work; audit entries are written.
    let resp = app
        .clone()
        .oneshot(post_form(
            format!("/repositories/file/file/repo-1/schedules/{}/toggle", sched.id),
            format!("_csrf={csrf_enc}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let paused = state.store.get_sync_schedule(&sched.id).await.unwrap().unwrap();
    assert!(!paused.enabled);
    assert!(scheduler.run_due(Utc::now() + Duration::days(30)).await.is_empty());

    // A schedule can't be changed through a different repository's URL.
    let resp = app
        .clone()
        .oneshot(post_form(
            format!("/repositories/maven/maven/mvn-1/schedules/{}/delete", sched.id),
            format!("_csrf={csrf_enc}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .clone()
        .oneshot(post_form(
            format!("/repositories/file/file/repo-1/schedules/{}/delete", sched.id),
            format!("_csrf={csrf_enc}"),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert!(state.store.get_sync_schedule(&sched.id).await.unwrap().is_none());

    let audits = state.store.list_recent_audits(50).await.unwrap();
    assert!(audits.iter().any(|a| a.action == "repo:sync:scheduled" && a.auth_source == "scheduler"));
    assert!(audits.iter().any(|a| a.action == "repo:sync:schedule:create"));

    // 9. Maven (pull-through, no sync endpoint) can't be scheduled.
    let resp = app
        .clone()
        .oneshot(post_form(
            "/repositories/maven/maven/mvn-1/schedules".into(),
            format!("_csrf={csrf_enc}&template=nightly"),
        ))
        .await
        .unwrap();
    let loc = resp.headers().get(LOCATION).unwrap().to_str().unwrap().to_string();
    assert!(loc.contains("kind=error"), "{loc}");
}
