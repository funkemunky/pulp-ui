use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;

use crate::auth::{verify_csrf, RequireWebUser};
use crate::error::{AppError, AppResult};
use crate::pulp::{PulpGroup, PulpRole, PulpRoleAssignment, PulpUser};
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct UsersQuery {
    pub q: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTemplate {
    nav: NavContext,
    users: Vec<PulpUser>,
    groups: Vec<PulpGroup>,
    roles: Vec<PulpRole>,
    search: String,
    tab: String,
}

#[derive(Template)]
#[template(path = "user_detail.html")]
struct UserDetailTemplate {
    nav: NavContext,
    target_user: PulpUser,
    user_roles: Vec<PulpRoleAssignment>,
    all_roles: Vec<PulpRole>,
    user_api_keys_count: usize,
}

#[derive(Template)]
#[template(path = "group_detail.html")]
struct GroupDetailTemplate {
    nav: NavContext,
    group: PulpGroup,
    members: Vec<PulpUser>,
    all_users: Vec<PulpUser>,
}

#[derive(Deserialize)]
pub struct AddGroupUserForm {
    pub _csrf: Option<String>,
    pub username: String,
}

#[derive(Deserialize)]
pub struct CreateUserForm {
    pub _csrf: Option<String>,
    pub username: String,
    pub password: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_staff: Option<String>,
    pub is_active: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateUserForm {
    pub _csrf: Option<String>,
    pub password: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_staff: Option<String>,
    pub is_active: Option<String>,
}

#[derive(Deserialize)]
pub struct AssignRoleForm {
    pub _csrf: Option<String>,
    pub role: String,
    pub content_object: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateGroupForm {
    pub _csrf: Option<String>,
    pub name: String,
}

#[derive(Deserialize)]
pub struct CreateRoleForm {
    pub _csrf: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub permissions: String, // newline or comma-separated
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub _csrf: Option<String>,
}

pub async fn list_users(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<UsersQuery>,
) -> Response {
    users_page_inner(state, user, q, "users").await
}

pub async fn list_groups(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<UsersQuery>,
) -> Response {
    users_page_inner(state, user, q, "groups").await
}

pub async fn list_roles(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<UsersQuery>,
) -> Response {
    users_page_inner(state, user, q, "roles").await
}

async fn users_page_inner(
    state: AppState,
    user: crate::auth::AuthenticatedUser,
    q: UsersQuery,
    tab: &str,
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
    let nav = build_nav_context(&state, &user, tab, flash).await;
    let auth = user.upstream_auth();
    let search = q.q.clone().unwrap_or_default();

    let users = state
        .pulp
        .list_users(&auth, Some(&search))
        .await
        .map(|p| p.results)
        .unwrap_or_default();
    let groups = state.pulp.list_groups(&auth).await.unwrap_or_default();
    let roles = state.pulp.list_roles(&auth).await.unwrap_or_default();

    HtmlTemplate(UsersTemplate {
        nav,
        users,
        groups,
        roles,
        search,
        tab: tab.to_string(),
    })
    .into_response()
}

pub async fn create_user(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateUserForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let username = form.username.trim();
    if username.is_empty() || form.password.is_empty() {
        return Err(AppError::BadRequest("Username and password are required".into()));
    }
    let payload = json!({
        "username": username,
        "password": form.password,
        "email": form.email.as_deref().unwrap_or("").trim(),
        "first_name": form.first_name.as_deref().unwrap_or("").trim(),
        "last_name": form.last_name.as_deref().unwrap_or("").trim(),
        "is_staff": matches!(form.is_staff.as_deref(), Some("on") | Some("true")),
        "is_active": !matches!(form.is_active.as_deref(), Some("false") | Some("off")),
    });
    let created = state.pulp.create_user(&payload, &user.upstream_auth()).await?;
    record_audit_bg(&state, &user, "user:create", username, "ok", None).await;
    Ok(Redirect::to(&format!(
        "/users/{}?msg=User+created",
        urlencoding::encode(&created.id_str())
    ))
    .into_response())
}

pub async fn user_detail(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    Query(q): Query<UsersQuery>,
) -> AppResult<Response> {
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
    let nav = build_nav_context(&state, &user, "users", flash).await;
    let auth = user.upstream_auth();

    let target_user = state.pulp.get_user(&id, &auth).await?;
    let user_roles = state.pulp.list_user_roles(&id, &auth).await.unwrap_or_default();
    let all_roles = state.pulp.list_roles(&auth).await.unwrap_or_default();
    let user_api_keys_count = state
        .store
        .list_api_keys_for_user(&target_user.username)
        .await
        .map(|k| k.iter().filter(|x| x.is_active()).count())
        .unwrap_or(0);

    Ok(HtmlTemplate(UserDetailTemplate {
        nav,
        target_user,
        user_roles,
        all_roles,
        user_api_keys_count,
    })
    .into_response())
}

pub async fn update_user(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<UpdateUserForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let mut payload = json!({
        "email": form.email.as_deref().unwrap_or("").trim(),
        "first_name": form.first_name.as_deref().unwrap_or("").trim(),
        "last_name": form.last_name.as_deref().unwrap_or("").trim(),
        "is_staff": matches!(form.is_staff.as_deref(), Some("on") | Some("true")),
        "is_active": matches!(form.is_active.as_deref(), Some("on") | Some("true")),
    });
    if let Some(pw) = form.password.as_deref().filter(|s| !s.is_empty()) {
        payload["password"] = json!(pw);
    }
    state
        .pulp
        .update_user(&id, &payload, &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "user:update", &id, "ok", None).await;
    Ok(Redirect::to(&format!("/users/{id}?msg=User+updated")).into_response())
}

pub async fn delete_user(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state.pulp.delete_user(&id, &user.upstream_auth()).await?;
    record_audit_bg(&state, &user, "user:delete", &id, "ok", None).await;
    Ok(Redirect::to("/users?msg=User+deleted").into_response())
}

pub async fn assign_user_role(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AssignRoleForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .add_user_role(
            &id,
            form.role.trim(),
            form.content_object.as_deref(),
            &user.upstream_auth(),
        )
        .await?;
    record_audit_bg(&state, &user, "user:role:add", &id, "ok", Some(form.role)).await;
    Ok(Redirect::to(&format!("/users/{id}?msg=Role+assigned")).into_response())
}

pub async fn remove_user_role(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((id, role_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .remove_user_role(&id, &role_id, &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "user:role:remove", &id, "ok", Some(role_id)).await;
    Ok(Redirect::to(&format!("/users/{id}?msg=Role+removed")).into_response())
}

pub async fn create_group(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateGroupForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .create_group(form.name.trim(), &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "group:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/groups?msg=Group+created").into_response())
}

pub async fn group_detail(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    Query(q): Query<UsersQuery>,
) -> AppResult<Response> {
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
    let nav = build_nav_context(&state, &user, "groups", flash).await;
    let auth = user.upstream_auth();

    let group = state.pulp.get_group(&id, &auth).await?;
    let members = state.pulp.list_group_users(&id, &auth).await.unwrap_or_default();
    let all_users = state
        .pulp
        .list_users(&auth, None)
        .await
        .map(|p| p.results)
        .unwrap_or_default();

    Ok(HtmlTemplate(GroupDetailTemplate {
        nav,
        group,
        members,
        all_users,
    })
    .into_response())
}

pub async fn add_group_member(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AddGroupUserForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let username = form.username.trim();
    if username.is_empty() {
        return Err(AppError::BadRequest("Username is required".into()));
    }
    state
        .pulp
        .add_group_user(&id, username, &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "group:member:add", &id, "ok", Some(username.to_string())).await;
    Ok(Redirect::to(&format!("/groups/{id}?msg=Member+added")).into_response())
}

pub async fn remove_group_member(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path((id, user_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .remove_group_user(&id, &user_id, &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "group:member:remove", &id, "ok", Some(user_id)).await;
    Ok(Redirect::to(&format!("/groups/{id}?msg=Member+removed")).into_response())
}

pub async fn create_role(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CreateRoleForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    let perms: Vec<String> = form
        .permissions
        .split(|c: char| c == ',' || c == '\n' || c == '\r' || c.is_whitespace())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let payload = json!({
        "name": form.name.trim(),
        "description": form.description.as_deref().unwrap_or("").trim(),
        "permissions": perms,
    });
    state
        .pulp
        .create_role(&payload, &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "role:create", form.name.trim(), "ok", None).await;
    Ok(Redirect::to("/roles?msg=Role+created").into_response())
}
