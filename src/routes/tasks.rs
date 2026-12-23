use askama::Template;
use axum::extract::{Form, Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::auth::{verify_csrf, RequireWebUser};
use crate::error::AppResult;
use crate::pulp::PulpTask;
use crate::routes::{build_nav_context, record_audit_bg, HtmlTemplate, NavContext};
use crate::AppState;

#[derive(Deserialize)]
pub struct TasksQuery {
    pub state: Option<String>,
    pub msg: Option<String>,
    pub kind: Option<String>,
}

#[derive(Template)]
#[template(path = "tasks.html")]
struct TasksTemplate {
    nav: NavContext,
    tasks: Vec<PulpTask>,
    selected_state: String,
    total_count: usize,
}

#[derive(Template)]
#[template(path = "tasks_table_partial.html")]
struct TasksTablePartialTemplate {
    tasks: Vec<PulpTask>,
    csrf_token: String,
}

#[derive(Template)]
#[template(path = "task_detail.html")]
struct TaskDetailTemplate {
    nav: NavContext,
    task: PulpTask,
    progress_json: String,
    error_text: String,
}

#[derive(Deserialize)]
pub struct CsrfForm {
    pub _csrf: Option<String>,
}

pub async fn list_tasks(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<TasksQuery>,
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
    let nav = build_nav_context(&state, &user, "tasks", flash).await;
    let selected_state = q.state.clone().unwrap_or_else(|| "all".to_string());
    let (tasks, total_count) = match state
        .pulp
        .list_tasks(user.domain_opt(), Some(&selected_state), 50, &user.upstream_auth())
        .await
    {
        Ok(page) => (page.results, page.count),
        Err(_) => (Vec::new(), 0),
    };
    HtmlTemplate(TasksTemplate {
        nav,
        tasks,
        selected_state,
        total_count,
    })
    .into_response()
}

pub async fn tasks_table_partial(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Query(q): Query<TasksQuery>,
) -> Response {
    let selected_state = q.state.clone().unwrap_or_else(|| "all".to_string());
    let tasks = state
        .pulp
        .list_tasks(user.domain_opt(), Some(&selected_state), 50, &user.upstream_auth())
        .await
        .map(|p| p.results)
        .unwrap_or_default();
    HtmlTemplate(TasksTablePartialTemplate {
        tasks,
        csrf_token: user.csrf_token,
    })
    .into_response()
}

pub async fn task_detail(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let nav = build_nav_context(&state, &user, "tasks", None).await;
    let task = state
        .pulp
        .get_task(&id, user.domain_opt(), &user.upstream_auth())
        .await?;
    let progress_json = serde_json::to_string_pretty(&task.progress_reports).unwrap_or_default();
    let error_text = task.error_summary();
    Ok(HtmlTemplate(TaskDetailTemplate {
        nav,
        task,
        progress_json,
        error_text,
    })
    .into_response())
}

pub async fn cancel_task(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .cancel_task(&id, user.domain_opt(), &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "task:cancel", &id, "ok", None).await;
    Ok(Redirect::to("/tasks?msg=Task+cancellation+requested").into_response())
}

pub async fn purge_tasks(
    State(state): State<AppState>,
    RequireWebUser(user): RequireWebUser,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> AppResult<Response> {
    verify_csrf(&user, form._csrf.as_deref(), &headers)?;
    state
        .pulp
        .purge_tasks(user.domain_opt(), &user.upstream_auth())
        .await?;
    record_audit_bg(&state, &user, "tasks:purge", "/tasks/purge/", "ok", None).await;
    Ok(Redirect::to("/tasks?msg=Task+purge+queued").into_response())
}
