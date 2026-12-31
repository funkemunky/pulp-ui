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

/// Display-only wrapper that adds friendly name and time strings to a task.
struct TaskRow {
    task: PulpTask,
    short_name: String,
    when: String,
}

impl TaskRow {
    fn new(task: PulpTask) -> Self {
        let short_name = friendly_task_name(task.name.as_deref());
        let when = friendly_time(
            task.started_at
                .as_deref()
                .or(task.pulp_created.as_deref()),
        );
        Self {
            task,
            short_name,
            when,
        }
    }
}

/// "pulpcore.app.tasks.base.general_create" -> "General create"
fn friendly_task_name(name: Option<&str>) -> String {
    let raw = name.unwrap_or("task");
    let last = raw.rsplit('.').next().unwrap_or(raw);
    let spaced = last.replace('_', " ");
    let mut chars = spaced.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => "Task".to_string(),
    }
}

/// "2026-12-31T10:15:30.123456Z" -> "2026-12-31 10:15"
fn friendly_time(value: Option<&str>) -> String {
    match value {
        Some(v) if v.len() >= 16 => v[..16].replace('T', " "),
        Some(v) if !v.is_empty() => v.to_string(),
        _ => "\u{2014}".to_string(),
    }
}

#[derive(Template)]
#[template(path = "tasks.html")]
struct TasksTemplate {
    nav: NavContext,
    tasks: Vec<TaskRow>,
    selected_state: String,
}

#[derive(Template)]
#[template(path = "tasks_table_partial.html")]
struct TasksTablePartialTemplate {
    tasks: Vec<TaskRow>,
    csrf_token: String,
}

#[derive(Template)]
#[template(path = "task_detail.html")]
struct TaskDetailTemplate {
    nav: NavContext,
    task: PulpTask,
    short_name: String,
    created: String,
    started: String,
    finished: String,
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
    let tasks = match state
        .pulp
        .list_tasks(user.domain_opt(), Some(&selected_state), 50, &user.upstream_auth())
        .await
    {
        Ok(page) => page.results,
        Err(_) => Vec::new(),
    };
    HtmlTemplate(TasksTemplate {
        nav,
        tasks: tasks.into_iter().map(TaskRow::new).collect(),
        selected_state,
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
        tasks: tasks.into_iter().map(TaskRow::new).collect(),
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
    let short_name = friendly_task_name(task.name.as_deref());
    let created = friendly_time(task.pulp_created.as_deref());
    let started = friendly_time(task.started_at.as_deref());
    let finished = friendly_time(task.finished_at.as_deref());
    Ok(HtmlTemplate(TaskDetailTemplate {
        nav,
        task,
        short_name,
        created,
        started,
        finished,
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
