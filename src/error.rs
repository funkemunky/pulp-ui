use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::Json;
use serde_json::json;
use thiserror::Error;

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Authentication required: {0}")]
    Unauthorized(String),

    #[error("Access forbidden: {0}")]
    Forbidden(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Bad request: {0}")]
    BadRequest(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Pulp upstream error (HTTP {0}): {1}")]
    Upstream(u16, String),

    #[error("OIDC error: {0}")]
    Oidc(String),

    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("Internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

impl AppError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Upstream(code, _) => {
                StatusCode::from_u16(*code).unwrap_or(StatusCode::BAD_GATEWAY)
            }
            Self::Oidc(_) => StatusCode::BAD_GATEWAY,
            Self::Database(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn into_json_response(self) -> Response {
        let status = self.status_code();
        let message = self.public_message();
        (status, Json(json!({ "error": message, "status": status.as_u16() }))).into_response()
    }

    pub fn into_html_response(self) -> Response {
        let status = self.status_code();
        let message = self.public_message();
        let escaped = escape_html(&message);
        let body = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Error {code} · Pulp UI</title>
  <link rel="stylesheet" href="/static/css/app.css">
</head>
<body class="error-page">
  <main class="error-card">
    <div class="error-code">{code}</div>
    <h1>{reason}</h1>
    <p class="error-message" data-form-error>{escaped}</p>
    <div class="error-actions">
      <a class="btn btn-primary" href="/">Return to Dashboard</a>
      <a class="btn btn-secondary" href="javascript:history.back()">Go Back</a>
    </div>
  </main>
</body>
</html>"#,
            code = status.as_u16(),
            reason = status.canonical_reason().unwrap_or("Error"),
        );
        (status, Html(body)).into_response()
    }

    pub fn public_message(&self) -> String {
        match self {
            Self::Database(e) => {
                tracing::error!(error = %e, "Database error");
                "An internal database error occurred.".to_string()
            }
            Self::Internal(e) => {
                tracing::error!(error = %e, "Internal error");
                "An internal server error occurred.".to_string()
            }
            other => other.to_string(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.into_html_response()
    }
}

pub fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}
