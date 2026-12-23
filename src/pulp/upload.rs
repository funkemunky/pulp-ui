use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::crypto::sha256_hex;
use crate::error::{AppError, AppResult};
use crate::pulp::auth_strategy::UpstreamAuth;
use crate::pulp::client::PulpClient;
use crate::pulp::plugins::{maven_relative_path, PluginSpec, UploadStrategy};

#[derive(Clone, Debug, Default)]
pub struct UploadMetadata {
    pub relative_path: Option<String>,
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub deb_distribution: Option<String>,
    pub deb_component: Option<String>,
    pub content_type_slug: Option<String>,
    pub extra_json: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadOutcome {
    pub artifact_href: String,
    pub sha256: String,
    pub size: u64,
    pub used_chunked_upload: bool,
    pub content_href: Option<String>,
    pub task_href: Option<String>,
    pub message: String,
}

/// Uploads raw bytes into Pulp (auto-switching to the Chunked Upload API for large files),
/// creates the plugin-appropriate content unit, and attaches it to `repo_href` when provided.
#[allow(clippy::too_many_arguments)]
pub async fn upload_artifact_to_repo(
    client: &PulpClient,
    plugin: Option<&PluginSpec>,
    repo_href: Option<&str>,
    filename: &str,
    data: Vec<u8>,
    meta: &UploadMetadata,
    domain: Option<&str>,
    auth: &UpstreamAuth,
) -> AppResult<UploadOutcome> {
    let size = data.len() as u64;
    let sha256 = sha256_hex(&data);
    let threshold_bytes = (client.config().chunk_upload_threshold_mb as u64) * 1024 * 1024;
    let chunk_size = (client.config().chunk_size_mb * 1024 * 1024).max(1024 * 1024);

    let (artifact_href, used_chunked) = if size > threshold_bytes {
        let upload_resp = client.init_chunked_upload(size, domain, auth).await?;
        let upload_href = upload_resp
            .get("pulp_href")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::Upstream(502, "Pulp did not return upload pulp_href".into()))?
            .to_string();

        let mut offset: usize = 0;
        while offset < data.len() {
            let end = (offset + chunk_size).min(data.len());
            let chunk = data[offset..end].to_vec();
            client
                .put_upload_chunk(
                    &upload_href,
                    chunk,
                    offset as u64,
                    (end - 1) as u64,
                    size,
                    auth,
                )
                .await?;
            offset = end;
        }

        let commit_resp = client.commit_upload(&upload_href, &sha256, auth).await?;
        let commit_task_href = commit_resp
            .get("task")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::Upstream(502, "Chunked upload commit did not return task".into()))?;
        let task = client.wait_for_task(commit_task_href, auth, 120).await?;
        let href = task
            .created_resources
            .iter()
            .find(|r| r.contains("/artifacts/"))
            .cloned()
            .or_else(|| task.created_resources.first().cloned())
            .ok_or_else(|| {
                AppError::Upstream(
                    502,
                    "Upload commit task finished without creating an artifact resource".into(),
                )
            })?;
        (href, true)
    } else {
        let artifact = client
            .create_artifact_bytes(filename, data, Some(&sha256), domain, auth)
            .await?;
        (artifact.pulp_href, false)
    };

    // If no plugin or target content endpoint applies, return raw artifact upload result.
    let Some(plugin) = plugin else {
        return Ok(UploadOutcome {
            artifact_href,
            sha256,
            size,
            used_chunked_upload: used_chunked,
            content_href: None,
            task_href: None,
            message: "Raw artifact uploaded to Pulp.".to_string(),
        });
    };

    match plugin.upload_strategy {
        UploadStrategy::ContainerPush => {
            return Err(AppError::BadRequest(
                "Container images must be pushed via `docker push` or `podman push` through the middleware registry gateway."
                    .into(),
            ));
        }
        UploadStrategy::GenericArtifact => {
            return Ok(UploadOutcome {
                artifact_href,
                sha256,
                size,
                used_chunked_upload: used_chunked,
                content_href: None,
                task_href: None,
                message: format!(
                    "Raw artifact uploaded. {} content units require native client tooling or manual API association.",
                    plugin.display_name
                ),
            });
        }
        UploadStrategy::ArtifactThenContent | UploadStrategy::MavenArtifact | UploadStrategy::CargoPublish => {}
    }

    let content_path = meta
        .content_type_slug
        .as_deref()
        .and_then(|slug| plugin.content_types.iter().find(|c| c.slug == slug))
        .map(|c| c.path.as_str())
        .or_else(|| plugin.upload_content_path());

    let Some(content_path) = content_path else {
        return Ok(UploadOutcome {
            artifact_href,
            sha256,
            size,
            used_chunked_upload: used_chunked,
            content_href: None,
            task_href: None,
            message: "Raw artifact uploaded to Pulp.".to_string(),
        });
    };

    let mut payload = json!({ "artifact": artifact_href });

    if let Some(repo) = repo_href.filter(|s| !s.trim().is_empty()) {
        payload["repository"] = json!(repo);
    }

    match plugin.id.as_str() {
        "maven" => {
            let rel = maven_relative_path(
                filename,
                meta.relative_path.as_deref(),
                meta.group_id.as_deref(),
                meta.artifact_id.as_deref(),
                meta.version.as_deref(),
            );
            payload["relative_path"] = json!(rel);
        }
        "deb" => {
            let rel = meta
                .relative_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(filename);
            payload["relative_path"] = json!(rel);
            if let Some(dist) = meta.deb_distribution.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["distribution"] = json!(dist.trim());
            }
            if let Some(comp) = meta.deb_component.as_deref().filter(|s| !s.trim().is_empty()) {
                payload["component"] = json!(comp.trim());
            }
        }
        "file" | "python" | "npm" => {
            let rel = meta
                .relative_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(filename);
            payload["relative_path"] = json!(rel);
        }
        _ => {
            if let Some(rel) = meta
                .relative_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["relative_path"] = json!(rel);
            }
        }
    }

    // Allow power users to pass extra plugin-specific JSON fields.
    if let Some(raw_extra) = meta.extra_json.as_deref().filter(|s| !s.trim().is_empty()) {
        let extra: Value = serde_json::from_str(raw_extra)
            .map_err(|e| AppError::BadRequest(format!("Invalid extra JSON fields: {e}")))?;
        if let (Some(base), Some(extra_map)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_map {
                base.insert(k.clone(), v.clone());
            }
        }
    }

    let content_resp: Value = client.post_json(content_path, domain, auth, &payload).await?;

    let mut content_href = content_resp
        .get("pulp_href")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let mut task_href = content_resp
        .get("task")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    // If Pulp created the content synchronously without associating the repository yet, modify the repo explicitly.
    if let (Some(c_href), Some(r_href), None) = (content_href.as_deref(), repo_href, task_href.as_deref()) {
        if let Ok(mod_resp) = client
            .modify_repository(r_href, &[c_href.to_string()], &[], auth)
            .await
        {
            task_href = mod_resp
                .get("task")
                .and_then(Value::as_str)
                .map(ToString::to_string);
        }
    }

    if content_href.is_none() {
        if let Some(th) = task_href.as_deref() {
            if let Ok(task) = client.get_task_by_href(th, auth).await {
                content_href = task
                    .created_resources
                    .iter()
                    .find(|r| r.contains("/content/"))
                    .cloned();
            }
        }
    }

    let message = match (&task_href, &content_href) {
        (Some(_), _) => format!("Uploaded {filename} and queued Pulp task to register content."),
        (None, Some(_)) => format!("Uploaded {filename} and added content to repository."),
        _ => format!("Uploaded {filename} as Pulp artifact."),
    };

    Ok(UploadOutcome {
        artifact_href,
        sha256,
        size,
        used_chunked_upload: used_chunked,
        content_href,
        task_href,
        message,
    })
}
