use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::crypto::sha256_hex;
use crate::error::{AppError, AppResult};
use crate::pulp::auth_strategy::UpstreamAuth;
use crate::pulp::client::PulpClient;
use crate::pulp::maven::{
    generate_maven_pom_xml, maven_asset_filename, maven_asset_relative_path,
    normalize_maven_extension, parse_pom_coordinates, validate_maven_group_id,
    validate_maven_token, MavenComponentUploadRequest, MavenUploadOutcome, MavenUploadedAsset,
};
use crate::pulp::plugins::{maven_relative_path, PluginSpec, UploadStrategy};
use crate::pulp::types::format_bytes;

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

async fn upload_bytes_as_artifact(
    client: &PulpClient,
    filename: &str,
    data: Vec<u8>,
    domain: Option<&str>,
    auth: &UpstreamAuth,
) -> AppResult<(String, String, u64, bool)> {
    let size = data.len() as u64;
    let sha256 = sha256_hex(&data);
    let threshold_bytes = (client.config().chunk_upload_threshold_mb as u64) * 1024 * 1024;
    let chunk_size = (client.config().chunk_size_mb * 1024 * 1024).max(1024 * 1024);

    if size > threshold_bytes {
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
        Ok((href, sha256, size, true))
    } else {
        let artifact = client
            .create_artifact_bytes(filename, data, Some(&sha256), domain, auth)
            .await?;
        Ok((artifact.pulp_href, sha256, size, false))
    }
}

fn merge_extra_json(payload: &mut Value, extra_json: Option<&str>) -> AppResult<()> {
    if let Some(raw_extra) = extra_json.filter(|s| !s.trim().is_empty()) {
        let extra: Value = serde_json::from_str(raw_extra)
            .map_err(|e| AppError::BadRequest(format!("Invalid extra JSON fields: {e}")))?;
        if let (Some(base), Some(extra_map)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_map {
                base.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(())
}

/// Create a `pulp_maven` content unit using the synchronous `/upload/` endpoint first
/// (populating `group_id`, `artifact_id`, `version`, and `filename` from `relative_path`),
/// falling back to async `/content/maven/artifact/` if `/upload/` returns 404/405.
async fn create_maven_content_unit(
    client: &PulpClient,
    artifact_href: &str,
    relative_path: &str,
    extra_json: Option<&str>,
    domain: Option<&str>,
    auth: &UpstreamAuth,
) -> AppResult<(Option<String>, Option<String>)> {
    let mut payload = json!({
        "artifact": artifact_href,
        "relative_path": relative_path,
    });
    merge_extra_json(&mut payload, extra_json)?;

    let content_resp: Value = match client
        .post_json("content/maven/artifact/upload/", domain, auth, &payload)
        .await
    {
        Ok(resp) => resp,
        Err(AppError::Upstream(404 | 405, _)) => {
            client
                .post_json("content/maven/artifact/", domain, auth, &payload)
                .await?
        }
        Err(err) => return Err(err),
    };

    let mut content_href = content_resp
        .get("pulp_href")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let task_href = content_resp
        .get("task")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    if content_href.is_none() {
        if let Some(th) = task_href.as_deref() {
            let task = client.wait_for_task(th, auth, 120).await?;
            content_href = task
                .created_resources
                .iter()
                .find(|r| r.contains("/content/"))
                .cloned();
        }
    }

    Ok((content_href, task_href))
}

struct PlannedMavenAsset {
    classifier: Option<String>,
    extension: String,
    data: Vec<u8>,
    generated: bool,
}

/// Upload a Nexus 3-style Maven 2 component (multiple assets sharing GAV coordinates,
/// optional POM auto-extraction, optional minimal POM generation, and a single atomic
/// repository version modification).
pub async fn upload_maven_component(
    client: &PulpClient,
    repo_href: Option<&str>,
    req: &MavenComponentUploadRequest,
    domain: Option<&str>,
    auth: &UpstreamAuth,
) -> AppResult<MavenUploadOutcome> {
    if req.assets.is_empty() {
        return Err(AppError::BadRequest(
            "Please select at least one asset file to upload.".into(),
        ));
    }

    let mut seen_keys: HashSet<(String, String)> = HashSet::new();
    let mut normalized_assets: Vec<PlannedMavenAsset> = Vec::with_capacity(req.assets.len() + 1);
    let mut primary_pom_idx: Option<usize> = None;

    for (idx, asset) in req.assets.iter().enumerate() {
        if asset.data.is_empty() {
            return Err(AppError::BadRequest(format!(
                "Asset '{}' is empty. Please select a non-empty file.",
                asset.filename
            )));
        }
        let ext = normalize_maven_extension(&asset.extension)?;
        let cls = match asset.classifier.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(c) => Some(validate_maven_token("Classifier", c, false)?),
            None => None,
        };
        let key = (
            cls.as_deref().unwrap_or("").to_ascii_lowercase(),
            ext.to_ascii_lowercase(),
        );
        if !seen_keys.insert(key) {
            let cls_label = cls.as_deref().unwrap_or("(none)");
            return Err(AppError::BadRequest(format!(
                "Duplicate Maven asset for classifier '{cls_label}' and extension '{ext}'. Each asset must have a unique classifier + extension pair."
            )));
        }
        if cls.is_none() && ext.eq_ignore_ascii_case("pom") && primary_pom_idx.is_none() {
            primary_pom_idx = Some(idx);
        }
        normalized_assets.push(PlannedMavenAsset {
            classifier: cls,
            extension: ext,
            data: asset.data.clone(),
            generated: false,
        });
    }

    let has_pom_asset = primary_pom_idx.is_some();
    let mut raw_group = req
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut raw_artifact = req
        .artifact_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut raw_version = req
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut raw_packaging = req
        .packaging
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(pom_idx) = primary_pom_idx {
        if raw_group.is_none() || raw_artifact.is_none() || raw_version.is_none() {
            if let Some(parsed) = parse_pom_coordinates(&normalized_assets[pom_idx].data) {
                if raw_group.is_none() {
                    raw_group = parsed.group_id;
                }
                if raw_artifact.is_none() {
                    raw_artifact = parsed.artifact_id;
                }
                if raw_version.is_none() {
                    raw_version = parsed.version;
                }
                if raw_packaging.is_none() {
                    raw_packaging = parsed.packaging;
                }
            }
        }
    }

    let group_id = validate_maven_group_id(
        raw_group
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("Group ID is required (or provide a valid POM file).".into()))?,
    )?;
    let artifact_id = validate_maven_token(
        "Artifact ID",
        raw_artifact
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("Artifact ID is required (or provide a valid POM file).".into()))?,
        false,
    )?;
    let version = validate_maven_token(
        "Version",
        raw_version
            .as_deref()
            .ok_or_else(|| AppError::BadRequest("Version is required (or provide a valid POM file).".into()))?,
        true,
    )?;

    let packaging = match raw_packaging.as_deref() {
        Some(p) => validate_maven_token("Packaging", p, false)?,
        None => String::new(),
    };

    let should_generate_pom = req.generate_pom && !has_pom_asset;
    if should_generate_pom {
        let pkg_opt = if packaging.is_empty() {
            None
        } else {
            Some(packaging.as_str())
        };
        let pom_xml = generate_maven_pom_xml(&group_id, &artifact_id, &version, pkg_opt);
        normalized_assets.push(PlannedMavenAsset {
            classifier: None,
            extension: "pom".to_string(),
            data: pom_xml.into_bytes(),
            generated: true,
        });
    }

    let mut uploaded_assets: Vec<MavenUploadedAsset> = Vec::with_capacity(normalized_assets.len());
    let mut created_content_hrefs: Vec<String> = Vec::new();
    let mut last_task_href: Option<String> = None;

    for planned in normalized_assets {
        let canonical_filename = maven_asset_filename(
            &artifact_id,
            &version,
            planned.classifier.as_deref(),
            &planned.extension,
        );
        let rel_path = maven_asset_relative_path(
            &group_id,
            &artifact_id,
            &version,
            planned.classifier.as_deref(),
            &planned.extension,
        );

        let (artifact_href, sha256, size, used_chunked_upload) =
            upload_bytes_as_artifact(client, &canonical_filename, planned.data, domain, auth).await?;

        let (content_href, content_task_href) = create_maven_content_unit(
            client,
            &artifact_href,
            &rel_path,
            req.extra_json.as_deref(),
            domain,
            auth,
        )
        .await?;

        if let Some(ref c_href) = content_href {
            created_content_hrefs.push(c_href.clone());
        }
        if content_task_href.is_some() {
            last_task_href = content_task_href;
        }

        uploaded_assets.push(MavenUploadedAsset {
            filename: canonical_filename,
            relative_path: rel_path,
            classifier: planned.classifier.unwrap_or_default(),
            extension: planned.extension,
            sha256,
            size,
            size_human: format_bytes(size),
            used_chunked_upload,
            artifact_href,
            content_href,
            generated: planned.generated,
        });
    }

    // Atomically add all created Maven content units to the target repository in a single version.
    if let Some(r_href) = repo_href.map(str::trim).filter(|s| !s.is_empty()) {
        if !created_content_hrefs.is_empty() {
            let mod_resp = client
                .modify_repository(r_href, &created_content_hrefs, &[], auth)
                .await?;
            if let Some(task) = mod_resp.get("task").and_then(Value::as_str) {
                last_task_href = Some(task.to_string());
            }
        }
    }

    let browse_filter = format!("{}/{artifact_id}/{version}", group_id.replace('.', "/"));
    let count = uploaded_assets.len();
    let noun = if count == 1 { "asset" } else { "assets" };
    let message = if should_generate_pom {
        format!("Uploaded {group_id}:{artifact_id}:{version} ({count} {noun}, including generated POM).")
    } else {
        format!("Uploaded {group_id}:{artifact_id}:{version} ({count} {noun}).")
    };

    Ok(MavenUploadOutcome {
        group_id,
        artifact_id,
        version,
        packaging,
        generated_pom: should_generate_pom,
        assets: uploaded_assets,
        task_href: last_task_href,
        message,
        browse_filter,
    })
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
    let (artifact_href, sha256, size, used_chunked) =
        upload_bytes_as_artifact(client, filename, data, domain, auth).await?;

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

    merge_extra_json(&mut payload, meta.extra_json.as_deref())?;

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
