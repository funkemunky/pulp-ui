use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PomCoordinates {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub packaging: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MavenAssetInput {
    pub filename: String,
    pub classifier: Option<String>,
    pub extension: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct MavenComponentUploadRequest {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub generate_pom: bool,
    pub packaging: Option<String>,
    pub assets: Vec<MavenAssetInput>,
    pub extra_json: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MavenUploadedAsset {
    pub filename: String,
    pub relative_path: String,
    pub classifier: String,
    pub extension: String,
    pub sha256: String,
    pub size: u64,
    pub size_human: String,
    pub used_chunked_upload: bool,
    pub artifact_href: String,
    pub content_href: Option<String>,
    pub generated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MavenUploadOutcome {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub packaging: String,
    pub generated_pom: bool,
    pub assets: Vec<MavenUploadedAsset>,
    pub task_href: Option<String>,
    pub message: String,
    pub browse_filter: String,
}

/// Parse `<project>` coordinates, `<parent>` fallbacks, and `<properties>` from a Maven POM XML.
pub fn parse_pom_coordinates(xml_bytes: &[u8]) -> Option<PomCoordinates> {
    let raw = String::from_utf8_lossy(xml_bytes);
    let cleaned = strip_xml_comments_and_pis(&raw);

    let mut stack: Vec<String> = Vec::new();
    let mut saw_project = false;

    let mut direct_group: Option<String> = None;
    let mut direct_artifact: Option<String> = None;
    let mut direct_version: Option<String> = None;
    let mut direct_packaging: Option<String> = None;
    let mut parent_group: Option<String> = None;
    let mut parent_version: Option<String> = None;
    let mut properties: HashMap<String, String> = HashMap::new();

    let mut pos = 0usize;
    let bytes = cleaned.as_bytes();
    let len = bytes.len();

    while pos < len {
        if bytes[pos] != b'<' {
            // Text node outside tags: attach to current element only if needed.
            let next_lt = cleaned[pos..].find('<').map(|i| pos + i).unwrap_or(len);
            let text = decode_xml_text(&cleaned[pos..next_lt]);
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                assign_pom_text(
                    &stack,
                    trimmed,
                    &mut direct_group,
                    &mut direct_artifact,
                    &mut direct_version,
                    &mut direct_packaging,
                    &mut parent_group,
                    &mut parent_version,
                    &mut properties,
                );
            }
            pos = next_lt;
            continue;
        }

        // Handle CDATA sections inside current element.
        if cleaned[pos..].starts_with("<![CDATA[") {
            let start = pos + 9;
            let end = cleaned[start..].find("]]>").map(|i| start + i).unwrap_or(len);
            let trimmed = cleaned[start..end].trim();
            if !trimmed.is_empty() {
                assign_pom_text(
                    &stack,
                    trimmed,
                    &mut direct_group,
                    &mut direct_artifact,
                    &mut direct_version,
                    &mut direct_packaging,
                    &mut parent_group,
                    &mut parent_version,
                    &mut properties,
                );
            }
            pos = if end < len { (end + 3).min(len) } else { len };
            continue;
        }

        // Skip any remaining DOCTYPE / <!...> declarations.
        if cleaned[pos..].starts_with("<!") {
            let end = find_tag_end(&cleaned, pos + 2).unwrap_or(len);
            pos = if end < len { end + 1 } else { len };
            continue;
        }

        let Some(tag_end) = find_tag_end(&cleaned, pos + 1) else {
            break;
        };
        let inside = cleaned[pos + 1..tag_end].trim();
        pos = tag_end + 1;

        if inside.is_empty() {
            continue;
        }

        if let Some(rest) = inside.strip_prefix('/') {
            let name = strip_ns(rest.trim());
            if let Some(idx) = stack.iter().rposition(|s| s == name) {
                stack.truncate(idx);
            }
            continue;
        }

        let self_closing = inside.ends_with('/');
        let tag_body = if self_closing {
            inside[..inside.len() - 1].trim()
        } else {
            inside
        };
        let raw_name = tag_body
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let name = strip_ns(raw_name);
        if name.is_empty() {
            continue;
        }
        if name == "project" && stack.is_empty() {
            saw_project = true;
        }
        if !self_closing {
            stack.push(name.to_string());
        }
    }

    if !saw_project {
        return None;
    }

    let raw_group = direct_group.or(parent_group);
    let raw_artifact = direct_artifact;
    let raw_version = direct_version.or(parent_version);
    let raw_packaging = direct_packaging;

    let mut group_id = raw_group.map(|v| resolve_placeholders(&v, &properties, None, None, None));
    let mut artifact_id =
        raw_artifact.map(|v| resolve_placeholders(&v, &properties, group_id.as_deref(), None, None));
    let mut version = raw_version.map(|v| {
        resolve_placeholders(
            &v,
            &properties,
            group_id.as_deref(),
            artifact_id.as_deref(),
            None,
        )
    });
    let mut packaging = raw_packaging.map(|v| {
        resolve_placeholders(
            &v,
            &properties,
            group_id.as_deref(),
            artifact_id.as_deref(),
            version.as_deref(),
        )
    });

    // Re-run once in case group/artifact/version referenced each other.
    if let Some(ref g) = group_id {
        if g.contains("${") {
            group_id = Some(resolve_placeholders(
                g,
                &properties,
                None,
                artifact_id.as_deref(),
                version.as_deref(),
            ));
        }
    }
    if let Some(ref a) = artifact_id {
        if a.contains("${") {
            artifact_id = Some(resolve_placeholders(
                a,
                &properties,
                group_id.as_deref(),
                None,
                version.as_deref(),
            ));
        }
    }
    if let Some(ref v) = version {
        if v.contains("${") {
            version = Some(resolve_placeholders(
                v,
                &properties,
                group_id.as_deref(),
                artifact_id.as_deref(),
                None,
            ));
        }
    }

    group_id = discard_unresolved(group_id);
    artifact_id = discard_unresolved(artifact_id);
    version = discard_unresolved(version);
    packaging = discard_unresolved(packaging);

    if group_id.is_none() && artifact_id.is_none() && version.is_none() && packaging.is_none() {
        return None;
    }

    Some(PomCoordinates {
        group_id,
        artifact_id,
        version,
        packaging,
    })
}

#[allow(clippy::too_many_arguments)]
fn assign_pom_text(
    stack: &[String],
    text: &str,
    direct_group: &mut Option<String>,
    direct_artifact: &mut Option<String>,
    direct_version: &mut Option<String>,
    direct_packaging: &mut Option<String>,
    parent_group: &mut Option<String>,
    parent_version: &mut Option<String>,
    properties: &mut HashMap<String, String>,
) {
    if stack.len() == 2 && stack[0] == "project" {
        match stack[1].as_str() {
            "groupId" if direct_group.is_none() => *direct_group = Some(text.to_string()),
            "artifactId" if direct_artifact.is_none() => *direct_artifact = Some(text.to_string()),
            "version" if direct_version.is_none() => *direct_version = Some(text.to_string()),
            "packaging" if direct_packaging.is_none() => *direct_packaging = Some(text.to_string()),
            _ => {}
        }
    } else if stack.len() == 3 && stack[0] == "project" && stack[1] == "parent" {
        match stack[2].as_str() {
            "groupId" if parent_group.is_none() => *parent_group = Some(text.to_string()),
            "version" if parent_version.is_none() => *parent_version = Some(text.to_string()),
            _ => {}
        }
    } else if stack.len() == 3 && stack[0] == "project" && stack[1] == "properties" {
        properties
            .entry(stack[2].clone())
            .or_insert_with(|| text.to_string());
    }
}

fn resolve_placeholders(
    input: &str,
    props: &HashMap<String, String>,
    group_id: Option<&str>,
    artifact_id: Option<&str>,
    version: Option<&str>,
) -> String {
    let mut cur = input.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(cur.len());
        let mut i = 0usize;
        let mut changed = false;
        while i < cur.len() {
            if cur[i..].starts_with("${") {
                if let Some(rel_end) = cur[i + 2..].find('}') {
                    let key = cur[i + 2..i + 2 + rel_end].trim();
                    let replacement = match key {
                        "project.groupId" | "pom.groupId" => group_id,
                        "project.artifactId" | "pom.artifactId" => artifact_id,
                        "project.version" | "pom.version" => version,
                        _ => props.get(key).map(String::as_str),
                    };
                    if let Some(val) = replacement {
                        if !val.contains(&format!("${{{key}}}")) {
                            out.push_str(val);
                            changed = true;
                            i += 2 + rel_end + 1;
                            continue;
                        }
                    }
                }
            }
            let ch = cur[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

fn discard_unresolved(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains("${"))
}

fn strip_xml_comments_and_pis(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let len = input.len();
    while i < len {
        if input[i..].starts_with("<!--") {
            if let Some(end) = input[i + 4..].find("-->") {
                i = i + 4 + end + 3;
                continue;
            }
            break;
        }
        if input[i..].starts_with("<?") {
            if let Some(end) = input[i + 2..].find("?>") {
                i = i + 2 + end + 2;
                continue;
            }
            break;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn strip_ns(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn decode_xml_text(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Generate a standard Sonatype Nexus 3 minimal Maven 4.0.0 POM file.
pub fn generate_maven_pom_xml(
    group_id: &str,
    artifact_id: &str,
    version: &str,
    packaging: Option<&str>,
) -> String {
    let g = xml_escape(group_id.trim());
    let a = xml_escape(artifact_id.trim());
    let v = xml_escape(version.trim());
    let pkg_line = match packaging.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => format!("\n  <packaging>{}</packaging>", xml_escape(p)),
        None => String::new(),
    };

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<project xsi:schemaLocation=\"http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd\"\n\
         xmlns=\"http://maven.apache.org/POM/4.0.0\"\n\
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">\n\
  <modelVersion>4.0.0</modelVersion>\n\
  <groupId>{g}</groupId>\n\
  <artifactId>{a}</artifactId>\n\
  <version>{v}</version>{pkg_line}\n\
</project>\n"
    )
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn validate_maven_group_id(val: &str) -> AppResult<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("Group ID is required.".into()));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::BadRequest(format!(
            "Invalid Maven Group ID '{trimmed}'. Use dot-separated alphanumeric/dash/underscore segments (e.g. com.example)."
        )));
    }
    Ok(trimmed.to_string())
}

pub fn validate_maven_token(label: &str, val: &str, allow_plus: bool) -> AppResult<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(format!("{label} is required.")));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || !trimmed.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '_' | '-')
                || (allow_plus && c == '+')
        })
    {
        return Err(AppError::BadRequest(format!(
            "Invalid Maven {label} '{trimmed}'."
        )));
    }
    Ok(trimmed.to_string())
}

pub fn normalize_maven_extension(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim().trim_start_matches('.');
    validate_maven_token("Extension", trimmed, false)
}

pub fn infer_extension_from_filename(filename: &str) -> Option<String> {
    let base = filename.trim().rsplit(['/', '\\']).next().unwrap_or("");
    if base.is_empty() {
        return None;
    }
    let lower = base.to_ascii_lowercase();
    if lower == "pom.xml" {
        return Some("pom".to_string());
    }
    for compound in [
        ".tar.gz.asc",
        ".tar.bz2.asc",
        ".tar.xz.asc",
        ".jar.asc",
        ".pom.asc",
        ".war.asc",
        ".ear.asc",
        ".zip.asc",
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".module",
    ] {
        if lower.ends_with(compound) {
            return Some(compound.trim_start_matches('.').to_string());
        }
    }
    let ext = base.rsplit_once('.').map(|(_, e)| e.trim()).unwrap_or("");
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

pub fn maven_asset_filename(
    artifact_id: &str,
    version: &str,
    classifier: Option<&str>,
    extension: &str,
) -> String {
    let ext = extension.trim().trim_start_matches('.');
    match classifier.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cls) => format!("{artifact_id}-{version}-{cls}.{ext}"),
        None => format!("{artifact_id}-{version}.{ext}"),
    }
}

pub fn maven_asset_relative_path(
    group_id: &str,
    artifact_id: &str,
    version: &str,
    classifier: Option<&str>,
    extension: &str,
) -> String {
    let group_path = group_id.trim().replace('.', "/");
    let filename = maven_asset_filename(artifact_id.trim(), version.trim(), classifier, extension);
    format!("{group_path}/{}/{}/{filename}", artifact_id.trim(), version.trim())
}
