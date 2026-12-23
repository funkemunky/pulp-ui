use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PaginatedResponse<T> {
    #[serde(default)]
    pub count: usize,
    pub next: Option<String>,
    pub previous: Option<String>,
    #[serde(default)]
    pub results: Vec<T>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpStatus {
    #[serde(default)]
    pub versions: Vec<PulpVersion>,
    #[serde(default)]
    pub online_workers: Vec<Value>,
    #[serde(default)]
    pub online_content_apps: Vec<Value>,
    pub database_connection: Option<PulpHealthItem>,
    pub redis_connection: Option<PulpHealthItem>,
    pub storage: Option<Value>,
    pub domain_enabled: Option<bool>,
}

impl PulpStatus {
    pub fn storage_used_bytes(&self) -> Option<u64> {
        self.storage
            .as_ref()
            .and_then(|s| s.get("used"))
            .and_then(Value::as_u64)
    }

    pub fn storage_used_human(&self) -> String {
        self.storage_used_bytes()
            .map(format_bytes)
            .unwrap_or_else(|| "—".to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyValue {
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PulpVersion {
    pub component: String,
    pub version: String,
    pub package: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PulpHealthItem {
    #[serde(default)]
    pub connected: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpUser {
    pub pulp_href: Option<String>,
    pub id: Option<Value>,
    pub username: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub is_staff: bool,
    #[serde(default)]
    pub is_active: bool,
    #[serde(default)]
    pub is_superuser: bool,
    pub date_joined: Option<String>,
    #[serde(default)]
    pub groups: Vec<Value>,
}

impl PulpUser {
    pub fn id_str(&self) -> String {
        if let Some(ref href) = self.pulp_href {
            crate::pulp::plugins::id_from_href(href)
        } else if let Some(ref id) = self.id {
            match id {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            }
        } else {
            self.username.clone()
        }
    }

    pub fn full_name(&self) -> String {
        let combined = format!("{} {}", self.first_name.trim(), self.last_name.trim())
            .trim()
            .to_string();
        if combined.is_empty() {
            "—".to_string()
        } else {
            combined
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpGroup {
    pub pulp_href: String,
    pub name: String,
}

impl PulpGroup {
    pub fn id_str(&self) -> String {
        crate::pulp::plugins::id_from_href(&self.pulp_href)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpRole {
    pub pulp_href: String,
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub locked: bool,
}

impl PulpRole {
    pub fn id_str(&self) -> String {
        crate::pulp::plugins::id_from_href(&self.pulp_href)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpRoleAssignment {
    pub pulp_href: Option<String>,
    pub role: String,
    pub content_object: Option<String>,
    pub domain: Option<String>,
}

impl PulpRoleAssignment {
    pub fn id_str(&self) -> String {
        self.pulp_href
            .as_deref()
            .map(crate::pulp::plugins::id_from_href)
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpTask {
    pub pulp_href: String,
    pub name: Option<String>,
    pub state: Option<String>,
    pub pulp_created: Option<String>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub worker: Option<String>,
    pub error: Option<Value>,
    #[serde(default)]
    pub progress_reports: Vec<Value>,
    #[serde(default)]
    pub created_resources: Vec<String>,
}

impl PulpTask {
    pub fn id_str(&self) -> String {
        crate::pulp::plugins::id_from_href(&self.pulp_href)
    }

    pub fn state_str(&self) -> &str {
        self.state.as_deref().unwrap_or("unknown")
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self.state_str(), "completed" | "failed" | "canceled" | "skipped")
    }

    pub fn error_summary(&self) -> String {
        match &self.error {
            Some(Value::Object(map)) => map
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string)
                .unwrap_or_else(|| serde_json::to_string_pretty(map).unwrap_or_default()),
            Some(other) => other.to_string(),
            None => String::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PulpArtifact {
    pub pulp_href: String,
    pub pulp_created: Option<String>,
    pub file: Option<String>,
    #[serde(default)]
    pub size: u64,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha512: Option<String>,
}

impl PulpArtifact {
    pub fn id_str(&self) -> String {
        crate::pulp::plugins::id_from_href(&self.pulp_href)
    }

    pub fn size_human(&self) -> String {
        format_bytes(self.size)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepositorySummary {
    pub plugin_id: String,
    pub plugin_badge: String,
    pub plugin_color: String,
    pub flavor: String,
    pub id: String,
    pub pulp_href: String,
    pub name: String,
    pub description: Option<String>,
    pub latest_version_href: Option<String>,
    pub remote: Option<String>,
    pub autopublish: bool,
    pub retain_repo_versions: Option<i64>,
    pub pulp_created: Option<String>,
    #[serde(default)]
    pub repo_type: String,
    #[serde(default)]
    pub distribution_url: String,
    #[serde(default)]
    pub distribution_base_path: String,
    #[serde(default)]
    pub is_public: bool,
}

impl RepositorySummary {
    pub fn latest_version_label(&self) -> String {
        self.latest_version_href
            .as_deref()
            .and_then(|h| h.trim_end_matches('/').rsplit('/').next())
            .map(|n| format!("v{n}"))
            .unwrap_or_else(|| "v0".to_string())
    }

    pub fn format_name(&self) -> &str {
        format_name_for_plugin(&self.plugin_id)
    }

    pub fn browse_url(&self) -> String {
        format!("/browse/{}/{}/{}", self.plugin_id, self.flavor, self.id)
    }

    pub fn manage_url(&self) -> String {
        format!("/repositories/{}/{}/{}", self.plugin_id, self.flavor, self.id)
    }

    pub fn type_label(&self) -> &str {
        if self.repo_type.is_empty() {
            if self.flavor.contains("push") {
                "push"
            } else if self.remote.is_some() {
                "proxy"
            } else {
                "hosted"
            }
        } else {
            &self.repo_type
        }
    }
}

pub fn format_name_for_plugin(plugin_id: &str) -> &str {
    match plugin_id {
        "container" => "docker",
        "deb" => "apt",
        "python" => "pypi",
        "rust" => "cargo",
        "maven" => "maven2",
        "rpm" => "yum",
        "npm" => "npm",
        "file" => "raw",
        other => other,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContentItemView {
    pub pulp_href: String,
    pub id: String,
    pub content_type: String,
    pub display_name: String,
    pub version_or_tag: String,
    pub relative_path: String,
    pub sha256: String,
    pub artifact_href: String,
    pub size_human: String,
    pub raw_json: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub sha512: String,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub extra_href: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TreeRow {
    pub node_id: String,
    pub parent_id: String,
    pub depth: usize,
    pub is_folder: bool,
    pub label: String,
    pub full_path: String,
    pub child_count: usize,
    pub content_href: String,
    pub content_type: String,
    pub version_or_tag: String,
    pub size_human: String,
    pub badge: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct SearchParams {
    pub q: Option<String>,
    pub format: Option<String>,
    pub repo: Option<String>,
    pub group: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
}

impl SearchParams {
    pub fn has_any_filter(&self) -> bool {
        let non_empty = |v: &Option<String>| v.as_deref().map(str::trim).is_some_and(|s| !s.is_empty());
        non_empty(&self.q)
            || self
                .format
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s != "all")
            || non_empty(&self.repo)
            || non_empty(&self.group)
            || non_empty(&self.name)
            || non_empty(&self.version)
            || non_empty(&self.sha256)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchResultRow {
    pub plugin_id: String,
    pub plugin_badge: String,
    pub plugin_color: String,
    pub format_name: String,
    pub content_type: String,
    pub group: String,
    pub name: String,
    pub version: String,
    pub path: String,
    pub sha256: String,
    pub size_human: String,
    pub created: String,
    pub content_href: String,
    pub artifact_href: String,
    pub repo_name: String,
    pub repo_browse_url: String,
    pub repo_plugin: String,
    pub repo_flavor: String,
    pub repo_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssetInspectorView {
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub badge_color: String,
    pub format_name: String,
    pub content_type: String,
    pub content_href: String,
    pub artifact_href: String,
    pub download_url: String,
    pub path: String,
    pub size_human: String,
    pub created: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    pub attributes: Vec<KeyValue>,
    pub usage_label: String,
    pub usage_snippet: String,
    pub raw_json: String,
    pub repo_plugin: String,
    pub repo_flavor: String,
    pub repo_id: String,
    pub can_delete: bool,
    pub return_to: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteSummary {
    pub plugin_id: String,
    pub plugin_badge: String,
    pub plugin_color: String,
    pub flavor: String,
    pub id: String,
    pub pulp_href: String,
    pub name: String,
    pub url: String,
    pub policy: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicationSummary {
    pub plugin_id: String,
    pub plugin_badge: String,
    pub plugin_color: String,
    pub flavor: String,
    pub id: String,
    pub pulp_href: String,
    pub repository: String,
    pub repository_version: String,
    pub pulp_created: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DistributionSummary {
    pub plugin_id: String,
    pub plugin_badge: String,
    pub plugin_color: String,
    pub flavor: String,
    pub id: String,
    pub pulp_href: String,
    pub name: String,
    pub base_path: String,
    pub base_url: String,
    pub target: String,
    pub is_private: bool,
    #[serde(default)]
    pub is_hidden: bool,
    pub content_guard: String,
}

impl DistributionSummary {
    pub fn is_public(&self) -> bool {
        !self.is_private
            && !self.is_hidden
            && self.content_guard.trim().is_empty()
            && !self.flavor.contains("pull-through")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GiB", b / GB)
    } else if b >= MB {
        format!("{:.2} MiB", b / MB)
    } else if b >= KB {
        format!("{:.1} KiB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
