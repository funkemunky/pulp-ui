use std::collections::BTreeMap;

use crate::pulp::types::{ContentItemView, TreeRow};

#[derive(Default)]
struct TrieNode<'a> {
    folders: BTreeMap<String, TrieNode<'a>>,
    files: Vec<(String, &'a ContentItemView)>,
}

impl<'a> TrieNode<'a> {
    fn total_files(&self) -> usize {
        self.files.len()
            + self
                .folders
                .values()
                .map(|sub| sub.total_files())
                .sum::<usize>()
    }
}

/// Build a sorted, flattened folder+file tree for Askama rendering (no recursion in templates).
pub fn build_content_tree(
    plugin_id: &str,
    content_type: &str,
    items: &[ContentItemView],
) -> Vec<TreeRow> {
    let mut root = TrieNode::default();

    for item in items {
        let path = resolve_tree_path(plugin_id, content_type, item);
        let segments: Vec<&str> = path
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();

        if segments.is_empty() {
            let label = non_dash(&item.display_name, &item.id);
            root.files.push((label, item));
            continue;
        }

        let mut cursor = &mut root;
        for dir in &segments[..segments.len() - 1] {
            cursor = cursor.folders.entry((*dir).to_string()).or_default();
        }
        let leaf = segments[segments.len() - 1].to_string();
        cursor.files.push((leaf, item));
    }

    let mut rows = Vec::new();
    let mut next_id = 0usize;
    flatten_node(
        &root,
        plugin_id,
        content_type,
        "",
        "",
        0,
        &mut next_id,
        &mut rows,
    );
    rows
}

#[allow(clippy::too_many_arguments)]
fn flatten_node(
    node: &TrieNode<'_>,
    plugin_id: &str,
    content_type: &str,
    parent_id: &str,
    prefix_path: &str,
    depth: usize,
    next_id: &mut usize,
    out: &mut Vec<TreeRow>,
) {
    for (folder_name, child) in &node.folders {
        let node_id = format!("n-{next_id}");
        *next_id += 1;
        let full_path = if prefix_path.is_empty() {
            folder_name.clone()
        } else {
            format!("{prefix_path}/{folder_name}")
        };
        let child_count = child.total_files();
        out.push(TreeRow {
            node_id: node_id.clone(),
            parent_id: parent_id.to_string(),
            depth,
            is_folder: true,
            label: folder_name.clone(),
            full_path: full_path.clone(),
            child_count,
            content_href: String::new(),
            content_type: content_type.to_string(),
            version_or_tag: String::new(),
            size_human: String::new(),
            badge: String::new(),
        });
        flatten_node(
            child,
            plugin_id,
            content_type,
            &node_id,
            &full_path,
            depth + 1,
            next_id,
            out,
        );
    }

    let mut sorted_files = node.files.clone();
    sorted_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));

    for (label, item) in sorted_files {
        let node_id = format!("n-{next_id}");
        *next_id += 1;
        let full_path = if prefix_path.is_empty() {
            label.clone()
        } else {
            format!("{prefix_path}/{label}")
        };
        let badge = file_badge(&label, &item.content_type, plugin_id);
        let version_or_tag = if item.version_or_tag == "—" {
            String::new()
        } else {
            item.version_or_tag.clone()
        };
        let size_human = if item.size_human == "—" {
            String::new()
        } else {
            item.size_human.clone()
        };
        out.push(TreeRow {
            node_id,
            parent_id: parent_id.to_string(),
            depth,
            is_folder: false,
            label,
            full_path,
            child_count: 0,
            content_href: item.pulp_href.clone(),
            content_type: item.content_type.clone(),
            version_or_tag,
            size_human,
            badge,
        });
    }
}

fn resolve_tree_path(plugin_id: &str, content_type: &str, item: &ContentItemView) -> String {
    if plugin_id == "container" {
        if content_type == "tags" || item.content_type == "tags" {
            let name = non_dash(&item.display_name, &item.name);
            return name.trim_start_matches('/').to_string();
        }
        if content_type == "manifests" || item.content_type == "manifests" {
            let raw = non_dash(&item.sha256, &item.display_name);
            return format!("manifests/{}", short_digest(&raw));
        }
    }

    let rel = item.relative_path.trim().trim_start_matches('/');
    if !rel.is_empty() && rel != "—" {
        if rel.contains('/') {
            return rel.to_string();
        }
        if matches!(plugin_id, "rpm" | "python" | "rust" | "npm" | "gem" | "ansible")
            && is_meaningful(&item.name)
            && is_meaningful(&item.version)
        {
            return format!("{}/{}/{}", item.name, item.version, rel);
        }
        return rel.to_string();
    }

    let leaf = if is_meaningful(&item.filename) {
        item.filename.as_str()
    } else if is_meaningful(&item.display_name) {
        item.display_name.as_str()
    } else {
        item.id.as_str()
    };

    if is_meaningful(&item.group) && is_meaningful(&item.name) && is_meaningful(&item.version) {
        return format!(
            "{}/{}/{}/{}",
            item.group.replace('.', "/"),
            item.name,
            item.version,
            leaf
        );
    }
    if is_meaningful(&item.name) && is_meaningful(&item.version) {
        return format!("{}/{}/{}", item.name, item.version, leaf);
    }
    leaf.to_string()
}

fn short_digest(digest: &str) -> String {
    if let Some((algo, hex)) = digest.split_once(':') {
        let prefix: String = hex.chars().take(12).collect();
        format!("{algo}:{prefix}")
    } else {
        digest.chars().take(16).collect()
    }
}

fn is_meaningful(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && t != "—"
}

fn non_dash(primary: &str, fallback: &str) -> String {
    if is_meaningful(primary) {
        primary.trim().to_string()
    } else {
        fallback.trim().to_string()
    }
}

pub fn file_badge(filename: &str, content_type: &str, plugin_id: &str) -> String {
    if plugin_id == "container" {
        if content_type == "tags" {
            return "TAG".to_string();
        }
        if content_type == "manifests" {
            return "OCI".to_string();
        }
        if content_type == "blobs" {
            return "BLOB".to_string();
        }
    }
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".jar") {
        "JAR"
    } else if lower.ends_with(".pom") {
        "POM"
    } else if lower.ends_with(".war") {
        "WAR"
    } else if lower.ends_with(".deb") {
        "DEB"
    } else if lower.ends_with(".rpm") {
        "RPM"
    } else if lower.ends_with(".whl") {
        "WHL"
    } else if lower.ends_with(".crate") {
        "CRATE"
    } else if lower.ends_with(".tgz") || lower.ends_with(".tar.gz") {
        "TGZ"
    } else if lower.ends_with(".zip") {
        "ZIP"
    } else if lower.ends_with(".sha1")
        || lower.ends_with(".sha256")
        || lower.ends_with(".sha512")
        || lower.ends_with(".md5")
    {
        "HASH"
    } else if lower.ends_with(".xml") {
        "XML"
    } else if lower.ends_with(".json") {
        "JSON"
    } else if lower.ends_with(".gem") {
        "GEM"
    } else {
        "FILE"
    }
    .to_string()
}
