use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadStrategy {
    /// Upload artifact (or chunked upload) to `/artifacts/`, then create content unit with `artifact` & optional fields.
    ArtifactThenContent,
    /// Maven POM/JAR/WAR upload with `relative_path` (or GAV coordinate derivation).
    MavenArtifact,
    /// Container registry images pushed via `docker push` / `podman push` (plus tag management).
    ContainerPush,
    /// Cargo `.crate` publish via Cargo registry API or native `cargo publish`.
    CargoPublish,
    /// Generic raw artifact upload without a dedicated content type endpoint.
    GenericArtifact,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContentTypeSpec {
    pub slug: String,
    pub label: String,
    /// Relative to `/pulp/api/v3/` e.g. `content/deb/packages/`
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepoFlavorSpec {
    pub flavor: String,
    pub label: String,
    pub path: String, // e.g. `repositories/container/container/`
    pub supports_sync: bool,
    pub is_push_repo: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginSpec {
    /// Short plugin key matching Pulp REST API segments (e.g. `container`, `deb`, `rust`, `maven`).
    pub id: String,
    /// Pulp Django app component name from `/status/` (e.g. `container`, `deb`, `rust`, `maven`, `core`).
    pub component: String,
    pub display_name: String,
    pub short_badge: String,
    pub description: String,
    pub color: String,
    pub repo_flavors: Vec<RepoFlavorSpec>,
    pub remote_flavors: Vec<String>,      // e.g. ["apt"] -> remotes/deb/apt/
    pub publication_flavors: Vec<String>, // e.g. ["apt", "verbatim"] -> publications/deb/apt/
    pub distribution_flavors: Vec<String>, // e.g. ["apt"] -> distributions/deb/apt/
    pub content_types: Vec<ContentTypeSpec>,
    pub upload_strategy: UploadStrategy,
    pub default_upload_content_type: Option<String>,
    pub file_accept_hint: String,
    pub installed: bool,
    pub version: Option<String>,
}

impl PluginSpec {
    pub fn primary_repo_flavor(&self) -> Option<&RepoFlavorSpec> {
        self.repo_flavors.first()
    }

    pub fn primary_remote_flavor(&self) -> Option<&str> {
        self.remote_flavors.first().map(String::as_str)
    }

    pub fn primary_publication_flavor(&self) -> Option<&str> {
        self.publication_flavors.first().map(String::as_str)
    }

    pub fn primary_distribution_flavor(&self) -> Option<&str> {
        self.distribution_flavors.first().map(String::as_str)
    }

    pub fn supports_publications(&self) -> bool {
        !self.publication_flavors.is_empty()
    }

    pub fn repo_flavor_spec(&self, flavor: &str) -> Option<&RepoFlavorSpec> {
        self.repo_flavors.iter().find(|f| f.flavor == flavor)
    }

    pub fn accepts_repository_remote(&self, repo_flavor: &str, remote_flavor: &str) -> bool {
        if !self.repo_flavor_spec(repo_flavor).is_some_and(|repo| !repo.is_push_repo) {
            return false;
        }
        if self.is_container() {
            return repo_flavor == "container" && remote_flavor == "container";
        }

        // Some plugins use different names for repository and remote endpoints.
        // Prefer a matching flavor when present, and keep differently named
        // remotes that do not belong to a separate repository flavor.
        self.remote_flavors.iter().any(|flavor| flavor == remote_flavor)
            && (remote_flavor == repo_flavor
                || (!self.remote_flavors.iter().any(|flavor| flavor == repo_flavor)
                    && self.repo_flavor_spec(remote_flavor).is_none()))
    }

    pub fn upload_content_path(&self) -> Option<&str> {
        if let Some(ref slug) = self.default_upload_content_type {
            self.content_types
                .iter()
                .find(|c| &c.slug == slug)
                .map(|c| c.path.as_str())
        } else {
            self.content_types.first().map(|c| c.path.as_str())
        }
    }

    pub fn is_deb(&self) -> bool {
        self.id == "deb"
    }

    pub fn is_maven(&self) -> bool {
        self.id == "maven"
    }

    pub fn is_container(&self) -> bool {
        self.id == "container"
    }

    pub fn is_rust(&self) -> bool {
        self.id == "rust"
    }

    pub fn needs_relative_path(&self) -> bool {
        matches!(self.id.as_str(), "file" | "python" | "npm" | "maven" | "deb")
    }
}

/// Complete built-in catalog covering all major Pulp 3 plugins.
pub fn builtin_plugins() -> Vec<PluginSpec> {
    vec![
        PluginSpec {
            id: "container".into(),
            component: "container".into(),
            display_name: "Docker / OCI Containers".into(),
            short_badge: "OCI".into(),
            description: "Container images, tags, manifests, and blobs served over Docker Registry V2.".into(),
            color: "blue".into(),
            repo_flavors: vec![
                RepoFlavorSpec {
                    flavor: "container".into(),
                    label: "Mirror / Pull Repository".into(),
                    path: "repositories/container/container/".into(),
                    supports_sync: true,
                    is_push_repo: false,
                },
                RepoFlavorSpec {
                    flavor: "container-push".into(),
                    label: "Push Repository".into(),
                    path: "repositories/container/container-push/".into(),
                    supports_sync: false,
                    is_push_repo: true,
                },
            ],
            remote_flavors: vec!["container".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["container".into()],
            content_types: vec![
                ContentTypeSpec { slug: "tags".into(), label: "Tags".into(), path: "content/container/tags/".into() },
                ContentTypeSpec { slug: "manifests".into(), label: "Manifests".into(), path: "content/container/manifests/".into() },
                ContentTypeSpec { slug: "blobs".into(), label: "Blobs".into(), path: "content/container/blobs/".into() },
            ],
            upload_strategy: UploadStrategy::ContainerPush,
            default_upload_content_type: None,
            file_accept_hint: "Push via docker/podman CLI".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "deb".into(),
            component: "deb".into(),
            display_name: "Debian / APT".into(),
            short_badge: "APT".into(),
            description: "Debian/Ubuntu .deb binary packages, source packages, and APT release metadata.".into(),
            color: "rose".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "apt".into(),
                label: "APT Repository".into(),
                path: "repositories/deb/apt/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["apt".into()],
            publication_flavors: vec!["apt".into(), "verbatim".into()],
            distribution_flavors: vec!["apt".into()],
            content_types: vec![
                ContentTypeSpec { slug: "packages".into(), label: "Binary Packages (.deb)".into(), path: "content/deb/packages/".into() },
                ContentTypeSpec { slug: "source_packages".into(), label: "Source Packages".into(), path: "content/deb/source_packages/".into() },
                ContentTypeSpec { slug: "releases".into(), label: "Releases".into(), path: "content/deb/releases/".into() },
            ],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("packages".into()),
            file_accept_hint: ".deb".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "rust".into(),
            component: "rust".into(),
            display_name: "Cargo / Rust Crates".into(),
            short_badge: "CARGO".into(),
            description: "Rust sparse registry hosting private crates and pull-through crates.io cache.".into(),
            color: "amber".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "rust".into(),
                label: "Cargo Registry".into(),
                path: "repositories/rust/rust/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["rust".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["rust".into()],
            content_types: vec![ContentTypeSpec {
                slug: "packages".into(),
                label: "Crates".into(),
                path: "content/rust/packages/".into(),
            }],
            upload_strategy: UploadStrategy::CargoPublish,
            default_upload_content_type: Some("packages".into()),
            file_accept_hint: ".crate".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "maven".into(),
            component: "maven".into(),
            display_name: "Maven (POM / JAR)".into(),
            short_badge: "MVN".into(),
            description: "Java/JVM Maven artifacts including POM files, JARs, WARs, and metadata.".into(),
            color: "purple".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "maven".into(),
                label: "Maven Repository".into(),
                path: "repositories/maven/maven/".into(),
                supports_sync: false,
                is_push_repo: false,
            }],
            remote_flavors: vec!["maven".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["maven".into()],
            content_types: vec![ContentTypeSpec {
                slug: "artifact".into(),
                label: "Maven Artifacts".into(),
                path: "content/maven/artifact/".into(),
            }],
            upload_strategy: UploadStrategy::MavenArtifact,
            default_upload_content_type: Some("artifact".into()),
            file_accept_hint: ".pom,.jar,.war,.xml,.sha1,.md5".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "rpm".into(),
            component: "rpm".into(),
            display_name: "RPM / YUM / DNF".into(),
            short_badge: "RPM".into(),
            description: "RPM packages, advisories/errata, module streams, and repodata.".into(),
            color: "red".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "rpm".into(),
                label: "RPM Repository".into(),
                path: "repositories/rpm/rpm/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["rpm".into()],
            publication_flavors: vec!["rpm".into()],
            distribution_flavors: vec!["rpm".into()],
            content_types: vec![
                ContentTypeSpec { slug: "packages".into(), label: "RPM Packages".into(), path: "content/rpm/packages/".into() },
                ContentTypeSpec { slug: "advisories".into(), label: "Advisories".into(), path: "content/rpm/advisories/".into() },
            ],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("packages".into()),
            file_accept_hint: ".rpm".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "python".into(),
            component: "python".into(),
            display_name: "Python / PyPI".into(),
            short_badge: "PYPI".into(),
            description: "Python wheels (.whl) and source distributions (.tar.gz) with simple index.".into(),
            color: "emerald".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "python".into(),
                label: "PyPI Repository".into(),
                path: "repositories/python/python/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["python".into()],
            publication_flavors: vec!["pypi".into()],
            distribution_flavors: vec!["pypi".into()],
            content_types: vec![ContentTypeSpec {
                slug: "packages".into(),
                label: "Python Packages".into(),
                path: "content/python/packages/".into(),
            }],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("packages".into()),
            file_accept_hint: ".whl,.tar.gz,.zip".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "npm".into(),
            component: "npm".into(),
            display_name: "NPM / JavaScript".into(),
            short_badge: "NPM".into(),
            description: "Node.js / npm tarballs and private scoped packages.".into(),
            color: "teal".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "npm".into(),
                label: "NPM Repository".into(),
                path: "repositories/npm/npm/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["npm".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["npm".into()],
            content_types: vec![ContentTypeSpec {
                slug: "packages".into(),
                label: "NPM Packages".into(),
                path: "content/npm/packages/".into(),
            }],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("packages".into()),
            file_accept_hint: ".tgz".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "file".into(),
            component: "file".into(),
            display_name: "Generic Files / ISOs".into(),
            short_badge: "FILE".into(),
            description: "Arbitrary binary files, tarballs, checksums, and ISO images.".into(),
            color: "slate".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "file".into(),
                label: "File Repository".into(),
                path: "repositories/file/file/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["file".into()],
            publication_flavors: vec!["file".into()],
            distribution_flavors: vec!["file".into()],
            content_types: vec![ContentTypeSpec {
                slug: "files".into(),
                label: "Files".into(),
                path: "content/file/files/".into(),
            }],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("files".into()),
            file_accept_hint: "*/*".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "ansible".into(),
            component: "ansible".into(),
            display_name: "Ansible Galaxy".into(),
            short_badge: "ANS".into(),
            description: "Ansible collections and roles with Galaxy v3 API compatibility.".into(),
            color: "indigo".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "ansible".into(),
                label: "Ansible Repository".into(),
                path: "repositories/ansible/ansible/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["collection".into(), "role".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["ansible".into()],
            content_types: vec![
                ContentTypeSpec { slug: "collection_versions".into(), label: "Collections".into(), path: "content/ansible/collection_versions/".into() },
                ContentTypeSpec { slug: "roles".into(), label: "Roles".into(), path: "content/ansible/roles/".into() },
            ],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("collection_versions".into()),
            file_accept_hint: ".tar.gz".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "gem".into(),
            component: "gem".into(),
            display_name: "RubyGems".into(),
            short_badge: "GEM".into(),
            description: "Ruby .gem packages and specs index.".into(),
            color: "pink".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "gem".into(),
                label: "Gem Repository".into(),
                path: "repositories/gem/gem/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["gem".into()],
            publication_flavors: vec!["gem".into()],
            distribution_flavors: vec!["gem".into()],
            content_types: vec![ContentTypeSpec {
                slug: "gems".into(),
                label: "Gems".into(),
                path: "content/gem/gems/".into(),
            }],
            upload_strategy: UploadStrategy::ArtifactThenContent,
            default_upload_content_type: Some("gems".into()),
            file_accept_hint: ".gem".into(),
            installed: false,
            version: None,
        },
        PluginSpec {
            id: "ostree".into(),
            component: "ostree".into(),
            display_name: "OSTree".into(),
            short_badge: "OST".into(),
            description: "OSTree commits, refs, and static deltas for immutable Linux images.".into(),
            color: "cyan".into(),
            repo_flavors: vec![RepoFlavorSpec {
                flavor: "ostree".into(),
                label: "OSTree Repository".into(),
                path: "repositories/ostree/ostree/".into(),
                supports_sync: true,
                is_push_repo: false,
            }],
            remote_flavors: vec!["ostree".into()],
            publication_flavors: vec![],
            distribution_flavors: vec!["ostree".into()],
            content_types: vec![
                ContentTypeSpec { slug: "commits".into(), label: "Commits".into(), path: "content/ostree/commits/".into() },
                ContentTypeSpec { slug: "refs".into(), label: "Refs".into(), path: "content/ostree/refs/".into() },
            ],
            upload_strategy: UploadStrategy::GenericArtifact,
            default_upload_content_type: None,
            file_accept_hint: ".tar,.tar.gz".into(),
            installed: false,
            version: None,
        },
    ]
}

/// Merge built-in plugin metadata with runtime Pulp `/status/` versions and optional OpenAPI schema.
pub fn discover_plugins(
    installed_versions: &[(String, String)],
    openapi_schema: Option<&Value>,
) -> Vec<PluginSpec> {
    let mut map: BTreeMap<String, PluginSpec> = BTreeMap::new();
    for spec in builtin_plugins() {
        map.insert(spec.id.clone(), spec);
    }

    let version_map: HashMap<String, String> = installed_versions
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.clone()))
        .collect();

    // Mark built-in plugins that match `/status/` versions (handling aliases like `cargo` -> `rust`).
    for spec in map.values_mut() {
        if let Some(ver) = version_map.get(&spec.component).or_else(|| {
            if spec.id == "rust" {
                version_map.get("cargo").or_else(|| version_map.get("pulp_rust"))
            } else {
                version_map.get(&format!("pulp_{}", spec.id))
            }
        }) {
            spec.installed = true;
            spec.version = Some(ver.clone());
        }
    }

    // Dynamically register any extra plugins/endpoints discovered from Pulp's OpenAPI schema.
    if let Some(schema) = openapi_schema {
        if let Some(paths) = schema.get("paths").and_then(Value::as_object) {
            let mut sync_repo_keys: HashSet<String> = HashSet::new();
            for raw_path in paths.keys() {
                if let Some(sync_key) = extract_sync_repo_key(raw_path) {
                    sync_repo_keys.insert(sync_key);
                }

                let normalized = strip_api_prefix(raw_path);
                let parts: Vec<&str> = normalized
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .collect();
                // Match collection endpoints without `{id}` parameters:
                // e.g. repositories/{plugin}/{flavor}/
                if parts.len() == 3 && !parts[2].contains('{') {
                    let kind = parts[0];
                    let plugin_id = parts[1].to_ascii_lowercase();
                    let flavor = parts[2].to_string();

                    if plugin_id == "core" {
                        continue;
                    }

                    match kind {
                        "repositories" => {
                            let entry = map.entry(plugin_id.clone()).or_insert_with(|| {
                                make_dynamic_plugin(&plugin_id, version_map.get(&plugin_id).cloned())
                            });
                            entry.installed = true;
                            if !entry.repo_flavors.iter().any(|r| r.flavor == flavor) {
                                entry.repo_flavors.push(RepoFlavorSpec {
                                    flavor: flavor.clone(),
                                    label: format!("{} ({})", title_case(&plugin_id), flavor),
                                    path: format!("repositories/{plugin_id}/{flavor}/"),
                                    supports_sync: !flavor.contains("push"),
                                    is_push_repo: flavor.contains("push"),
                                });
                            }
                        }
                        "remotes" => {
                            let entry = map.entry(plugin_id.clone()).or_insert_with(|| {
                                make_dynamic_plugin(&plugin_id, version_map.get(&plugin_id).cloned())
                            });
                            if !entry.remote_flavors.contains(&flavor) {
                                entry.remote_flavors.push(flavor);
                            }
                        }
                        "publications" => {
                            if let Some(entry) = map.get_mut(&plugin_id) {
                                if !entry.publication_flavors.contains(&flavor) {
                                    entry.publication_flavors.push(flavor);
                                }
                            }
                        }
                        "distributions" => {
                            if let Some(entry) = map.get_mut(&plugin_id) {
                                if !entry.distribution_flavors.contains(&flavor) {
                                    entry.distribution_flavors.push(flavor);
                                }
                            }
                        }
                        "content" => {
                            if let Some(entry) = map.get_mut(&plugin_id) {
                                if !entry.content_types.iter().any(|c| c.slug == flavor) {
                                    entry.content_types.push(ContentTypeSpec {
                                        slug: flavor.clone(),
                                        label: title_case(&flavor),
                                        path: format!("content/{plugin_id}/{flavor}/"),
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            if !sync_repo_keys.is_empty() {
                for spec in map.values_mut() {
                    for rf in &mut spec.repo_flavors {
                        let key = format!(
                            "{}_{}",
                            spec.id.to_ascii_lowercase().replace('-', "_"),
                            rf.flavor.to_ascii_lowercase().replace('-', "_")
                        );
                        rf.supports_sync = sync_repo_keys.contains(&key);
                    }
                }
            }
        }
    }

    // Sort: installed first, then by display_name.
    let mut list: Vec<PluginSpec> = map.into_values().collect();
    let priority: HashSet<&str> = ["container", "deb", "rust", "maven", "rpm", "python", "npm", "file"]
        .into_iter()
        .collect();
    list.sort_by(|a, b| {
        b.installed
            .cmp(&a.installed)
            .then_with(|| priority.contains(b.id.as_str()).cmp(&priority.contains(a.id.as_str())))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    list
}

fn extract_sync_repo_key(raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim();
    if let Some(inner) = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix("_repository_href}sync/"))
    {
        if !inner.is_empty() {
            return Some(inner.to_ascii_lowercase().replace('-', "_"));
        }
    }
    let normalized = strip_api_prefix(trimmed);
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() == 5 && parts[0] == "repositories" && parts[4] == "sync" {
        return Some(format!(
            "{}_{}",
            parts[1].to_ascii_lowercase().replace('-', "_"),
            parts[2].to_ascii_lowercase().replace('-', "_")
        ));
    }
    None
}

fn strip_api_prefix(path: &str) -> &str {
    if let Some(idx) = path.find("/api/v3/") {
        &path[idx + "/api/v3/".len()..]
    } else {
        path.trim_start_matches('/')
    }
}

fn make_dynamic_plugin(plugin_id: &str, version: Option<String>) -> PluginSpec {
    let badge: String = plugin_id
        .chars()
        .take(4)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    PluginSpec {
        id: plugin_id.to_string(),
        component: plugin_id.to_string(),
        display_name: format!("{} (Auto-Discovered)", title_case(plugin_id)),
        short_badge: badge,
        description: format!("Dynamically discovered Pulp plugin '{plugin_id}'."),
        color: "slate".to_string(),
        repo_flavors: vec![],
        remote_flavors: vec![],
        publication_flavors: vec![],
        distribution_flavors: vec![],
        content_types: vec![],
        upload_strategy: UploadStrategy::GenericArtifact,
        default_upload_content_type: None,
        file_accept_hint: "*/*".to_string(),
        installed: true,
        version,
    }
}

pub fn title_case(s: &str) -> String {
    s.split(['_', '-'])
        .filter(|p| !p.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extract the UUID/ID segment from a Pulp `pulp_href` like `/pulp/api/v3/users/1234-5678/`.
pub fn id_from_href(href: &str) -> String {
    href.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(href)
        .to_string()
}

/// Derive Maven relative path from optional GAV coordinates and filename.
pub fn maven_relative_path(
    filename: &str,
    explicit_path: Option<&str>,
    group_id: Option<&str>,
    artifact_id: Option<&str>,
    version: Option<&str>,
) -> String {
    if let Some(p) = explicit_path.map(str::trim).filter(|s| !s.is_empty()) {
        return p.trim_start_matches('/').to_string();
    }
    let (Some(g), Some(a), Some(v)) = (
        group_id.map(str::trim).filter(|s| !s.is_empty()),
        artifact_id.map(str::trim).filter(|s| !s.is_empty()),
        version.map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        return filename.to_string();
    };
    let group_path = g.replace('.', "/");
    format!("{group_path}/{a}/{v}/{filename}")
}
