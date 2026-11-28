//! Data models for the `wpkg` package catalog, OCI manifests, and local installed DB.

use serde::{Deserialize, Serialize};

/// Schema for `index.json` inside `ghcr.io/wasmos-pkgs/index:latest`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageIndex {
    pub schema: u32,
    pub arch: String,
    pub os: String,
    pub triple: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub packages: Vec<IndexPackage>,
}

/// Single package entry in `index.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexPackage {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub rev: u32,
    pub full_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub homepage: String,
    #[serde(default)]
    pub build_deps: Vec<String>,
    #[serde(default)]
    pub runtime_deps: Vec<String>,
    #[serde(default)]
    pub image: String,
}

/// Metadata embedded inside each package tarball at `/usr/share/wasmos-pkg/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddedPkgMeta {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub rev: u32,
    pub full_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub homepage: String,
    #[serde(default)]
    pub build_deps: Vec<String>,
    #[serde(default)]
    pub runtime_deps: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
}

/// Persisted record for an installed package in `<root>/var/lib/wpkg/installed/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub rev: u32,
    pub full_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub homepage: String,
    #[serde(default)]
    pub runtime_deps: Vec<String>,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub layer_digest: String,
    #[serde(default)]
    pub installed_at_unix: u64,
    #[serde(default)]
    pub files: Vec<String>,
}

impl From<EmbeddedPkgMeta> for InstalledPackage {
    fn from(meta: EmbeddedPkgMeta) -> Self {
        Self {
            name: meta.name,
            version: meta.version,
            rev: meta.rev,
            full_version: meta.full_version,
            kind: meta.kind,
            description: meta.description,
            license: meta.license,
            homepage: meta.homepage,
            runtime_deps: meta.runtime_deps,
            image: String::new(),
            manifest_digest: String::new(),
            layer_digest: String::new(),
            installed_at_unix: 0,
            files: meta.files,
        }
    }
}

/// OCI v1.1 / Docker v2 image manifest subset needed by `wpkg`.
#[derive(Clone, Debug, Deserialize)]
pub struct OciManifest {
    #[serde(default)]
    pub layers: Vec<OciDescriptor>,
    #[serde(default)]
    pub manifests: Vec<OciIndexEntry>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    pub digest: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OciIndexEntry {
    pub digest: String,
    #[serde(default)]
    pub platform: Option<OciPlatform>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct OciPlatform {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub architecture: String,
}

/// Parsed package specifier (`name` or `name@tag`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgSpec {
    pub name: String,
    pub tag: Option<String>,
}

impl PkgSpec {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty package name".to_string());
        }
        let (name, tag) = match trimmed.split_once('@') {
            Some((n, t)) => {
                if t.is_empty() {
                    return Err(format!("missing version tag after `@` in `{raw}`"));
                }
                (n, Some(t.to_string()))
            }
            None => (trimmed, None),
        };
        if !is_valid_pkg_name(name) {
            return Err(format!("invalid package name `{name}`"));
        }
        if let Some(t) = &tag {
            if !t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c))
            {
                return Err(format!("invalid package tag `{t}`"));
            }
        }
        Ok(Self {
            name: name.to_string(),
            tag,
        })
    }
}

pub fn is_valid_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
}

fn default_kind() -> String {
    "runtime".to_string()
}
