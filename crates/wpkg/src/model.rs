//! Data models for the `wpkg` package catalog, OCI manifests, and local installed DB.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Default ABI major version for legacy v1 artifacts that predate `M0-15`.
pub const LEGACY_ABI_MAJOR: u32 = 1;

/// Default ABI major version for fresh / empty rootfs directories without ABI markers.
pub const DEFAULT_ABI_MAJOR: u32 = 2;

/// OCI annotation / image label carrying the WasmOS ABI major version.
pub const ABI_LABEL_KEY: &str = "org.wasmos.abi";

/// Schema for `index.json` inside `ghcr.io/wasmos-pkgs/index:v<abi>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageIndex {
    pub schema: u32,
    #[serde(default = "default_abi_major")]
    pub abi: u32,
    pub arch: String,
    pub os: String,
    pub triple: String,
    #[serde(default)]
    pub toolchain_digest: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub packages: Vec<IndexPackage>,
}

/// Single package entry in `index.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexPackage {
    pub name: String,
    #[serde(default = "default_abi_major")]
    pub abi: u32,
    pub version: String,
    #[serde(default)]
    pub rev: u32,
    pub full_version: String,
    #[serde(default)]
    pub tag: String,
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
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub layer_digest: String,
}

impl IndexPackage {
    /// Returns the OCI reference to pull: immutable `@sha256:...` manifest digest when present,
    /// otherwise the ABI-versioned tag (`tag` or `v<abi>-<full_version>`).
    pub fn pull_reference(&self) -> String {
        if !self.manifest_digest.is_empty() {
            return self.manifest_digest.clone();
        }
        if !self.tag.is_empty() {
            return self.tag.clone();
        }
        format!("v{}-{}", self.abi, self.full_version)
    }
}

/// Metadata embedded inside each package tarball at `/usr/share/wasmos-pkg/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddedPkgMeta {
    pub name: String,
    #[serde(default = "default_abi_major")]
    pub abi: u32,
    pub version: String,
    #[serde(default)]
    pub rev: u32,
    pub full_version: String,
    #[serde(default)]
    pub tag: String,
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
    pub toolchain_digest: String,
    #[serde(default)]
    pub files: Vec<String>,
}

/// Provenance and extracted file list attached when recording an installed package.
pub struct InstallProvenance {
    pub image: String,
    pub manifest_digest: String,
    pub layer_digest: String,
    pub installed_at_unix: u64,
    pub files: Vec<String>,
}

/// Persisted record for an installed package in `<root>/var/lib/wpkg/installed/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub name: String,
    #[serde(default = "default_abi_major")]
    pub abi: u32,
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
            abi: meta.abi,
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

impl InstalledPackage {
    /// Constructs an installed package record prioritizing embedded tarball metadata,
    /// then the catalog index entry, and finally the requested package specifier.
    pub fn from_sources(
        name: &str,
        desired_ver: &str,
        abi: u32,
        index_entry: Option<&IndexPackage>,
        embedded: Option<&EmbeddedPkgMeta>,
        prov: InstallProvenance,
    ) -> Self {
        let mut pkg = if let Some(meta) = embedded {
            Self::from(meta.clone())
        } else if let Some(entry) = index_entry {
            Self {
                name: entry.name.clone(),
                abi: entry.abi,
                version: entry.version.clone(),
                rev: entry.rev,
                full_version: desired_ver.to_string(),
                kind: entry.kind.clone(),
                description: entry.description.clone(),
                license: entry.license.clone(),
                homepage: entry.homepage.clone(),
                runtime_deps: entry.runtime_deps.clone(),
                image: String::new(),
                manifest_digest: String::new(),
                layer_digest: String::new(),
                installed_at_unix: 0,
                files: Vec::new(),
            }
        } else {
            Self {
                name: name.to_string(),
                abi,
                version: desired_ver.to_string(),
                rev: 0,
                full_version: desired_ver.to_string(),
                kind: default_kind(),
                description: String::new(),
                license: String::new(),
                homepage: String::new(),
                runtime_deps: Vec::new(),
                image: String::new(),
                manifest_digest: String::new(),
                layer_digest: String::new(),
                installed_at_unix: 0,
                files: Vec::new(),
            }
        };
        pkg.image = prov.image;
        pkg.manifest_digest = prov.manifest_digest;
        pkg.layer_digest = prov.layer_digest;
        pkg.installed_at_unix = prov.installed_at_unix;
        pkg.files = prov.files;
        pkg
    }
}

/// OCI v1.1 / Docker v2 image manifest subset needed by `wpkg`.
#[derive(Clone, Debug, Deserialize)]
pub struct OciManifest {
    #[serde(default)]
    pub layers: Vec<OciDescriptor>,
    #[serde(default)]
    pub manifests: Vec<OciIndexEntry>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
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

const fn default_abi_major() -> u32 {
    LEGACY_ABI_MAJOR
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_pkg_spec_and_rejects_invalid_names_and_tags() {
        assert_eq!(
            PkgSpec::parse("busybox"),
            Ok(PkgSpec {
                name: "busybox".to_string(),
                tag: None
            })
        );
        assert_eq!(
            PkgSpec::parse("python3@v2-3.13.0-r1"),
            Ok(PkgSpec {
                name: "python3".to_string(),
                tag: Some("v2-3.13.0-r1".to_string())
            })
        );
        assert!(PkgSpec::parse("").is_err());
        assert!(PkgSpec::parse(".hidden").is_err());
        assert!(PkgSpec::parse("bad/name").is_err());
        assert!(PkgSpec::parse("pkg@").is_err());
        assert!(PkgSpec::parse("pkg@bad/tag").is_err());
    }

    #[test]
    fn pull_reference_prefers_manifest_digest_over_mutable_tag() {
        let mut pkg = IndexPackage {
            name: "bash".to_string(),
            abi: 2,
            version: "5.2".to_string(),
            rev: 1,
            full_version: "5.2-r1".to_string(),
            tag: "v2-5.2-r1".to_string(),
            kind: "runtime".to_string(),
            description: String::new(),
            license: String::new(),
            homepage: String::new(),
            build_deps: Vec::new(),
            runtime_deps: Vec::new(),
            image: String::new(),
            manifest_digest: "sha256:1234".to_string(),
            layer_digest: String::new(),
        };
        assert_eq!(pkg.pull_reference(), "sha256:1234");
        pkg.manifest_digest.clear();
        assert_eq!(pkg.pull_reference(), "v2-5.2-r1");
        pkg.tag.clear();
        assert_eq!(pkg.pull_reference(), "v2-5.2-r1");
    }
}
