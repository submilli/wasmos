//! OCI v1.1 Image Configuration, media-type constants, and stored image metadata.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::reference::ImageReference;

pub const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
pub const MANIFEST_TYPES: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const OCI_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";

/// Runtime metadata extracted from an OCI Image Configuration (`application/vnd.oci.image.config.v1+json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciRuntimeConfig {
    pub architecture: String,
    pub os: String,
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: String,
    pub user: String,
    pub labels: BTreeMap<String, String>,
}

impl Default for OciRuntimeConfig {
    fn default() -> Self {
        Self {
            architecture: "wasm64".to_string(),
            os: "linux".to_string(),
            env: vec![
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                "HOME=/root".to_string(),
                "TERM=xterm-256color".to_string(),
                "PS1=\\w # ".to_string(),
            ],
            entrypoint: Vec::new(),
            cmd: vec!["/bin/bash".to_string()],
            working_dir: "/root".to_string(),
            user: String::new(),
            labels: BTreeMap::new(),
        }
    }
}

impl OciRuntimeConfig {
    #[must_use]
    pub fn from_oci_config_json(doc: &Value) -> Self {
        let mut out = Self::default();
        if let Some(arch) = doc.get("architecture").and_then(Value::as_str) {
            out.architecture = arch.to_string();
        }
        if let Some(os) = doc.get("os").and_then(Value::as_str) {
            out.os = os.to_string();
        }
        if let Some(cfg) = doc.get("config") {
            let str_vec = |key: &str| -> Option<Vec<String>> {
                cfg.get(key).and_then(Value::as_array).map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
            };
            if let Some(env_list) = str_vec("Env") {
                if !env_list.is_empty() {
                    out.env = env_list;
                }
            }
            if let Some(ep) = str_vec("Entrypoint") {
                out.entrypoint = ep;
            }
            if let Some(cmd) = str_vec("Cmd") {
                out.cmd = cmd;
            }
            if let Some(wd) = cfg
                .get("WorkingDir")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.working_dir = wd.to_string();
            }
            if let Some(u) = cfg
                .get("User")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out.user = u.to_string();
            }
            if let Some(labels) = cfg.get("Labels").and_then(Value::as_object) {
                for (k, v) in labels {
                    if let Some(s) = v.as_str() {
                        out.labels.insert(k.clone(), s.to_string());
                    }
                }
            }
        }
        out
    }

    #[must_use]
    pub fn to_oci_config_value(&self, diff_ids: &[String]) -> Value {
        json!({
            "created": "2026-01-01T00:00:00Z",
            "architecture": self.architecture,
            "os": self.os,
            "config": {
                "Env": self.env,
                "Entrypoint": self.entrypoint,
                "Cmd": self.cmd,
                "WorkingDir": self.working_dir,
                "User": self.user,
                "Labels": self.labels,
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": diff_ids,
            }
        })
    }

    pub fn ensure_wasm64_platform(&self, display: &str) -> Result<(), String> {
        if self.os != "linux" || self.architecture != "wasm64" {
            return Err(format!(
                "`{display}` has platform `{}/{}`, expected `linux/wasm64`",
                self.os, self.architecture
            ));
        }
        Ok(())
    }
}

/// Summary of an image stored in [`crate::ImageStore`].
#[derive(Clone, Debug)]
pub struct StoredImageInfo {
    pub reference: ImageReference,
    pub manifest_digest: String,
    pub config_digest: String,
    pub total_layer_bytes: u64,
    pub layer_count: usize,
    pub config: OciRuntimeConfig,
}

/// Serializes an OCI v1.1 Image Manifest JSON document.
pub(crate) fn build_oci_manifest_bytes(
    config_digest: &str,
    config_size: usize,
    layers: &[Value],
) -> Result<Vec<u8>, String> {
    let manifest_val = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA_TYPE,
            "digest": config_digest,
            "size": config_size,
        },
        "layers": layers,
    });
    serde_json::to_vec_pretty(&manifest_val).map_err(|e| e.to_string())
}

/// Selects the `linux/wasm64` manifest digest from a multi-arch OCI Image Index or Docker Manifest List.
#[must_use]
pub fn select_wasm64_manifest(index: &Value) -> Option<String> {
    index
        .get("manifests")?
        .as_array()?
        .iter()
        .find_map(|entry| {
            let platform = entry.get("platform")?;
            let is_match = platform.get("os").and_then(Value::as_str) == Some("linux")
                && platform.get("architecture").and_then(Value::as_str) == Some("wasm64");
            if is_match {
                entry.get("digest").and_then(Value::as_str).map(str::to_string)
            } else {
                None
            }
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{select_wasm64_manifest, OciRuntimeConfig};

    #[test]
    fn oci_runtime_config_roundtrip_and_wasm64_manifest_selection() {
        let mut cfg = OciRuntimeConfig {
            working_dir: "/srv".to_string(),
            user: "1000:1000".to_string(),
            entrypoint: vec!["/bin/entry".to_string()],
            cmd: vec!["--serve".to_string()],
            ..OciRuntimeConfig::default()
        };
        cfg.labels
            .insert("org.opencontainers.image.title".to_string(), "demo".to_string());
        let val = cfg.to_oci_config_value(&["sha256:abc".to_string()]);
        let parsed = OciRuntimeConfig::from_oci_config_json(&val);
        assert_eq!(parsed, cfg);
        assert!(parsed.ensure_wasm64_platform("demo:v1").is_ok());

        let idx = json!({
            "manifests": [
                { "digest": "sha256:amd64", "platform": { "os": "linux", "architecture": "amd64" } },
                { "digest": "sha256:wasm64digest", "platform": { "os": "linux", "architecture": "wasm64" } }
            ]
        });
        assert_eq!(
            select_wasm64_manifest(&idx).as_deref(),
            Some("sha256:wasm64digest")
        );
    }
}
