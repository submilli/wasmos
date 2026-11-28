//! Spec-compliant multi-layer OCI v1.1 & Docker v2 Schema 2 image store,
//! `docker save` / `oci-archive` loader, and OCI Distribution registry pull client.
//!
//! Store layout (`$WASMOS_HOME` or `.wasmos`):
//! - `oci-layout`: `{"imageLayoutVersion":"1.0.0"}`
//! - `blobs/sha256/<64-hex>`: content-addressed manifests, image configs, and layer tarballs
//! - `refs/<registry>/<repository>/<tag>`: manifest digest (`sha256:<64-hex>`)

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::vfs::BaseImage;

const DOCKER_HUB: &str = "docker.io";
const DOCKER_HUB_REGISTRY: &str = "registry-1.docker.io";
const MAX_DOCUMENT_BYTES: u64 = 8 << 20;

const INDEX_TYPES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];
const MANIFEST_TYPES: [&str; 2] = [
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];
const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";

/// Parsed Docker/OCI image reference (e.g. `ghcr.io/submilli/wasm-os:latest` or `wasmos-base`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: String,
}

impl ImageReference {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.is_empty() || text.chars().any(char::is_whitespace) {
            return Err(format!("invalid image reference `{text}`"));
        }
        let (name, tag) = match text.split_once('@') {
            Some((n, digest)) => (n, digest.to_string()),
            None => match text.rsplit_once(':') {
                Some((n, t)) if !t.contains('/') => (n, t.to_string()),
                _ => (text, "latest".to_string()),
            },
        };
        let (registry, raw_repo) = match name.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), rest.to_string())
            }
            _ => (DOCKER_HUB.to_string(), name.to_string()),
        };
        let repository = if registry == DOCKER_HUB && !raw_repo.contains('/') {
            format!("library/{raw_repo}")
        } else {
            raw_repo
        };
        let valid_part = |part: &str| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-/:".contains(c))
                && !part
                    .split('/')
                    .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        };
        if !valid_part(&registry) || !valid_part(&repository) || !valid_part(&tag) {
            return Err(format!("invalid image reference `{text}`"));
        }
        Ok(Self {
            registry,
            repository,
            tag,
        })
    }

    #[must_use]
    pub fn registry_host(&self) -> &str {
        if self.registry == DOCKER_HUB {
            DOCKER_HUB_REGISTRY
        } else {
            &self.registry
        }
    }

    #[must_use]
    pub fn is_plain_http(&self) -> bool {
        is_loopback_host(self.registry_host())
    }

    #[must_use]
    pub fn display_short(&self) -> (String, String) {
        let repo = if self.registry == DOCKER_HUB {
            self.repository
                .strip_prefix("library/")
                .unwrap_or(&self.repository)
                .to_string()
        } else {
            format!("{}/{}", self.registry, self.repository)
        };
        (repo, self.tag.clone())
    }

    #[must_use]
    pub fn display(&self) -> String {
        let (repo, tag) = self.display_short();
        if tag.starts_with("sha256:") {
            format!("{repo}@{tag}")
        } else {
            format!("{repo}:{tag}")
        }
    }
}

/// Runtime metadata extracted from an OCI Image Configuration (`application/vnd.oci.image.config.v1+json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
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
}

/// Summary of an image stored in [`ImageStore`].
#[derive(Clone, Debug)]
pub struct StoredImageInfo {
    pub reference: ImageReference,
    pub manifest_digest: String,
    pub config_digest: String,
    pub total_layer_bytes: u64,
    pub layer_count: usize,
    pub config: OciRuntimeConfig,
}

/// Content-addressed OCI Image Layout v1.1 store.
pub struct ImageStore {
    root: PathBuf,
}

impl ImageStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ensure_layout(&self) -> Result<(), String> {
        let blobs = self.root.join("blobs/sha256");
        fs::create_dir_all(&blobs)
            .map_err(|e| format!("create OCI blobs dir {}: {e}", blobs.display()))?;
        let layout_file = self.root.join("oci-layout");
        if !layout_file.exists() {
            fs::write(&layout_file, br#"{"imageLayoutVersion":"1.0.0"}"#)
                .map_err(|e| format!("write oci-layout: {e}"))?;
        }
        Ok(())
    }

    fn blob_path(&self, digest: &str) -> Result<PathBuf, String> {
        let hex = parse_sha256_hex(digest)?;
        Ok(self.root.join("blobs/sha256").join(hex))
    }

    fn ref_path(&self, reference: &ImageReference) -> PathBuf {
        self.root
            .join("refs")
            .join(&reference.registry)
            .join(&reference.repository)
            .join(reference.tag.replace(':', "_"))
    }

    fn write_blob(&self, bytes: &[u8]) -> Result<String, String> {
        self.ensure_layout()?;
        let hex = sha256_hex(bytes);
        let digest = format!("sha256:{hex}");
        let dst = self.root.join("blobs/sha256").join(&hex);
        if !dst.exists() {
            let tmp = dst.with_extension("tmp");
            fs::write(&tmp, bytes).map_err(|e| format!("write blob {digest}: {e}"))?;
            fs::rename(&tmp, &dst).map_err(|e| format!("commit blob {digest}: {e}"))?;
        }
        Ok(digest)
    }

    fn write_ref(&self, reference: &ImageReference, manifest_digest: &str) -> Result<(), String> {
        let _ = parse_sha256_hex(manifest_digest)?;
        let p = self.ref_path(reference);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create ref dir: {e}"))?;
        }
        fs::write(&p, format!("{manifest_digest}\n")).map_err(|e| format!("write ref: {e}"))
    }

    pub fn has_reference(&self, image_ref: &str) -> bool {
        let Ok(parsed) = ImageReference::parse(image_ref) else {
            return false;
        };
        self.ref_path(&parsed).is_file()
    }

    pub fn tag(&self, src_ref: &str, dst_ref: &str) -> Result<(), String> {
        let src = ImageReference::parse(src_ref)?;
        let dst = ImageReference::parse(dst_ref)?;
        let digest = fs::read_to_string(self.ref_path(&src))
            .map_err(|_| format!("source image not found: {}", src.display()))?;
        self.write_ref(&dst, digest.trim())
    }

    /// Imports a raw rootfs `.tar` or `.tar.gz` into the OCI store as a 1-layer `linux/wasm64` OCI image.
    pub fn import_rootfs_archive(
        &self,
        image_ref: &str,
        archive_bytes: &[u8],
        runtime_cfg: OciRuntimeConfig,
    ) -> Result<StoredImageInfo, String> {
        let parsed_ref = ImageReference::parse(image_ref)?;

        // Decompress if gzip/zstd to compute exact uncompressed `diff_id` per OCI spec!
        let (uncompressed_tar, gz_layer) = if matches!(archive_bytes.get(..2), Some([0x1f, 0x8b])) {
            let mut dec = flate2::read::GzDecoder::new(Cursor::new(archive_bytes));
            let mut raw = Vec::new();
            dec.read_to_end(&mut raw).map_err(|e| format!("gunzip rootfs: {e}"))?;
            (raw, archive_bytes.to_vec())
        } else if matches!(archive_bytes.get(..4), Some([0x28, 0xb5, 0x2f, 0xfd])) {
            let mut dec = zstd::stream::read::Decoder::new(Cursor::new(archive_bytes))
                .map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            dec.read_to_end(&mut raw).map_err(|e| format!("unzstd rootfs: {e}"))?;
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(&raw).map_err(|e| e.to_string())?;
            (raw, enc.finish().map_err(|e| e.to_string())?)
        } else {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(archive_bytes).map_err(|e| e.to_string())?;
            (archive_bytes.to_vec(), enc.finish().map_err(|e| e.to_string())?)
        };

        // Validate tar readability
        let mut test_img = BaseImage::new();
        test_img.apply_tar_bytes(&uncompressed_tar)?;

        let diff_id = format!("sha256:{}", sha256_hex(&uncompressed_tar));
        let layer_digest = self.write_blob(&gz_layer)?;
        let layer_size = u64::try_from(gz_layer.len()).unwrap_or(0);

        let config_val = runtime_cfg.to_oci_config_value(&[diff_id]);
        let config_bytes = serde_json::to_vec_pretty(&config_val).map_err(|e| e.to_string())?;
        let config_digest = self.write_blob(&config_bytes)?;

        let manifest_val = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": config_digest,
                "size": config_bytes.len(),
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP_MEDIA_TYPE,
                "digest": layer_digest,
                "size": layer_size,
            }]
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest_val).map_err(|e| e.to_string())?;
        let manifest_digest = self.write_blob(&manifest_bytes)?;
        self.write_ref(&parsed_ref, &manifest_digest)?;

        Ok(StoredImageInfo {
            reference: parsed_ref,
            manifest_digest,
            config_digest,
            total_layer_bytes: layer_size,
            layer_count: 1,
            config: runtime_cfg,
        })
    }

    /// Loads a `docker save` / `docker load` or `oci-archive` tarball into the OCI store.
    /// Returns the list of loaded tag strings (or digests).
    #[allow(clippy::too_many_lines)]
    pub fn load_oci_or_docker_archive(&self, archive_bytes: &[u8]) -> Result<Vec<String>, String> {
        self.ensure_layout()?;
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut archive = tar::Archive::new(Cursor::new(archive_bytes));
        for entry_res in archive.entries().map_err(|e| e.to_string())? {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let raw_p = entry.path().map_err(|e| e.to_string())?.to_string_lossy().into_owned();
            let clean_p = raw_p.trim_start_matches("./").trim_start_matches('/').to_string();
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            files.insert(clean_p, buf);
        }

        let mut loaded = Vec::new();

        // 1. If `index.json` + `blobs/sha256/*` (OCI Image Layout archive) is present:
        if let Some(index_bytes) = files.get("index.json").cloned() {
            for (k, v) in &files {
                if k.starts_with("blobs/sha256/") {
                    let _ = self.write_blob(v)?;
                }
            }
            let index: Value = serde_json::from_slice(&index_bytes).map_err(|e| e.to_string())?;
            if let Some(manifests) = index.get("manifests").and_then(Value::as_array) {
                for m in manifests {
                    let Some(digest) = m.get("digest").and_then(Value::as_str) else {
                        continue;
                    };
                    let ref_str = m
                        .get("annotations")
                        .and_then(|a| {
                            a.get("io.containerd.image.name")
                                .or_else(|| a.get("org.opencontainers.image.ref.name"))
                        })
                        .and_then(Value::as_str);
                    if let Some(r) = ref_str {
                        if let Ok(parsed) = ImageReference::parse(r) {
                            self.write_ref(&parsed, digest)?;
                            loaded.push(parsed.display());
                        }
                    }
                }
            }
        }

        // 2. Also process `manifest.json` (`docker save` / `docker load` archive, which may carry multiple `RepoTags`):
        if let Some(docker_manifest_bytes) = files.get("manifest.json") {
            let arr: Value =
                serde_json::from_slice(docker_manifest_bytes).map_err(|e| e.to_string())?;
            if let Some(items) = arr.as_array() {
                for item in items {
                    let Some(cfg_path) = item.get("Config").and_then(Value::as_str) else {
                        continue;
                    };
                    let cfg_clean = cfg_path.trim_start_matches("./").trim_start_matches('/');
                    let cfg_bytes = files
                        .get(cfg_clean)
                        .ok_or_else(|| format!("archive missing config `{cfg_clean}`"))?;
                    let config_digest = self.write_blob(cfg_bytes)?;

                    let mut layer_descs = Vec::new();
                    if let Some(layers) = item.get("Layers").and_then(Value::as_array) {
                        for l in layers {
                            let Some(lp) = l.as_str() else { continue };
                            let lp_clean = lp.trim_start_matches("./").trim_start_matches('/');
                            let lbytes = files
                                .get(lp_clean)
                                .ok_or_else(|| format!("archive missing layer `{lp_clean}`"))?;
                            let ldigest = self.write_blob(lbytes)?;
                            let media = if matches!(lbytes.get(..2), Some([0x1f, 0x8b])) {
                                OCI_LAYER_GZIP_MEDIA_TYPE
                            } else {
                                OCI_LAYER_TAR_MEDIA_TYPE
                            };
                            layer_descs.push(json!({
                                "mediaType": media,
                                "digest": ldigest,
                                "size": lbytes.len(),
                            }));
                        }
                    }

                    let oci_manifest = json!({
                        "schemaVersion": 2,
                        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
                        "config": {
                            "mediaType": OCI_CONFIG_MEDIA_TYPE,
                            "digest": config_digest,
                            "size": cfg_bytes.len(),
                        },
                        "layers": layer_descs,
                    });
                    let m_bytes =
                        serde_json::to_vec_pretty(&oci_manifest).map_err(|e| e.to_string())?;
                    let m_digest = self.write_blob(&m_bytes)?;

                    if let Some(tags) = item.get("RepoTags").and_then(Value::as_array) {
                        for t in tags {
                            if let Some(tag_str) = t.as_str() {
                                if let Ok(parsed) = ImageReference::parse(tag_str) {
                                    self.write_ref(&parsed, &m_digest)?;
                                    let disp = parsed.display();
                                    if !loaded.contains(&disp) {
                                        loaded.push(disp);
                                    }
                                }
                            }
                        }
                    }
                    if loaded.is_empty() {
                        loaded.push(m_digest);
                    }
                }
            }
        }

        if loaded.is_empty() {
            return Err("archive contains neither OCI `index.json` nor Docker `manifest.json`".to_string());
        }
        Ok(loaded)
    }

    /// Pulls a `linux/wasm64` OCI or Docker v2 image from a remote registry,
    /// verifying SHA-256 digests on every manifest, config, and layer blob.
    pub fn pull(
        &self,
        image_ref: &str,
        progress: &mut dyn FnMut(&str),
    ) -> Result<StoredImageInfo, String> {
        self.ensure_layout()?;
        let parsed = ImageReference::parse(image_ref)?;
        let mut client = RegistryClient::new(&parsed);

        progress(&format!("Pulling {} ...", parsed.display()));
        let (media_type, body) = client.fetch_manifest(&parsed.tag)?;
        if parsed.tag.starts_with("sha256:") {
            verify_digest(&body, &parsed.tag)?;
        }

        let body_json: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let (manifest_digest, manifest_bytes, manifest_doc) =
            if INDEX_TYPES.contains(&media_type.as_str())
                || body_json.get("manifests").and_then(Value::as_array).is_some()
            {
                let wasm64_digest = select_wasm64_manifest(&body_json).ok_or_else(|| {
                    format!(
                        "`{}` manifest index has no `linux/wasm64` image",
                        parsed.display()
                    )
                })?;
                let (_, sub_bytes) = client.fetch_manifest(&wasm64_digest)?;
                verify_digest(&sub_bytes, &wasm64_digest)?;
                let sub_doc: Value =
                    serde_json::from_slice(&sub_bytes).map_err(|e| e.to_string())?;
                (wasm64_digest, sub_bytes, sub_doc)
            } else {
                let d = format!("sha256:{}", sha256_hex(&body));
                (d, body, body_json)
            };

        let config_digest = manifest_doc
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(Value::as_str)
            .ok_or_else(|| "manifest missing `config.digest`".to_string())?
            .to_string();

        let config_bytes = client.fetch_document(&format!("blobs/{config_digest}"), "*/*")?;
        verify_digest(&config_bytes, &config_digest)?;
        let config_doc: Value = serde_json::from_slice(&config_bytes).map_err(|e| e.to_string())?;
        let runtime_cfg = OciRuntimeConfig::from_oci_config_json(&config_doc);

        if runtime_cfg.os != "linux" || runtime_cfg.architecture != "wasm64" {
            return Err(format!(
                "`{}` has platform `{}/{}`, expected `linux/wasm64`",
                parsed.display(),
                runtime_cfg.os,
                runtime_cfg.architecture
            ));
        }

        let layers_arr = manifest_doc
            .get("layers")
            .and_then(Value::as_array)
            .ok_or_else(|| "manifest missing `layers` array".to_string())?;

        let mut total_layer_bytes = 0_u64;
        for (idx, layer) in layers_arr.iter().enumerate() {
            let l_digest = layer
                .get("digest")
                .and_then(Value::as_str)
                .ok_or_else(|| "layer missing `digest`".to_string())?;
            let l_size = layer.get("size").and_then(Value::as_u64).unwrap_or(0);
            total_layer_bytes = total_layer_bytes.saturating_add(l_size);

            let dst = self.blob_path(l_digest)?;
            let short = parse_sha256_hex(l_digest)?.get(..12).unwrap_or(l_digest);
            if dst.is_file() {
                progress(&format!(
                    "  [{}/{}] {short}: Already exists",
                    idx.saturating_add(1),
                    layers_arr.len()
                ));
                continue;
            }
            progress(&format!(
                "  [{}/{}] {short}: Downloading...",
                idx.saturating_add(1),
                layers_arr.len()
            ));
            client.download_blob_verified(l_digest, &dst)?;
        }

        let _ = self.write_blob(&config_bytes)?;
        let _ = self.write_blob(&manifest_bytes)?;
        self.write_ref(&parsed, &manifest_digest)?;
        progress(&format!("Digest: {manifest_digest}"));

        Ok(StoredImageInfo {
            reference: parsed,
            manifest_digest,
            config_digest,
            total_layer_bytes,
            layer_count: layers_arr.len(),
            config: runtime_cfg,
        })
    }

    /// Loads and unpacks all OCI layers in order into a [`BaseImage`] + [`OciRuntimeConfig`].
    pub fn load(&self, image_or_path: &str) -> Result<(BaseImage, OciRuntimeConfig, Value), String> {
        let direct = Path::new(image_or_path);
        if direct.is_file() {
            let bytes = fs::read(direct).map_err(|e| e.to_string())?;
            let cfg = OciRuntimeConfig::default();
            let mut base = BaseImage::new();
            base.env.clone_from(&cfg.env);
            base.cmd.clone_from(&cfg.cmd);
            base.workdir.clone_from(&cfg.working_dir);
            base.apply_layer_auto(&bytes, "")?;
            let val = cfg.to_oci_config_value(&[]);
            return Ok((base, cfg, val));
        }

        let parsed = ImageReference::parse(image_or_path)?;
        let manifest_digest = if parsed.tag.starts_with("sha256:") {
            parsed.tag.clone()
        } else {
            fs::read_to_string(self.ref_path(&parsed))
                .map_err(|_| format!("image not found locally: `{}`", parsed.display()))?
                .trim()
                .to_string()
        };

        let manifest_bytes = fs::read(self.blob_path(&manifest_digest)?)
            .map_err(|e| format!("read manifest {manifest_digest}: {e}"))?;
        verify_digest(&manifest_bytes, &manifest_digest)?;
        let manifest_doc: Value =
            serde_json::from_slice(&manifest_bytes).map_err(|e| e.to_string())?;

        let config_digest = manifest_doc
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(Value::as_str)
            .ok_or_else(|| "manifest missing config.digest".to_string())?;
        let config_bytes = fs::read(self.blob_path(config_digest)?)
            .map_err(|e| format!("read config {config_digest}: {e}"))?;
        verify_digest(&config_bytes, config_digest)?;
        let config_doc: Value = serde_json::from_slice(&config_bytes).map_err(|e| e.to_string())?;
        let runtime_cfg = OciRuntimeConfig::from_oci_config_json(&config_doc);

        if runtime_cfg.os != "linux" || runtime_cfg.architecture != "wasm64" {
            return Err(format!(
                "image `{}` is `{}/{}`, expected `linux/wasm64`",
                parsed.display(),
                runtime_cfg.os,
                runtime_cfg.architecture
            ));
        }

        let mut base = BaseImage::new();
        base.env.clone_from(&runtime_cfg.env);
        base.entrypoint.clone_from(&runtime_cfg.entrypoint);
        base.cmd.clone_from(&runtime_cfg.cmd);
        base.workdir.clone_from(&runtime_cfg.working_dir);

        if let Some(layers) = manifest_doc.get("layers").and_then(Value::as_array) {
            for layer in layers {
                let l_digest = layer
                    .get("digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "layer missing digest".to_string())?;
                let media_type = layer
                    .get("mediaType")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let layer_bytes = fs::read(self.blob_path(l_digest)?)
                    .map_err(|e| format!("read layer {l_digest}: {e}"))?;
                verify_digest(&layer_bytes, l_digest)?;
                base.apply_layer_auto(&layer_bytes, media_type)?;
            }
        }

        Ok((base, runtime_cfg, config_doc))
    }

    pub fn list(&self) -> Result<Vec<StoredImageInfo>, String> {
        let refs_root = self.root.join("refs");
        if !refs_root.exists() {
            return Ok(Vec::new());
        }
        let mut stack = vec![refs_root.clone()];
        let mut out = Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let Ok(rel) = p.strip_prefix(&refs_root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let mut parts: Vec<&str> = rel_str.split('/').collect();
                if parts.len() < 3 {
                    continue;
                }
                let tag = parts
                    .pop()
                    .unwrap_or("latest")
                    .replacen("sha256_", "sha256:", 1);
                let registry = parts.first().copied().unwrap_or(DOCKER_HUB).to_string();
                let repository = parts.get(1..).unwrap_or(&[]).join("/");
                let reference = ImageReference {
                    registry,
                    repository,
                    tag,
                };
                let Ok(m_digest_raw) = fs::read_to_string(&p) else {
                    continue;
                };
                let m_digest = m_digest_raw.trim().to_string();
                let Ok(m_bytes) = fs::read(self.blob_path(&m_digest).unwrap_or_default()) else {
                    continue;
                };
                let Ok(m_doc) = serde_json::from_slice::<Value>(&m_bytes) else {
                    continue;
                };
                let c_digest = m_doc
                    .get("config")
                    .and_then(|c| c.get("digest"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let c_doc = self
                    .blob_path(&c_digest)
                    .ok()
                    .and_then(|cp| fs::read(cp).ok())
                    .and_then(|cb| serde_json::from_slice::<Value>(&cb).ok())
                    .unwrap_or(Value::Null);
                let runtime_cfg = OciRuntimeConfig::from_oci_config_json(&c_doc);
                let layers_arr = m_doc
                    .get("layers")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut total_bytes = 0_u64;
                for l in &layers_arr {
                    let sz = l.get("size").and_then(Value::as_u64).unwrap_or_else(|| {
                        l.get("digest")
                            .and_then(Value::as_str)
                            .and_then(|d| self.blob_path(d).ok())
                            .and_then(|lp| fs::metadata(lp).ok())
                            .map_or(0, |meta| meta.len())
                    });
                    total_bytes = total_bytes.saturating_add(sz);
                }
                out.push(StoredImageInfo {
                    reference,
                    manifest_digest: m_digest,
                    config_digest: c_digest,
                    total_layer_bytes: total_bytes,
                    layer_count: layers_arr.len(),
                    config: runtime_cfg,
                });
            }
        }
        out.sort_by_key(|i| i.reference.display());
        Ok(out)
    }
}

fn select_wasm64_manifest(index: &Value) -> Option<String> {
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

struct RegistryClient {
    agent: ureq::Agent,
    scheme: &'static str,
    host: String,
    registry_key: String,
    repository: String,
    auth_header: Option<String>,
    docker_config_override: Option<Value>,
}

impl RegistryClient {
    fn new(reference: &ImageReference) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let scheme = if reference.is_plain_http() {
            "http"
        } else {
            "https"
        };
        Self {
            agent,
            scheme,
            host: reference.registry_host().to_string(),
            registry_key: reference.registry.clone(),
            repository: reference.repository.clone(),
            auth_header: None,
            docker_config_override: None,
        }
    }

    #[cfg(test)]
    fn with_docker_config(mut self, config: Value) -> Self {
        self.docker_config_override = Some(config);
        self
    }

    fn lookup_basic_auth(&self) -> Option<String> {
        if let Some(doc) = &self.docker_config_override {
            return lookup_docker_basic_auth_from_doc(
                doc,
                &self.registry_key,
                &self.host,
                |_, _| None,
            );
        }
        lookup_docker_basic_auth(&self.registry_key, &self.host)
    }

    fn fetch_manifest(&mut self, tag_or_digest: &str) -> Result<(String, Vec<u8>), String> {
        let accept = INDEX_TYPES
            .iter()
            .chain(MANIFEST_TYPES.iter())
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        let resp = self.get(&format!("manifests/{tag_or_digest}"), &accept)?;
        let media_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let body = resp
            .into_body()
            .with_config()
            .limit(MAX_DOCUMENT_BYTES)
            .read_to_vec()
            .map_err(|e| e.to_string())?;
        Ok((media_type, body))
    }

    fn fetch_document(&mut self, path: &str, accept: &str) -> Result<Vec<u8>, String> {
        let resp = self.get(path, accept)?;
        resp.into_body()
            .with_config()
            .limit(MAX_DOCUMENT_BYTES)
            .read_to_vec()
            .map_err(|e| e.to_string())
    }

    fn download_blob_verified(&mut self, digest: &str, dst: &Path) -> Result<(), String> {
        let expected_hex = parse_sha256_hex(digest)?;
        let resp = self.get(&format!("blobs/{digest}"), "*/*")?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let partial = dst.with_extension("partial");
        let mut file = fs::File::create(&partial).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut reader = resp.into_body().into_reader();
        let mut buf = vec![0_u8; 65_536];
        loop {
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).unwrap_or(&[]);
            hasher.update(chunk);
            file.write_all(chunk).map_err(|e| e.to_string())?;
        }
        file.flush().map_err(|e| e.to_string())?;
        let actual_hex = hex_lower(&hasher.finalize());
        if actual_hex != expected_hex {
            let _ = fs::remove_file(&partial);
            return Err(format!(
                "SHA-256 mismatch for blob {digest}: got sha256:{actual_hex}"
            ));
        }
        fs::rename(&partial, dst).map_err(|e| e.to_string())
    }

    fn get(&mut self, path: &str, accept: &str) -> Result<ureq::http::Response<ureq::Body>, String> {
        let url = format!("{}://{}/v2/{}/{}", self.scheme, self.host, self.repository, path);
        for attempt in 0..2 {
            let mut req = self.agent.get(&url).header("Accept", accept);
            if let Some(auth) = &self.auth_header {
                req = req.header("Authorization", auth);
            }
            let resp = req.call().map_err(|e| format!("HTTP GET {url}: {e}"))?;
            let status = resp.status().as_u16();
            if status == 401 && attempt == 0 {
                let challenge = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| format!("registry {} returned 401 without WWW-Authenticate", self.host))?
                    .to_string();
                self.auth_header = Some(self.solve_auth_challenge(&challenge)?);
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(format!("registry {} returned HTTP {status} for {path}", self.host));
            }
            return Ok(resp);
        }
        Err(format!("registry {} denied access to {}", self.host, self.repository))
    }

    fn solve_auth_challenge(&self, challenge: &str) -> Result<String, String> {
        let basic_creds = self.lookup_basic_auth();
        if challenge.starts_with("Basic ") {
            if let Some(b64) = basic_creds {
                return Ok(format!("Basic {b64}"));
            }
            return Err(format!("registry {} requires Basic authentication (`docker login {}`)", self.host, self.registry_key));
        }

        let params = challenge
            .strip_prefix("Bearer ")
            .ok_or_else(|| format!("unsupported WWW-Authenticate scheme: {challenge}"))?;
        let mut realm = None;
        let mut query = Vec::new();
        for part in split_auth_params(params) {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let val = v.trim_matches('"');
            match k.trim() {
                "realm" => realm = Some(val.to_string()),
                key @ ("service" | "scope") => query.push((key.to_string(), val.to_string())),
                _ => {}
            }
        }
        let realm_url = realm.ok_or_else(|| "Bearer challenge missing `realm`".to_string())?;
        validate_token_realm_url(&realm_url)?;

        // Try authenticated token exchange first if Docker credentials exist; fall back to anonymous.
        for use_creds in [true, false] {
            if use_creds && basic_creds.is_none() {
                continue;
            }
            let mut req = self.agent.get(&realm_url);
            for (k, v) in &query {
                req = req.query(k, v);
            }
            if use_creds {
                if let Some(b64) = &basic_creds {
                    req = req.header("Authorization", &format!("Basic {b64}"));
                }
            }
            let resp = req.call().map_err(|e| format!("token request {realm_url}: {e}"))?;
            if resp.status().as_u16() != 200 {
                if use_creds {
                    continue;
                }
                return Err(format!("token endpoint answered HTTP {}", resp.status()));
            }
            let raw = resp
                .into_body()
                .with_config()
                .limit(MAX_DOCUMENT_BYTES)
                .read_to_vec()
                .map_err(|e| e.to_string())?;
            let doc: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
            if let Some(tok) = doc
                .get("token")
                .and_then(Value::as_str)
                .or_else(|| doc.get("access_token").and_then(Value::as_str))
            {
                return Ok(format!("Bearer {tok}"));
            }
        }
        Err("token service returned no token".to_string())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let (hostname, port_opt) = if let Some(rest) = host.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if tail.is_empty() {
            (inner, None)
        } else if let Some(port) = tail.strip_prefix(':') {
            (inner, Some(port))
        } else {
            return false;
        }
    } else if let Some((h, port)) = host.split_once(':') {
        (h, Some(port))
    } else {
        (host, None)
    };
    if let Some(port) = port_opt {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    matches!(hostname, "localhost" | "127.0.0.1" | "::1")
}

fn validate_token_realm_url(realm_url: &str) -> Result<(), String> {
    let Some(rest) = realm_url
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .and_then(|_| realm_url.get(8..))
    else {
        return Err(format!("refusing non-HTTPS token realm `{realm_url}`"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid token realm URL `{realm_url}`"));
    }
    Ok(())
}

fn is_docker_hub_registry(registry_key: &str, host: &str) -> bool {
    registry_key.eq_ignore_ascii_case(DOCKER_HUB)
        || host.eq_ignore_ascii_case(DOCKER_HUB_REGISTRY)
        || registry_key.eq_ignore_ascii_case("index.docker.io")
}

fn normalize_registry_key(raw: &str) -> &str {
    let without_scheme = if raw
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        raw.get(8..).unwrap_or("")
    } else if raw
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        raw.get(7..).unwrap_or("")
    } else {
        raw
    };
    without_scheme.split('/').next().unwrap_or("")
}

fn registry_key_matches(stored_key: &str, registry_key: &str, host: &str) -> bool {
    let norm = normalize_registry_key(stored_key);
    if norm.is_empty() {
        return false;
    }
    if is_docker_hub_registry(registry_key, host) {
        norm.eq_ignore_ascii_case(DOCKER_HUB)
            || norm.eq_ignore_ascii_case(DOCKER_HUB_REGISTRY)
            || norm.eq_ignore_ascii_case("index.docker.io")
    } else {
        norm.eq_ignore_ascii_case(registry_key) || norm.eq_ignore_ascii_case(host)
    }
}

/// Reads optional Base64 `username:secret` credentials from env or `~/.docker/config.json`
/// (including `credsStore` / `credHelpers` such as `osxkeychain` or `desktop`), strictly
/// scoped to `registry_key` / `host`.
fn lookup_docker_basic_auth(registry_key: &str, host: &str) -> Option<String> {
    if let Ok(tok) = env::var("WASMOS_REGISTRY_TOKEN") {
        let host_allowed = match env::var("WASMOS_REGISTRY_HOST") {
            Ok(scoped) if !scoped.is_empty() => registry_key_matches(&scoped, registry_key, host),
            _ => true,
        };
        if host_allowed {
            let user = env::var("WASMOS_REGISTRY_USER").unwrap_or_else(|_| "token".to_string());
            return Some(BASE64_STD.encode(format!("{user}:{tok}")));
        }
    }
    let home = env::var("HOME").ok()?;
    let cfg_path = PathBuf::from(home).join(".docker/config.json");
    let bytes = fs::read(cfg_path).ok()?;
    let doc: Value = serde_json::from_slice(&bytes).ok()?;
    lookup_docker_basic_auth_from_doc(&doc, registry_key, host, invoke_docker_cred_helper)
}

fn lookup_docker_basic_auth_from_doc(
    doc: &Value,
    registry_key: &str,
    host: &str,
    mut run_helper: impl FnMut(&str, &str) -> Option<String>,
) -> Option<String> {
    let is_hub = is_docker_hub_registry(registry_key, host);
    let mut exact_candidates: Vec<String> = Vec::new();
    let mut push_unique = |cand: String| {
        if !exact_candidates.iter().any(|existing| existing == &cand) {
            exact_candidates.push(cand);
        }
    };
    push_unique(registry_key.to_string());
    push_unique(host.to_string());
    push_unique(format!("https://{registry_key}"));
    push_unique(format!("https://{host}"));
    if is_hub {
        push_unique("https://index.docker.io/v1/".to_string());
        push_unique("index.docker.io".to_string());
    }

    // 1. Per-registry `credHelpers`
    if let Some(helpers) = doc.get("credHelpers").and_then(Value::as_object) {
        for cand in &exact_candidates {
            if let Some(helper) = helpers.get(cand).and_then(Value::as_str) {
                if let Some(b64) = run_helper(helper, cand) {
                    return Some(b64);
                }
            }
        }
        for (key, val) in helpers {
            if registry_key_matches(key, registry_key, host) {
                if let Some(helper) = val.as_str() {
                    if let Some(b64) = run_helper(helper, key) {
                        return Some(b64);
                    }
                }
            }
        }
    }

    // 2. Inline `auths.<server>.auth`
    if let Some(auths) = doc.get("auths").and_then(Value::as_object) {
        for cand in &exact_candidates {
            if let Some(entry) = auths.get(cand) {
                if let Some(b64) = entry
                    .get("auth")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Some(b64.to_string());
                }
            }
        }
        for (key, entry) in auths {
            if registry_key_matches(key, registry_key, host) {
                if let Some(b64) = entry
                    .get("auth")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Some(b64.to_string());
                }
            }
        }
    }

    // 3. Global `credsStore` (e.g. `osxkeychain` or `desktop`)
    if let Some(store_helper) = doc
        .get("credsStore")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let mut store_targets: Vec<&str> = vec![registry_key];
        if host != registry_key {
            store_targets.push(host);
        }
        if is_hub {
            store_targets.push("https://index.docker.io/v1/");
        }
        for cand in store_targets {
            if let Some(b64) = run_helper(store_helper, cand) {
                return Some(b64);
            }
        }
    }
    None
}

fn invoke_docker_cred_helper(helper: &str, server: &str) -> Option<String> {
    let bin = format!("docker-credential-{helper}");
    let mut child = Command::new(bin)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{server}");
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let doc: Value = serde_json::from_slice(&out.stdout).ok()?;
    let user = doc.get("Username")?.as_str()?;
    let secret = doc.get("Secret")?.as_str()?;
    if secret.is_empty() {
        return None;
    }
    Some(BASE64_STD.encode(format!("{user}:{secret}")))
}

fn split_auth_params(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for ch in text.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            ',' if !quoted => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

pub fn parse_sha256_hex(digest: &str) -> Result<&str, String> {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(hex),
        _ => Err(format!("invalid sha256 digest `{digest}`")),
    }
}

pub fn verify_digest(bytes: &[u8], expected_digest: &str) -> Result<(), String> {
    let expected_hex = parse_sha256_hex(expected_digest)?;
    let actual_hex = sha256_hex(bytes);
    if actual_hex != expected_hex {
        return Err(format!(
            "digest mismatch: expected {expected_digest}, computed sha256:{actual_hex}"
        ));
    }
    Ok(())
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let Some(&c1) = HEX.get(hi) {
            out.push(char::from(c1));
        }
        if let Some(&c2) = HEX.get(lo) {
            out.push(char::from(c2));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;

    use serde_json::json;

    use super::{
        is_loopback_host, lookup_docker_basic_auth_from_doc, sha256_hex, validate_token_realm_url,
        ImageReference, ImageStore, OciRuntimeConfig, RegistryClient, OCI_CONFIG_MEDIA_TYPE,
        OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE,
    };

    #[test]
    fn parses_docker_and_ghcr_references() {
        let r1 = ImageReference::parse("alpine");
        assert!(r1.is_ok());
        if let Ok(r) = r1 {
            assert_eq!(r.registry, "docker.io");
            assert_eq!(r.repository, "library/alpine");
            assert_eq!(r.tag, "latest");
            assert_eq!(r.display(), "alpine:latest");
        }

        let r2 = ImageReference::parse("ghcr.io/submilli/wasm-os:base");
        assert!(r2.is_ok());
        if let Ok(r) = r2 {
            assert_eq!(r.registry, "ghcr.io");
            assert_eq!(r.repository, "submilli/wasm-os");
            assert_eq!(r.tag, "base");
            assert_eq!(r.display(), "ghcr.io/submilli/wasm-os:base");
        }
    }

    #[test]
    fn plain_http_only_matches_exact_loopback_hosts() {
        for (raw, expected) in [
            ("localhost/repo:v1", true),
            ("localhost:5000/repo:v1", true),
            ("127.0.0.1/repo:v1", true),
            ("127.0.0.1:5000/repo:v1", true),
            ("127.0.0.1.evil.com/repo:v1", false),
            ("127.0.0.10/repo:v1", false),
            ("localhost.evil.com/repo:v1", false),
            ("ghcr.io/submilli/test:v1", false),
            ("alpine:latest", false),
        ] {
            let parsed = ImageReference::parse(raw);
            assert!(parsed.is_ok(), "failed to parse {raw}: {parsed:?}");
            if let Ok(r) = parsed {
                assert_eq!(
                    r.is_plain_http(),
                    expected,
                    "is_plain_http mismatch for `{raw}` (host={})",
                    r.registry_host()
                );
            }
        }
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:5000"));
        assert!(!is_loopback_host("[::1].evil.com"));
        assert!(!is_loopback_host("127.0.0.1:notaport"));
    }

    #[test]
    fn credentials_are_scoped_to_matching_registry_and_realms_require_https() {
        let docker_cfg = json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": "ZG9ja2VyOmh1Yg==" },
                "ghcr.io": { "auth": "Z2hjcjp0b2tlbg==" }
            },
            "credHelpers": {
                "private.registry.internal": "myhelper"
            }
        });

        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "docker.io",
                "registry-1.docker.io",
                |_, _| None
            ),
            Some("ZG9ja2VyOmh1Yg==".to_string())
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(&docker_cfg, "ghcr.io", "ghcr.io", |_, _| None),
            Some("Z2hjcjp0b2tlbg==".to_string())
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "private.registry.internal",
                "private.registry.internal",
                |helper, server| {
                    assert_eq!(helper, "myhelper");
                    assert_eq!(server, "private.registry.internal");
                    Some("cHJpdjpzZWNyZXQ=".to_string())
                }
            ),
            Some("cHJpdjpzZWNyZXQ=".to_string())
        );

        // An unrelated registry MUST receive no credentials (never Docker Hub's).
        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "other.example.com",
                "other.example.com",
                |_, _| Some("SHOULD_NOT_BE_CALLED".to_string())
            ),
            None
        );
        assert_eq!(
            lookup_docker_basic_auth_from_doc(
                &docker_cfg,
                "127.0.0.1:5000",
                "127.0.0.1:5000",
                |_, _| Some("SHOULD_NOT_BE_CALLED".to_string())
            ),
            None
        );

        // A Basic challenge from another host must fail without sending stored creds.
        let other_ref = ImageReference::parse("other.example.com/team/app:v1");
        assert!(other_ref.is_ok());
        if let Ok(r) = other_ref {
            let client = RegistryClient::new(&r).with_docker_config(docker_cfg.clone());
            let res = client.solve_auth_challenge(r#"Basic realm="other""#);
            assert!(
                res.is_err(),
                "Basic challenge on other host must not use stored creds: {res:?}"
            );
        }

        // Token realms MUST use HTTPS.
        assert!(validate_token_realm_url("https://auth.docker.io/token").is_ok());
        assert!(validate_token_realm_url("http://auth.docker.io/token").is_err());
        assert!(validate_token_realm_url("http://127.0.0.1:5000/token").is_err());
        assert!(validate_token_realm_url("file:///etc/passwd").is_err());
        assert!(validate_token_realm_url("https://").is_err());
        assert!(validate_token_realm_url("https://user:pass@evil.example/token").is_err());

        let ghcr_ref = ImageReference::parse("ghcr.io/submilli/app:v1");
        assert!(ghcr_ref.is_ok());
        if let Ok(r) = ghcr_ref {
            let client = RegistryClient::new(&r).with_docker_config(docker_cfg);
            let res = client.solve_auth_challenge(
                r#"Bearer realm="http://evil.example.com/token",service="ghcr.io""#,
            );
            assert!(
                res.is_err(),
                "non-HTTPS Bearer token realm must be rejected: {res:?}"
            );
        }
    }

    #[test]
    fn basic_challenge_on_other_host_receives_no_credentials() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        // Skip cleanly if outbound loopback connections are blocked by a sandbox.
        if std::net::TcpStream::connect(addr).is_err() {
            return;
        }
        let _ = listener.accept();

        let saw_authorization = Arc::new(AtomicBool::new(false));
        let saw_auth_bg = Arc::clone(&saw_authorization);
        let done = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done);
        let server = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !done_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut req_buf = [0_u8; 2048];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                        if req_str
                            .lines()
                            .any(|line| line.to_ascii_lowercase().starts_with("authorization:"))
                        {
                            saw_auth_bg.store(true, Ordering::SeqCst);
                        }
                        let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"other\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let docker_cfg = json!({
            "auths": {
                "https://index.docker.io/v1/": { "auth": "ZG9ja2VyOmh1Yg==" },
                "ghcr.io": { "auth": "Z2hjcjp0b2tlbg==" }
            }
        });
        let ref_str = format!("127.0.0.1:{}/submilli/test:v1", addr.port());
        let parsed = ImageReference::parse(&ref_str);
        assert!(parsed.is_ok());
        if let Ok(r) = parsed {
            let mut client = RegistryClient::new(&r).with_docker_config(docker_cfg);
            let res = client.fetch_manifest("v1");
            assert!(res.is_err(), "expected Basic challenge to fail without matching creds");
        }
        done.store(true, Ordering::Release);
        let _ = server.join();
        assert!(
            !saw_authorization.load(Ordering::SeqCst),
            "registry on another host must never receive stored credentials"
        );
    }

    #[test]
    fn pulls_multi_layer_oci_image_with_whiteouts_over_http() {
        // Layer 1 creates `/a.txt` and `/gone.txt`; Layer 2 deletes `/gone.txt` via `.wh.gone.txt` and adds `/b.txt`.
        let build_tar = |items: &[(&str, &[u8])]| -> Vec<u8> {
            let mut builder = tar::Builder::new(Vec::new());
            for &(name, data) in items {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(u64::try_from(data.len()).unwrap_or(0));
                hdr.set_mode(0o644);
                hdr.set_cksum();
                let _ = builder.append_data(&mut hdr, name, data);
            }
            builder.into_inner().unwrap_or_default()
        };

        let layer1 = build_tar(&[("a.txt", b"layer1\n"), ("gone.txt", b"delete_me\n")]);
        let layer2 = build_tar(&[(".wh.gone.txt", b""), ("b.txt", b"layer2\n")]);
        let l1_dig = format!("sha256:{}", sha256_hex(&layer1));
        let l2_dig = format!("sha256:{}", sha256_hex(&layer2));

        let cfg = OciRuntimeConfig::default();
        let cfg_bytes = serde_json::to_vec(&cfg.to_oci_config_value(&[l1_dig.clone(), l2_dig.clone()]))
            .unwrap_or_default();
        let cfg_dig = format!("sha256:{}", sha256_hex(&cfg_bytes));

        let manifest = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": { "mediaType": OCI_CONFIG_MEDIA_TYPE, "digest": cfg_dig, "size": cfg_bytes.len() },
            "layers": [
                { "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": l1_dig, "size": layer1.len() },
                { "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": l2_dig, "size": layer2.len() },
            ]
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap_or_default();

        // Bind a localhost mock OCI registry if permitted in the test environment.
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let port = addr.port();

        let m_clone = manifest_bytes.clone();
        let c_clone = cfg_bytes.clone();
        let l1_clone = layer1.clone();
        let l2_clone = layer2.clone();
        let c_dig_clone = cfg_dig.clone();
        let l1_dig_clone = l1_dig.clone();
        let l2_dig_clone = l2_dig.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0_u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                let first_line = req_str.lines().next().unwrap_or("");
                let (ct, body): (&str, &[u8]) = if first_line.contains("/manifests/v1") {
                    (OCI_MANIFEST_MEDIA_TYPE, &m_clone)
                } else if first_line.contains(&c_dig_clone) {
                    (OCI_CONFIG_MEDIA_TYPE, &c_clone)
                } else if first_line.contains(&l1_dig_clone) {
                    (OCI_LAYER_TAR_MEDIA_TYPE, &l1_clone)
                } else if first_line.contains(&l2_dig_clone) {
                    (OCI_LAYER_TAR_MEDIA_TYPE, &l2_clone)
                } else {
                    ("text/plain", b"not found")
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });

        let tmp_dir = PathBuf::from("/tmp").join(format!("wasmos_oci_test_{port}"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let store = ImageStore::new(&tmp_dir);
        let ref_str = format!("127.0.0.1:{port}/submilli/test:v1");
        let pulled = store.pull(&ref_str, &mut |_| {});
        assert!(pulled.is_ok(), "pull failed: {pulled:?}");

        let loaded = store.load(&ref_str);
        assert!(
            loaded.is_ok(),
            "load failed: {:?}",
            loaded.as_ref().err()
        );
        if let Ok((base_img, _, _)) = loaded {
            let budget = crate::budget::MemoryBudget::new(16 << 20);
            let vfs = crate::vfs::Vfs::from_base_image(&base_img, budget);
            let empty_view = crate::vfs::ProcView {
                current_pid: 1,
                mem_total_bytes: 16 << 20,
                mem_used_bytes: 0,
                uptime_secs: 0,
                procs: std::collections::BTreeMap::new(),
            };
            assert_eq!(vfs.read_all("/a.txt", &empty_view).ok().as_deref(), Some(b"layer1\n".as_slice()));
            assert_eq!(vfs.read_all("/b.txt", &empty_view).ok().as_deref(), Some(b"layer2\n".as_slice()));
            assert!(vfs.read_all("/gone.txt", &empty_view).is_err(), "whiteout must remove /gone.txt");
        }

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
