//! Content-addressed OCI Image Layout v1.1 store (`oci-layout`, `blobs/sha256`, `refs`).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use wasmos_kernel::vfs::BaseImage;

use crate::config::{
    build_oci_manifest_bytes, select_wasm64_manifest, OciRuntimeConfig, StoredImageInfo,
    INDEX_TYPES, OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE,
};
use crate::layer::{extract_tar_files_map, normalize_rootfs_archive_to_targz, BaseImageLayerExt};
use crate::reference::ImageReference;
use crate::registry::RegistryClient;
use crate::transport::{RegistryTransport, UreqTransport};
use crate::{parse_sha256_hex, sha256_hex, verify_digest};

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

    #[must_use]
    pub fn has_reference(&self, image_ref: &str) -> bool {
        ImageReference::parse(image_ref).is_ok_and(|parsed| self.ref_path(&parsed).is_file())
    }

    pub fn tag(&self, src_ref: &str, dst_ref: &str) -> Result<(), String> {
        let src = ImageReference::parse(src_ref)?;
        let dst = ImageReference::parse(dst_ref)?;
        let digest = fs::read_to_string(self.ref_path(&src))
            .map_err(|_| format!("source image not found: {}", src.display()))?;
        self.write_ref(&dst, digest.trim())
    }

    /// Imports a raw rootfs `.tar`, `.tar.gz`, or `.tar.zst` into the OCI store as a 1-layer `linux/wasm64` image.
    pub fn import_rootfs_archive(
        &self,
        image_ref: &str,
        archive_bytes: &[u8],
        runtime_cfg: OciRuntimeConfig,
    ) -> Result<StoredImageInfo, String> {
        let parsed_ref = ImageReference::parse(image_ref)?;
        let (uncompressed_tar, gz_layer) = normalize_rootfs_archive_to_targz(archive_bytes)?;

        let diff_id = format!("sha256:{}", sha256_hex(&uncompressed_tar));
        let layer_digest = self.write_blob(&gz_layer)?;
        let layer_size = u64::try_from(gz_layer.len()).unwrap_or(0);

        let config_val = runtime_cfg.to_oci_config_value(&[diff_id]);
        let config_bytes = serde_json::to_vec_pretty(&config_val).map_err(|e| e.to_string())?;
        let config_digest = self.write_blob(&config_bytes)?;

        let layers = [json!({
            "mediaType": OCI_LAYER_GZIP_MEDIA_TYPE,
            "digest": layer_digest,
            "size": layer_size,
        })];
        let manifest_bytes = build_oci_manifest_bytes(&config_digest, config_bytes.len(), &layers)?;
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
    pub fn load_oci_or_docker_archive(&self, archive_bytes: &[u8]) -> Result<Vec<String>, String> {
        self.ensure_layout()?;
        let files = extract_tar_files_map(archive_bytes)?;
        let mut loaded = Vec::new();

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
                    if let Some(parsed) = ref_str.and_then(|r| ImageReference::parse(r).ok()) {
                        self.write_ref(&parsed, digest)?;
                        loaded.push(parsed.display());
                    }
                }
            }
        }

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

                    let m_bytes =
                        build_oci_manifest_bytes(&config_digest, cfg_bytes.len(), &layer_descs)?;
                    let m_digest = self.write_blob(&m_bytes)?;

                    if let Some(tags) = item.get("RepoTags").and_then(Value::as_array) {
                        for parsed in tags
                            .iter()
                            .filter_map(Value::as_str)
                            .filter_map(|t| ImageReference::parse(t).ok())
                        {
                            self.write_ref(&parsed, &m_digest)?;
                            let disp = parsed.display();
                            if !loaded.contains(&disp) {
                                loaded.push(disp);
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
            return Err(
                "archive contains neither OCI `index.json` nor Docker `manifest.json`".to_string(),
            );
        }
        Ok(loaded)
    }

    /// Pulls a `linux/wasm64` OCI or Docker v2 image using the default [`UreqTransport`].
    pub fn pull(
        &self,
        image_ref: &str,
        progress: &mut dyn FnMut(&str),
    ) -> Result<StoredImageInfo, String> {
        let transport = UreqTransport::new();
        self.pull_with_transport(image_ref, &transport, progress)
    }

    /// Pulls a `linux/wasm64` OCI or Docker v2 image over `transport`,
    /// verifying SHA-256 digests on every manifest, config, and layer blob.
    pub fn pull_with_transport(
        &self,
        image_ref: &str,
        transport: &dyn RegistryTransport,
        progress: &mut dyn FnMut(&str),
    ) -> Result<StoredImageInfo, String> {
        self.ensure_layout()?;
        let parsed = ImageReference::parse(image_ref)?;
        let mut client = RegistryClient::new(&parsed, transport);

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
                    format!("`{}` manifest index has no `linux/wasm64` image", parsed.display())
                })?;
                let (_, sub_bytes) = client.fetch_manifest(&wasm64_digest)?;
                verify_digest(&sub_bytes, &wasm64_digest)?;
                let sub_doc: Value = serde_json::from_slice(&sub_bytes).map_err(|e| e.to_string())?;
                (wasm64_digest, sub_bytes, sub_doc)
            } else {
                (format!("sha256:{}", sha256_hex(&body)), body, body_json)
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
        runtime_cfg.ensure_wasm64_platform(&parsed.display())?;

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
            let step = idx.saturating_add(1);
            let count = layers_arr.len();
            if dst.is_file() {
                progress(&format!("  [{step}/{count}] {short}: Already exists"));
                continue;
            }
            progress(&format!("  [{step}/{count}] {short}: Downloading..."));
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
            base.apply_layer_bytes_auto(&bytes, "")?;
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
        runtime_cfg.ensure_wasm64_platform(&parsed.display())?;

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
                let media_type = layer.get("mediaType").and_then(Value::as_str).unwrap_or("");
                let layer_bytes = fs::read(self.blob_path(l_digest)?)
                    .map_err(|e| format!("read layer {l_digest}: {e}"))?;
                verify_digest(&layer_bytes, l_digest)?;
                base.apply_layer_bytes_auto(&layer_bytes, media_type)?;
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
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                let Ok(rel) = p.strip_prefix(&refs_root) else { continue };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let Some(reference) = ImageReference::from_refs_rel_path(&rel_str) else {
                    continue;
                };
                if let Some(info) = self.read_stored_ref(&p, reference) {
                    out.push(info);
                }
            }
        }
        out.sort_by_key(|i| i.reference.display());
        Ok(out)
    }

    fn read_stored_ref(&self, ref_file: &Path, reference: ImageReference) -> Option<StoredImageInfo> {
        let m_digest = fs::read_to_string(ref_file).ok()?.trim().to_string();
        let m_bytes = fs::read(self.blob_path(&m_digest).ok()?).ok()?;
        let m_doc = serde_json::from_slice::<Value>(&m_bytes).ok()?;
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
        Some(StoredImageInfo {
            reference,
            manifest_digest: m_digest,
            config_digest: c_digest,
            total_layer_bytes: total_bytes,
            layer_count: layers_arr.len(),
            config: runtime_cfg,
        })
    }
}

