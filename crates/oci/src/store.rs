//! Content-addressed OCI Image Layout v1.1 store (`oci-layout`, `blobs/sha256`, `refs`;
//! `docs/arch.md` §13.6). Every file gets into it through `ingest.rs`, so pulls and loads
//! into one store may run at once, from threads or processes. Pulling is `pull.rs`, loading
//! and importing archives `archive.rs`.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde_json::Value;
use wasmos_kernel::vfs::BaseImage;

use crate::config::{OciRuntimeConfig, StoredImageInfo};
use crate::ingest::{read_bounded, write_atomic, HashingReader, Staged};
use crate::layer::BaseImageLayerExt;
use crate::limits::ImageLimits;
use crate::reference::ImageReference;
use crate::unpacked_cache::{LoadReport, LoadSource};
use crate::unpacked_codec::UnpackedStats;
use crate::{parse_sha256_hex, verify_digest};

/// Content-addressed OCI Image Layout v1.1 store.
pub struct ImageStore {
    pub(crate) root: PathBuf,
    pub(crate) limits: ImageLimits,
}

/// A layer of a manifest, as the store reads it.
pub(crate) struct LayerDesc {
    pub(crate) digest: String,
    pub(crate) media_type: String,
    pub(crate) size: Option<u64>,
}

impl ImageStore {
    /// A store at `root` with the default [`ImageLimits`].
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, ImageLimits::default())
    }

    #[must_use]
    pub fn with_limits(root: impl Into<PathBuf>, limits: ImageLimits) -> Self {
        Self {
            root: root.into(),
            limits,
        }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn limits(&self) -> &ImageLimits {
        &self.limits
    }

    pub(crate) fn ensure_layout(&self) -> Result<(), String> {
        let blobs = self.root.join("blobs/sha256");
        fs::create_dir_all(&blobs)
            .map_err(|e| format!("create OCI blobs dir {}: {e}", blobs.display()))?;
        let layout_file = self.root.join("oci-layout");
        if !layout_file.exists() {
            write_atomic(
                &self.root,
                &layout_file,
                br#"{"imageLayoutVersion":"1.0.0"}"#,
            )?;
        }
        Ok(())
    }

    pub(crate) fn blob_path(&self, digest: &str) -> Result<PathBuf, String> {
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

    /// Stores `bytes` as a blob and returns its digest.
    pub(crate) fn write_blob(&self, bytes: &[u8]) -> Result<String, String> {
        let digest = format!("sha256:{}", crate::sha256_hex(bytes));
        let dst = self.blob_path(&digest)?;
        if !dst.is_file() {
            write_atomic(&self.root, &dst, bytes)?;
        }
        Ok(digest)
    }

    /// Commits a staged file as the blob of its own digest, which it returns.
    pub(crate) fn commit_blob(&self, staged: Staged) -> Result<String, String> {
        let digest = staged.digest();
        staged.commit(&self.blob_path(&digest)?)?;
        Ok(digest)
    }

    pub(crate) fn read_document(&self, digest: &str, what: &str) -> Result<Vec<u8>, String> {
        let bytes = read_bounded(
            &self.blob_path(digest)?,
            self.limits.max_document_bytes,
            what,
        )?;
        verify_digest(&bytes, digest)?;
        Ok(bytes)
    }

    pub(crate) fn write_ref(
        &self,
        reference: &ImageReference,
        manifest_digest: &str,
    ) -> Result<(), String> {
        let _ = parse_sha256_hex(manifest_digest)?;
        write_atomic(
            &self.root,
            &self.ref_path(reference),
            format!("{manifest_digest}\n").as_bytes(),
        )
    }

    fn read_ref(&self, reference: &ImageReference) -> Option<String> {
        let bytes = read_bounded(&self.ref_path(reference), 256, "reference").ok()?;
        Some(String::from_utf8_lossy(&bytes).trim().to_string())
    }

    #[must_use]
    pub fn has_reference(&self, image_ref: &str) -> bool {
        ImageReference::parse(image_ref).is_ok_and(|parsed| {
            if parsed.tag.starts_with("sha256:") {
                self.blob_path(&parsed.tag).is_ok_and(|p| p.is_file())
            } else {
                self.ref_path(&parsed).is_file()
            }
        })
    }

    /// Resolves an OCI tag or digest reference in this store to its `sha256:<64-hex>` manifest digest.
    pub fn manifest_digest(&self, image_ref: &str) -> Result<String, String> {
        let parsed = ImageReference::parse(image_ref)?;
        if parsed.tag.starts_with("sha256:") {
            let _ = parse_sha256_hex(&parsed.tag)?;
            Ok(parsed.tag)
        } else {
            self.read_ref(&parsed)
                .ok_or_else(|| format!("image not found locally: `{}`", parsed.display()))
        }
    }

    pub fn tag(&self, src_ref: &str, dst_ref: &str) -> Result<(), String> {
        let src = ImageReference::parse(src_ref)?;
        let dst = ImageReference::parse(dst_ref)?;
        let digest = self
            .read_ref(&src)
            .ok_or_else(|| format!("source image not found: {}", src.display()))?;
        self.write_ref(&dst, &digest)
    }

    /// Loads and unpacks all OCI layers in order into a [`BaseImage`] + [`OciRuntimeConfig`],
    /// reusing a verified on-disk unpacked snapshot when present (`unpacked/v1/`).
    /// Each layer is streamed from its blob, its digest checked as it is read; a path to a
    /// file is a rootfs archive, unpacked the same way.
    pub fn load(
        &self,
        image_or_path: &str,
    ) -> Result<(BaseImage, OciRuntimeConfig, Value), String> {
        let (base, cfg, doc, _) = self.load_with_report(image_or_path)?;
        Ok((base, cfg, doc))
    }

    /// Same as [`ImageStore::load`], also returning whether the image came from the unpacked
    /// disk cache or from unpacking OCI layers.
    pub fn load_with_report(
        &self,
        image_or_path: &str,
    ) -> Result<(BaseImage, OciRuntimeConfig, Value, LoadReport), String> {
        let direct = Path::new(image_or_path);
        if direct.is_file() {
            let mut budget = self.limits.unpack_budget();
            let file = File::open(direct).map_err(|e| format!("open {image_or_path}: {e}"))?;
            let cfg = OciRuntimeConfig::default();
            let mut base = base_image_for(&cfg);
            base.apply_layer(BufReader::new(file), "", &mut budget)?;
            let val = cfg.to_oci_config_value(&[]);
            let report = LoadReport {
                source: LoadSource::Unpacked,
                manifest_digest: None,
                cache_key: None,
                cache_bytes: None,
            };
            return Ok((base, cfg, val, report));
        }

        let parsed = ImageReference::parse(image_or_path)?;
        let manifest_digest = self.manifest_digest(image_or_path)?;
        self.load_manifest_digest_with_report(&manifest_digest, &parsed.display())
    }

    /// Loads an OCI image by an already-resolved `manifest_digest` (`sha256:<64-hex>`),
    /// eliminating tag-retagging TOCTOU races between resolution and lookup.
    pub fn load_manifest_digest_with_report(
        &self,
        manifest_digest: &str,
        display_ref: &str,
    ) -> Result<(BaseImage, OciRuntimeConfig, Value, LoadReport), String> {
        let manifest_doc = self.read_json(manifest_digest, "manifest")?;
        let config_digest = config_digest(&manifest_doc)?;
        let config_doc = self.read_json(&config_digest, "image config")?;
        let runtime_cfg = OciRuntimeConfig::from_oci_config_json(&config_doc);
        runtime_cfg.ensure_wasm64_platform(display_ref)?;

        let layers = self.manifest_layers(&manifest_doc)?;
        let (base, report) = self.load_or_fill_unpacked(
            manifest_digest,
            &config_digest,
            &layers,
            &runtime_cfg,
            || self.unpack_layers(&layers, &runtime_cfg),
        )?;
        Ok((base, runtime_cfg, config_doc, report))
    }

    fn unpack_layers(
        &self,
        layers: &[LayerDesc],
        runtime_cfg: &OciRuntimeConfig,
    ) -> Result<(BaseImage, UnpackedStats), String> {
        let mut budget = self.limits.unpack_budget();
        let mut base = base_image_for(runtime_cfg);
        for layer in layers {
            let path = self.blob_path(&layer.digest)?;
            let file =
                File::open(&path).map_err(|e| format!("read layer {}: {e}", layer.digest))?;
            let mut hashing = HashingReader::new(file);
            base.apply_layer(BufReader::new(&mut hashing), &layer.media_type, &mut budget)
                .map_err(|e| format!("layer {}: {e}", layer.digest))?;
            hashing
                .finish(&layer.digest)
                .map_err(|e| format!("layer {}: {e}", layer.digest))?;
        }
        let stats = UnpackedStats {
            unpacked_tar_bytes: budget.bytes_spent(),
            tar_entry_count: budget.entries_spent(),
            max_seen_path_bytes: u32::try_from(budget.max_seen_path_bytes()).unwrap_or(u32::MAX),
        };
        Ok((base, stats))
    }

    fn read_json(&self, digest: &str, what: &str) -> Result<Value, String> {
        let bytes = self.read_document(digest, what)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("{what} {digest}: {e}"))
    }

    /// The layers a manifest lists, at most [`ImageLimits::max_layers`] of them.
    pub(crate) fn manifest_layers(&self, manifest: &Value) -> Result<Vec<LayerDesc>, String> {
        let layers = manifest
            .get("layers")
            .and_then(Value::as_array)
            .ok_or_else(|| "manifest missing `layers` array".to_string())?;
        if layers.len() > self.limits.max_layers {
            return Err(format!(
                "image has {} layers, more than {} (ImageLimits::max_layers)",
                layers.len(),
                self.limits.max_layers
            ));
        }
        layers
            .iter()
            .map(|layer| {
                let digest = layer
                    .get("digest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "layer missing `digest`".to_string())?;
                parse_sha256_hex(digest)?;
                Ok(LayerDesc {
                    digest: digest.to_string(),
                    media_type: layer
                        .get("mediaType")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    size: layer.get("size").and_then(Value::as_u64),
                })
            })
            .collect()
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
                let Ok(rel) = p.strip_prefix(&refs_root) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let Some(reference) = ImageReference::from_refs_rel_path(&rel_str) else {
                    continue;
                };
                if let Some(info) = self.read_stored_ref(reference) {
                    out.push(info);
                }
            }
        }
        out.sort_by_key(|i| i.reference.display());
        Ok(out)
    }

    fn read_stored_ref(&self, reference: ImageReference) -> Option<StoredImageInfo> {
        let m_digest = self.read_ref(&reference)?;
        let m_doc = self.read_json(&m_digest, "manifest").ok()?;
        let c_digest = m_doc
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let c_doc = self
            .read_json(&c_digest, "image config")
            .unwrap_or(Value::Null);
        let layers = m_doc
            .get("layers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let total_layer_bytes = layers.iter().fold(0_u64, |total, l| {
            let size = l.get("size").and_then(Value::as_u64).unwrap_or_else(|| {
                l.get("digest")
                    .and_then(Value::as_str)
                    .and_then(|d| self.blob_path(d).ok())
                    .and_then(|lp| fs::metadata(lp).ok())
                    .map_or(0, |meta| meta.len())
            });
            total.saturating_add(size)
        });
        Some(StoredImageInfo {
            reference,
            manifest_digest: m_digest,
            config_digest: c_digest,
            total_layer_bytes,
            layer_count: layers.len(),
            config: OciRuntimeConfig::from_oci_config_json(&c_doc),
        })
    }
}

/// The digest of a manifest's image configuration.
pub(crate) fn config_digest(manifest: &Value) -> Result<String, String> {
    let digest = manifest
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest missing `config.digest`".to_string())?;
    parse_sha256_hex(digest)?;
    Ok(digest.to_string())
}

fn base_image_for(cfg: &OciRuntimeConfig) -> BaseImage {
    let mut base = BaseImage::new();
    base.env.clone_from(&cfg.env);
    base.entrypoint.clone_from(&cfg.entrypoint);
    base.cmd.clone_from(&cfg.cmd);
    base.workdir.clone_from(&cfg.working_dir);
    base
}
