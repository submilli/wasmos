//! Images from archives on disk (`docs/arch.md` §13.6): a rootfs `.tar`, `.tar.gz` or
//! `.tar.zst` imported as a one-layer image, and a `docker save` or `oci-archive` tarball
//! loaded whole. Both are streamed: each file of the archive goes straight to a staged file
//! of the store, hashed as it is written, and is committed as a blob only if an image
//! refers to it. Nothing holds an archive, or a layer of it, in memory.

use std::collections::BTreeMap;
use std::io::{self, BufReader, Read};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_json::{json, Value};

use crate::config::{build_oci_manifest_bytes, OciRuntimeConfig, StoredImageInfo};
use crate::config::{OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE};
use crate::ingest::{HashingReader, Staged};
use crate::layer::{check_tar, Compression};
use crate::limits::{format_bytes, CapState, CappedReader};
use crate::reference::ImageReference;
use crate::store::ImageStore;

/// Files one `docker save` or `oci-archive` tarball may hold: each is staged on disk until
/// the archive has been read.
pub const MAX_ARCHIVE_FILES: usize = 4096;

/// A file of an archive, once it has been read.
struct ArchiveFile {
    staged: Option<Staged>,
    digest: String,
    len: u64,
    compression: Compression,
}

impl ImageStore {
    /// Imports a raw rootfs `.tar`, `.tar.gz`, or `.tar.zst` into the OCI store as a 1-layer
    /// `linux/wasm64` image. The layer is stored gzip-compressed: a gzip archive as it is,
    /// any other compressed on the way in.
    pub fn import_rootfs_archive<R: Read>(
        &self,
        image_ref: &str,
        archive: R,
        runtime_cfg: OciRuntimeConfig,
    ) -> Result<StoredImageInfo, String> {
        let parsed_ref = ImageReference::parse(image_ref)?;
        self.ensure_layout()?;
        let max_layer = self.limits.max_layer_bytes;
        let mut src = BufReader::new(archive);
        let compression = Compression::sniff_reader("", &mut src)?;

        let mut staged = Staged::create(&self.root)?;
        if compression == Compression::Gzip {
            io::copy(&mut src.take(max_layer.saturating_add(1)), &mut staged)
                .map_err(|e| format!("import rootfs: {e}"))?;
        } else {
            let state = CapState::default();
            let mut raw = CappedReader::new(
                compression.decoder(src)?,
                self.limits.max_unpacked_bytes,
                &state,
            );
            let mut enc = GzEncoder::new(staged, flate2::Compression::default());
            let copied = io::copy(&mut raw, &mut enc);
            if state.exceeded() {
                return Err(self.limits.unpack_budget().exceeded());
            }
            copied.map_err(|e| format!("import rootfs: {e}"))?;
            staged = enc.finish().map_err(|e| format!("import rootfs: {e}"))?;
        }
        if staged.len() > max_layer {
            return Err(format!(
                "rootfs layer is more than {} (ImageLimits::max_layer_bytes)",
                format_bytes(max_layer)
            ));
        }

        // The layer's tar stream: checked, and hashed for its `diff_id`.
        let mut tar = HashingReader::new(GzDecoder::new(BufReader::new(staged.reopen()?)));
        check_tar(&mut tar, &mut self.limits.unpack_budget())
            .map_err(|e| format!("import rootfs: {e}"))?;
        let diff_id = tar.digest()?;

        let layer_size = staged.len();
        let layer_digest = self.commit_blob(staged)?;
        let config_val = runtime_cfg.to_oci_config_value(&[diff_id]);
        let config_bytes = serde_json::to_vec_pretty(&config_val).map_err(|e| e.to_string())?;
        let config_digest = self.write_blob(&config_bytes)?;
        let layers = [
            json!({ "mediaType": OCI_LAYER_GZIP_MEDIA_TYPE, "digest": layer_digest, "size": layer_size }),
        ];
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
    pub fn load_oci_or_docker_archive<R: Read>(&self, archive: R) -> Result<Vec<String>, String> {
        self.ensure_layout()?;
        let mut files = self.stage_archive(archive)?;
        let mut loaded = Vec::new();

        if files.contains_key("index.json") {
            let index: Value = self.archive_json(&mut files, "index.json")?;
            let blob_names: Vec<String> = files
                .keys()
                .filter(|k| k.starts_with("blobs/sha256/"))
                .cloned()
                .collect();
            for name in blob_names {
                let digest = self.commit_archive_file(&mut files, &name)?.0;
                let named = name.replacen("blobs/sha256/", "sha256:", 1);
                if digest != named {
                    return Err(format!("archive blob `{name}` hashes to {digest}"));
                }
            }
            for m in index
                .get("manifests")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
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

        if files.contains_key("manifest.json") {
            let items: Value = self.archive_json(&mut files, "manifest.json")?;
            for item in items.as_array().into_iter().flatten() {
                let Some(cfg_path) = item.get("Config").and_then(Value::as_str) else {
                    continue;
                };
                let cfg_name = clean_name(cfg_path);
                let cfg_bytes = self.archive_bytes(&mut files, &cfg_name)?;
                let config_digest = self.write_blob(&cfg_bytes)?;

                let mut layer_descs = Vec::new();
                for lp in item
                    .get("Layers")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    let (digest, len, compression) =
                        self.commit_archive_file(&mut files, &clean_name(lp))?;
                    let media = if compression == Compression::Gzip {
                        OCI_LAYER_GZIP_MEDIA_TYPE
                    } else {
                        OCI_LAYER_TAR_MEDIA_TYPE
                    };
                    layer_descs.push(json!({ "mediaType": media, "digest": digest, "size": len }));
                }
                if layer_descs.len() > self.limits.max_layers {
                    return Err(format!(
                        "archive image has more than {} layers (ImageLimits::max_layers)",
                        self.limits.max_layers
                    ));
                }
                let m_bytes =
                    build_oci_manifest_bytes(&config_digest, cfg_bytes.len(), &layer_descs)?;
                let m_digest = self.write_blob(&m_bytes)?;
                let tags = item
                    .get("RepoTags")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten();
                for parsed in tags
                    .filter_map(Value::as_str)
                    .filter_map(|t| ImageReference::parse(t).ok())
                {
                    self.write_ref(&parsed, &m_digest)?;
                    let disp = parsed.display();
                    if !loaded.contains(&disp) {
                        loaded.push(disp);
                    }
                }
                if loaded.is_empty() {
                    loaded.push(m_digest);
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

    /// Reads every regular file of the archive into a staged file, within the limits.
    fn stage_archive<R: Read>(&self, archive: R) -> Result<BTreeMap<String, ArchiveFile>, String> {
        let limits = &self.limits;
        let mut files = BTreeMap::new();
        let mut total = 0_u64;
        let mut outer = tar::Archive::new(archive);
        for entry_res in outer.entries().map_err(|e| e.to_string())? {
            let mut entry = entry_res.map_err(|e| e.to_string())?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            if entry.path_bytes().len() > limits.max_path_bytes {
                return Err(format!(
                    "archive has a path longer than {} bytes (ImageLimits::max_path_bytes)",
                    limits.max_path_bytes
                ));
            }
            let name = clean_name(&entry.path().map_err(|e| e.to_string())?.to_string_lossy());
            let size = entry.size();
            total = total.saturating_add(size);
            if size > limits.max_layer_bytes || total > limits.max_image_bytes {
                return Err(format!(
                    "archive file `{name}` is {}; one file may be {} (ImageLimits::max_layer_bytes) and all {} (max_image_bytes)",
                    format_bytes(size),
                    format_bytes(limits.max_layer_bytes),
                    format_bytes(limits.max_image_bytes)
                ));
            }
            if files.len() >= MAX_ARCHIVE_FILES && !files.contains_key(&name) {
                return Err(format!("archive has more than {MAX_ARCHIVE_FILES} files"));
            }
            let mut staged = Staged::create(&self.root)?;
            io::copy(&mut (&mut entry).take(size), &mut staged)
                .map_err(|e| format!("read archive `{name}`: {e}"))?;
            let mut head = [0_u8; 4];
            let n = staged
                .reopen()?
                .read(&mut head)
                .map_err(|e| e.to_string())?;
            let compression = Compression::sniff("", head.get(..n).unwrap_or_default());
            let (digest, len) = (staged.digest(), staged.len());
            files.insert(
                name,
                ArchiveFile {
                    staged: Some(staged),
                    digest,
                    len,
                    compression,
                },
            );
        }
        Ok(files)
    }

    /// Commits a file of the archive as a blob, once, and returns its digest, size and
    /// compression.
    fn commit_archive_file(
        &self,
        files: &mut BTreeMap<String, ArchiveFile>,
        name: &str,
    ) -> Result<(String, u64, Compression), String> {
        let file = files
            .get_mut(name)
            .ok_or_else(|| format!("archive missing `{name}`"))?;
        if let Some(staged) = file.staged.take() {
            let dst = self.blob_path(&file.digest)?;
            if !dst.is_file() {
                staged.commit(&dst)?;
            }
        }
        Ok((file.digest.clone(), file.len, file.compression))
    }

    /// A small file of the archive, read whole; it is not made a blob by being read.
    fn archive_bytes(
        &self,
        files: &mut BTreeMap<String, ArchiveFile>,
        name: &str,
    ) -> Result<Vec<u8>, String> {
        let file = files
            .get_mut(name)
            .ok_or_else(|| format!("archive missing `{name}`"))?;
        let max = self.limits.max_document_bytes;
        if file.len > max {
            return Err(format!(
                "archive `{name}` is larger than {max} bytes (ImageLimits::max_document_bytes)"
            ));
        }
        let bytes = match file.staged.as_mut() {
            Some(staged) => {
                let mut out = Vec::new();
                staged
                    .reopen()?
                    .take(max)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("read archive `{name}`: {e}"))?;
                out
            }
            None => self.read_document(&file.digest, name)?,
        };
        crate::verify_digest(&bytes, &file.digest)?;
        Ok(bytes)
    }

    fn archive_json(
        &self,
        files: &mut BTreeMap<String, ArchiveFile>,
        name: &str,
    ) -> Result<Value, String> {
        let bytes = self.archive_bytes(files, name)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("archive `{name}`: {e}"))
    }
}

fn clean_name(path: &str) -> String {
    path.trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

#[cfg(test)]
#[path = "archive_tests.rs"]
mod tests;
