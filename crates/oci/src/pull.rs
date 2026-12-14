//! Pulling an image from a registry into the store (`docs/arch.md` §13.6). Every document
//! and blob is checked against its digest and the store's [`ImageLimits`]; a layer's size
//! is checked from its descriptor before it is requested, and its body is cut off there.
//! Layers are downloaded a few at a time, each straight to a staged file, and each blob is
//! downloaded once however many pulls want it at the same time.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use serde_json::Value;

use crate::config::{select_wasm64_manifest, OciRuntimeConfig, StoredImageInfo, INDEX_TYPES};
use crate::ingest::{BlobLock, Staged};
use crate::limits::format_bytes;
use crate::reference::ImageReference;
use crate::registry::RegistryClient;
use crate::store::{config_digest, ImageStore, LayerDesc};
use crate::transport::{RegistryTransport, UreqTransport};
use crate::{parse_sha256_hex, sha256_hex, verify_digest};

impl ImageStore {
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
        let client = RegistryClient::new(&parsed, transport).with_limits(&self.limits);

        progress(&format!("Pulling {} ...", parsed.display()));
        let (media_type, body) = client.fetch_manifest(&parsed.tag)?;
        if parsed.tag.starts_with("sha256:") {
            verify_digest(&body, &parsed.tag)?;
        }

        let body_json: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let (manifest_digest, manifest_bytes, manifest_doc) = if INDEX_TYPES
            .contains(&media_type.as_str())
            || body_json
                .get("manifests")
                .and_then(Value::as_array)
                .is_some()
        {
            let wasm64_digest = select_wasm64_manifest(&body_json).ok_or_else(|| {
                format!(
                    "`{}` manifest index has no `linux/wasm64` image",
                    parsed.display()
                )
            })?;
            let (_, sub_bytes) = client.fetch_manifest(&wasm64_digest)?;
            verify_digest(&sub_bytes, &wasm64_digest)?;
            let sub_doc: Value = serde_json::from_slice(&sub_bytes).map_err(|e| e.to_string())?;
            (wasm64_digest, sub_bytes, sub_doc)
        } else {
            (format!("sha256:{}", sha256_hex(&body)), body, body_json)
        };

        let config_digest = config_digest(&manifest_doc)?;
        let config_bytes = client.fetch_document(&format!("blobs/{config_digest}"), "*/*")?;
        verify_digest(&config_bytes, &config_digest)?;
        let config_doc: Value = serde_json::from_slice(&config_bytes).map_err(|e| e.to_string())?;
        let runtime_cfg = OciRuntimeConfig::from_oci_config_json(&config_doc);
        runtime_cfg.ensure_wasm64_platform(&parsed.display())?;

        let layers = self.manifest_layers(&manifest_doc)?;
        let total_layer_bytes = self.check_layer_sizes(&layers)?;
        self.fetch_layers(&client, &layers, progress)?;

        let _ = self.write_blob(&config_bytes)?;
        let _ = self.write_blob(&manifest_bytes)?;
        self.write_ref(&parsed, &manifest_digest)?;
        progress(&format!("Digest: {manifest_digest}"));

        Ok(StoredImageInfo {
            reference: parsed,
            manifest_digest,
            config_digest,
            total_layer_bytes,
            layer_count: layers.len(),
            config: runtime_cfg,
        })
    }

    /// Checks every layer's declared size, and their sum, before anything is downloaded.
    fn check_layer_sizes(&self, layers: &[LayerDesc]) -> Result<u64, String> {
        let mut total = 0_u64;
        for layer in layers {
            let size = layer
                .size
                .ok_or_else(|| format!("layer {} has no `size` in the manifest", layer.digest))?;
            if size > self.limits.max_layer_bytes {
                return Err(format!(
                    "layer {} is {}, more than {} (ImageLimits::max_layer_bytes)",
                    layer.digest,
                    format_bytes(size),
                    format_bytes(self.limits.max_layer_bytes)
                ));
            }
            total = total.saturating_add(size);
        }
        if total > self.limits.max_image_bytes {
            return Err(format!(
                "image layers are {}, more than {} (ImageLimits::max_image_bytes)",
                format_bytes(total),
                format_bytes(self.limits.max_image_bytes)
            ));
        }
        Ok(total)
    }

    /// Downloads the layers not in the store yet, [`ImageLimits::parallel_downloads`] at a
    /// time. The first failure stops the others from starting another layer.
    fn fetch_layers(
        &self,
        client: &RegistryClient<'_>,
        layers: &[LayerDesc],
        progress: &mut dyn FnMut(&str),
    ) -> Result<(), String> {
        let workers = self.limits.parallel_downloads.clamp(1, layers.len().max(1));
        let next = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<String>();
        thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    let (tx, next, failed) = (tx.clone(), &next, &failed);
                    scope.spawn(move || -> Result<(), String> {
                        while !failed.load(Ordering::Acquire) {
                            let idx = next.fetch_add(1, Ordering::AcqRel);
                            let Some(layer) = layers.get(idx) else {
                                return Ok(());
                            };
                            let step = format!("[{}/{}]", idx.saturating_add(1), layers.len());
                            if let Err(e) = self.fetch_layer(client, layer, &step, &tx) {
                                failed.store(true, Ordering::Release);
                                return Err(e);
                            }
                        }
                        Ok(())
                    })
                })
                .collect();
            drop(tx);
            for line in rx {
                progress(&line);
            }
            // Every thread is joined: a scope whose thread panicked unjoined panics itself.
            let mut first = Ok(());
            for handle in handles {
                let result = handle
                    .join()
                    .unwrap_or_else(|_| Err("a layer download panicked".to_string()));
                first = first.and(result);
            }
            first
        })
    }

    fn fetch_layer(
        &self,
        client: &RegistryClient<'_>,
        layer: &LayerDesc,
        step: &str,
        tx: &mpsc::Sender<String>,
    ) -> Result<(), String> {
        let hex = parse_sha256_hex(&layer.digest)?;
        let short = hex.get(..12).unwrap_or(hex);
        let dst = self.blob_path(&layer.digest)?;
        let say = |what: &str| {
            let _ = tx.send(format!("  {step} {short}: {what}"));
        };
        if dst.is_file() {
            say("Already exists");
            return Ok(());
        }
        // Another pull may be fetching the same blob; it is fetched once, by whoever locks
        // it first, and the others find it in the store.
        let lock = BlobLock::acquire(&self.root, hex)?;
        if dst.is_file() {
            lock.release_committed();
            say("Already exists");
            return Ok(());
        }
        say("Downloading...");
        let size = layer.size.unwrap_or(0);
        let resp = client.open_blob(&layer.digest)?;
        let mut staged = Staged::create(&self.root)?;
        io::copy(&mut resp.body.take(size.saturating_add(1)), &mut staged)
            .map_err(|e| format!("download layer {}: {e}", layer.digest))?;
        if staged.len() != size {
            let how = if staged.len() > size {
                "longer"
            } else {
                "shorter"
            };
            return Err(format!(
                "layer {} is {how} than the {size} bytes its descriptor says",
                layer.digest
            ));
        }
        let actual = staged.digest();
        if actual != layer.digest {
            return Err(format!(
                "SHA-256 mismatch for blob {}: got {actual}",
                layer.digest
            ));
        }
        staged.commit(&dst)?;
        lock.release_committed();
        say("Pull complete");
        Ok(())
    }
}

#[cfg(test)]
#[path = "pull_tests.rs"]
mod tests;
