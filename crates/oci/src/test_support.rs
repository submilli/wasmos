//! Images, registries and stores for the crate's tests.

#![allow(clippy::panic)]

use std::path::PathBuf;

use serde_json::json;

use crate::config::{OCI_CONFIG_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE};
use crate::{sha256_hex, MockTransport, OciRuntimeConfig};

/// Where the test registry serves `submilli/test`.
pub(crate) const REPO: &str = "http://127.0.0.1:5000/v2/submilli/test";
pub(crate) const REF: &str = "127.0.0.1:5000/submilli/test:v1";

pub(crate) fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub(crate) fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for &(name, data) in files {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(u64::try_from(data.len()).unwrap_or(0));
        hdr.set_mode(0o644);
        hdr.set_cksum();
        let _ = builder.append_data(&mut hdr, name, data);
    }
    builder.into_inner().unwrap_or_default()
}

/// An image: its configuration, layers, and the manifest that lists them.
pub(crate) struct TestImage {
    pub(crate) config: Vec<u8>,
    pub(crate) layers: Vec<Vec<u8>>,
    pub(crate) manifest: Vec<u8>,
}

impl TestImage {
    pub(crate) fn new(layers: Vec<Vec<u8>>) -> Self {
        let sizes = layers
            .iter()
            .map(|l| Some(u64::try_from(l.len()).unwrap_or(0)))
            .collect::<Vec<_>>();
        Self::with_sizes(layers, &sizes)
    }

    /// An image whose manifest says each layer is the size given (none: no `size`).
    pub(crate) fn with_sizes(layers: Vec<Vec<u8>>, sizes: &[Option<u64>]) -> Self {
        let digests: Vec<String> = layers.iter().map(|l| digest_of(l)).collect();
        let config = serde_json::to_vec(&OciRuntimeConfig::default().to_oci_config_value(&digests))
            .unwrap_or_default();
        let descs: Vec<_> = digests
            .iter()
            .zip(sizes)
            .map(|(d, size)| match size {
                Some(size) => {
                    json!({ "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": d, "size": size })
                }
                None => json!({ "mediaType": OCI_LAYER_TAR_MEDIA_TYPE, "digest": d }),
            })
            .collect();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": { "mediaType": OCI_CONFIG_MEDIA_TYPE, "digest": digest_of(&config), "size": config.len() },
            "layers": descs,
        }))
        .unwrap_or_default();
        Self {
            config,
            layers,
            manifest,
        }
    }

    pub(crate) fn layer_url(&self, idx: usize) -> String {
        let layer = self
            .layers
            .get(idx)
            .unwrap_or_else(|| panic!("no layer {idx}"));
        format!("{REPO}/blobs/{}", digest_of(layer))
    }

    /// Serves the image as `submilli/test:v1`.
    pub(crate) fn serve(&self, mock: &MockTransport) {
        mock.add_ok(
            format!("{REPO}/manifests/v1"),
            OCI_MANIFEST_MEDIA_TYPE,
            self.manifest.clone(),
        );
        mock.add_ok(
            format!("{REPO}/blobs/{}", digest_of(&self.config)),
            OCI_CONFIG_MEDIA_TYPE,
            self.config.clone(),
        );
        for (idx, layer) in self.layers.iter().enumerate() {
            mock.add_ok(self.layer_url(idx), OCI_LAYER_TAR_MEDIA_TYPE, layer.clone());
        }
    }
}

/// An empty directory of its own for one test.
pub(crate) fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wasmos-oci-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The files left in `dir/sub`: none in `ingest/` after a pull or load, failed or not.
pub(crate) fn files_in(dir: &std::path::Path, sub: &str) -> usize {
    std::fs::read_dir(dir.join(sub))
        .map(Iterator::count)
        .unwrap_or(0)
}
