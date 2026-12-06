//! `wasmos-oci`: Spec-compliant multi-layer OCI v1.1 & Docker v2 Schema 2 image store,
//! `docker save` / `oci-archive` loader, layer whiteout unpacker, and dependency-inverted
//! OCI Distribution v2 registry client.
//!
//! Store layout (`$WASMOS_HOME` or `.wasmos`):
//! - `oci-layout`: `{"imageLayoutVersion":"1.0.0"}`
//! - `blobs/sha256/<64-hex>`: content-addressed manifests, image configs, and layer tarballs
//! - `refs/<registry>/<repository>/<tag>`: manifest digest (`sha256:<64-hex>`)

pub mod config;
pub mod layer;
pub mod reference;
pub mod registry;
pub mod store;
pub mod transport;

use sha2::{Digest, Sha256};

pub use config::{OciRuntimeConfig, StoredImageInfo};
pub use layer::BaseImageLayerExt;
pub use reference::ImageReference;
pub use registry::RegistryClient;
pub use store::ImageStore;
pub use transport::{
    HttpRequest, HttpResponse, MockReply, MockTransport, RegistryTransport, UreqTransport,
};

/// Validates and strips the `sha256:` prefix from a 64-hex-character SHA-256 digest string.
pub fn parse_sha256_hex(digest: &str) -> Result<&str, String> {
    match digest.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(hex),
        _ => Err(format!("invalid sha256 digest `{digest}`")),
    }
}

/// Verifies that `bytes` hashes to `expected_digest` (`sha256:<64-hex>`).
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

/// Computes the lowercase 64-hex-character SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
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
    use std::collections::BTreeMap;

    use serde_json::json;
    use wasmos_kernel::budget::MemoryBudget;
    use wasmos_kernel::vfs::{ProcView, Vfs};

    use crate::config::{OCI_CONFIG_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE};
    use crate::{sha256_hex, ImageStore, MockTransport, OciRuntimeConfig};

    #[test]
    fn pulls_multi_layer_oci_image_with_whiteouts() {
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
        let cfg_bytes =
            serde_json::to_vec(&cfg.to_oci_config_value(&[l1_dig.clone(), l2_dig.clone()]))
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

        let mock = MockTransport::new();
        mock.add_ok(
            "http://127.0.0.1:5000/v2/submilli/test/manifests/v1",
            OCI_MANIFEST_MEDIA_TYPE,
            manifest_bytes,
        );
        mock.add_ok(
            format!("http://127.0.0.1:5000/v2/submilli/test/blobs/{cfg_dig}"),
            OCI_CONFIG_MEDIA_TYPE,
            cfg_bytes,
        );
        mock.add_ok(
            format!("http://127.0.0.1:5000/v2/submilli/test/blobs/{l1_dig}"),
            OCI_LAYER_TAR_MEDIA_TYPE,
            layer1,
        );
        mock.add_ok(
            format!("http://127.0.0.1:5000/v2/submilli/test/blobs/{l2_dig}"),
            OCI_LAYER_TAR_MEDIA_TYPE,
            layer2,
        );

        let tmp_dir =
            std::env::temp_dir().join(format!("wasmos_oci_pull_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let store = ImageStore::new(&tmp_dir);
        let ref_str = "127.0.0.1:5000/submilli/test:v1";
        let pulled = store.pull_with_transport(ref_str, &mock, &mut |_| {});
        assert!(pulled.is_ok(), "pull failed: {pulled:?}");

        let loaded = store.load(ref_str);
        assert!(loaded.is_ok(), "load failed: {:?}", loaded.as_ref().err());
        if let Ok((base_img, _, _)) = loaded {
            let vfs = Vfs::from_base_image(&base_img, MemoryBudget::new(16 << 20));
            let empty_view = ProcView {
                current_pid: 1,
                current_tid: 1,
                mounts: Default::default(),
                vcpu_count: 1,
                mem_total_bytes: 16 << 20,
                mem_used_bytes: 0,
                mem_oom_count: 0,
                mem_oom_kill_count: 0,
                pids_max: wasmos_kernel::state::DEFAULT_PIDS_MAX,
                pids_current: 1,
                pids_max_events: 0,
                uptime_ticks: 0,
                boot_time_secs: 0,
                procs: BTreeMap::new(),
            };
            assert_eq!(
                vfs.read_all("/a.txt", &empty_view).ok().as_deref(),
                Some(b"layer1\n".as_slice())
            );
            assert_eq!(
                vfs.read_all("/b.txt", &empty_view).ok().as_deref(),
                Some(b"layer2\n".as_slice())
            );
            assert!(
                vfs.read_all("/gone.txt", &empty_view).is_err(),
                "whiteout must remove /gone.txt"
            );
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn imports_rootfs_tar_tags_lists_and_loads_docker_save_archive() {
        let tmp_dir =
            std::env::temp_dir().join(format!("wasmos_oci_local_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let store = ImageStore::new(&tmp_dir);

        let mut rootfs_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut rootfs_tar);
            let mut h = tar::Header::new_gnu();
            h.set_size(6);
            h.set_mode(0o644);
            h.set_cksum();
            assert!(b.append_data(&mut h, "hello.txt", b"world\n".as_slice()).is_ok());
            assert!(b.finish().is_ok());
        }
        let cfg = OciRuntimeConfig {
            working_dir: "/work".to_string(),
            cmd: vec!["/bin/sh".to_string()],
            ..OciRuntimeConfig::default()
        };
        assert!(store.import_rootfs_archive("local/app:v1", &rootfs_tar, cfg).is_ok());
        assert!(store.has_reference("local/app:v1"));
        assert!(store.tag("local/app:v1", "local/app:v2").is_ok());
        assert!(store.has_reference("local/app:v2"));
        assert_eq!(store.list().as_ref().map(Vec::len), Ok(2));

        let loaded = store.load("local/app:v2");
        assert!(loaded.is_ok());
        if let Ok((_base, rcfg, _)) = loaded {
            assert_eq!(rcfg.working_dir, "/work");
            assert_eq!(rcfg.cmd, vec!["/bin/sh".to_string()]);
        }

        let docker_cfg = serde_json::to_vec(&OciRuntimeConfig::default().to_oci_config_value(&[]))
            .unwrap_or_default();
        let docker_manifest = serde_json::to_vec(&json!([{
            "Config": "config.json",
            "RepoTags": ["ghcr.io/org/saved:1.0"],
            "Layers": ["layer.tar"]
        }]))
        .unwrap_or_default();
        let mut save_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut save_tar);
            for (name, data) in [
                ("config.json", docker_cfg.as_slice()),
                ("layer.tar", rootfs_tar.as_slice()),
                ("manifest.json", docker_manifest.as_slice()),
            ] {
                let mut h = tar::Header::new_gnu();
                h.set_size(u64::try_from(data.len()).unwrap_or(0));
                h.set_mode(0o644);
                h.set_cksum();
                assert!(b.append_data(&mut h, name, data).is_ok());
            }
            assert!(b.finish().is_ok());
        }
        let tags = store.load_oci_or_docker_archive(&save_tar);
        assert_eq!(tags, Ok(vec!["ghcr.io/org/saved:1.0".to_string()]));
        assert!(store.has_reference("ghcr.io/org/saved:1.0"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
