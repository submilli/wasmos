//! End-to-end CLI tests verifying that independent `wasmos run` processes reuse the on-disk
//! unpacked OCI image cache without re-unpacking layers, honor retagging, and keep guest writes
//! private between runs.

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmos_oci::{ImageStore, OciRuntimeConfig};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wcli-uc-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wasmos_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wasmos"))
}

fn busybox_tar_with_marker(marker: &str) -> Vec<u8> {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let wasm = fs::read(&fixture).unwrap_or_else(|e| panic!("read {}: {e}", fixture.display()));
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(u64::try_from(wasm.len()).unwrap_or(0));
        hdr.set_mode(0o755);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "bin/busybox", wasm.as_slice())
            .unwrap_or_else(|e| panic!("tar busybox: {e}"));
        for applet in ["sh", "cat", "echo", "test"] {
            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            shdr.set_cksum();
            builder
                .append_link(&mut shdr, format!("bin/{applet}"), "/bin/busybox")
                .unwrap_or_else(|e| panic!("tar symlink {applet}: {e}"));
        }
        let mbytes = marker.as_bytes();
        let mut mhdr = tar::Header::new_gnu();
        mhdr.set_size(u64::try_from(mbytes.len()).unwrap_or(0));
        mhdr.set_mode(0o644);
        mhdr.set_cksum();
        builder
            .append_data(&mut mhdr, "etc/marker", mbytes)
            .unwrap_or_else(|e| panic!("tar marker: {e}"));
        builder.finish().unwrap_or_else(|e| panic!("tar finish: {e}"));
    }
    tar_bytes
}

fn remove_layer_blobs(store_dir: &Path, reference: &str) {
    let store = ImageStore::new(store_dir);
    let digest = store
        .manifest_digest(reference)
        .unwrap_or_else(|e| panic!("manifest_digest: {e}"));
    let hex = digest
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("bad digest {digest}"));
    let raw = fs::read(store_dir.join("blobs/sha256").join(hex))
        .unwrap_or_else(|e| panic!("read manifest: {e}"));
    let doc: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse manifest: {e}"));
    for layer in doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(ld) = layer.get("digest").and_then(serde_json::Value::as_str) {
            if let Some(lhex) = ld.strip_prefix("sha256:") {
                fs::remove_file(store_dir.join("blobs/sha256").join(lhex))
                    .unwrap_or_else(|e| panic!("remove layer {lhex}: {e}"));
            }
        }
    }
}

#[test]
fn independent_cli_invocations_reuse_unpacked_image_without_unpacking_and_stay_isolated() {
    let wd = WorkDir::new("reuse");
    let store_dir = wd.path().join("store");
    let store = ImageStore::new(&store_dir);
    let cfg = OciRuntimeConfig {
        env: vec!["PATH=/bin".to_string(), "CLI_TAG=v1".to_string()],
        working_dir: "/".to_string(),
        cmd: vec!["/bin/sh".to_string()],
        ..OciRuntimeConfig::default()
    };
    store
        .import_rootfs_archive("local/clibox:live", &busybox_tar_with_marker("v1")[..], cfg)
        .unwrap_or_else(|e| panic!("import v1: {e}"));

    // Invocation #1 (cold): mutates `/etc/marker` and populates the on-disk unpacked cache.
    let out1 = Command::new(wasmos_bin())
        .args([
            "--store-dir",
            &store_dir.to_string_lossy(),
            "run",
            "--rm",
            "--no-daemon",
            "--no-cache",
            "--network",
            "none",
            "--pull",
            "never",
            "local/clibox:live",
            "/bin/sh",
            "-c",
            "echo mutated > /etc/marker && echo $CLI_TAG:$(cat /etc/marker)",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run 1: {e}"));
    assert!(
        out1.status.success(),
        "run 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out1.stdout), "v1:mutated\n");
    assert_eq!(store.unpacked_cache_stats().entries, 1);

    // Remove the compressed layer blob: invocation #2 MUST hit the unpacked cache without unpacking.
    remove_layer_blobs(&store_dir, "local/clibox:live");

    let out2 = Command::new(wasmos_bin())
        .args([
            "--store-dir",
            &store_dir.to_string_lossy(),
            "run",
            "--rm",
            "--no-daemon",
            "--no-cache",
            "--network",
            "none",
            "--pull",
            "never",
            "local/clibox:live",
            "/bin/sh",
            "-c",
            "echo $CLI_TAG:$(cat /etc/marker)",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run 2: {e}"));
    assert!(
        out2.status.success(),
        "run 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out2.stdout),
        "v1:v1\n",
        "invocation 2 must reuse cached base image without seeing invocation 1's writes"
    );

    // Retag `local/clibox:live` to v2 and run invocation #3: must see v2, not stale v1.
    let cfg_v2 = OciRuntimeConfig {
        env: vec!["PATH=/bin".to_string(), "CLI_TAG=v2".to_string()],
        working_dir: "/".to_string(),
        cmd: vec!["/bin/sh".to_string()],
        ..OciRuntimeConfig::default()
    };
    store
        .import_rootfs_archive("local/clibox:v2", &busybox_tar_with_marker("v2")[..], cfg_v2)
        .unwrap_or_else(|e| panic!("import v2: {e}"));
    store
        .tag("local/clibox:v2", "local/clibox:live")
        .unwrap_or_else(|e| panic!("retag: {e}"));

    let out3 = Command::new(wasmos_bin())
        .args([
            "--store-dir",
            &store_dir.to_string_lossy(),
            "run",
            "--rm",
            "--no-daemon",
            "--no-cache",
            "--network",
            "none",
            "--pull",
            "never",
            "local/clibox:live",
            "/bin/sh",
            "-c",
            "echo $CLI_TAG:$(cat /etc/marker)",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run 3: {e}"));
    assert!(
        out3.status.success(),
        "run 3 failed: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out3.stdout), "v2:v2\n");
}
