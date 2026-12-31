//! Unit tests for `runtime_snapshot` envelope codec, integrity checks, compatibility keys,
//! Node CLI restore planning, and safe host file persistence.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::sync::Arc;

use wasmos_abi::{TARGET_ABI_MAJOR, TARGET_ABI_MINOR};
use wasmos_kernel::vfs::BaseImage;

use super::codec::{parse_node_blob_header, sha256_bytes};
use super::compat::{ArcSha256Cache, compute_builder_sha256};
use super::*;

/// Builds a structurally valid synthetic Node.js snapshot blob header + payload bytes.
fn synthetic_node_blob(version: &str, arch: &str, platform: &str, tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x0143_da19_u32.to_le_bytes());
    buf.push(1);
    for s in [version, arch, platform] {
        let len = u64::try_from(s.len()).unwrap_or(0);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
    }
    buf.extend_from_slice(tail);
    buf
}

fn synthetic_snapshot(exe_bytes: &[u8], libc_bytes: &[u8]) -> RuntimeSnapshot {
    let payload = synthetic_node_blob("26.14.0", "arm64", "linux", b"v8-heap-bytes-payload-12345");
    let payload_sha256 = sha256_bytes(&payload);
    let key = RuntimeCompatKey {
        runtime_kind: RuntimeKind::NodeV8StartupSnapshot,
        abi_major: TARGET_ABI_MAJOR,
        abi_minor: TARGET_ABI_MINOR,
        exe_path: "/usr/bin/node".to_string(),
        exe_sha256: sha256_bytes(exe_bytes),
        dso_hashes: vec![("/lib/libc.so".to_string(), sha256_bytes(libc_bytes))],
        guest_arch: NODE_GUEST_ARCH.to_string(),
        runtime_version: "26.14.0".to_string(),
        builder_sha256: compute_builder_sha256(false, b""),
    };
    RuntimeSnapshot::new_verified(key, Arc::from(payload), payload_sha256, 412)
}

#[test]
fn envelope_roundtrip_and_corruption_rejection() {
    let snap = synthetic_snapshot(b"fake-node", b"fake-libc");
    let encoded = snap.to_bytes().unwrap_or_else(|e| panic!("encode: {e}"));
    let decoded = RuntimeSnapshot::from_bytes(&encoded).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(decoded.key(), snap.key());
    assert_eq!(decoded.payload_bytes(), snap.payload_bytes());
    assert_eq!(decoded.payload_sha256(), snap.payload_sha256());
    assert_eq!(decoded.prep_duration_ms(), 412);

    // 1. Bad magic
    let mut bad_magic = encoded.clone();
    if let Some(b) = bad_magic.first_mut() {
        *b ^= 0xFF;
    }
    assert_eq!(
        RuntimeSnapshot::from_bytes(&bad_magic).err(),
        Some(RuntimeSnapshotError::InvalidMagic)
    );

    // 2. Unsupported format version
    let mut bad_ver = encoded.clone();
    if let Some(slice) = bad_ver.get_mut(8..12) {
        slice.copy_from_slice(&99_u32.to_le_bytes());
    }
    assert_eq!(
        RuntimeSnapshot::from_bytes(&bad_ver).err(),
        Some(RuntimeSnapshotError::UnsupportedVersion(99))
    );

    // 3. Bit flip inside header -> IntegrityMismatch
    let mut bad_hdr = encoded.clone();
    if let Some(b) = bad_hdr.get_mut(20) {
        *b ^= 0x01;
    }
    assert_eq!(
        RuntimeSnapshot::from_bytes(&bad_hdr).err(),
        Some(RuntimeSnapshotError::IntegrityMismatch)
    );

    // 4. Bit flip inside payload -> IntegrityMismatch
    let mut bad_payload = encoded.clone();
    if let Some(b) = bad_payload.last_mut() {
        *b ^= 0x80;
    }
    assert_eq!(
        RuntimeSnapshot::from_bytes(&bad_payload).err(),
        Some(RuntimeSnapshotError::IntegrityMismatch)
    );

    // 5. Truncated envelope -> Truncated
    let trunc = encoded.get(..encoded.len().saturating_sub(1)).unwrap_or(&[]);
    assert_eq!(
        RuntimeSnapshot::from_bytes(trunc).err(),
        Some(RuntimeSnapshotError::Truncated)
    );

    // 6. Trailing bytes -> TrailingBytes
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        RuntimeSnapshot::from_bytes(&trailing).err(),
        Some(RuntimeSnapshotError::TrailingBytes)
    );

    // 7. Declared oversized header rejected before reading
    let mut huge_hdr = Vec::new();
    huge_hdr.extend_from_slice(&RUNTIME_SNAPSHOT_MAGIC);
    huge_hdr.extend_from_slice(&RUNTIME_SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    huge_hdr.extend_from_slice(&(1024_u32 * 1024).to_le_bytes());
    assert!(matches!(
        RuntimeSnapshot::from_bytes(&huge_hdr),
        Err(RuntimeSnapshotError::Oversized { .. })
    ));
}

#[test]
fn rejects_non_node_or_wrong_arch_payload_even_with_valid_envelope_sha256() {
    let bad_blob = b"this-is-not-a-node-snapshot-blob-at-all";
    let key = RuntimeCompatKey {
        runtime_kind: RuntimeKind::NodeV8StartupSnapshot,
        abi_major: TARGET_ABI_MAJOR,
        abi_minor: TARGET_ABI_MINOR,
        exe_path: "/usr/bin/node".to_string(),
        exe_sha256: [1; 32],
        dso_hashes: Vec::new(),
        guest_arch: NODE_GUEST_ARCH.to_string(),
        runtime_version: "26.14.0".to_string(),
        builder_sha256: [2; 32],
    };
    let snap = RuntimeSnapshot::new_verified(
        key.clone(),
        Arc::from(bad_blob.as_slice()),
        sha256_bytes(bad_blob),
        0,
    );
    let encoded = snap.to_bytes().unwrap_or_else(|e| panic!("encode: {e}"));
    assert!(matches!(
        RuntimeSnapshot::from_bytes(&encoded),
        Err(RuntimeSnapshotError::InvalidPayload(_))
    ));

    // Wrong arch inside Node header
    let wrong_arch = synthetic_node_blob("26.14.0", "x64", "linux", b"body");
    assert!(matches!(
        parse_node_blob_header(&wrong_arch),
        Err(RuntimeSnapshotError::InvalidPayload(_))
    ));

    // Version mismatch between envelope key and Node blob header
    let mismatched_blob = synthetic_node_blob("26.15.0", "arm64", "linux", b"body");
    let snap_ver = RuntimeSnapshot::new_verified(
        key,
        Arc::from(mismatched_blob.as_slice()),
        sha256_bytes(&mismatched_blob),
        0,
    );
    let enc_ver = snap_ver.to_bytes().unwrap_or_else(|e| panic!("encode: {e}"));
    assert!(matches!(
        RuntimeSnapshot::from_bytes(&enc_ver),
        Err(RuntimeSnapshotError::InvalidPayload(_))
    ));
}

#[test]
fn save_and_load_file_enforces_integrity_permissions_and_rejects_symlinks() {
    let dir = std::env::temp_dir().join(format!(
        "wasmos-rt-snap-unit-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

    let snap = synthetic_snapshot(b"node-bin", b"libc-bin");
    let file_path = dir.join("node.wtsnap");
    snap.save_file(&file_path)
        .unwrap_or_else(|e| panic!("save_file: {e}"));
    let loaded = RuntimeSnapshot::load_file(&file_path)
        .unwrap_or_else(|e| panic!("load_file: {e}"));
    assert_eq!(loaded.key(), snap.key());
    assert_eq!(loaded.payload_bytes(), snap.payload_bytes());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = std::fs::metadata(&file_path)
            .unwrap_or_else(|e| panic!("meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "saved snapshot should be owner-only readable/writable");

        let link_path = dir.join("link.wtsnap");
        symlink(&file_path, &link_path).unwrap_or_else(|e| panic!("symlink: {e}"));
        assert!(matches!(
            RuntimeSnapshot::load_file(&link_path),
            Err(RuntimeSnapshotError::Io(_))
        ));
        assert!(matches!(
            snap.save_file(&link_path),
            Err(RuntimeSnapshotError::Io(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_compat_against_base_detects_all_mismatch_axes() {
    let snap = synthetic_snapshot(b"node-v1", b"libc-v1");
    let mut base = BaseImage::new();
    base.insert_file("/usr/bin/node", 0o755, b"node-v1".to_vec());
    base.insert_file("/lib/libc.so", 0o755, b"libc-v1".to_vec());
    assert!(snap.verify_compatible(&base).is_ok());

    // Modified node binary
    let mut diff_node = base.clone();
    diff_node.insert_file("/usr/bin/node", 0o755, b"node-v2".to_vec());
    assert!(matches!(
        snap.verify_compatible(&diff_node),
        Err(RuntimeSnapshotError::Incompatible(_))
    ));

    // Modified libc shared library
    let mut diff_libc = base.clone();
    diff_libc.insert_file("/lib/libc.so", 0o755, b"libc-v2".to_vec());
    assert!(matches!(
        snap.verify_compatible(&diff_libc),
        Err(RuntimeSnapshotError::Incompatible(_))
    ));

    // Missing node binary
    let empty_base = BaseImage::new();
    assert!(matches!(
        snap.verify_compatible(&empty_base),
        Err(RuntimeSnapshotError::Incompatible(_))
    ));

    // Wrong ABI version
    let mut wrong_abi_key = snap.key().clone();
    wrong_abi_key.abi_minor = TARGET_ABI_MINOR.saturating_add(1);
    assert!(verify_compat_against_base(&wrong_abi_key, &base).is_err());

    // Wrong guest arch
    let mut wrong_arch_key = snap.key().clone();
    wrong_arch_key.guest_arch = "wasm64+rv64".to_string();
    assert!(verify_compat_against_base(&wrong_arch_key, &base).is_err());
}

#[test]
fn plan_node_restore_handles_cli_and_env_edge_cases() {
    let snap = synthetic_snapshot(b"node", b"libc");
    let key = snap.key();
    let argv = |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };
    let empty_env: Vec<String> = Vec::new();

    // Standard eval -> inject
    assert_eq!(
        plan_node_restore(key, "/usr/bin/node", &argv(&["node", "-e", "console.log(42)"]), &empty_env),
        NodeRestorePlan::Inject {
            blob_guest_path: NODE_SNAPSHOT_GUEST_PATH,
            argv: argv(&[
                "node",
                "--snapshot-blob=/.wasmos/runtime-snapshot.blob",
                "-e",
                "console.log(42)",
            ]),
        }
    );

    // Script followed by `--version` -> `--version` belongs to script, MUST inject!
    assert!(matches!(
        plan_node_restore(key, "/usr/bin/node", &argv(&["/usr/bin/node", "app.js", "--version"]), &empty_env),
        NodeRestorePlan::Inject { .. }
    ));

    // `-e` argument containing `--version` -> value of `-e`, MUST inject!
    assert!(matches!(
        plan_node_restore(key, "/usr/bin/node", &argv(&["/usr/bin/node", "-e", "--version"]), &empty_env),
        NodeRestorePlan::Inject { .. }
    ));

    // `--` terminates Node flags -> `--version` is script filename, MUST inject!
    assert!(matches!(
        plan_node_restore(key, "/usr/bin/node", &argv(&["/usr/bin/node", "--", "--version"]), &empty_env),
        NodeRestorePlan::Inject { .. }
    ));

    // Leading non-V8 flags -> bypass
    for flag in ["-v", "--version", "-h", "--help", "--v8-options", "--completion-bash"] {
        assert_eq!(
            plan_node_restore(key, "/usr/bin/node", &argv(&["/usr/bin/node", flag]), &empty_env),
            NodeRestorePlan::Bypass { reason: "no_v8_init_flag" },
            "flag {flag}"
        );
    }

    // Explicit user snapshot flags -> bypass
    for args in [
        &["/usr/bin/node", "--snapshot-blob", "/my.blob", "app.js"][..],
        &["/usr/bin/node", "--snapshot-blob=/my.blob", "app.js"][..],
        &["/usr/bin/node", "--build-snapshot", "builder.js"][..],
        &["/usr/bin/node", "--build-snapshot-config=/cfg.json"][..],
    ] {
        assert_eq!(
            plan_node_restore(key, "/usr/bin/node", &argv(args), &empty_env),
            NodeRestorePlan::Bypass { reason: "user_snapshot_flag" },
        );
    }

    // NODE_OPTIONS carrying a snapshot flag -> bypass
    assert_eq!(
        plan_node_restore(
            key,
            "/usr/bin/node",
            &argv(&["/usr/bin/node", "-e", "1"]),
            &argv(&["NODE_OPTIONS=--max-old-space-size=256 --snapshot-blob=/x.blob"]),
        ),
        NodeRestorePlan::Bypass { reason: "user_node_options_snapshot" }
    );

    // Different executable -> bypass
    assert_eq!(
        plan_node_restore(key, "/bin/sh", &argv(&["/bin/sh", "-c", "echo hi"]), &empty_env),
        NodeRestorePlan::Bypass { reason: "different_executable" }
    );
}

#[test]
fn arc_sha256_cache_hits_same_arc_and_recomputes_different_arc() {
    let cache = ArcSha256Cache::default();
    let a: Arc<[u8]> = Arc::from(b"binary-one".as_slice());
    let b: Arc<[u8]> = Arc::from(b"binary-two".as_slice());
    let h1 = cache.sha256(&a);
    let h1_again = cache.sha256(&a);
    let h2 = cache.sha256(&b);
    assert_eq!(h1, sha256_bytes(b"binary-one"));
    assert_eq!(h1, h1_again);
    assert_eq!(h2, sha256_bytes(b"binary-two"));
    assert_ne!(h1, h2);
}
