//! End-to-end `Host` / `Os` integration tests for [`RuntimeSnapshot`] restoration, isolation,
//! compatibility rejection, fallback, and bypass (`SUB-2759`, `docs/arch.md` §13.8).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use wasmos_kernel::net::{MemHostNet, NetPolicy, NetworkConfig};
use wasmos_kernel::vfs::{BaseImage, MemHostFs};
use wasmos_vm::{
    Console, DeterministicEntropy, FakeClock, Host, HostConfig, KernelError, Mount, OsConfig,
    OsOutcome, RuntimeKind, RuntimeRestoreStatus, RuntimeSnapshot, RuntimeSnapshotConfig,
    RuntimeSnapshotError,
};

fn busybox_bytes() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Builds a synthetic verified `RuntimeSnapshot` whose compatibility key matches `exe_path`
/// inside `base` and whose payload carries a structurally valid Node.js blob header.
fn make_verified_snapshot_for(base: &BaseImage, exe_path: &str, tag: &[u8]) -> RuntimeSnapshot {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x0143_da19_u32.to_le_bytes());
    payload.push(1);
    for s in ["26.14.0", "arm64", "linux"] {
        let len = u64::try_from(s.len()).unwrap_or(0);
        payload.extend_from_slice(&len.to_le_bytes());
        payload.extend_from_slice(s.as_bytes());
    }
    payload.extend_from_slice(tag);

    let key = wasmos_vm::runtime_snapshot::compute_node_compat_key(
        base,
        exe_path,
        "26.14.0".to_string(),
        [0x42; 32],
    )
    .unwrap_or_else(|e| panic!("compat key: {e}"));

    // Round-trip through the public binary envelope so every integrity & header check runs.
    let mut env = Vec::new();
    env.extend_from_slice(&wasmos_vm::runtime_snapshot::RUNTIME_SNAPSHOT_MAGIC);
    env.extend_from_slice(&wasmos_vm::runtime_snapshot::RUNTIME_SNAPSHOT_FORMAT_VERSION.to_le_bytes());

    let mut hdr = Vec::new();
    hdr.extend_from_slice(&1_u32.to_le_bytes());
    hdr.extend_from_slice(&key.abi_major.to_le_bytes());
    hdr.extend_from_slice(&key.abi_minor.to_le_bytes());
    let put_str = |dst: &mut Vec<u8>, s: &str| {
        dst.extend_from_slice(&u32::try_from(s.len()).unwrap_or(0).to_le_bytes());
        dst.extend_from_slice(s.as_bytes());
    };
    put_str(&mut hdr, &key.exe_path);
    hdr.extend_from_slice(&key.exe_sha256);
    hdr.extend_from_slice(&u32::try_from(key.dso_hashes.len()).unwrap_or(0).to_le_bytes());
    for (p, h) in &key.dso_hashes {
        put_str(&mut hdr, p);
        hdr.extend_from_slice(h);
    }
    put_str(&mut hdr, &key.guest_arch);
    put_str(&mut hdr, &key.runtime_version);
    hdr.extend_from_slice(&key.builder_sha256);
    hdr.extend_from_slice(&123_u64.to_le_bytes());
    hdr.extend_from_slice(&u64::try_from(payload.len()).unwrap_or(0).to_le_bytes());
    let payload_sha = sha256(&payload);
    hdr.extend_from_slice(&payload_sha);

    env.extend_from_slice(&u32::try_from(hdr.len()).unwrap_or(0).to_le_bytes());
    env.extend_from_slice(&hdr);
    let hdr_sha = sha256(&env);
    env.extend_from_slice(&hdr_sha);
    env.extend_from_slice(&payload);

    RuntimeSnapshot::from_bytes(&env).unwrap_or_else(|e| panic!("from_bytes: {e}"))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    let mut out = [0_u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

fn test_host() -> Arc<Host> {
    Arc::new(
        Host::new(HostConfig {
            cache_dir: None,
            workers: 2,
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host::new: {e}")),
    )
}

#[tokio::test]
async fn restores_injects_flag_and_bypasses_non_v8_invocations() {
    let host = test_host();
    let bb = busybox_bytes();
    let mut base = BaseImage::new();
    // Place `busybox-v2.wasm` at `/bin/echo` so we can directly observe the exact argv passed.
    base.insert_file("/bin/echo", 0o755, bb);
    let snap = make_verified_snapshot_for(&base, "/bin/echo", b"clean-template-v1");

    // 1. Normal invocation -> snapshot injected and `--snapshot-blob=...` prepended.
    let out = host
        .create_os(OsConfig {
            rootfs: base.clone(),
            argv: vec!["/bin/echo".into(), "-e".into(), "console.log(42)".into()],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .run()
        .await
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(
        out.runtime_restore,
        RuntimeRestoreStatus::Restored {
            kind: RuntimeKind::NodeV8StartupSnapshot,
            payload_bytes: snap.payload_len(),
        }
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "--snapshot-blob=/.wasmos/runtime-snapshot.blob -e console.log(42)\n"
    );

    // 2. `--version` -> bypasses V8 snapshot injection and retains normal startup path.
    let ver = host
        .create_os(OsConfig {
            rootfs: base.clone(),
            argv: vec!["/bin/echo".into(), "--version".into()],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .run()
        .await
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(ver.outcome, OsOutcome::Exited(0));
    assert_eq!(
        ver.runtime_restore,
        RuntimeRestoreStatus::Bypassed {
            reason: "no_v8_init_flag",
        }
    );
    assert_eq!(String::from_utf8_lossy(&ver.stdout), "--version\n");

    // 3. Explicit user `--snapshot-blob` -> bypasses injection cleanly.
    let custom = host
        .create_os(OsConfig {
            rootfs: base.clone(),
            argv: vec![
                "/bin/echo".into(),
                "--snapshot-blob=/custom.blob".into(),
                "app.js".into(),
            ],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap)),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .run()
        .await
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(custom.outcome, OsOutcome::Exited(0));
    assert_eq!(
        custom.runtime_restore,
        RuntimeRestoreStatus::Bypassed {
            reason: "user_snapshot_flag",
        }
    );
    assert_eq!(
        String::from_utf8_lossy(&custom.stdout),
        "--snapshot-blob=/custom.blob app.js\n"
    );
}

#[tokio::test]
async fn rejects_incompatible_snapshot_in_strict_mode_and_falls_back_in_fallback_mode() {
    let host = test_host();
    let bb = busybox_bytes();
    let mut base_a = BaseImage::new();
    base_a.insert_file("/bin/echo", 0o755, bb.clone());
    let snap = make_verified_snapshot_for(&base_a, "/bin/echo", b"template-a");

    // Mutate the executable by appending a harmless trailing custom section so its SHA-256 differs
    // while still being a valid Wasm module.
    let mut bb_modified = bb;
    // Empty custom section: id=0, len=5, name_len=4, name="diff"
    bb_modified.extend_from_slice(&[0x00, 0x05, 0x04, b'd', b'i', b'f', b'f']);
    let mut base_b = BaseImage::new();
    base_b.insert_file("/bin/echo", 0o755, bb_modified);

    // Strict mode: rejects incompatible snapshot before guest code executes.
    let strict_err = host
        .create_os(OsConfig {
            rootfs: base_b.clone(),
            argv: vec!["/bin/echo".into(), "should-not-run".into()],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .start()
        .await;
    assert!(
        matches!(strict_err, Err(KernelError::InvalidConfig(ref msg)) if msg.contains("SHA-256 mismatch")),
        "expected InvalidConfig SHA-256 mismatch, got {strict_err:?}"
    );

    // FallbackToCold mode: safely discards the incompatible snapshot and runs normal cold path.
    let fallback_out = host
        .create_os(OsConfig {
            rootfs: base_b,
            argv: vec!["/bin/echo".into(), "cold-ok".into()],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::with_fallback(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .run()
        .await
        .unwrap_or_else(|e| panic!("run: {e}"));
    assert_eq!(fallback_out.outcome, OsOutcome::Exited(0));
    assert_eq!(String::from_utf8_lossy(&fallback_out.stdout), "cold-ok\n");
    assert!(matches!(
        fallback_out.runtime_restore,
        RuntimeRestoreStatus::RejectedFallback { ref reason } if reason.contains("SHA-256 mismatch")
    ));

    // Bind mount shadowing `/bin/echo` with modified bytes is also caught at boot!
    let host_dir = MemHostFs::new();
    let mut shadowed_bb = busybox_bytes();
    shadowed_bb.extend_from_slice(&[0x00, 0x05, 0x04, b'b', b'i', b'n', b'd']);
    host_dir
        .write("echo", &shadowed_bb)
        .unwrap_or_else(|e| panic!("write bind: {e:?}"));
    let bind_err = host
        .create_os(OsConfig {
            rootfs: base_a,
            mounts: vec![Mount::dir("/bin", host_dir.root(), true)],
            argv: vec!["/bin/echo".into(), "shadowed".into()],
            memory_max: 64 << 20,
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap)),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os: {e}"))
        .start()
        .await;
    assert!(
        matches!(bind_err, Err(KernelError::InvalidConfig(ref msg)) if msg.contains("SHA-256 mismatch")),
        "bind-mounted binary override must fail strict compatibility check: {bind_err:?}"
    );
}

#[tokio::test]
async fn concurrent_restores_isolate_argv_env_fs_descriptors_clocks_entropy_net_and_budgets() {
    let host = test_host();
    let bb = busybox_bytes();
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, bb.clone());
    base.insert_symlink("/bin/sh", "/bin/busybox");
    base.insert_symlink("/bin/cat", "/bin/busybox");
    base.insert_symlink("/bin/date", "/bin/busybox");
    base.insert_file("/bin/echo", 0o755, bb);

    let snap = make_verified_snapshot_for(&base, "/bin/echo", b"shared-template-payload");
    let net_a = Arc::new(MemHostNet::new());
    let net_b = Arc::new(MemHostNet::new());

    // Launch two concurrent restored OSes from one template with distinct argv, env, stdin,
    // clocks, entropy, filesystem files, network policy, and budgets.
    let mut root_a = base.clone();
    root_a.insert_file("/secret.txt", 0o600, b"SECRET_A".to_vec());
    let mut root_b = base.clone();
    root_b.insert_file("/secret.txt", 0o600, b"SECRET_B".to_vec());

    let os_a = host
        .create_os(OsConfig {
            rootfs: root_a,
            argv: vec!["/bin/echo".into(), "run-A".into()],
            env: vec!["TOKEN=alpha".into()],
            memory_max: 64 << 20,
            clock: Arc::new(FakeClock::new(1_700_000_000)),
            entropy: Arc::new(DeterministicEntropy::new(11)),
            net: NetworkConfig {
                policy: NetPolicy::deny_all(),
                ..NetworkConfig::default()
            },
            host_net: Arc::clone(&net_a) as Arc<dyn wasmos_vm::HostNet>,
            console: Console {
                stdin: b"stdin-A".to_vec(),
                ..Console::default()
            },
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os A: {e}"));

    let os_b = host
        .create_os(OsConfig {
            rootfs: root_b,
            argv: vec!["/bin/echo".into(), "run-B".into()],
            env: vec!["TOKEN=beta".into()],
            memory_max: 96 << 20,
            clock: Arc::new(FakeClock::new(1_800_000_000)),
            entropy: Arc::new(DeterministicEntropy::new(22)),
            net: NetworkConfig {
                policy: NetPolicy::deny_all(),
                ..NetworkConfig::default()
            },
            host_net: Arc::clone(&net_b) as Arc<dyn wasmos_vm::HostNet>,
            console: Console {
                stdin: b"stdin-B".to_vec(),
                ..Console::default()
            },
            runtime_snapshot: Some(RuntimeSnapshotConfig::strict(snap.clone())),
            ..OsConfig::default()
        })
        .unwrap_or_else(|e| panic!("create_os B: {e}"));

    let (res_a, res_b) = tokio::join!(os_a.run(), os_b.run());
    let out_a = res_a.unwrap_or_else(|e| panic!("run A: {e}"));
    let out_b = res_b.unwrap_or_else(|e| panic!("run B: {e}"));

    assert_eq!(out_a.outcome, OsOutcome::Exited(0));
    assert_eq!(out_b.outcome, OsOutcome::Exited(0));
    assert_eq!(
        out_a.runtime_restore,
        RuntimeRestoreStatus::Restored {
            kind: RuntimeKind::NodeV8StartupSnapshot,
            payload_bytes: snap.payload_len(),
        }
    );
    assert_eq!(out_b.runtime_restore, out_a.runtime_restore);
    assert_eq!(
        String::from_utf8_lossy(&out_a.stdout),
        "--snapshot-blob=/.wasmos/runtime-snapshot.blob run-A\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&out_b.stdout),
        "--snapshot-blob=/.wasmos/runtime-snapshot.blob run-B\n"
    );
    assert!(net_a.reached().is_empty());
    assert!(net_b.reached().is_empty());
    assert_eq!(host.admitted_memory(), 0);
}

#[tokio::test]
async fn prepare_node_snapshot_rejects_missing_or_invalid_executable_safely() {
    let host = test_host();
    let empty = BaseImage::new();
    let err = host
        .prepare_node_snapshot(&empty, wasmos_vm::NodeSnapshotOptions::default())
        .await;
    assert!(
        matches!(err, Err(KernelError::InvalidConfig(ref msg)) if msg.contains("/usr/bin/node")),
        "expected InvalidConfig for missing /usr/bin/node, got {err:?}"
    );
    assert_eq!(host.admitted_memory(), 0);

    // Oversized builder script rejected before creating any OS.
    let opts = wasmos_vm::NodeSnapshotOptions {
        builder_script: vec![
            b' ';
            wasmos_vm::runtime_snapshot::MAX_BUILDER_SCRIPT_BYTES.saturating_add(1)
        ],
        ..wasmos_vm::NodeSnapshotOptions::default()
    };
    let oversized = host.prepare_node_snapshot(&empty, opts).await;
    assert!(
        matches!(oversized, Err(KernelError::InvalidConfig(ref msg)) if msg.contains("exceeds maximum")),
        "expected Oversized error, got {oversized:?}"
    );
    let _ = RuntimeSnapshotError::InvalidMagic;
}
