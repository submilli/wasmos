//! Upstream `riscv-tests` ISA conformance suite through the ahead-of-time translator
//! (`arch-plan.md` M4-05, `docs/arch.md` §8.10 & §8.12).
//!
//! Runs the exact same committed ELF binaries that `crates/rv64/tests/riscv_tests.rs` interprets,
//! translating each one into an ABI v2 module via `wasmos-rv64-aot` and executing it as the
//! command of an `Os`. Also verifies `crates/rv64/tests/riscv-tests/manifest.json` against disk.

#![allow(clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;
use sha2::{Digest, Sha256};
use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{Host, HostConfig, OsConfig, RunOutput};

/// `rv64ui/fence_i` tests self-modifying code in `.data` followed by `fence.i` and a `jalr` into
/// `.data`. Ahead-of-time translation compiles static `.text` only (dynamic self-modifying code
/// belongs to the interpreter, which runs `fence_i` in `crates/rv64/tests/riscv_tests.rs`).
const INTERPRETER_ONLY: &[&str] = &["rv64ui/fence_i"];

fn riscv_tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../rv64/tests/riscv-tests")
}

fn suite_binaries(suite: &str) -> Vec<PathBuf> {
    let dir = riscv_tests_dir().join(suite);
    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("elf"))
        .collect();
    paths.sort();
    paths
}

/// Runs `bytes` as the command `name`, a path relative to `/` where it is installed, in an OS
/// of 64 MiB on `host`.
fn run_translated(
    host: &Arc<Host>,
    runtime: &tokio::runtime::Runtime,
    bytes: &[u8],
    name: &str,
) -> Result<RunOutput, wasmos_vm::KernelError> {
    let mut rootfs = BaseImage::new();
    rootfs.insert_file(&format!("/{name}"), 0o755, bytes.to_vec());
    let config = OsConfig {
        rootfs,
        argv: vec![name.to_string()],
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    runtime.block_on(async { host.create_os(config)?.run().await })
}

fn run_one(host: &Arc<Host>, runtime: &tokio::runtime::Runtime, bytes: &[u8], name: &str) -> i32 {
    let out = run_translated(host, runtime, bytes, name)
        .unwrap_or_else(|e| panic!("{name}: failed to run translated ELF: {e:?}"));
    assert!(
        out.stderr.is_empty(),
        "{name}: unexpected stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.exit_code
}

fn run_suite(suite: &str, expected_count: usize) {
    let paths = suite_binaries(suite);
    assert_eq!(
        paths.len(),
        expected_count,
        "{suite}: expected {expected_count} binaries, found {}",
        paths.len()
    );

    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));

    let mut failures = Vec::new();
    for path in paths {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("?");
        let name = format!("{suite}/{stem}");
        if INTERPRETER_ONLY.contains(&name.as_str()) {
            continue;
        }
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        let status = run_one(&host, &runtime, &bytes, &name);
        if status != 0 {
            failures.push(format!("{name}: translated exit status {status}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{suite}: {} translated failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn rv64ui_fence_i_translated_traps_cleanly_as_guest_fault() {
    // `fence_i` jumps to self-modified instructions in `.data` (outside `.text`), so AOT
    // translation cannot run it, but it must fail as a clean guest signal without panicking.
    let bytes = fs::read(riscv_tests_dir().join("rv64ui/fence_i.elf"))
        .unwrap_or_else(|e| panic!("read fence_i.elf: {e}"));
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    let out = run_translated(&host, &runtime, &bytes, "rv64ui/fence_i")
        .unwrap_or_else(|e| panic!("fence_i failed at host layer: {e:?}"));
    assert!(out.exit_code > 128, "expected signal termination, got exit_code={}", out.exit_code);
}

#[test]
fn rv64ui_translated() {
    run_suite("rv64ui", 54);
}

#[test]
fn rv64um_translated() {
    run_suite("rv64um", 13);
}

#[test]
fn rv64ua_translated() {
    run_suite("rv64ua", 19);
}

#[test]
fn rv64uf_translated() {
    run_suite("rv64uf", 11);
}

#[test]
fn rv64ud_translated() {
    run_suite("rv64ud", 12);
}

#[test]
fn rv64uc_translated() {
    run_suite("rv64uc", 1);
}

#[test]
fn translated_runner_reports_failing_test_number() {
    // Mutate `rv64ui/simple.elf` (`li a0, 0` -> `li a0, 7`) to prove the translated harness
    // catches non-zero exit codes rather than silently passing.
    let path = riscv_tests_dir().join("rv64ui/simple.elf");
    let mut bytes = fs::read(&path).unwrap_or_else(|e| panic!("read simple.elf: {e}"));
    let needle = 0x0000_0513_u32.to_le_bytes();
    let pos = bytes
        .windows(4)
        .position(|w| w == needle)
        .unwrap_or_else(|| panic!("expected `li a0, 0` in simple.elf"));
    if let Some(slot) = bytes.get_mut(pos..pos.saturating_add(4)) {
        slot.copy_from_slice(&0x0070_0513_u32.to_le_bytes());
    }
    let host = Arc::new(
        Host::new(HostConfig::default()).unwrap_or_else(|e| panic!("create Host: {e:?}")),
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("create runtime: {e}"));
    assert_eq!(run_one(&host, &runtime, &bytes, "rv64ui/simple(mutated)"), 7);
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn collect_elfs(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            collect_elfs(&path, root, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("elf") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or_else(|e| panic!("strip_prefix: {e}"))
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
}

#[test]
fn riscv_tests_manifest_matches_committed_binaries() {
    let root = riscv_tests_dir();
    let raw = fs::read_to_string(root.join("manifest.json"))
        .unwrap_or_else(|e| panic!("read riscv-tests/manifest.json: {e}"));
    let manifest: Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse manifest.json: {e}"));
    let entries = manifest
        .get("tests")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("manifest.json missing `tests` array"));
    assert_eq!(entries.len(), 110, "expected 110 riscv-tests entries");

    let mut recorded = BTreeSet::new();
    for entry in entries {
        let rel = entry
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("entry missing path: {entry}"));
        assert!(recorded.insert(rel.to_string()), "duplicate manifest entry: {rel}");
        let bytes = fs::read(root.join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert_eq!(
            entry.get("size").and_then(Value::as_u64),
            u64::try_from(bytes.len()).ok(),
            "{rel}: size mismatch"
        );
        assert_eq!(
            entry.get("sha256").and_then(Value::as_str),
            Some(sha256_hex(&bytes).as_str()),
            "{rel}: sha256 mismatch"
        );
    }

    let mut on_disk = BTreeSet::new();
    collect_elfs(&root, &root, &mut on_disk);
    assert_eq!(on_disk, recorded, "committed riscv-tests ELFs must match manifest.json");
}
