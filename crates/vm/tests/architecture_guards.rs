//! Workspace-wide SOLID architecture and file-size guardrails enforced in CI.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

const MAX_RUST_FILE_LINES: usize = 550;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|e| panic!("dir entry: {e}"));
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_handwritten_rust_file_in_workspace_stays_within_loc_cap() {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let generated_syscalls = crates_dir.join("abi/src/syscalls.rs");

    let mut files = Vec::new();
    collect_rs_files(&crates_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected Rust source files under crates/");

    let mut violations = Vec::new();
    for file in files {
        if file == generated_syscalls {
            continue;
        }
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let lines = raw.lines().count();
        if lines > MAX_RUST_FILE_LINES {
            let rel = file.strip_prefix(&root).unwrap_or(&file).display();
            violations.push(format!("{rel}: {lines} lines (max {MAX_RUST_FILE_LINES})"));
        }
    }
    assert!(
        violations.is_empty(),
        "Rust files exceeding {MAX_RUST_FILE_LINES} LOC:\n{}",
        violations.join("\n")
    );
}

#[test]
fn kernel_crate_remains_strictly_engine_http_and_archive_free() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/kernel/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/kernel/Cargo.toml: {e}"));
    for forbidden in ["wasmtime", "ureq", "flate2", "zstd", "tar", "wasmos-oci", "wasmos-vm"] {
        assert!(
            !manifest.contains(forbidden),
            "crates/kernel/Cargo.toml must not depend on `{forbidden}`"
        );
    }

    let mut kernel_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src"), &mut kernel_files);
    for file in kernel_files {
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in ["wasmtime", "ureq::", "flate2::", "zstd::"] {
                assert!(
                    !trimmed.contains(forbidden),
                    "{}:{} references forbidden dependency `{forbidden}`",
                    file.display(),
                    idx.saturating_add(1)
                );
            }
        }
    }
}

#[test]
fn ci_workflow_runs_workspace_and_wpkg_all_targets_tests() {
    let root = workspace_root();
    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .unwrap_or_else(|e| panic!("read .github/workflows/ci.yml: {e}"));
    assert!(
        ci_yml.contains("cargo test --workspace --all-targets"),
        "CI must run `cargo test --workspace --all-targets`"
    );
    assert!(
        ci_yml.contains("cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets"),
        "CI must run `cargo test --manifest-path crates/wpkg/Cargo.toml --all-targets`"
    );
}

#[test]
fn every_syscall_module_uses_syscall_ctx_without_suspending_or_engine_types() {
    let root = workspace_root();
    let mut syscall_files = Vec::new();
    collect_rs_files(&root.join("crates/kernel/src/syscall"), &mut syscall_files);
    syscall_files.sort();
    assert!(!syscall_files.is_empty(), "expected syscall modules under crates/kernel/src/syscall");

    for file in syscall_files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).display().to_string();
        let raw = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in ["SyscallEnv", "TestSyscallEnv", "SuspendError", ".suspend(", "wasmtime"] {
                assert!(
                    !trimmed.contains(forbidden),
                    "{rel}:{} uses forbidden `{forbidden}` instead of `SyscallCtx` / `SyscallOutcome`",
                    idx.saturating_add(1)
                );
            }
        }
    }
}
