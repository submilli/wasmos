//! Architecture and CI guardrails for RV64 differential testing & fuzzing (`docs/arch-plan.md`
//! M4-13, `docs/arch.md` §8.8, §8.10).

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

fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) != Some("target") {
                collect_rs_files(&path, out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn fuzz_crate_stays_safe_linted_and_within_loc_cap() {
    let root = workspace_root();
    let fuzz_dir = root.join("fuzz");
    let manifest = read_text(&fuzz_dir.join("Cargo.toml"));

    for required in [
        "cargo-fuzz = true",
        "unsafe_code = \"forbid\"",
        "unwrap_used = \"deny\"",
        "expect_used = \"deny\"",
        "panic = \"deny\"",
        "indexing_slicing = \"deny\"",
        "arithmetic_side_effects = \"deny\"",
        "debug = false",
        "name = \"decode\"",
        "name = \"execute\"",
        "name = \"run_vs_cached\"",
        "name = \"a64_decode\"",
        "name = \"a64_execute\"",
    ] {
        assert!(
            manifest.contains(required),
            "fuzz/Cargo.toml must contain `{required}`"
        );
    }

    // `fuzz/` must only depend on `wasmos-rv64`, `wasmos-aarch64` and `libfuzzer-sys`, never `wasmtime` or `wasmos-vm`.
    for forbidden in ["wasmtime", "wasmos-vm", "wasmos-kernel", "wasmos-hostmem"] {
        assert!(
            !manifest.contains(forbidden),
            "fuzz/Cargo.toml must not depend on `{forbidden}`"
        );
    }

    let mut files = Vec::new();
    collect_rs_files(&fuzz_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "expected Rust files in fuzz/");

    let keyword = "unsafe";
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap_or(file).to_string_lossy().replace('\\', "/");
        let src = read_text(file);
        let lines = src.lines().count();
        assert!(
            lines <= MAX_RUST_FILE_LINES,
            "{rel}: {lines} lines exceeds {MAX_RUST_FILE_LINES} LOC cap"
        );
        assert!(
            !src.contains("allow(unsafe_code)"),
            "{rel} must not allow unsafe_code"
        );
        for (idx, line) in src.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for what in ["{", "fn", "impl", "extern"] {
                assert!(
                    !trimmed.contains(&format!("{keyword} {what}")),
                    "{rel}:{} must not use `unsafe`",
                    idx.saturating_add(1)
                );
            }
        }
    }
}

#[test]
fn ci_wires_rv64_differential_models_and_fuzzing_gates() {
    let root = workspace_root();
    let ci = read_text(&root.join(".github/workflows/ci.yml"));

    for required in [
        "--test rv64_differential",
        "rv64-models:",
        "python3 scripts/setup-rv64-models.py",
        "generated_programs_match_sail_and_spike -- --ignored",
        "rv64-fuzz:",
        "python3 scripts/run-fuzz.py",
        "cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings",
        "cargo test --manifest-path fuzz/Cargo.toml --lib",
    ] {
        assert!(
            ci.contains(required),
            ".github/workflows/ci.yml is missing M4-13 gate `{required}`"
        );
    }

    let models_script = read_text(&root.join("scripts/setup-rv64-models.py"));
    assert!(
        models_script.contains("SAIL_VERSION = \"0.16\"")
            && models_script.contains("f9bb8a32b8f3eddbdf69b3a29d96dff4ba1e77f45877165e0478418367da6bee")
            && models_script.contains("SPIKE_COMMIT = \"1d1fdefd17e5fae0f399c2f6ab716cd8c9bb92d8\"")
            && models_script.contains("SOFTFLOAT_COMMIT = \"afdc157e71f0d97508301ac0965defead49c679b\""),
        "scripts/setup-rv64-models.py must pin Sail SHA-256 digests and Spike/SoftFloat commits"
    );

    let fuzz_script = read_text(&root.join("scripts/run-fuzz.py"));
    for target in ["\"decode\"", "\"execute\"", "\"run_vs_cached\"", "\"a64_decode\"", "\"a64_execute\""] {
        assert!(
            fuzz_script.contains(target),
            "scripts/run-fuzz.py must run fuzz target {target}"
        );
    }
    assert!(
        fuzz_script.contains("-Zsanitizer=address") && fuzz_script.contains("-Cpasses=sancov-module"),
        "scripts/run-fuzz.py must build with SanitizerCoverage and AddressSanitizer"
    );
}
