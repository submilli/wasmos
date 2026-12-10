//! Time and entropy come from the OS's providers, never from the host directly
//! (`docs/arch.md` I12, §5.4; `docs/arch-plan.md` M7-03).
//!
//! The kernel reads neither the host's clocks nor its random numbers: every handler gets them
//! from `KernelState::clock` and `KernelState::entropy`, which the embedder chose. In the VM
//! layer only the default providers and the host's own bookkeeping (lock and compile timings,
//! the epoch ticker, the age of cache files) may; none of those reaches a guest.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// Reads of the host's time or randomness.
const HOST_READS: [&str; 5] = ["Instant::now", "SystemTime::now", ".elapsed()", "getrandom::", "OsRng"];

/// `crates/vm/src` files that may read the host's time or randomness, and why.
const VM_ALLOWED: [(&str, &str); 5] = [
    ("host_caps.rs", "the default providers, `HostClock` and `HostEntropy`"),
    ("metrics.rs", "how long the kernel lock was waited for and held"),
    ("epoch.rs", "the Host's epoch ticker, which ends time slices"),
    ("dyncall/tier.rs", "how long translating a hot region took"),
    ("disk_store.rs", "the age of files in the compiled-module cache"),
];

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
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Whether `rel` is a file of tests only, by the workspace's naming.
fn is_test_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name == "tests.rs" || name == "proptest.rs" || name.ends_with("_tests.rs") || rel.contains("/tests/")
}

/// The lines of `src` that are not comments and not inside a `#[cfg(test)] mod … { … }`, with
/// their line numbers.
fn non_test_lines(src: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut pending_cfg_test = false;
    let mut depth: Option<i64> = None;
    for (idx, line) in src.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(d) = depth.as_mut() {
            let opened = i64::try_from(trimmed.matches('{').count()).unwrap_or(0);
            let closed = i64::try_from(trimmed.matches('}').count()).unwrap_or(0);
            *d = d.saturating_add(opened).saturating_sub(closed);
            if *d <= 0 {
                depth = None;
            }
            continue;
        }
        if trimmed == "#[cfg(test)]" {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test && trimmed.starts_with("#[") {
            continue;
        }
        if pending_cfg_test && trimmed.starts_with("mod ") && trimmed.ends_with('{') {
            pending_cfg_test = false;
            depth = Some(1);
            continue;
        }
        pending_cfg_test = false;
        if trimmed.starts_with("//") {
            continue;
        }
        out.push((idx.saturating_add(1), trimmed));
    }
    out
}

/// Every read of the host's time or randomness in the non-test code under `dir`, as
/// `(path relative to dir, line, text)`.
fn host_reads_under(dir: &Path) -> Vec<(String, usize, String)> {
    let mut files = Vec::new();
    collect_rs_files(dir, &mut files);
    let mut found = Vec::new();
    for file in files {
        let rel = file.strip_prefix(dir).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        if is_test_file(&rel) {
            continue;
        }
        let src = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        for (line_no, line) in non_test_lines(&src) {
            if HOST_READS.iter().any(|pat| line.contains(pat)) {
                found.push((rel.clone(), line_no, line.to_string()));
            }
        }
    }
    found
}

#[test]
fn kernel_reads_no_host_time_or_entropy() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/kernel/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/kernel/Cargo.toml: {e}"));
    for dep in ["getrandom", "rand"] {
        assert!(
            !manifest.lines().any(|l| l.trim_start().starts_with(&format!("{dep} "))),
            "crates/kernel/Cargo.toml must not depend on `{dep}`: entropy comes from `Entropy`"
        );
    }

    // `FakeClock` needs one `Instant` to anchor its deadlines to; no guest sees it.
    let violations: Vec<String> = host_reads_under(&root.join("crates/kernel/src"))
        .into_iter()
        .filter(|(rel, _, line)| !(rel == "clock.rs" && line == "anchor: Instant::now(),"))
        .map(|(rel, n, line)| format!("crates/kernel/src/{rel}:{n}: {line}"))
        .collect();
    assert!(
        violations.is_empty(),
        "the kernel reads time and entropy only through `Clock` and `Entropy` (I12):\n{}",
        violations.join("\n")
    );
}

#[test]
fn vm_reads_host_time_and_entropy_only_in_providers_and_bookkeeping() {
    let root = workspace_root();
    let reads = host_reads_under(&root.join("crates/vm/src"));
    for (allowed, why) in VM_ALLOWED {
        assert!(
            reads.iter().any(|(rel, _, _)| rel == allowed),
            "crates/vm/src/{allowed} no longer reads the host's time or entropy ({why}): \
             take it off `VM_ALLOWED`"
        );
    }
    let violations: Vec<String> = reads
        .into_iter()
        .filter(|(rel, _, _)| !VM_ALLOWED.iter().any(|(allowed, _)| rel == allowed))
        .map(|(rel, n, line)| format!("crates/vm/src/{rel}:{n}: {line}"))
        .collect();
    assert!(
        violations.is_empty(),
        "guest-visible time and entropy come from `Os::clock` and the kernel's `Entropy`; \
         only {VM_ALLOWED:?} may read the host's:\n{}",
        violations.join("\n")
    );
}

#[test]
fn guard_skips_test_modules_and_comments_but_not_code_after_them() {
    let src = "fn a() {}\n// Instant::now()\n#[cfg(test)]\nmod tests {\n    fn b() { let _ = Instant::now(); }\n}\nfn c() { SystemTime::now(); }\n";
    let lines: Vec<usize> = non_test_lines(src).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, vec![1, 7]);
}
