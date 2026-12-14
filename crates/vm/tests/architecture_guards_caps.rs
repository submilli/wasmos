//! Time, entropy, host files and host sockets reach the kernel as capabilities, never from the
//! host directly (`docs/arch.md` I12, §5.4, §12.5, §12.6; `docs/arch-plan.md` M7-03, M7-04,
//! M7-05).
//!
//! The kernel reads neither the host's clocks nor its random numbers: every handler gets them
//! from `KernelState::clock` and `KernelState::entropy`, which the embedder chose. In the VM
//! layer only the default providers and the host's own bookkeeping (lock and compile timings,
//! the epoch ticker, the age of cache files) may; none of those reaches a guest.
//!
//! Nor does the kernel name a file of the host: a host mount is an open directory
//! (`HostDir`) and a descriptor holds an open file (`HostFile`), both given to it. It has no
//! host path type, opens nothing, and its one use of `std::fs` is the `File` a shared
//! mapping maps, which it is handed and passes on.
//!
//! Nor does it open a socket of the host: a connection, a listener and a datagram socket are
//! `HostTcpStream`, `HostTcpListener` and `HostUdpSocket`, which `HostNet` gives it after
//! `NetPolicy` allowed the address. It names no socket type of `std` or Tokio, and its Tokio
//! is built without them.
//!
//! The kernel's clippy lint bans the same calls (`architecture_guards_authority.rs`, M7-10);
//! these guards also see what a lint cannot: dependencies, Tokio's features, and names in code
//! that is never compiled.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// Reads of the host's time or randomness.
const HOST_READS: [&str; 5] = ["Instant::now", "SystemTime::now", ".elapsed()", "getrandom::", "OsRng"];

/// `crates/vm/src` files that may read the host's time or randomness, and why.
const VM_ALLOWED: [(&str, &str); 7] = [
    ("host_caps.rs", "the default providers, `HostClock` and `HostEntropy`"),
    ("metrics.rs", "how long the kernel lock was waited for and held"),
    ("epoch.rs", "the Host's epoch ticker, which ends time slices"),
    ("dyncall/a64/tier.rs", "how long translating a hot region took"),
    ("dyncall/tier.rs", "how long translating a hot region took"),
    ("disk_store.rs", "the age of files in the compiled-module cache"),
    ("host_net/local.rs", "how long an answer about the host's own addresses is kept"),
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

/// Host paths and ways to open one. `std::fs::File` itself is not among them: see
/// [`names_host_files`].
const HOST_FILE_ACCESS: [&str; 11] = [
    "std::path",
    "PathBuf",
    "&Path",
    "Path::new",
    "OpenOptions",
    "File::open",
    "File::create",
    "canonicalize",
    "std::os::",
    "std::env::",
    "rustix::",
];

/// Whether a line of kernel code names a file of the host or opens one.
fn names_host_files(line: &str) -> bool {
    line.replace("std::fs::File", "").contains("std::fs") || HOST_FILE_ACCESS.iter().any(|p| line.contains(p))
}

/// Socket types of `std` and Tokio, and what turns a name into an address.
const HOST_SOCKET_TYPES: [&str; 9] = [
    "TcpStream",
    "TcpListener",
    "TcpSocket",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "ToSocketAddrs",
    "lookup_host",
];

/// Whether `line` has `word` as a whole identifier: `HostTcpStream` does not have `TcpStream`.
fn has_word(line: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word).any(|(at, _)| {
        let before = line.get(..at).and_then(|s| s.chars().next_back());
        let after = line.get(at.saturating_add(word.len())..).and_then(|s| s.chars().next());
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// Whether a line of kernel code names a socket of the host or a way to open one.
fn names_host_sockets(line: &str) -> bool {
    ["tokio::net", "socket2", "mio::"].iter().any(|p| line.contains(p))
        || HOST_SOCKET_TYPES.iter().any(|w| has_word(line, w))
}

/// Every line of the non-test code under `dir` that `matches`, as
/// `(path relative to dir, line, text)`.
fn lines_under(dir: &Path, matches: impl Fn(&str) -> bool) -> Vec<(String, usize, String)> {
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
            if matches(line) {
                found.push((rel.clone(), line_no, line.to_string()));
            }
        }
    }
    found
}

/// Every read of the host's time or randomness in the non-test code under `dir`.
fn host_reads_under(dir: &Path) -> Vec<(String, usize, String)> {
    lines_under(dir, |line| HOST_READS.iter().any(|pat| line.contains(pat)))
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
fn kernel_names_no_host_file() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/kernel/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/kernel/Cargo.toml: {e}"));
    for dep in ["rustix", "libc", "nix", "cap-std", "tempfile"] {
        assert!(
            !manifest.lines().any(|l| l.trim_start().starts_with(&format!("{dep} "))),
            "crates/kernel/Cargo.toml must not depend on `{dep}`: host files come as `HostDir` \
             and `HostFile` (`crates/vm/src/host_fs/` implements them)"
        );
    }
    let violations: Vec<String> = lines_under(&root.join("crates/kernel/src"), names_host_files)
        .into_iter()
        .map(|(rel, n, line)| format!("crates/kernel/src/{rel}:{n}: {line}"))
        .collect();
    assert!(
        violations.is_empty(),
        "the kernel reaches host files only through `HostDir` and `HostFile` (§12.5): no host \
         path, no open by name:\n{}",
        violations.join("\n")
    );
    // The rule is about what the kernel does, so the place that does it is not exempt.
    assert!(names_host_files("let f = std::fs::read(path)?;"));
    assert!(names_host_files("fn open(root: &Path) {}"));
    assert!(!names_host_files("pub file: std::fs::File,"));
}

#[test]
fn kernel_opens_no_host_socket() {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("crates/kernel/Cargo.toml"))
        .unwrap_or_else(|e| panic!("read crates/kernel/Cargo.toml: {e}"));
    for dep in ["socket2", "mio", "hyper", "reqwest", "ureq"] {
        assert!(
            !manifest.lines().any(|l| l.trim_start().starts_with(&format!("{dep} "))),
            "crates/kernel/Cargo.toml must not depend on `{dep}`: host sockets come from `HostNet`"
        );
    }
    let tokio = manifest.lines().find(|l| l.trim_start().starts_with("tokio ")).unwrap_or("");
    for feature in ["\"net\"", "\"full\"", "\"io-util\"", "\"process\"", "\"fs\""] {
        assert!(
            !tokio.contains(feature),
            "the kernel's Tokio must not have the {feature} feature: it runs tasks and timers, \
             and `crates/vm/src/host_net/` owns the sockets:\n{tokio}"
        );
    }
    let violations: Vec<String> = lines_under(&root.join("crates/kernel/src"), names_host_sockets)
        .into_iter()
        .map(|(rel, n, line)| format!("crates/kernel/src/{rel}:{n}: {line}"))
        .collect();
    assert!(
        violations.is_empty(),
        "the kernel reaches the host's network only through `HostNet`, after `NetPolicy` \
         allowed the address (§12.6):\n{}",
        violations.join("\n")
    );
    assert!(names_host_sockets("let s = std::net::TcpStream::connect(addr)?;"));
    assert!(names_host_sockets("use tokio::net::UdpSocket;"));
    assert!(names_host_sockets("for a in host.to_socket_addrs()? { let _: &dyn ToSocketAddrs; }"));
    assert!(!names_host_sockets("stream: Arc<dyn HostTcpStream>,"));
    assert!(!names_host_sockets("fn bind_udp(&self, at: SocketAddr) -> Result<Arc<dyn HostUdpSocket>, Errno>;"));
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
