//! The kernel holds no authority of the host, by lint (`docs/arch.md` §5.1, §16;
//! `docs/arch-plan.md` M7-10).
//!
//! `crates/kernel/clippy.toml` bans the ways to reach the host's files, sockets, processes,
//! environment, time and standard streams; `crates/kernel/src/lib.rs` denies those lints outside
//! tests; CI runs clippy over the workspace with `-D warnings`. These tests keep the three in
//! place: a ban cannot be dropped from the configuration, the lints cannot be allowed in the
//! kernel but where this file says why, and CI cannot stop running them.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// What `crates/kernel/clippy.toml` must ban, by kind.
const BANNED: [(&str, &[&str]); 7] = [
    ("host files", &[
        "std::path::Path", "std::path::PathBuf", "std::fs::OpenOptions", "std::fs::ReadDir",
        "std::fs::File::open", "std::fs::File::create", "std::fs::read", "std::fs::write",
        "std::fs::read_dir", "std::fs::metadata", "std::fs::remove_file", "std::fs::rename",
        "std::fs::create_dir", "std::fs::File::set_len",
    ]),
    ("host sockets", &[
        "std::net::TcpStream", "std::net::TcpListener", "std::net::UdpSocket",
        "std::os::unix::net::UnixStream", "std::net::ToSocketAddrs::to_socket_addrs",
    ]),
    ("host processes", &["std::process::Command", "std::process::exit", "std::process::abort"]),
    ("the host's environment", &[
        "std::env::var", "std::env::var_os", "std::env::vars", "std::env::set_var",
        "std::env::args", "std::env::current_dir", "std::env::temp_dir",
    ]),
    ("the host's time", &["std::time::Instant::now", "std::time::SystemTime::now"]),
    ("the host's standard streams", &["std::io::stdin", "std::io::stdout", "std::io::stderr"]),
    ("printing to the host", &["std::println", "std::eprintln", "std::dbg"]),
];

/// The three lints, as `lib.rs` names them.
const LINTS: &str = "clippy::disallowed_methods, clippy::disallowed_types, clippy::disallowed_macros";

/// Kernel files that allow one of the lints, and why.
const ALLOWED: [(&str, &str); 1] = [(
    "clock.rs",
    "`FakeClock` anchors its deadlines to one `Instant`, which no guest sees",
)];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn read(rel: &str) -> String {
    fs::read_to_string(workspace_root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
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

#[test]
fn kernel_clippy_config_bans_every_host_authority() {
    let config = read("crates/kernel/clippy.toml");
    for section in ["disallowed-types = [", "disallowed-methods = [", "disallowed-macros = ["] {
        assert!(config.contains(section), "crates/kernel/clippy.toml has no `{section}`");
    }
    for (kind, paths) in BANNED {
        for path in paths {
            assert!(
                config.contains(&format!("{{ path = \"{path}\", reason = ")),
                "crates/kernel/clippy.toml must ban `{path}` ({kind}): the kernel reaches {kind} \
                 only through the capabilities the embedder gives"
            );
        }
    }
    // `std::fs::File` itself stays allowed: the kernel passes on the file a shared mapping maps.
    assert!(!config.contains("{ path = \"std::fs::File\","), "`std::fs::File` must stay usable for mappings");
    // A workspace-wide configuration would be found first only if this one were gone, but an
    // environment variable would replace it everywhere.
    let ci = read(".github/workflows/ci.yml");
    assert!(!ci.contains("CLIPPY_CONF_DIR"), "CI must not point clippy at another configuration");
}

#[test]
fn kernel_denies_the_lints_outside_tests() {
    let lib = read("crates/kernel/src/lib.rs");
    assert!(
        lib.contains(&format!("#![cfg_attr(not(test), deny({LINTS}))]")),
        "crates/kernel/src/lib.rs must deny `{LINTS}` outside tests"
    );
    let root = workspace_root().join("crates/kernel/src");
    let mut files = Vec::new();
    collect_rs_files(&root, &mut files);
    let mut allowing = Vec::new();
    for file in files {
        let rel = file.strip_prefix(&root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        let src = fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        for (n, line) in src.lines().enumerate() {
            let line = line.trim();
            let allows = line.contains("allow(") || line.contains("expect(");
            if rel == "lib.rs" && line == format!("#![cfg_attr(test, allow({LINTS}))]") {
                continue;
            }
            if (allows && line.contains("disallowed_")) || line.starts_with("clippy::disallowed_") {
                allowing.push((rel.clone(), n.saturating_add(1), line.to_string()));
            }
        }
    }
    for (allowed, why) in ALLOWED {
        assert!(
            allowing.iter().any(|(rel, _, _)| rel == allowed),
            "crates/kernel/src/{allowed} no longer allows a disallowed call ({why}): take it off `ALLOWED`"
        );
    }
    let violations: Vec<String> = allowing
        .into_iter()
        .filter(|(rel, _, _)| !ALLOWED.iter().any(|(allowed, _)| rel == allowed))
        .map(|(rel, n, line)| format!("crates/kernel/src/{rel}:{n}: {line}"))
        .collect();
    assert!(
        violations.is_empty(),
        "the kernel may not allow its authority lints but in {ALLOWED:?}:\n{}",
        violations.join("\n")
    );
}

#[test]
fn ci_requires_the_lint() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains("run: cargo clippy --workspace --all-targets -- -D warnings"),
        "CI must run clippy over the workspace, the kernel included, with `-D warnings`"
    );
}
