//! A panic in an OS ends that OS and nothing else (`docs/arch.md` §13.3, Invariants I1 and I2;
//! `docs/arch-plan.md` M8-03). What that rests on, kept in place:
//!
//! - A panic unwinds: no profile turns it into an abort of the host process.
//! - Every task the kernel or the VM layer starts is a boundary a panic stops at, so each
//!   place that starts one is listed here with what makes it one. A new place fails this guard
//!   until it is put behind the OS's `FaultLatch` (`crates/kernel/src/fault.rs`) and listed.
//! - The APIs of the engine that abort the process by design are named nowhere.
//!
//! `failure_containment.rs` is the behaviour: panics injected into one OS while others run.

#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

/// Ways to start a task or a thread.
const STARTS: [&str; 6] = [
    ".spawn(",
    "tokio::spawn(",
    "spawn_on(",
    "spawn_blocking(",
    "spawn_local(",
    "thread::spawn(",
];

/// The files of `crates/kernel/src` and `crates/vm/src` that start a task or a thread, and
/// where a panic in it stops.
const BOUNDARIES: [(&str, &str); 11] = [
    ("kernel/src/net/tasks.rs", "every host socket task, behind `FaultLatch::contain`"),
    ("kernel/src/net/host_tcp.rs", "a connection in progress, through `SocketTaskRegistry::spawn`"),
    ("kernel/src/net/host_notify.rs", "readiness and accept loops, through `SocketTaskRegistry::spawn`"),
    ("kernel/src/syscall/fs_async.rs", "a host filesystem operation, behind `FaultLatch::run`"),
    ("vm/src/scheduler.rs", "the vCPU loops, each an `OsTask`"),
    ("vm/src/events.rs", "the event tasks, each an `OsTask`"),
    ("vm/src/os_handle.rs", "the supervisor, an `OsTask`"),
    ("vm/src/teardown.rs", "process and exec teardown, behind `FaultLatch::run`"),
    ("vm/src/os.rs", "booting and inspecting an OS (`OsTask`) and opening host mounts on the blocking pool: awaited, and `join_bug` names a panic"),
    ("vm/src/dylink/topo.rs", "reading a library: awaited, and `join_bug` names the panic"),
    (
        "vm/src/vnet/ingress.rs",
        "a network's ways in: tasks of the network, not of one OS. A panic ends that connection \
         or that published address, and the runtime catches it",
    ),
];

/// Files that start a thread of the Host itself, which runs no code of any OS.
const HOST_THREADS: [(&str, &str); 1] =
    [("vm/src/epoch.rs", "the epoch ticker: it only advances the engine's epoch")];

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("failed to locate workspace root"))
        .to_path_buf()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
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
    name == "tests.rs" || name.ends_with("_tests.rs") || rel.contains("/tests/")
}

/// `src` up to its `#[cfg(test)]` module, which every file here keeps last.
fn non_test_part(src: &str) -> &str {
    src.find("#[cfg(test)]").and_then(|at| src.get(..at)).unwrap_or(src)
}

/// The non-test code of every source file under `crates/<krate>/src`, by path relative to
/// `crates/`.
fn sources(krate: &str) -> Vec<(String, String)> {
    let crates = workspace_root().join("crates");
    let mut files = Vec::new();
    collect_rs_files(&crates.join(krate).join("src"), &mut files);
    files
        .iter()
        .filter_map(|path| {
            let rel = path.strip_prefix(&crates).ok()?.to_string_lossy().replace('\\', "/");
            (!is_test_file(&rel)).then(|| (rel, non_test_part(&read(path)).to_string()))
        })
        .collect()
}

/// Whether a line of code, not of a comment, in `src` has one of `needles`.
fn code_has(src: &str, needles: &[&str]) -> bool {
    src.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .any(|line| needles.iter().any(|needle| line.contains(needle)))
}

#[test]
fn every_task_of_an_os_starts_behind_a_panic_boundary() {
    let mut starters = Vec::new();
    for krate in ["kernel", "vm"] {
        for (rel, src) in sources(krate) {
            if code_has(&src, &STARTS) {
                starters.push(rel);
            }
        }
    }
    starters.sort();
    let mut listed: Vec<String> = BOUNDARIES
        .iter()
        .chain(HOST_THREADS.iter())
        .map(|(file, _)| (*file).to_string())
        .collect();
    listed.sort();
    assert_eq!(
        starters, listed,
        "a file starts a task or a thread and is not listed with its panic boundary, or a \
         listed file no longer starts one (`docs/arch.md` §13.3)"
    );

    // The kernel's socket tasks all start through the registry, never on the runtime directly.
    let crates = workspace_root().join("crates");
    for file in ["kernel/src/net/host_tcp.rs", "kernel/src/net/host_notify.rs"] {
        let src = read(&crates.join(file));
        assert!(
            !code_has(non_test_part(&src), &["tokio::spawn(", "rt.spawn(", "spawn_blocking("]),
            "{file} starts a task outside `SocketTaskRegistry::spawn`"
        );
    }

    // The boundaries themselves are in place.
    for (file, needle) in [
        ("kernel/src/net/tasks.rs", "fault.contain("),
        ("kernel/src/syscall/fs_async.rs", "fault.run("),
        ("vm/src/scheduler.rs", "OsTask::new("),
        ("vm/src/events.rs", "OsTask::new("),
        ("vm/src/os_handle.rs", "OsTask::new("),
        ("vm/src/teardown.rs", "fault.run("),
        ("vm/src/os.rs", "OsTask::new("),
        ("vm/src/os.rs", "join_bug("),
        ("vm/src/dylink/topo.rs", "join_bug("),
        ("vm/src/os_task.rs", "me.fault.poll("),
        ("vm/src/metrics.rs", "note_unwinding()"),
    ] {
        let src = read(&crates.join(file));
        assert!(code_has(non_test_part(&src), &[needle]), "{file} no longer has `{needle}`");
    }
    // One per blocking task that nothing awaits: both teardowns.
    let teardown = read(&crates.join("vm/src/teardown.rs"));
    assert_eq!(
        teardown.matches("spawn_blocking(").count(),
        teardown.matches("fault.run(").count(),
        "a blocking teardown task runs outside the OS's FaultLatch"
    );
}

#[test]
fn a_panic_unwinds_in_every_profile() {
    let root = workspace_root();
    let mut manifests = vec![root.join("Cargo.toml"), root.join("fuzz/Cargo.toml")];
    let crates = fs::read_dir(root.join("crates")).unwrap_or_else(|e| panic!("crates/: {e}"));
    for entry in crates {
        let manifest = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path().join("Cargo.toml");
        if manifest.is_file() {
            manifests.push(manifest);
        }
    }
    for manifest in &manifests {
        let text: String = read(manifest).split_whitespace().collect();
        assert!(
            !text.contains("panic=\"abort\"") && !text.contains("panic='abort'"),
            "{} builds with `panic = \"abort\"`: a kernel panic in one OS would then end the \
             host process and every other OS (`docs/arch.md` §13.3)",
            manifest.display()
        );
    }
    for config in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(config);
        if path.is_file() {
            let text: String = read(&path).split_whitespace().collect();
            assert!(!text.contains("panic=abort"), "{config} passes `-C panic=abort`");
        }
    }
}

#[test]
fn the_engine_is_never_asked_to_do_what_aborts_the_process() {
    // `Engine::unload_process_handlers` aborts when another handler was installed after
    // Wasmtime's, and guest debugging aborts when code cannot be made executable again
    // (`docs/arch.md` §13.3). Neither is used.
    for krate in ["vm", "hostmem", "cwasm", "aarch64-aot", "daemon", "ffi", "cli"] {
        for (rel, src) in sources(krate) {
            assert!(
                !code_has(&src, &["unload_process_handlers", "guest_debug("]),
                "{rel} uses an engine API that aborts the host process"
            );
        }
    }
    // The debugger's code is not even built into the engine.
    let manifest = read(&workspace_root().join("crates/vm/Cargo.toml"));
    let wasmtime = manifest
        .lines()
        .find(|line| line.starts_with("wasmtime = "))
        .unwrap_or_else(|| panic!("crates/vm/Cargo.toml names no wasmtime dependency"));
    assert!(wasmtime.contains("default-features = false"), "{wasmtime}");
    assert!(!wasmtime.contains("\"debug\""), "{wasmtime}");
}
