//! A signal sent to `wasmos run` reaches the guest's main process, with and without `--init`,
//! as `docker run` proxies it (`crates/cli/src/host_signals.rs`).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

mod common;
use common::append_tar_file;

/// The guest traps `sig`, says it is ready, then spins on builtins until the trap exits 7.
fn guest_script(sig: &str) -> String {
    format!("trap 'echo got {sig}; exit 7' {sig}; echo ready; while :; do :; done")
}

fn rootfs(work: &Path) -> PathBuf {
    let busybox_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let busybox = fs::read(&busybox_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", busybox_path.display()));
    let mut tar = Vec::new();
    append_tar_file(&mut tar, "bin/sh", 0o755, &busybox);
    tar.resize(tar.len().saturating_add(1024), 0);
    let tar_path = work.join("rootfs.tar");
    fs::write(&tar_path, &tar).unwrap_or_else(|e| panic!("write tar: {e}"));
    tar_path
}

/// Runs the guest, sends `sig` to `wasmos` once the guest is ready, and returns the exit code
/// and the rest of the guest's output.
fn signal_run(work: &Path, init: bool, sig: &str) -> (Option<i32>, String) {
    let tar_path = rootfs(work);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wasmos"));
    cmd.arg("--store-dir").arg(work.join("store"));
    cmd.args(["run", "--rm", "--no-cache", "--network", "none"]);
    if init {
        cmd.arg("--init");
    }
    cmd.arg(&tar_path).args(["/bin/sh", "-c", &guest_script(sig)]);
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn wasmos: {e}"));
    let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout pipe"));
    let mut reader = BufReader::new(stdout);
    let mut first = String::new();
    reader.read_line(&mut first).unwrap_or_else(|e| panic!("read ready: {e}"));
    assert_eq!(first, "ready\n", "guest did not start");
    let status = Command::new("kill")
        .arg(format!("-{sig}"))
        .arg(child.id().to_string())
        .status()
        .unwrap_or_else(|e| panic!("kill: {e}"));
    assert!(status.success(), "kill -{sig} failed");
    let mut rest = String::new();
    reader.read_to_string(&mut rest).unwrap_or_else(|e| panic!("read output: {e}"));
    let exit = child.wait().unwrap_or_else(|e| panic!("wait wasmos: {e}"));
    (exit.code(), rest)
}

fn work_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work = std::env::temp_dir().join(format!(
        "wasmos-cli-signal-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&work).unwrap_or_else(|e| panic!("mkdir: {e}"));
    work
}

#[test]
fn host_signals_reach_the_guest_with_and_without_init() {
    for (init, sig) in [(false, "TERM"), (true, "TERM"), (false, "HUP"), (true, "USR1")] {
        let work = work_dir(sig);
        let (code, rest) = signal_run(&work, init, sig);
        let _ = fs::remove_dir_all(&work);
        assert_eq!(
            (code, rest.as_str()),
            (Some(7), format!("got {sig}\n").as_str()),
            "SIG{sig} with init={init}"
        );
    }
}
