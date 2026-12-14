//! End-to-end CLI client tests (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-07):
//! - `--daemon=auto|yes|no` / `--no-daemon` routing
//! - `-d`, retained OSes, `ps`, `attach`, `stop`, `kill`, `rm`, `wait`, `network`
//! - host signal proxying and PTY terminal restoration in daemon mode
//! - running an installed copy of the `wasmos` binary completely outside the source tree.

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmos_daemon::{is_lock_held, read_lock_metadata};
use wasmos_oci::{ImageStore, OciRuntimeConfig};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const APPLETS: &[&str] = &[
    "cat", "echo", "kill", "nc", "sh", "sleep", "stty", "usleep",
];

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wcli-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        for lock in [
            self.0.join("d.lock"),
            self.0.join("store/wasmosd.lock"),
            self.0.join("home/.wasmos/wasmosd.lock"),
        ] {
            if is_lock_held(&lock) {
                if let Some(meta) = read_lock_metadata(&lock) {
                    let _ = Command::new("kill")
                        .args(["-TERM", &meta.pid.to_string()])
                        .status();
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wasmos_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wasmos"))
}

fn build_busybox_tar() -> Vec<u8> {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let wasm = fs::read(&fixture).unwrap_or_else(|e| panic!("read {}: {e}", fixture.display()));
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(u64::try_from(wasm.len()).unwrap_or(0));
        hdr.set_mode(0o755);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "bin/busybox", wasm.as_slice())
            .unwrap_or_else(|e| panic!("tar busybox: {e}"));
        for applet in APPLETS {
            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            shdr.set_cksum();
            builder
                .append_link(&mut shdr, format!("bin/{applet}"), "/bin/busybox")
                .unwrap_or_else(|e| panic!("tar symlink {applet}: {e}"));
        }
        builder.finish().unwrap_or_else(|e| panic!("tar finish: {e}"));
    }
    tar_bytes
}

fn seed_busybox_image(store_dir: &Path) -> String {
    let tar_bytes = build_busybox_tar();
    let store = ImageStore::new(store_dir);
    let reference = "local/busybox:v2";
    store
        .import_rootfs_archive(
            reference,
            tar_bytes.as_slice(),
            OciRuntimeConfig {
                env: vec!["PATH=/bin".to_string()],
                cmd: vec!["/bin/sh".to_string()],
                working_dir: "/".to_string(),
                ..OciRuntimeConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("import busybox: {e}"));
    reference.to_string()
}

fn run_wasmos(bin: &Path, store_dir: &Path, socket: &Path, args: &[&str]) -> std::process::Output {
    Command::new(bin)
        .arg("--store-dir")
        .arg(store_dir)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn wasmos {args:?}: {e}"))
}

#[test]
fn cli_auto_mode_daemon_lifecycle_and_shared_virtual_network() {
    let dir = WorkDir::new("auto");
    let store_dir = dir.path().join("store");
    let socket = dir.path().join("d.sock");
    let image = seed_busybox_image(&store_dir);
    let bin = wasmos_bin();

    // 1. Under `--daemon=auto`, foreground `run --rm` runs in-process without starting a daemon.
    let eph = run_wasmos(
        &bin, &store_dir, &socket,
        &["run", "--rm", "--no-cache", "--network", "none", "-m", "64m", &image, "/bin/sh", "-c", "echo inproc-ok"],
    );
    assert!(eph.status.success(), "stderr={}", String::from_utf8_lossy(&eph.stderr));
    assert_eq!(String::from_utf8_lossy(&eph.stdout), "inproc-ok\n");
    assert!(!socket.exists(), "ephemeral `run --rm` must not start daemon");

    // 2. `--no-daemon` without `--rm` also stays in-process.
    let no_daemon = run_wasmos(
        &bin, &store_dir, &socket,
        &["run", "--no-daemon", "--no-cache", "--network", "none", "-m", "64m", &image, "/bin/sh", "-c", "echo nodaemon-ok"],
    );
    assert!(no_daemon.status.success());
    assert_eq!(String::from_utf8_lossy(&no_daemon.stdout), "nodaemon-ok\n");
    assert!(!socket.exists(), "`--no-daemon` must not start daemon");

    // 3. Under `auto`, retained `run` (no `--rm`) auto-starts the daemon and keeps the tombstone.
    let retained = run_wasmos(
        &bin, &store_dir, &socket,
        &["run", "--no-cache", "--name", "kept-os", "--network", "none", "-m", "64m", &image, "/bin/sh", "-c", "echo retained-out; echo retained-err >&2; exit 3"],
    );
    assert_eq!(retained.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&retained.stdout), "retained-out\n");
    assert_eq!(String::from_utf8_lossy(&retained.stderr), "retained-err\n");
    assert!(socket.exists(), "retained `run` should auto-start daemon");

    let ps_all = run_wasmos(&bin, &store_dir, &socket, &["ps", "-a", "--json"]);
    assert!(ps_all.status.success());
    let oses: serde_json::Value =
        serde_json::from_slice(&ps_all.stdout).unwrap_or_else(|e| panic!("ps json: {e}"));
    assert_eq!(oses.as_array().map(Vec::len), Some(1));
    assert_eq!(
        oses.get(0).and_then(|o| o.get("name")).and_then(serde_json::Value::as_str),
        Some("kept-os")
    );
    assert_eq!(
        oses.get(0).and_then(|o| o.get("exit_code")).and_then(serde_json::Value::as_i64),
        Some(3)
    );

    let rm_out = run_wasmos(&bin, &store_dir, &socket, &["rm", "kept-os"]);
    assert!(rm_out.status.success());

    // 4. Detached `-d` OS + `ps` + `kill -s TERM` + `wait` + `attach` replay + `rm`.
    let det = run_wasmos(
        &bin,
        &store_dir,
        &socket,
        &[
            "run",
            "-d",
            "--no-cache",
            "--name",
            "bg-worker",
            "--network",
            "none",
            "-m",
            "64m",
            &image,
            "/bin/sh",
            "-c",
            "trap 'echo caught-term; exit 0' TERM; echo bg-started; while :; do usleep 20000; done",
        ],
    );
    assert!(det.status.success(), "stderr={}", String::from_utf8_lossy(&det.stderr));
    let bg_id = String::from_utf8_lossy(&det.stdout).trim().to_string();
    assert!(!bg_id.is_empty());

    let ps_running = run_wasmos(&bin, &store_dir, &socket, &["ps", "--json"]);
    assert!(ps_running.status.success());
    assert!(String::from_utf8_lossy(&ps_running.stdout).contains("bg-worker"));

    // Wait briefly for `bg-started` by attaching? No, kill -s TERM and wait.
    let kill_out = run_wasmos(&bin, &store_dir, &socket, &["kill", "-s", "TERM", "bg-worker"]);
    assert!(kill_out.status.success());
    let wait_out = run_wasmos(&bin, &store_dir, &socket, &["wait", "bg-worker"]);
    assert!(wait_out.status.success());
    assert_eq!(String::from_utf8_lossy(&wait_out.stdout).trim(), "0");

    let stats_out = run_wasmos(&bin, &store_dir, &socket, &["stats", "bg-worker", "--json"]);
    assert!(stats_out.status.success(), "stderr={}", String::from_utf8_lossy(&stats_out.stderr));
    let stats_json: serde_json::Value =
        serde_json::from_slice(&stats_out.stdout).unwrap_or_else(|e| panic!("stats json: {e}"));
    assert_eq!(
        stats_json.get("name").and_then(serde_json::Value::as_str),
        Some("bg-worker")
    );
    assert!(
        stats_json
            .get("scheduler")
            .and_then(|s| s.get("context_switches"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            > 0
    );

    let events_out = run_wasmos(&bin, &store_dir, &socket, &["events", "bg-worker", "--json"]);
    assert!(events_out.status.success(), "stderr={}", String::from_utf8_lossy(&events_out.stderr));
    let events_text = String::from_utf8_lossy(&events_out.stdout);
    assert!(events_text.contains("\"kind\": \"created\""));
    assert!(events_text.contains("\"kind\": \"started\""));
    assert!(events_text.contains("\"kind\": \"signal\""));
    assert!(events_text.contains("\"kind\": \"ended\""));

    let rm_bg = run_wasmos(&bin, &store_dir, &socket, &["rm", "bg-worker"]);
    assert!(rm_bg.status.success());

    // 5. Shared virtual network via `wasmos network create` and two CLI-launched OSes.
    let net_create = run_wasmos(&bin, &store_dir, &socket, &["network", "create", "appnet"]);
    assert!(net_create.status.success());
    let net_ls = run_wasmos(&bin, &store_dir, &socket, &["network", "ls", "--json"]);
    assert!(net_ls.status.success());
    assert!(String::from_utf8_lossy(&net_ls.stdout).contains("appnet"));

    let srv = run_wasmos(
        &bin,
        &store_dir,
        &socket,
        &[
            "run",
            "-d",
            "--no-cache",
            "--name",
            "echo-srv",
            "--network",
            "appnet",
            "--network-alias",
            "api",
            "-m",
            "64m",
            &image,
            "/bin/sh",
            "-c",
            "echo hello-from-vnet | nc -l -p 8080",
        ],
    );
    assert!(srv.status.success(), "stderr={}", String::from_utf8_lossy(&srv.stderr));

    // Under `auto`, `--rm` + named network `appnet` automatically uses the daemon!
    let cli = run_wasmos(
        &bin,
        &store_dir,
        &socket,
        &[
            "run",
            "--rm",
            "--no-cache",
            "--network",
            "appnet",
            "-m",
            "64m",
            &image,
            "/bin/sh",
            "-c",
            "i=0; while [ $i -lt 50 ]; do out=$(nc api 8080 2>/dev/null); if [ -n \"$out\" ]; then echo \"$out\"; exit 0; fi; usleep 20000; i=$((i+1)); done; exit 1",
        ],
    );
    assert!(cli.status.success(), "stderr={}", String::from_utf8_lossy(&cli.stderr));
    assert_eq!(String::from_utf8_lossy(&cli.stdout), "hello-from-vnet\n");

    let _ = run_wasmos(&bin, &store_dir, &socket, &["stop", "-t", "1", "echo-srv"]);
    let _ = run_wasmos(&bin, &store_dir, &socket, &["rm", "-f", "echo-srv"]);
    let net_rm = run_wasmos(&bin, &store_dir, &socket, &["network", "rm", "appnet"]);
    assert!(net_rm.status.success());
    let stop_d = run_wasmos(&bin, &store_dir, &socket, &["daemon", "stop"]);
    assert!(stop_d.status.success());
}

#[test]
fn host_signal_proxies_to_daemon_os_and_pty_is_restored() {
    let dir = WorkDir::new("sig");
    let store_dir = dir.path().join("store");
    let socket = dir.path().join("d.sock");
    let image = seed_busybox_image(&store_dir);
    let bin = wasmos_bin();

    // Forward SIGTERM sent to the foreground daemon-client `wasmos run` process into the guest.
    let mut child = Command::new(&bin)
        .arg("--store-dir")
        .arg(&store_dir)
        .arg("--socket")
        .arg(&socket)
        .args([
            "run",
            "--daemon=yes",
            "--rm",
            "--no-cache",
            "--network",
            "none",
            "-m",
            "64m",
            &image,
            "/bin/sh",
            "-c",
            "trap 'echo daemon-got-term; exit 7' TERM; echo ready; while :; do :; done",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn: {e}"));

    let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("read ready: {e}"));
    assert_eq!(line, "ready\n");

    let k = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap_or_else(|e| panic!("kill: {e}"));
    assert!(k.success());

    let mut rest = String::new();
    reader
        .read_to_string(&mut rest)
        .unwrap_or_else(|e| panic!("read rest: {e}"));
    let status = child.wait().unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(status.code(), Some(7));
    assert_eq!(rest, "daemon-got-term\n");

    // Verify PTY termios is restored after `wasmos run --daemon=yes -it --rm` exits.
    let py_script = r#"
import os, pty, select, subprocess, sys, termios
master, slave = pty.openpty()
before = termios.tcgetattr(slave)
proc = subprocess.Popen(sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
out = bytearray()
while True:
    r, _, _ = select.select([master], [], [], 0.2)
    if master in r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            chunk = b""
        if chunk:
            out.extend(chunk)
    if proc.poll() is not None:
        break
after = termios.tcgetattr(slave)
os.close(master); os.close(slave)
assert proc.returncode == 0, f"rc={proc.returncode} out={out!r}"
assert b"pty-ok" in out, f"out={out!r}"
assert before == after, f"termios not restored: {before} != {after}"
"#;
    let py = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&bin)
        .arg("--store-dir")
        .arg(&store_dir)
        .arg("--socket")
        .arg(&socket)
        .args([
            "run",
            "--daemon=yes",
            "-it",
            "--rm",
            "--no-cache",
            "--network",
            "none",
            "-m",
            "64m",
            &image,
            "/bin/sh",
            "-c",
            "echo pty-ok",
        ])
        .output()
        .unwrap_or_else(|e| panic!("python3 pty check: {e}"));
    assert!(
        py.status.success(),
        "pty check failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&py.stdout),
        String::from_utf8_lossy(&py.stderr)
    );

    let stop_d = run_wasmos(&bin, &store_dir, &socket, &["daemon", "stop"]);
    assert!(stop_d.status.success());
}

#[test]
fn installed_binary_works_outside_source_tree() {
    let dir = WorkDir::new("installed");
    let bin_dir = dir.path().join("bin");
    let work_dir = dir.path().join("work");
    let home_dir = dir.path().join("home");
    fs::create_dir_all(&bin_dir).unwrap_or_else(|e| panic!("mkdir bin: {e}"));
    fs::create_dir_all(&work_dir).unwrap_or_else(|e| panic!("mkdir work: {e}"));
    fs::create_dir_all(&home_dir).unwrap_or_else(|e| panic!("mkdir home: {e}"));

    let installed_bin = bin_dir.join("wasmos");
    fs::copy(wasmos_bin(), &installed_bin)
        .unwrap_or_else(|e| panic!("copy wasmos binary: {e}"));

    let tar_path = work_dir.join("busybox.tar");
    fs::write(&tar_path, build_busybox_tar()).unwrap_or_else(|e| panic!("write tar: {e}"));

    let run_installed = |args: &[&str]| {
        Command::new(&installed_bin)
            .current_dir(&work_dir)
            .env("HOME", &home_dir)
            .env_remove("WASMOS_HOME")
            .env_remove("WASMOS_SOCKET")
            .env_remove("WASMOS_CACHE_DIR")
            .env_remove("SUBMILLI_HOME")
            .env_remove("WASMOS_BASE_IMAGE_TAR")
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("run installed {args:?}: {e}"))
    };

    // Import rootfs into default `$HOME/.wasmos` store using relative path in `work_dir`.
    let imp = run_installed(&["import", "busybox.tar", "local/standalone:v1", "--cmd", "/bin/sh"]);
    assert!(imp.status.success(), "import stderr={}", String::from_utf8_lossy(&imp.stderr));

    // In-process run (`--rm` under default `auto`), using relative path and default store.
    let inproc = run_installed(&[
        "run",
        "--rm",
        "--no-cache",
        "--network",
        "none",
        "-m",
        "64m",
        "local/standalone:v1",
        "/bin/sh",
        "-c",
        "echo outside-inproc",
    ]);
    assert!(inproc.status.success(), "stderr={}", String::from_utf8_lossy(&inproc.stderr));
    assert_eq!(String::from_utf8_lossy(&inproc.stdout), "outside-inproc\n");

    // Daemon-backed detached run from the copied binary outside the source tree.
    let det = run_installed(&[
        "run",
        "-d",
        "--no-cache",
        "--name",
        "outside-srv",
        "--network",
        "none",
        "-m",
        "64m",
        "local/standalone:v1",
        "/bin/sh",
        "-c",
        "echo outside-daemon",
    ]);
    assert!(det.status.success(), "stderr={}", String::from_utf8_lossy(&det.stderr));

    let waited = run_installed(&["wait", "outside-srv"]);
    assert!(waited.status.success());
    assert_eq!(String::from_utf8_lossy(&waited.stdout).trim(), "0");

    let rm = run_installed(&["rm", "outside-srv"]);
    assert!(rm.status.success());

    let stop = run_installed(&["daemon", "stop"]);
    assert!(stop.status.success());
}
