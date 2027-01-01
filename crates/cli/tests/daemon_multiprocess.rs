//! End-to-end multi-process tests for on-demand `wasmos daemon`: `flock` thundering-herd auto-start,
//! stale socket cleanup, creating/attaching/resizing/signalling/waiting on an OS across processes,
//! and idle auto-exit (`docs/arch-plan.md` M8-06).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonPaths, OutcomeInfo, PullPolicy, RootfsSpec, SpawnConfig,
    WinSizeSpec, is_lock_held, read_lock_metadata,
};
use wasmos_oci::{ImageStore, OciRuntimeConfig};

static NEXT_MP_DIR: AtomicUsize = AtomicUsize::new(1);

const APPLETS: &[&str] = &["cat", "echo", "kill", "sh", "sleep", "stty", "usleep"];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_MP_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wmp-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let lock = self.0.join("d.lock");
        if is_lock_held(&lock) {
            if let Some(meta) = read_lock_metadata(&lock) {
                let _ = Command::new("kill")
                    .args(["-TERM", &meta.pid.to_string()])
                    .status();
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wasmos_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wasmos"))
}

fn seed_busybox_image(store_dir: &Path) -> String {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_process_on_demand_autostart_flock_race_attach_resize_signal_and_wait() {
    let dir = TempDirGuard::new("mp");
    let store_dir = dir.path().join("store");
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));

    // Plant a stale socket path before any daemon starts to prove `flock`-guarded cleanup.
    fs::write(&paths.socket, b"stale").unwrap_or_else(|e| panic!("write stale: {e}"));

    let mut spawn_cfg = SpawnConfig::new(paths.clone(), store_dir.clone());
    spawn_cfg.no_cache = true;
    spawn_cfg.wasmos_exe = Some(wasmos_bin());
    spawn_cfg.idle_timeout = Some(Duration::from_secs(60));

    // Six concurrent callers race to auto-start the on-demand daemon.
    let mut racers = Vec::new();
    for _ in 0..6 {
        let cfg = spawn_cfg.clone();
        racers.push(tokio::spawn(async move {
            Client::connect_or_start(&cfg)
                .await
                .unwrap_or_else(|e| panic!("connect_or_start: {e}"))
        }));
    }
    let mut clients = Vec::new();
    for r in racers {
        clients.push(r.await.unwrap_or_else(|e| panic!("join racer: {e}")));
    }

    let daemon_pid = clients
        .first()
        .map(|c| c.daemon_info().pid)
        .unwrap_or(0);
    assert_ne!(daemon_pid, 0);
    assert_ne!(daemon_pid, std::process::id(), "daemon must run in a separate OS process");
    for c in &clients {
        assert_eq!(
            c.daemon_info().pid,
            daemon_pid,
            "all concurrent auto-starters must converge on the single flock winner"
        );
    }

    // `wasmos daemon status --json` from another subprocess sees the running daemon PID.
    let status_out = Command::new(wasmos_bin())
        .arg("--store-dir")
        .arg(&store_dir)
        .args(["daemon", "status", "--json", "--socket"])
        .arg(&paths.socket)
        .output()
        .unwrap_or_else(|e| panic!("run daemon status: {e}"));
    assert!(status_out.status.success(), "{}", String::from_utf8_lossy(&status_out.stderr));
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout)
        .unwrap_or_else(|e| panic!("parse status json: {e}"));
    assert_eq!(
        status_json.get("pid").and_then(serde_json::Value::as_u64),
        Some(u64::from(daemon_pid))
    );

    let mut ctrl = clients.pop().unwrap_or_else(|| panic!("no client"));
    let mut waiter = clients.pop().unwrap_or_else(|| panic!("no second client"));
    drop(clients);

    // Create an interactive TTY OS inside the external daemon process.
    let created = ctrl
        .create(CreateSpec {
            name: Some("remote-tty".into()),
            rm: false,
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap 'echo sigterm-caught; exit 0' TERM; \
                 echo tty-ready; \
                 while :; do \
                   if read cmd && [ \"$cmd\" = \"size\" ]; then stty size; break; fi; \
                 done; \
                 echo size-done; \
                 while :; do usleep 20000; done"
                    .into(),
            ],
            memory_max: 64 << 20,
            tty: true,
            raw_tty: true,
            open_stdin: true,
            winsize: WinSizeSpec {
                rows: 24,
                cols: 80,
                xpixel: 0,
                ypixel: 0,
            },
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));

    let mut attached = ctrl
        .attach("remote-tty", false)
        .await
        .unwrap_or_else(|e| panic!("attach: {e}"));
    assert!(attached.tty);
    assert!(attached.stdin_open);

    ctrl.start(&created.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));

    let mut out = String::new();
    let frame_timeout = Duration::from_secs(30);
    while !out.contains("tty-ready") {
        let frame = tokio::time::timeout(frame_timeout, attached.next_frame())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for tty-ready; out={out:?}"))
            .unwrap_or_else(|e| panic!("frame: {e}"));
        match frame {
            Some(AttachFrame::Stdout(b)) => out.push_str(&String::from_utf8_lossy(&b)),
            Some(AttachFrame::Exit(ex)) => panic!("exited before tty-ready: {ex:?}; out={out:?}"),
            None => panic!("EOF before tty-ready; out={out:?}"),
            _ => {}
        }
    }

    // Resize terminal over the attached stream, then ask `stty size` over stdin.
    attached
        .send_resize(WinSizeSpec {
            rows: 48,
            cols: 132,
            xpixel: 0,
            ypixel: 0,
        })
        .await
        .unwrap_or_else(|e| panic!("resize: {e}"));
    attached
        .send_stdin(b"size\n")
        .await
        .unwrap_or_else(|e| panic!("stdin: {e}"));

    while !out.contains("size-done") {
        let frame = tokio::time::timeout(frame_timeout, attached.next_frame())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for size-done; out={out:?}"))
            .unwrap_or_else(|e| panic!("frame: {e}"));
        match frame {
            Some(AttachFrame::Stdout(b)) => out.push_str(&String::from_utf8_lossy(&b)),
            Some(AttachFrame::Exit(ex)) => panic!("exited before size-done: {ex:?}; out={out:?}"),
            None => panic!("EOF before size-done; out={out:?}"),
            _ => {}
        }
    }
    assert!(out.contains("48 132"), "expected resized winsize 48 132 in out={out:?}");

    // Wait on the OS from `waiter` while sending `SIGTERM` (15) from `ctrl`.
    let wait_task = tokio::spawn(async move {
        waiter
            .wait("remote-tty")
            .await
            .unwrap_or_else(|e| panic!("wait: {e}"))
    });
    ctrl.signal("remote-tty", 15, None)
        .await
        .unwrap_or_else(|e| panic!("signal SIGTERM: {e}"));

    let mut exit_seen = false;
    loop {
        let frame = tokio::time::timeout(frame_timeout, attached.next_frame())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for SIGTERM exit; out={out:?}"))
            .unwrap_or_else(|e| panic!("frame: {e}"));
        match frame {
            Some(AttachFrame::Stdout(b)) => out.push_str(&String::from_utf8_lossy(&b)),
            Some(AttachFrame::Exit(ex)) => {
                assert_eq!(ex.exit_code, 0);
                exit_seen = true;
                break;
            }
            None => break,
            _ => {}
        }
    }
    assert!(exit_seen);
    assert!(out.contains("sigterm-caught"), "out={out:?}");

    let waited = wait_task.await.unwrap_or_else(|e| panic!("join wait: {e}"));
    assert_eq!(waited.outcome, OutcomeInfo::Exited { code: 0 });

    ctrl.delete("remote-tty", false)
        .await
        .unwrap_or_else(|e| panic!("delete: {e}"));
    drop(attached);
    drop(ctrl);

    // Stop the external daemon via `wasmos daemon stop` subprocess.
    let stop_status = Command::new(wasmos_bin())
        .arg("--store-dir")
        .arg(&store_dir)
        .args(["daemon", "stop", "--socket"])
        .arg(&paths.socket)
        .status()
        .unwrap_or_else(|e| panic!("daemon stop: {e}"));
    assert!(stop_status.success());
    assert!(!is_lock_held(&paths.lock));
    assert!(!paths.socket.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_demand_daemon_exits_automatically_after_idle_timeout() {
    let dir = TempDirGuard::new("idle");
    let store_dir = dir.path().join("store");
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));

    let mut spawn_cfg = SpawnConfig::new(paths.clone(), store_dir);
    spawn_cfg.no_cache = true;
    spawn_cfg.wasmos_exe = Some(wasmos_bin());
    spawn_cfg.idle_timeout = Some(Duration::from_millis(350));

    let mut client = Client::connect_or_start(&spawn_cfg)
        .await
        .unwrap_or_else(|e| panic!("connect_or_start: {e}"));
    assert!(is_lock_held(&paths.lock));

    let created = client
        .create(CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 0".into()],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));
    client
        .start(&created.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));
    let res = client
        .wait(&created.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(res.exit_code, 0);

    // Drop the last client connection so the daemon becomes completely idle (0 OSes, 0 clients).
    drop(client);

    let deadline = Instant::now() + Duration::from_secs(10);
    while (is_lock_held(&paths.lock) || paths.socket.exists()) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !is_lock_held(&paths.lock),
        "idle daemon should have released its flock and exited"
    );
    assert!(
        !paths.socket.exists(),
        "idle daemon should have unlinked its Unix socket before exiting"
    );
}
