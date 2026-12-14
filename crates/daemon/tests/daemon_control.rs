//! Integration tests for `wasmos-daemon` control API, `attach` stream back-pressure/detach,
//! memory admission, mount cache isolation, and multi-OS virtual networks (`docs/arch-plan.md` M8-06).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, ErrorCode, MountSpec,
    OsLifecycleState, OutcomeInfo, PullPolicy, RootfsSpec, ServerExit,
};
use wasmos_oci::{ImageStore, OciRuntimeConfig};
use wasmos_vm::{MemoryAdmission, OS_OVERHEAD};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const APPLETS: &[&str] = &[
    "cat", "echo", "head", "hostname", "kill", "ls", "nc", "nproc", "sh", "sleep", "stty", "tr",
    "uname", "usleep", "yes",
];

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        // Keep path short so Unix domain `sun_path` stays well under macOS's 104-byte limit.
        let path = PathBuf::from("/tmp").join(format!("wd-{tag}-{}-{n}", std::process::id()));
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
        let _ = fs::remove_dir_all(&self.0);
    }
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
        .unwrap_or_else(|e| panic!("import busybox archive: {e}"));
    reference.to_string()
}

async fn wait_for_socket(
    sock: &Path,
    server_task: &mut tokio::task::JoinHandle<Result<ServerExit, wasmos_daemon::DaemonError>>,
) -> Client {
    for _ in 0..200 {
        if let Ok(c) = Client::connect(sock).await {
            return c;
        }
        if server_task.is_finished() {
            let res = server_task.await;
            panic!("DaemonServer::serve exited early for {}: {res:?}", sock.display());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("daemon socket {} never became ready", sock.display());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_attach_detach_reattach_signal_and_multi_wait_lifecycle() {
    let dir = TempDirGuard::new("life");
    let store_dir = dir.path().join("store");
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));

    let mut cfg = DaemonConfig::new(paths.clone(), store_dir);
    cfg.cache_dir = None;
    cfg.task_size = 1 << 30;
    cfg.workers = 2;
    cfg.idle_timeout = None;

    let mut server_task = tokio::spawn(async move { DaemonServer::serve(cfg).await });
    let mut client = wait_for_socket(&paths.socket, &mut server_task).await;

    let script = "trap 'echo got-usr1; exit 42' USR1; \
                  echo boot-out; echo boot-err >&2; \
                  read line; echo reply:$line; \
                  while :; do usleep 20000; done";
    let created = client
        .create(CreateSpec {
            name: Some("worker-a".into()),
            rm: false,
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
            memory_max: 64 << 20,
            open_stdin: true,
            tty: false,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));
    assert_eq!(created.state, OsLifecycleState::Created);

    // Attach BEFORE `start` so zero early boot bytes can be missed.
    let mut attached = client
        .attach("worker-a", false)
        .await
        .unwrap_or_else(|e| panic!("attach: {e}"));

    // A second concurrent interactive attach must be refused with Conflict.
    let dup = client.attach("worker-a", false).await;
    assert_eq!(dup.err().and_then(|e| e.code()), Some(ErrorCode::Conflict));

    let started = client
        .start("worker-a")
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));
    assert_eq!(started.state, OsLifecycleState::Running);

    let mut out_text = String::new();
    let mut err_text = String::new();
    while !out_text.contains("boot-out\n") || !err_text.contains("boot-err\n") {
        match attached
            .next_frame()
            .await
            .unwrap_or_else(|e| panic!("frame: {e}"))
        {
            Some(AttachFrame::Stdout(b)) => out_text.push_str(&String::from_utf8_lossy(&b)),
            Some(AttachFrame::Stderr(b)) => err_text.push_str(&String::from_utf8_lossy(&b)),
            other => panic!("unexpected frame while waiting for boot output: {other:?}"),
        }
    }

    attached
        .send_stdin(b"hello-daemon\n")
        .await
        .unwrap_or_else(|e| panic!("send_stdin: {e}"));
    while !out_text.contains("reply:hello-daemon\n") {
        if let Some(AttachFrame::Stdout(b)) = attached
            .next_frame()
            .await
            .unwrap_or_else(|e| panic!("frame: {e}"))
        {
            out_text.push_str(&String::from_utf8_lossy(&b));
        }
    }

    // Detach by dropping the stream; the OS must remain running.
    drop(attached);
    let summary = client
        .get("worker-a")
        .await
        .unwrap_or_else(|e| panic!("get: {e}"));
    assert_eq!(summary.state, OsLifecycleState::Running);

    // Re-attach without replay, and spawn two concurrent `wait` clients.
    let mut reattached = None;
    for _ in 0..40 {
        if let Ok(s) = client.attach("worker-a", false).await {
            reattached = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut reattached = reattached.unwrap_or_else(|| panic!("reattach failed"));

    let sock1 = paths.socket.clone();
    let sock2 = paths.socket.clone();
    let w1 = tokio::spawn(async move {
        let mut c = Client::connect(sock1).await.unwrap_or_else(|e| panic!("c1: {e}"));
        c.wait("worker-a").await.unwrap_or_else(|e| panic!("w1: {e}"))
    });
    let w2 = tokio::spawn(async move {
        let mut c = Client::connect(sock2).await.unwrap_or_else(|e| panic!("c2: {e}"));
        c.wait(&created.id.to_string())
            .await
            .unwrap_or_else(|e| panic!("w2: {e}"))
    });

    // Linux SIGUSR1 == 10.
    let delivered = client
        .signal("worker-a", 10, None)
        .await
        .unwrap_or_else(|e| panic!("signal: {e}"));
    assert!(delivered);

    let mut post_out = String::new();
    let mut saw_exit = None;
    while let Some(frame) = reattached
        .next_frame()
        .await
        .unwrap_or_else(|e| panic!("reattach frame: {e}"))
    {
        match frame {
            AttachFrame::Stdout(b) => post_out.push_str(&String::from_utf8_lossy(&b)),
            AttachFrame::Exit(ex) => {
                saw_exit = Some(ex);
                break;
            }
            _ => {}
        }
    }
    assert!(post_out.contains("got-usr1\n"), "post_out={post_out:?}");
    let exit_frame = saw_exit.unwrap_or_else(|| panic!("missing Exit frame"));
    assert_eq!(exit_frame.exit_code, 42);
    assert_eq!(exit_frame.outcome, OutcomeInfo::Exited { code: 42 });

    let r1 = w1.await.unwrap_or_else(|e| panic!("join w1: {e}"));
    let r2 = w2.await.unwrap_or_else(|e| panic!("join w2: {e}"));
    assert_eq!(r1.exit_code, 42);
    assert_eq!(r2.exit_code, 42);

    // Host admission memory must already be back to 0 even before `delete` removes the tombstone.
    let info = client.ping().await.unwrap_or_else(|e| panic!("ping: {e}"));
    assert_eq!(info.admitted_memory, 0);
    assert_eq!(info.os_count, 1);

    client
        .delete("worker-a", false)
        .await
        .unwrap_or_else(|e| panic!("delete: {e}"));
    assert!(
        client
            .list()
            .await
            .unwrap_or_else(|e| panic!("list: {e}"))
            .is_empty()
    );

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let exit = server_task
        .await
        .unwrap_or_else(|e| panic!("join server: {e}"))
        .unwrap_or_else(|e| panic!("serve: {e}"));
    assert_eq!(exit, ServerExit::ShutdownRequested);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_oversubscription_graceful_stop_and_cache_mount_guard() {
    let dir = TempDirGuard::new("adm");
    let store_dir = dir.path().join("store");
    let cache_dir = dir.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap_or_else(|e| panic!("mkdir cache: {e}"));
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("rt/d.sock"));

    let one_os_limit = 64 << 20;
    let mut cfg = DaemonConfig::new(paths.clone(), store_dir);
    cfg.cache_dir = Some(cache_dir.clone());
    cfg.task_size = 1 << 30;
    cfg.workers = 2;
    cfg.memory_admission = MemoryAdmission::Bytes(one_os_limit + OS_OVERHEAD);
    cfg.idle_timeout = None;

    let mut server_task = tokio::spawn(async move { DaemonServer::serve(cfg).await });
    let mut client = wait_for_socket(&paths.socket, &mut server_task).await;

    // Mounting the compilation cache directory into a guest must be refused.
    let bad_mount = client
        .create(CreateSpec {
            rootfs: RootfsSpec::Image {
                reference: image.clone(),
                pull_policy: PullPolicy::Never,
            },
            mounts: vec![MountSpec {
                host_path: cache_dir,
                guest_path: "/mnt".into(),
                read_only: true,
            }],
            memory_max: one_os_limit,
            ..CreateSpec::default()
        })
        .await;
    assert_eq!(
        bad_mount.err().and_then(|e| e.code()),
        Some(ErrorCode::InvalidConfig)
    );

    // OS #1 ignores SIGTERM and spins/sleeps, with `rm: true`.
    let os1 = client
        .create(CreateSpec {
            name: Some("hog".into()),
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: image.clone(),
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap '' TERM; echo ready; sleep 60".into(),
            ],
            memory_max: one_os_limit,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create hog: {e}"));
    let mut att = client
        .attach("hog", false)
        .await
        .unwrap_or_else(|e| panic!("attach hog: {e}"));
    client
        .start(&os1.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start hog: {e}"));

    let mut ready = String::new();
    while !ready.contains("ready\n") {
        if let Some(AttachFrame::Stdout(b)) = att
            .next_frame()
            .await
            .unwrap_or_else(|e| panic!("frame: {e}"))
        {
            ready.push_str(&String::from_utf8_lossy(&b));
        }
    }
    drop(att);

    // OS #2 exceeds the Host's memory admission cap while OS #1 is live.
    let over = client
        .create(CreateSpec {
            rootfs: RootfsSpec::Image {
                reference: image.clone(),
                pull_policy: PullPolicy::Never,
            },
            memory_max: one_os_limit,
            ..CreateSpec::default()
        })
        .await;
    assert_eq!(
        over.err().and_then(|e| e.code()),
        Some(ErrorCode::Oversubscribed)
    );

    // Stop OS #1 with a 200 ms grace period: it ignores SIGTERM so it ends as `Shutdown` (143)
    // and auto-deletes (`rm: true`).
    let stopped = client
        .stop("hog", Some(Duration::from_millis(200)))
        .await
        .unwrap_or_else(|e| panic!("stop hog: {e}"));
    assert_eq!(stopped.outcome, Some(OutcomeInfo::Shutdown));
    assert_eq!(stopped.exit_code, Some(143));
    assert!(
        client
            .list()
            .await
            .unwrap_or_else(|e| panic!("list: {e}"))
            .is_empty()
    );

    // Admission room is free again: OS #2 succeeds now.
    let os2 = client
        .create(CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 7".into()],
            memory_max: one_os_limit,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create os2: {e}"));
    client
        .start(&os2.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start os2: {e}"));
    let waited = client
        .wait(&os2.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("wait os2: {e}"));
    assert_eq!(waited.exit_code, 7);

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let _ = server_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attached_fast_writer_against_slow_client_applies_backpressure_with_zero_lost_bytes() {
    let dir = TempDirGuard::new("bp");
    let store_dir = dir.path().join("store");
    let image = seed_busybox_image(&store_dir);
    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));

    let mut cfg = DaemonConfig::new(paths.clone(), store_dir);
    cfg.cache_dir = None;
    cfg.task_size = 1 << 30;
    cfg.workers = 2;
    cfg.idle_timeout = None;

    let mut server_task = tokio::spawn(async move { DaemonServer::serve(cfg).await });
    let mut client = wait_for_socket(&paths.socket, &mut server_task).await;

    // Write 512 KiB (8x the 64 KiB console stream capacity) against a deliberately slow reader.
    let created = client
        .create(CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: image,
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "yes 0123456789abcdef | head -c 524288; printf DONE".into(),
            ],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));
    let mut att = client
        .attach(&created.id.to_string(), false)
        .await
        .unwrap_or_else(|e| panic!("attach: {e}"));
    client
        .start(&created.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));

    // Pause before draining so the guest fills the 64 KiB stream and blocks on back-pressure.
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut received = Vec::new();
    let mut exit_code = None;
    while let Some(frame) = att
        .next_frame()
        .await
        .unwrap_or_else(|e| panic!("frame: {e}"))
    {
        match frame {
            AttachFrame::Stdout(chunk) => received.extend_from_slice(&chunk),
            AttachFrame::Exit(ex) => {
                exit_code = Some(ex.exit_code);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0));
    assert_eq!(received.len(), 524_288 + 4);
    assert_eq!(received.get(524_288..), Some(b"DONE".as_slice()));

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let _ = server_task.await;
}
