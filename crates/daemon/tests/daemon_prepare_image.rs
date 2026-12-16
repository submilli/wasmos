//! Integration tests for `PrepareImage`, `ReleaseImage`, `RootfsSpec::Prepared`, and per-OS
//! overlay `files` / `symlinks` on `CreateSpec`.

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonError, DaemonPaths, DaemonServer,
    ErrorCode, OutcomeInfo, RootfsSpec, SeedFile,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wdprep-{tag}-{}-{n}", std::process::id()));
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

fn busybox_rootfs() -> RootfsSpec {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let bytes = fs::read(&fixture).unwrap_or_else(|e| panic!("read {}: {e}", fixture.display()));
    let b64 = BASE64.encode(bytes);
    RootfsSpec::Files {
        files: vec![SeedFile {
            guest_path: "/bin/busybox".into(),
            data_base64: b64,
            mode: 0o755,
        }],
        symlinks: vec![
            ("/bin/sh".into(), "/bin/busybox".into()),
            ("/bin/cat".into(), "/bin/busybox".into()),
            ("/bin/tr".into(), "/bin/busybox".into()),
        ],
    }
}

async fn start_server(dir: &Path) -> (DaemonPaths, tokio::task::JoinHandle<()>) {
    let paths = DaemonPaths::from_socket(dir.join("d.sock"));
    let mut cfg = DaemonConfig::new(paths.clone(), dir.join("store"));
    cfg.idle_timeout = None;
    cfg.workers = 2;
    cfg.no_cache_dir_for_test();
    let srv_paths = paths.clone();
    let handle = tokio::spawn(async move {
        let _ = DaemonServer::serve(cfg).await;
    });
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);
    while !srv_paths.socket.exists() {
        assert!(Instant::now() < deadline, "daemon failed to bind socket");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    (paths, handle)
}

trait NoCacheExt {
    fn no_cache_dir_for_test(&mut self);
}

impl NoCacheExt for DaemonConfig {
    fn no_cache_dir_for_test(&mut self) {
        self.cache_dir = None;
    }
}

async fn run_and_capture(client: &mut Client, spec: CreateSpec) -> (i32, String) {
    let os = client
        .create(spec)
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));
    let target = os.id.to_string();
    let mut attached = client
        .attach(&target, false)
        .await
        .unwrap_or_else(|e| panic!("attach: {e}"));
    client
        .start(&target)
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));

    let mut out = Vec::new();
    while let Some(frame) = attached
        .next_frame()
        .await
        .unwrap_or_else(|e| panic!("frame: {e}"))
    {
        match frame {
            AttachFrame::Stdout(b) => out.extend_from_slice(&b),
            AttachFrame::Exit(ex) => {
                assert_eq!(ex.outcome, OutcomeInfo::Exited { code: ex.exit_code });
                return (ex.exit_code, String::from_utf8_lossy(&out).into_owned());
            }
            _ => {}
        }
    }
    panic!("stream closed without Exit frame");
}

#[tokio::test]
async fn prepared_image_reuses_rootfs_with_isolated_overlay_files_and_releases() {
    let dir = TempDirGuard::new("reuse");
    let (paths, server_task) = start_server(dir.path()).await;
    let mut client = Client::connect(&paths.socket)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));

    let prepared = client
        .prepare_image(busybox_rootfs())
        .await
        .unwrap_or_else(|e| panic!("prepare_image: {e}"));
    assert!(!prepared.key.is_empty());

    let (code_a, out_a) = run_and_capture(
        &mut client,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Prepared {
                key: prepared.key.clone(),
            },
            files: vec![SeedFile {
                guest_path: "/work/nested/msg.txt".into(),
                data_base64: BASE64.encode(b"alpha\n"),
                mode: 0o644,
            }],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo mut > /tmp/only_a && tr a-z A-Z < /work/nested/msg.txt".into(),
            ],
            env: vec!["PATH=/bin".into()],
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_a, 0);
    assert_eq!(out_a, "ALPHA\n");

    let (code_b, out_b) = run_and_capture(
        &mut client,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Prepared {
                key: prepared.key.clone(),
            },
            files: vec![SeedFile {
                guest_path: "/work/nested/msg.txt".into(),
                data_base64: BASE64.encode(b"bravo\n"),
                mode: 0o644,
            }],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "test ! -e /tmp/only_a && cat /work/nested/msg.txt".into(),
            ],
            env: vec!["PATH=/bin".into()],
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_b, 0);
    assert_eq!(out_b, "bravo\n");

    client
        .release_image(&prepared.key)
        .await
        .unwrap_or_else(|e| panic!("release_image: {e}"));

    let after_release = client
        .create(CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Prepared {
                key: prepared.key.clone(),
            },
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            ..CreateSpec::default()
        })
        .await;
    assert!(
        matches!(
            after_release,
            Err(DaemonError::Remote {
                code: ErrorCode::NotFound,
                ..
            })
        ),
        "expected NotFound after release_image, got {after_release:?}"
    );

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let _ = server_task.await;
}
