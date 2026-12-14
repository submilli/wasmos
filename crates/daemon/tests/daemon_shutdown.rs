//! Integration tests for ordered daemon shutdown and complete host-resource reclamation
//! (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-09).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, DaemonState,
    ErrorCode, MountSpec, NetModeSpec, RootfsSpec, SeedFile, is_lock_held,
};
use wasmos_vm::{Host, HostConfig};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wdshut-{tag}-{}-{n}", std::process::id()));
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
            ("/bin/echo".into(), "/bin/busybox".into()),
            ("/bin/usleep".into(), "/bin/busybox".into()),
        ],
    }
}

fn pick_free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind ephemeral: {e}"));
    l.local_addr()
        .unwrap_or_else(|e| panic!("local_addr: {e}"))
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_shutdown_stops_oses_gracefully_and_releases_ports_and_lock() {
    let dir = TempDirGuard::new("srv");
    let bind_dir = dir.path().join("mnt");
    fs::create_dir_all(&bind_dir).unwrap_or_else(|e| panic!("mkdir mnt: {e}"));

    let paths = DaemonPaths::from_socket(dir.path().join("d.sock"));
    let mut cfg = DaemonConfig::new(paths.clone(), dir.path().join("store"));
    cfg.idle_timeout = None;
    cfg.shutdown_grace = Duration::from_millis(400);
    cfg.workers = 2;

    let srv_paths = paths.clone();
    let server = tokio::spawn(async move {
        DaemonServer::serve(cfg)
            .await
            .unwrap_or_else(|e| panic!("serve: {e}"))
    });
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    while Client::connect(&srv_paths.socket).await.is_err() {
        assert!(Instant::now() < deadline, "daemon failed to bind socket");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let mut client = Client::connect(&paths.socket)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    client
        .create_network("appnet")
        .await
        .unwrap_or_else(|e| panic!("create_network: {e}"));

    let host_port = pick_free_tcp_port();

    // OS 1: traps SIGTERM, writes marker file to bind mount, and publishes a host TCP port.
    let os1 = client
        .create(CreateSpec {
            name: Some("graceful-srv".into()),
            rootfs: busybox_rootfs(),
            mounts: vec![MountSpec {
                host_path: bind_dir.clone(),
                guest_path: "/mnt".into(),
                read_only: false,
            }],
            net_mode: NetModeSpec::Named {
                network: "appnet".into(),
                aliases: Vec::new(),
            },
            publish: vec![format!("127.0.0.1:{host_port}:8080")],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap 'echo clean > /mnt/stopped; exit 0' TERM; echo os1-ready; while :; do usleep 10000; done".into(),
            ],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create os1: {e}"));

    // OS 2: ignores SIGTERM (must be killed after the single shared grace window).
    let os2 = client
        .create(CreateSpec {
            name: Some("stubborn-os".into()),
            rootfs: busybox_rootfs(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap '' TERM; echo os2-ready; while :; do usleep 10000; done".into(),
            ],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create os2: {e}"));

    // OS 3: created, never started.
    let _os3 = client
        .create(CreateSpec {
            name: Some("created-only".into()),
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 0".into()],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create os3: {e}"));

    let mut att1 = client
        .attach("graceful-srv", false)
        .await
        .unwrap_or_else(|e| panic!("attach os1: {e}"));
    let mut att2 = client
        .attach("stubborn-os", false)
        .await
        .unwrap_or_else(|e| panic!("attach os2: {e}"));
    client
        .start(&os1.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start os1: {e}"));
    client
        .start(&os2.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start os2: {e}"));

    for (att, marker) in [(&mut att1, "os1-ready"), (&mut att2, "os2-ready")] {
        let mut out = String::new();
        while !out.contains(marker) {
            if let Some(AttachFrame::Stdout(b)) = att
                .next_frame()
                .await
                .unwrap_or_else(|e| panic!("frame {marker}: {e}"))
            {
                out.push_str(&String::from_utf8_lossy(&b));
            }
        }
    }

    // Host port is currently bound by the daemon's virtual network ingress listener.
    assert!(
        TcpListener::bind(("127.0.0.1", host_port)).is_err(),
        "published port {host_port} should be bound while daemon is running"
    );

    let t0 = Instant::now();
    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown_daemon: {e}"));
    drop(client);
    drop(att1);
    drop(att2);

    let _exit = server.await.unwrap_or_else(|e| panic!("join server: {e}"));
    let elapsed = t0.elapsed();

    assert!(
        !is_lock_held(&paths.lock),
        "flock must be released after daemon exit"
    );
    assert!(
        !paths.socket.exists(),
        "Unix socket must be unlinked on daemon shutdown"
    );
    assert_eq!(
        fs::read_to_string(bind_dir.join("stopped")).ok().as_deref(),
        Some("clean\n"),
        "graceful OS should have run its SIGTERM trap and flushed bind-mounted file"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "shutdown should share one grace window, took {elapsed:?}"
    );
    // Published host TCP port must be released with no leaked listener socket.
    TcpListener::bind(("127.0.0.1", host_port))
        .unwrap_or_else(|e| panic!("host port {host_port} leaked after daemon stop: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_all_stops_in_reverse_creation_order_and_reclaims_all_host_memory() {
    let dir = TempDirGuard::new("order");
    let host = Arc::new(
        Host::new(HostConfig {
            workers: 2,
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host::new: {e}")),
    );
    let state = DaemonState::new(
        Arc::clone(&host),
        dir.path().join("store"),
        None,
        dir.path().to_path_buf(),
    );

    state
        .create_network("net-a".into())
        .unwrap_or_else(|e| panic!("create_network: {e}"));
    let os1 = state
        .create(CreateSpec {
            name: Some("first".into()),
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "while :; do usleep 10000; done".into()],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create 1: {e}"));
    let os2 = state
        .create(CreateSpec {
            name: Some("second".into()),
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "while :; do usleep 10000; done".into()],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create 2: {e}"));
    let os3 = state
        .create(CreateSpec {
            name: Some("third-unstarted".into()),
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 0".into()],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create 3: {e}"));

    state
        .start(&os1.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start 1: {e}"));
    state
        .start(&os2.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start 2: {e}"));
    assert!(host.admitted_memory() >= 192 << 20);

    let order = state.shutdown_all(Duration::from_millis(250)).await;
    assert_eq!(
        order,
        vec![os3.id, os2.id, os1.id],
        "daemon shutdown must stop OSes in reverse creation order"
    );
    assert!(state.list().is_empty());
    assert!(state.list_networks().is_empty());
    assert!(host.oses().is_empty(), "Host registry must be empty after shutdown");
    assert_eq!(
        host.admitted_memory(),
        0,
        "Host admitted memory must return to 0 after shutdown"
    );

    // New mutations must be refused once shutdown has begun.
    let refused_create = state.create(CreateSpec::default()).await;
    assert!(matches!(
        refused_create,
        Err(wasmos_daemon::DaemonError::Remote {
            code: ErrorCode::Conflict,
            ..
        })
    ));
    let refused_net = state.create_network("late-net".into());
    assert!(matches!(
        refused_net,
        Err(wasmos_daemon::DaemonError::Remote {
            code: ErrorCode::Conflict,
            ..
        })
    ));
}
