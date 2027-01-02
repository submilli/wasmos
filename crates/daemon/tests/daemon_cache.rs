//! Integration tests for daemon-owned compilation cache rules: ownership/permissions at start-up,
//! sharing across OSes and restarts, bind-mount unreachability, and startup size-limit eviction
//! (`docs/arch.md` §3.4, §13.5, §16; `docs/arch-plan.md` M8-11).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_daemon::{
    Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, ErrorCode, MountSpec,
    NetModeSpec, RootfsSpec, SeedFile,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wdcache-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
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
            ("/bin/ls".into(), "/bin/busybox".into()),
            ("/bin/echo".into(), "/bin/busybox".into()),
        ],
    }
}

fn collect_cwasm(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_cwasm(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("cwasm") {
            out.push(p);
        }
    }
}

async fn wait_for_socket(socket: &Path) {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    while Client::connect(socket).await.is_err() {
        assert!(Instant::now() < deadline, "daemon failed to bind socket");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_startup_rejects_unsafe_cache_dir_and_zero_limit() {
    let dir = TempDirGuard::new("reject");

    // 1. Group-writable (0770) and world-writable (0777) cache directories are refused.
    for mode in [0o770_u32, 0o777] {
        let bad_cache = dir.path().join(format!("cache-{mode:o}"));
        fs::create_dir_all(&bad_cache).unwrap_or_else(|e| panic!("mkdir: {e}"));
        fs::set_permissions(&bad_cache, fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        let paths = DaemonPaths::from_socket(dir.path().join(format!("d-{mode:o}.sock")));
        let mut cfg = DaemonConfig::new(paths.clone(), dir.path().join("store"));
        cfg.cache_dir = Some(bad_cache);
        let err = match DaemonServer::serve(cfg).await {
            Err(e) => e,
            Ok(_) => panic!("unsafe cache mode must fail daemon start-up"),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));
        assert!(!paths.socket.exists(), "socket must not be bound on rejection");
    }

    // 2. Symlink cache directory is refused.
    let target = dir.path().join("real-cache");
    fs::create_dir_all(&target).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let link = dir.path().join("link-cache");
    std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
    let paths = DaemonPaths::from_socket(dir.path().join("d-link.sock"));
    let mut cfg = DaemonConfig::new(paths, dir.path().join("store"));
    cfg.cache_dir = Some(link);
    let err = match DaemonServer::serve(cfg).await {
        Err(e) => e,
        Ok(_) => panic!("symlink cache dir must fail daemon start-up"),
    };
    assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));

    // 3. Zero disk_cache_max_bytes with cache_dir enabled is refused.
    let paths = DaemonPaths::from_socket(dir.path().join("d-zero.sock"));
    let mut cfg = DaemonConfig::new(paths, dir.path().join("store"));
    cfg.cache_dir = Some(target);
    cfg.disk_cache_max_bytes = 0;
    let err = match DaemonServer::serve(cfg).await {
        Err(e) => e,
        Ok(_) => panic!("zero disk_cache_max_bytes must fail daemon start-up"),
    };
    assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_cache_is_owner_only_shared_and_unreachable_from_mounts() {
    let dir = TempDirGuard::new("shared");
    let cache_parent = dir.path().join("submilli");
    let cache_dir = cache_parent.join("cache");
    fs::create_dir_all(&cache_dir).unwrap_or_else(|e| panic!("mkdir cache: {e}"));
    // Owner-writable only (0755): accepted and tightened to 0700 at daemon start-up.
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod 755: {e}"));

    let paths = DaemonPaths::from_socket(dir.path().join("run").join("d.sock"));
    let mut cfg = DaemonConfig::new(paths.clone(), dir.path().join("store"));
    cfg.cache_dir = Some(cache_dir.clone());
    cfg.idle_timeout = None;
    cfg.workers = 2;

    let server = tokio::spawn(async move {
        DaemonServer::serve(cfg)
            .await
            .unwrap_or_else(|e| panic!("serve: {e}"))
    });
    wait_for_socket(&paths.socket).await;

    // Cache directory was tightened to 0700 at start-up.
    let mode = fs::metadata(&cache_dir)
        .unwrap_or_else(|e| panic!("meta: {e}"))
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);

    let mut client = Client::connect(&paths.socket)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));

    // Run two OSes sharing the same binary through the daemon's cache.
    for name in ["os-a", "os-b"] {
        let os = client
            .create(CreateSpec {
                name: Some(name.into()),
                rootfs: busybox_rootfs(),
                argv: vec!["/bin/sh".into(), "-c".into(), "echo ok".into()],
                net_mode: NetModeSpec::None,
                rm: true,
                ..CreateSpec::default()
            })
            .await
            .unwrap_or_else(|e| panic!("create {name}: {e}"));
        let id_str = os.id.to_string();
        client
            .start(&id_str)
            .await
            .unwrap_or_else(|e| panic!("start {name}: {e}"));
        let res = client
            .wait(&id_str)
            .await
            .unwrap_or_else(|e| panic!("wait {name}: {e}"));
        assert_eq!(res.exit_code, 0);
    }

    // Verify `.cwasm` artifact exists on disk with 0600 permissions inside 0700 dirs.
    let mut cwasms = Vec::new();
    collect_cwasm(&cache_dir, &mut cwasms);
    assert_eq!(cwasms.len(), 1, "expected 1 shared .cwasm artifact");
    if let Some(cwasm) = cwasms.first() {
        let fmode = fs::metadata(cwasm)
            .unwrap_or_else(|e| panic!("cwasm meta: {e}"))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(fmode, 0o600);
        if let Some(bucket) = cwasm.parent() {
            let bmode = fs::metadata(bucket)
                .unwrap_or_else(|e| panic!("bucket meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(bmode, 0o700);
        }
    }

    // Bind mounts overlapping the cache must ALL be refused:
    // exact cache dir, child inside cache dir, ancestor dir, and symlink to cache dir.
    let cache_symlink = dir.path().join("sneaky-link");
    std::os::unix::fs::symlink(&cache_dir, &cache_symlink)
        .unwrap_or_else(|e| panic!("symlink: {e}"));
    for bad_mount in [
        cache_dir.clone(),
        cache_dir.join(wasmos_vm::DISK_CACHE_FORMAT_SUBDIR),
        cache_parent.clone(),
        cache_symlink,
    ] {
        let err = match client
            .create(CreateSpec {
                rootfs: busybox_rootfs(),
                mounts: vec![MountSpec {
                    host_path: bad_mount.clone(),
                    guest_path: "/mnt".into(),
                    read_only: true,
                }],
                net_mode: NetModeSpec::None,
                ..CreateSpec::default()
            })
            .await
        {
            Err(e) => e,
            Ok(_) => panic!(
                "mount `{}` overlapping cache must be refused",
                bad_mount.display()
            ),
        };
        assert_eq!(err.code(), Some(ErrorCode::InvalidConfig));
    }

    // A symlink *inside* a legal mount pointing at the host cache dir cannot escape HostDir.
    let legal_mnt = dir.path().join("legal-mnt");
    fs::create_dir_all(&legal_mnt).unwrap_or_else(|e| panic!("mkdir legal: {e}"));
    std::os::unix::fs::symlink(&cache_dir, legal_mnt.join("escape"))
        .unwrap_or_else(|e| panic!("symlink escape: {e}"));
    let os_esc = client
        .create(CreateSpec {
            name: Some("os-escape".into()),
            rootfs: busybox_rootfs(),
            mounts: vec![MountSpec {
                host_path: legal_mnt,
                guest_path: "/mnt".into(),
                read_only: true,
            }],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("ls /mnt/escape/{} >/dev/null 2>&1 && exit 99 || exit 0", wasmos_vm::DISK_CACHE_FORMAT_SUBDIR),
            ],
            net_mode: NetModeSpec::None,
            rm: true,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create escape: {e}"));
    let esc_id = os_esc.id.to_string();
    client
        .start(&esc_id)
        .await
        .unwrap_or_else(|e| panic!("start escape: {e}"));
    let res = client
        .wait(&esc_id)
        .await
        .unwrap_or_else(|e| panic!("wait escape: {e}"));
    assert_eq!(
        res.exit_code, 0,
        "symlink inside bind mount must never reach host compilation cache"
    );

    // Waiting on an auto-removed (`rm: true`) OS AFTER it has already exited and vanished from
    // `list()` must still return its `WaitResult` rather than `NotFound`.
    let os_fast = client
        .create(CreateSpec {
            name: Some("os-fast-rm".into()),
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 42".into()],
            net_mode: NetModeSpec::None,
            rm: true,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create fast-rm: {e}"));
    let fast_id = os_fast.id.to_string();
    client
        .start(&fast_id)
        .await
        .unwrap_or_else(|e| panic!("start fast-rm: {e}"));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if client.list().await.unwrap_or_else(|e| panic!("list: {e}")).is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "fast-rm did not auto-remove in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let late = client
        .wait(&fast_id)
        .await
        .unwrap_or_else(|e| panic!("late wait fast-rm: {e}"));
    assert_eq!(late.exit_code, 42);

    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    server.await.unwrap_or_else(|e| panic!("join: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_startup_evicts_preexisting_over_budget_cache() {
    let dir = TempDirGuard::new("evict");
    let cache_dir = dir.path().join("cache");
    let bucket = cache_dir.join(wasmos_vm::DISK_CACHE_FORMAT_SUBDIR).join("old-ns").join("00");
    fs::create_dir_all(&bucket).unwrap_or_else(|e| panic!("mkdir bucket: {e}"));
    for p in [&cache_dir, &cache_dir.join(wasmos_vm::DISK_CACHE_FORMAT_SUBDIR), &cache_dir.join(wasmos_vm::DISK_CACHE_FORMAT_SUBDIR).join("old-ns"), &bucket] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod 700: {e}"));
    }

    // Seed three 4 KiB `.cwasm` files (12 KiB total) with distinct mtimes.
    let now = SystemTime::now();
    let files = [
        ("oldest.cwasm", 300_u64),
        ("middle.cwasm", 200_u64),
        ("newest.cwasm", 10_u64),
    ];
    for (name, age_secs) in files {
        let p = bucket.join(name);
        fs::write(&p, vec![0xAB_u8; 4096]).unwrap_or_else(|e| panic!("write {name}: {e}"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod 600: {e}"));
        if let Some(t) = now.checked_sub(Duration::from_secs(age_secs)) {
            let f = fs::OpenOptions::new()
                .write(true)
                .open(&p)
                .unwrap_or_else(|e| panic!("open {name}: {e}"));
            f.set_modified(t)
                .unwrap_or_else(|e| panic!("set_modified {name}: {e}"));
        }
    }

    // Start daemon with an 8 KiB disk cache limit: startup pruning must evict oldest entries
    // down to the 80% watermark (<= 6553 bytes), leaving only `newest.cwasm` (4096 bytes).
    let paths = DaemonPaths::from_socket(dir.path().join("run").join("d.sock"));
    let mut cfg = DaemonConfig::new(paths.clone(), dir.path().join("store"));
    cfg.cache_dir = Some(cache_dir.clone());
    cfg.disk_cache_max_bytes = 8192;
    cfg.idle_timeout = None;
    cfg.workers = 2;

    let server = tokio::spawn(async move {
        DaemonServer::serve(cfg)
            .await
            .unwrap_or_else(|e| panic!("serve: {e}"))
    });
    wait_for_socket(&paths.socket).await;

    assert!(!bucket.join("oldest.cwasm").exists(), "oldest entry must be evicted at start-up");
    assert!(!bucket.join("middle.cwasm").exists(), "middle entry must be evicted to reach 80% watermark");
    assert!(bucket.join("newest.cwasm").exists(), "newest entry must be retained");

    let mut client = Client::connect(&paths.socket)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));
    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    server.await.unwrap_or_else(|e| panic!("join: {e}"));
}
