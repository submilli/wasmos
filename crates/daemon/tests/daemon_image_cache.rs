//! Integration tests for OCI unpacked-image reuse across repeated daemon creates, daemon
//! restarts, retagging, private guest writes/mounts, single-flight fills, and cache bounds.

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use wasmos_daemon::image_cache::{CachedImage, PreparedImageCache};
use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, ErrorCode,
    MountSpec, NetModeSpec, OutcomeInfo, PullPolicy, RootfsSpec,
};
use wasmos_kernel::vfs::BaseImage;
use wasmos_oci::{ImageStore, OciRuntimeConfig};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wdimg-{tag}-{}-{n}", std::process::id()));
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

fn busybox_tar_with_marker(marker: &str) -> Vec<u8> {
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
        for applet in ["sh", "cat", "echo", "test", "pwd"] {
            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            shdr.set_cksum();
            builder
                .append_link(&mut shdr, format!("bin/{applet}"), "/bin/busybox")
                .unwrap_or_else(|e| panic!("tar symlink {applet}: {e}"));
        }
        let mbytes = marker.as_bytes();
        let mut mhdr = tar::Header::new_gnu();
        mhdr.set_size(u64::try_from(mbytes.len()).unwrap_or(0));
        mhdr.set_mode(0o644);
        mhdr.set_cksum();
        builder
            .append_data(&mut mhdr, "etc/marker", mbytes)
            .unwrap_or_else(|e| panic!("tar marker: {e}"));
        builder.finish().unwrap_or_else(|e| panic!("tar finish: {e}"));
    }
    tar_bytes
}

fn import_busybox_image(store_dir: &Path, reference: &str, marker: &str, workdir: &str) {
    let store = ImageStore::new(store_dir);
    let cfg = OciRuntimeConfig {
        env: vec![
            "PATH=/bin".to_string(),
            format!("IMG_MARKER={marker}"),
        ],
        working_dir: workdir.to_string(),
        cmd: vec!["/bin/sh".to_string()],
        ..OciRuntimeConfig::default()
    };
    store
        .import_rootfs_archive(reference, &busybox_tar_with_marker(marker)[..], cfg)
        .unwrap_or_else(|e| panic!("import {reference}: {e}"));
}

fn remove_all_layer_blobs(store_dir: &Path, reference: &str) {
    let store = ImageStore::new(store_dir);
    let digest = store
        .manifest_digest(reference)
        .unwrap_or_else(|e| panic!("manifest_digest: {e}"));
    let hex = digest
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("bad digest {digest}"));
    let raw = fs::read(store_dir.join("blobs/sha256").join(hex))
        .unwrap_or_else(|e| panic!("read manifest: {e}"));
    let doc: serde_json::Value =
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("parse manifest: {e}"));
    for layer in doc
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(ld) = layer.get("digest").and_then(serde_json::Value::as_str) {
            if let Some(lhex) = ld.strip_prefix("sha256:") {
                fs::remove_file(store_dir.join("blobs/sha256").join(lhex))
                    .unwrap_or_else(|e| panic!("remove layer {lhex}: {e}"));
            }
        }
    }
}

async fn start_daemon(
    dir: &Path,
    store_dir: &Path,
    sock_name: &str,
) -> (DaemonPaths, tokio::task::JoinHandle<()>) {
    let paths = DaemonPaths::from_socket(dir.join(sock_name));
    let mut cfg = DaemonConfig::new(paths.clone(), store_dir.to_path_buf());
    cfg.idle_timeout = None;
    cfg.workers = 2;
    cfg.cache_dir = None;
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

async fn run_cmd(client: &mut Client, spec: CreateSpec) -> (i32, String) {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_reuses_unpacked_image_across_creates_restarts_and_retags_with_isolation() {
    let dir = TempDirGuard::new("oci-reuse");
    let store_dir = dir.path().join("store");
    import_busybox_image(&store_dir, "local/box:live", "v1", "/tmp");

    let mnt_a = dir.path().join("mnt-a");
    let mnt_b = dir.path().join("mnt-b");
    fs::create_dir_all(&mnt_a).unwrap_or_else(|e| panic!("mkdir mnt_a: {e}"));
    fs::create_dir_all(&mnt_b).unwrap_or_else(|e| panic!("mkdir mnt_b: {e}"));
    fs::write(mnt_a.join("who"), "mount-a").unwrap_or_else(|e| panic!("write mnt_a: {e}"));
    fs::write(mnt_b.join("who"), "mount-b").unwrap_or_else(|e| panic!("write mnt_b: {e}"));

    let (paths1, srv1) = start_daemon(dir.path(), &store_dir, "d1.sock").await;
    let mut client1 = Client::connect(&paths1.socket)
        .await
        .unwrap_or_else(|e| panic!("connect d1: {e}"));

    // OS A mutates `/etc/marker` (base image file), creates `/tmp/private_a`, and reads its mount.
    let (code_a, out_a) = run_cmd(
        &mut client1,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: "local/box:live".into(),
                pull_policy: PullPolicy::Never,
            },
            mounts: vec![MountSpec {
                host_path: mnt_a.clone(),
                guest_path: "/mnt_a".into(),
                read_only: false,
            }],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo dirty > /etc/marker; echo secret > /tmp/private_a; echo ok > /mnt_a/wrote; echo $IMG_MARKER:$(pwd):$(cat /etc/marker):$(cat /mnt_a/who)".into(),
            ],
            net_mode: NetModeSpec::None,
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_a, 0);
    assert_eq!(out_a, "v1:/tmp:dirty:mount-a\n");
    assert_eq!(fs::read_to_string(mnt_a.join("wrote")).ok().as_deref(), Some("ok\n"));

    // OS B uses the same image: sees clean base image, no OS A writes, and only its own mount.
    let (code_b, out_b) = run_cmd(
        &mut client1,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: "local/box:live".into(),
                pull_policy: PullPolicy::Never,
            },
            mounts: vec![MountSpec {
                host_path: mnt_b.clone(),
                guest_path: "/mnt_b".into(),
                read_only: true,
            }],
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "test ! -e /tmp/private_a && test ! -e /mnt_a && echo $IMG_MARKER:$(cat /etc/marker):$(cat /mnt_b/who)".into(),
            ],
            net_mode: NetModeSpec::None,
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_b, 0);
    assert_eq!(out_b, "v1:v1:mount-b\n");

    // Bind mount overlapping the unpacked image cache is refused.
    let unpacked_dir = store_dir.join("unpacked");
    let mount_err = client1
        .create(CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: "local/box:live".into(),
                pull_policy: PullPolicy::Never,
            },
            mounts: vec![MountSpec {
                host_path: unpacked_dir,
                guest_path: "/leak".into(),
                read_only: true,
            }],
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            net_mode: NetModeSpec::None,
            ..CreateSpec::default()
        })
        .await;
    assert_eq!(
        mount_err.err().and_then(|e| e.code()),
        Some(ErrorCode::InvalidConfig)
    );

    // Shut down daemon #1, delete compressed layer blob, and start a fresh daemon #2.
    client1
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown d1: {e}"));
    let _ = srv1.await;
    remove_all_layer_blobs(&store_dir, "local/box:live");

    let (paths2, srv2) = start_daemon(dir.path(), &store_dir, "d2.sock").await;
    let mut client2 = Client::connect(&paths2.socket)
        .await
        .unwrap_or_else(|e| panic!("connect d2: {e}"));

    // Daemon #2 hits the on-disk unpacked cache without decompressing/extracting layers.
    let (code_c, out_c) = run_cmd(
        &mut client2,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: "local/box:live".into(),
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $IMG_MARKER:$(cat /etc/marker)".into(),
            ],
            net_mode: NetModeSpec::None,
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_c, 0);
    assert_eq!(out_c, "v1:v1\n");

    // Retag `local/box:live` to v2 while daemon #2 is running: must not serve stale v1.
    import_busybox_image(&store_dir, "local/box:v2", "v2", "/var");
    ImageStore::new(&store_dir)
        .tag("local/box:v2", "local/box:live")
        .unwrap_or_else(|e| panic!("retag: {e}"));

    let (code_d, out_d) = run_cmd(
        &mut client2,
        CreateSpec {
            rm: true,
            rootfs: RootfsSpec::Image {
                reference: "local/box:live".into(),
                pull_policy: PullPolicy::Never,
            },
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $IMG_MARKER:$(pwd):$(cat /etc/marker)".into(),
            ],
            net_mode: NetModeSpec::None,
            ..CreateSpec::default()
        },
    )
    .await;
    assert_eq!(code_d, 0);
    assert_eq!(out_d, "v2:/var:v2\n");

    client2
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown d2: {e}"));
    let _ = srv2.await;
}

#[test]
fn prepared_image_cache_coalesces_concurrent_fills_and_bounds_memory() {
    let mut big = BaseImage::new();
    big.insert_file("/data.bin", 0o644, vec![7_u8; 8192]);
    let entry_bytes = big.estimated_bytes();

    // Byte bound allows 2 entries, evicts oldest on 3rd.
    let cache = PreparedImageCache::with_limits(8, entry_bytes.saturating_mul(2));
    for k in ["k1", "k2", "k3"] {
        cache.insert(CachedImage::new(
            k.to_string(),
            None,
            big.clone(),
            OciRuntimeConfig::default(),
        ));
    }
    assert_eq!(cache.len(), 2);
    assert!(cache.cached_bytes() <= entry_bytes.saturating_mul(2));
    assert!(cache.get("k1").is_none(), "oldest entry must be evicted");
    assert!(cache.get("k2").is_some());
    assert!(cache.get("k3").is_some());

    // Single-flight coalescing across 8 concurrent threads: loader runs exactly once.
    let sf_cache = Arc::new(PreparedImageCache::new());
    let calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(8));
    let results: Vec<Arc<CachedImage>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let sf_cache = Arc::clone(&sf_cache);
                let calls = Arc::clone(&calls);
                let barrier = Arc::clone(&barrier);
                let big = big.clone();
                scope.spawn(move || {
                    barrier.wait();
                    sf_cache
                        .get_or_load("oci:v1:sha256:shared", || {
                            calls.fetch_add(1, Ordering::AcqRel);
                            thread::sleep(Duration::from_millis(25));
                            Ok(CachedImage::new(
                                "oci:v1:sha256:shared".into(),
                                None,
                                big,
                                OciRuntimeConfig::default(),
                            ))
                        })
                        .unwrap_or_else(|e| panic!("get_or_load: {e}"))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| panic!("join")))
            .collect()
    });
    assert_eq!(calls.load(Ordering::Acquire), 1, "concurrent cold fills must coalesce");
    let first = results.first().unwrap_or_else(|| panic!("missing result"));
    for r in &results {
        assert!(Arc::ptr_eq(first, r), "all waiters must receive the shared Arc");
    }
}
