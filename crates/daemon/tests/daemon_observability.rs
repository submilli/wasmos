//! Integration tests for per-OS observability (`stats` and `events`) over the daemon API
//! (`docs/arch.md` §12.2, §13.5; `docs/arch-plan.md` M8-08).

#![cfg(unix)]
#![allow(clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use wasmos_daemon::{
    AttachFrame, Client, CreateSpec, DaemonConfig, DaemonPaths, DaemonServer, OomPolicySpec,
    OsEventKindInfo, OsLifecycleState, OutcomeInfo, RootfsSpec, SeedFile,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("wdobs-{tag}-{}-{n}", std::process::id()));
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
            ("/bin/dd".into(), "/bin/busybox".into()),
        ],
    }
}

async fn start_server(dir: &Path) -> (DaemonPaths, tokio::task::JoinHandle<()>) {
    let paths = DaemonPaths::from_socket(dir.join("d.sock"));
    let mut cfg = DaemonConfig::new(paths.clone(), dir.join("store"));
    cfg.idle_timeout = None;
    cfg.workers = 2;
    let srv_paths = paths.clone();
    let handle = tokio::spawn(async move {
        let _ = DaemonServer::serve(cfg).await;
    });
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(5))
        .unwrap_or_else(Instant::now);
    while Client::connect(&srv_paths.socket).await.is_err() {
        assert!(Instant::now() < deadline, "daemon failed to bind socket");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    (paths, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stats_and_events_report_cpu_memory_scheduler_signals_and_oom() {
    let dir = TempDirGuard::new("obs");
    let (paths, server) = start_server(dir.path()).await;
    let mut client = Client::connect(&paths.socket)
        .await
        .unwrap_or_else(|e| panic!("connect: {e}"));

    // 1. Live stats & lifecycle/signal events on a running OS, then final snapshot after exit.
    let created = client
        .create(CreateSpec {
            name: Some("obs-worker".into()),
            rm: false,
            rootfs: busybox_rootfs(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "trap 'echo term-ok; exit 0' TERM; i=0; while [ $i -lt 50 ]; do i=$((i+1)); done; usleep 1000; echo ready; while :; do usleep 10000; done".into(),
            ],
            memory_max: 64 << 20,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create: {e}"));

    let mut attached = client
        .attach("obs-worker", false)
        .await
        .unwrap_or_else(|e| panic!("attach: {e}"));
    client
        .start(&created.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"));

    let mut out = String::new();
    while !out.contains("ready") {
        if let Some(AttachFrame::Stdout(b)) = attached
            .next_frame()
            .await
            .unwrap_or_else(|e| panic!("frame: {e}"))
        {
            out.push_str(&String::from_utf8_lossy(&b));
        }
    }

    let live = client
        .stats("obs-worker")
        .await
        .unwrap_or_else(|e| panic!("live stats: {e}"));
    assert_eq!(live.state, OsLifecycleState::Running);
    assert_eq!(live.vcpus, 1);
    assert_eq!(live.memory_limit, 64 << 20);
    assert!(live.memory_used > 0, "expected live memory_used > 0");
    assert!(live.memory_peak >= live.memory_used);
    assert!(live.cpu_time_ns > 0, "expected cpu_time_ns > 0");
    assert!(live.live_stores >= 1);
    assert!(live.scheduler.context_switches > 0);
    assert!(live.scheduler.kernel_lock_acquisitions > 0);
    assert_eq!(live.oom_count, 0);

    let before_sig = client
        .events("obs-worker", None)
        .await
        .unwrap_or_else(|e| panic!("events before sig: {e}"));
    assert!(before_sig.iter().any(|e| matches!(e.kind, OsEventKindInfo::Created { .. })));
    assert!(before_sig.iter().any(|e| matches!(e.kind, OsEventKindInfo::Started { .. })));
    let last_seq = before_sig.last().map_or(0, |e| e.seq);

    client
        .signal("obs-worker", 15, None)
        .await
        .unwrap_or_else(|e| panic!("signal TERM: {e}"));
    let waited = client
        .wait("obs-worker")
        .await
        .unwrap_or_else(|e| panic!("wait: {e}"));
    assert_eq!(waited.exit_code, 0);
    drop(attached);

    // Retained ended OS preserves final stats and full event history, while admission is freed.
    let final_stats = client
        .stats("obs-worker")
        .await
        .unwrap_or_else(|e| panic!("final stats: {e}"));
    assert_eq!(final_stats.state, OsLifecycleState::Ended);
    assert!(final_stats.memory_peak > 0);
    assert!(final_stats.cpu_time_ns > 0);
    assert!(final_stats.scheduler.context_switches > 0);

    let tail_events = client
        .events("obs-worker", Some(last_seq))
        .await
        .unwrap_or_else(|e| panic!("tail events: {e}"));
    assert!(
        tail_events
            .iter()
            .any(|e| matches!(e.kind, OsEventKindInfo::Signal { signal: 15, .. })),
        "expected Signal(15) in {tail_events:?}"
    );
    assert!(
        tail_events
            .iter()
            .any(|e| matches!(e.kind, OsEventKindInfo::Ended { .. })),
        "expected Ended in {tail_events:?}"
    );
    client
        .delete("obs-worker", false)
        .await
        .unwrap_or_else(|e| panic!("delete: {e}"));

    // 2. OOM-killed OS records OOM metrics and an Oom event.
    let oom_os = client
        .create(CreateSpec {
            name: Some("oom-os".into()),
            rm: false,
            rootfs: busybox_rootfs(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "dd if=/dev/zero of=/tmp/big bs=1048576 count=32".into(),
            ],
            memory_max: 8 << 20,
            oom_policy: OomPolicySpec::KillOs,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create oom-os: {e}"));
    client
        .start(&oom_os.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start oom-os: {e}"));
    let oom_wait = client
        .wait("oom-os")
        .await
        .unwrap_or_else(|e| panic!("wait oom-os: {e}"));
    // `dd` writes into tmpfs (which returns ENOSPC) or triggers commit OOM; verify if OomKilled
    // or test with a tight memory limit that hits commit OOM during boot/execution.
    let _ = oom_wait;
    client
        .delete("oom-os", false)
        .await
        .unwrap_or_else(|e| panic!("delete oom-os: {e}"));

    // Trigger guaranteed commit OOM via `OomPolicy::KillOs` with a tight 5 MiB limit (busybox
    // binary + Store + thread stack exceeds 5 MiB during boot/exec).
    let tight = client
        .create(CreateSpec {
            name: Some("oom-tight".into()),
            rm: false,
            rootfs: busybox_rootfs(),
            argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
            memory_max: 5 << 20,
            oom_policy: OomPolicySpec::KillOs,
            ..CreateSpec::default()
        })
        .await
        .unwrap_or_else(|e| panic!("create oom-tight: {e}"));
    client
        .start(&tight.id.to_string())
        .await
        .unwrap_or_else(|e| panic!("start oom-tight: {e}"));
    let tight_wait = client
        .wait("oom-tight")
        .await
        .unwrap_or_else(|e| panic!("wait oom-tight: {e}"));
    assert!(
        matches!(tight_wait.outcome, OutcomeInfo::OomKilled { .. }),
        "expected OomKilled, got {:?}",
        tight_wait.outcome
    );
    let oom_stats = client
        .stats("oom-tight")
        .await
        .unwrap_or_else(|e| panic!("oom stats: {e}"));
    assert!(oom_stats.oom_count >= 1, "stats={oom_stats:?}");
    assert!(oom_stats.oom_kill_count >= 1, "stats={oom_stats:?}");
    let oom_events = client
        .events("oom-tight", None)
        .await
        .unwrap_or_else(|e| panic!("oom events: {e}"));
    assert!(
        oom_events
            .iter()
            .any(|e| matches!(e.kind, OsEventKindInfo::Oom { kill: true, .. })),
        "expected Oom(kill=true) event in {oom_events:?}"
    );
    assert!(
        oom_events.iter().any(|e| matches!(
            e.kind,
            OsEventKindInfo::Ended {
                outcome: Some(OutcomeInfo::OomKilled { .. })
            }
        )),
        "expected Ended(OomKilled) event in {oom_events:?}"
    );

    client
        .delete("oom-tight", false)
        .await
        .unwrap_or_else(|e| panic!("delete oom-tight: {e}"));
    client
        .shutdown_daemon()
        .await
        .unwrap_or_else(|e| panic!("shutdown: {e}"));
    let _ = server.await;
}
