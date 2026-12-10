//! End-to-end scheduling of reads of a bind-mounted file, which run on the blocking pool: no host
//! operation runs on a vCPU worker thread, a sibling thread and a sibling process keep running
//! while one thread waits for a held read, a single-thread OS waiting for one is not taken for
//! deadlocked, and `SIGKILL` of a process whose read is in flight ends it and leaks no budget.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use wasmos_abi::DEFAULT_TASK_SIZE;
use wasmos_kernel::vfs::{Gate, HostOp, HostProbe};
use wasmos_vm::Host;

use support::{
    Arg, BaseImage, Console, LeakCheck, Mount, OsConfig, OsSlot, VmInputEvent, WasmProg, linux,
    push_sleb, push_uleb, run_os, start_os, strs,
};

/// The file the guest reads, in the directory mounted at `/mnt`.
const SLOW: &str = "slow.txt";

/// A read of [`SLOW`] through its open handle.
fn is_slow_read(op: HostOp, path: &str) -> bool {
    matches!(op, HostOp::ReadAt { .. }) && path == SLOW
}

/// A probed host directory with [`SLOW`] in it, and whether any operation on it ran on a vCPU
/// worker thread.
struct SlowHost {
    probe: Arc<HostProbe>,
    on_worker: Arc<AtomicBool>,
}

impl SlowHost {
    fn new(payload: &[u8]) -> Self {
        let probe = HostProbe::new();
        assert_eq!(probe.fs().write(SLOW, payload), Ok(()));
        let on_worker = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&on_worker);
        probe.before(
            |_, _| true,
            move |_, _| {
                if std::thread::current().name().is_some_and(|n| n.starts_with("wasmos-worker")) {
                    seen.store(true, Ordering::Release);
                }
            },
        );
        Self { probe, on_worker }
    }

    /// Holds every read of [`SLOW`] until the gate is released.
    fn hold_reads(&self) -> Arc<Gate> {
        self.probe.hold(is_slow_read)
    }

    fn slow_reads(&self) -> usize {
        self.probe.count(is_slow_read)
    }

    fn assert_off_workers(&self) {
        assert!(
            !self.on_worker.load(Ordering::Acquire),
            "a host operation ran on a vCPU worker thread: {:?}",
            self.probe.log()
        );
    }
}

type GateWatcher = (mpsc::UnboundedSender<Vec<u8>>, tokio::task::JoinHandle<(bool, Vec<u8>)>);

fn spawn_gate_watcher(gate: Arc<Gate>, needle: u8) -> GateWatcher {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let handle = tokio::spawn(async move {
        let mut saw = false;
        let mut captured = Vec::new();
        while let Some(chunk) = rx.recv().await {
            if !saw && gate.entered() && chunk.contains(&needle) {
                saw = true;
                gate.release();
            }
            captured.extend_from_slice(&chunk);
        }
        (saw, captured)
    });
    (tx, handle)
}

fn single_worker_host() -> Arc<Host> {
    Arc::new(
        Host::with_workers(None, 32 << 20, DEFAULT_TASK_SIZE, 1)
            .unwrap_or_else(|e| panic!("Host::with_workers(1) failed: {e:?}")),
    )
}

fn emit_i32(b: &mut Vec<u8>, v: i32) { b.push(0x41); push_sleb(b, i64::from(v)); }
fn emit_i64(b: &mut Vec<u8>, v: i64) { b.push(0x42); push_sleb(b, v); }
fn emit_call(b: &mut Vec<u8>, idx: u32) { b.push(0x10); push_uleb(b, u64::from(idx)); }
fn call_save(p: &mut WasmProg, name: &'static str, args: &[Arg]) -> u32 {
    let loc = p.local_i64();
    p.sys(name, args);
    p.local_set(loc);
    loc
}
fn call_drop(p: &mut WasmProg, name: &'static str, args: &[Arg]) {
    p.sys(name, args);
    p.drop_top();
}

fn build_slow_reader_wasm() -> Vec<u8> {
    let mut p = WasmProg::new();
    let path = p.cstr("/mnt/slow.txt");
    let rbuf = p.scratch(32);
    let fd = call_save(
        &mut p,
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );
    let n = call_save(&mut p, "SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf), Arg::I64(16)]);
    call_drop(&mut p, "SYS_write", &[Arg::I32(1), Arg::I64(rbuf), Arg::LocalI64(n)]);
    call_drop(&mut p, "SYS_close", &[Arg::WrapLocalI64(fd)]);
    p.finish()
}

/// A 1-vCPU, 32 MiB OS running `argv0` from `base` with the directory of `host` bound read-only
/// at `/mnt`.
fn base_cfg(base: BaseImage, argv0: &str, host: &SlowHost, console: Console) -> OsConfig {
    OsConfig {
        rootfs: base,
        mounts: vec![Mount::dir("/mnt", host.probe.root(), true)],
        argv: strs(&[argv0]),
        env: strs(&["PATH=/bin"]),
        memory_max: 32 << 20,
        vcpus: 1,
        console,
        ..OsConfig::default()
    }
}

/// A console whose output goes to `out_tx` as it is written.
fn live_output(out_tx: mpsc::UnboundedSender<Vec<u8>>) -> Console {
    Console { output: Some(out_tx), ..Console::default() }
}

#[tokio::test]
async fn same_process_sibling_thread_runs_while_thread_is_blocked_in_host_fs() {
    let host = SlowHost::new(b"ASYNC_OK");
    let gate = host.hold_reads();

    let mut p = WasmProg::new().with_mem_pages(8);
    let path = p.cstr("/mnt/slow.txt");
    let tick_ch = p.data(b"S");
    let rbuf = p.scratch(32);
    let done_flag = p.scratch(8);
    let boot = p.scratch(32);
    let ctid = p.scratch(8);
    let th_stack = p.scratch(16_384);

    let f_write = p.import_sys("SYS_write");
    let f_yield = p.import_sys("SYS_sched_yield");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_openat");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_close");

    // Sibling thread: loop { if *done_flag != 0 { break; } write(1, "S", 1); sched_yield(); } exit(0);
    let mut th = Vec::new();
    th.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    emit_i64(&mut th, done_flag);
    th.extend_from_slice(&[0x28, 0x02, 0x00, 0x0d, 0x01]); // if i32.load(done_flag) != 0 br 1 (break)
    emit_i32(&mut th, 1);
    emit_i64(&mut th, tick_ch);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_call(&mut th, f_yield);
    th.push(0x1a);
    th.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 (continue); end loop; end block
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    // Main thread: clone sibling, open + read gated bind file, set done_flag = 1, print read bytes.
    let clone_flags = linux::CLONE_VM
        | linux::CLONE_FS
        | linux::CLONE_FILES
        | linux::CLONE_SIGHAND
        | linux::CLONE_THREAD;
    call_drop(
        &mut p,
        "SYS_thread_clone",
        &[
            Arg::U64(clone_flags),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    let fd = call_save(
        &mut p,
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(path), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );
    let n = call_save(&mut p, "SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(rbuf), Arg::I64(16)]);
    p.store_i32_at(done_flag, 1);
    call_drop(&mut p, "SYS_write", &[Arg::I32(1), Arg::I64(rbuf), Arg::LocalI64(n)]);
    call_drop(&mut p, "SYS_close", &[Arg::WrapLocalI64(fd)]);

    let mut base = BaseImage::new();
    base.insert_file("/bin/app", 0o755, p.finish());

    let (out_tx, watcher) = spawn_gate_watcher(Arc::clone(&gate), b'S');
    let cfg = base_cfg(base, "/bin/app", &host, live_output(out_tx));

    let run = tokio::time::timeout(Duration::from_secs(10), run_os(&single_worker_host(), cfg))
        .await;
    gate.release();
    let out = run
        .unwrap_or_else(|_| panic!("timed out: sibling thread stalled while thread 1 waited for a host read"))
        .unwrap_or_else(|e| panic!("run failed: {e:?}"));
    let (saw_sibling, captured) = watcher.await.unwrap_or((false, Vec::new()));

    assert!(saw_sibling, "sibling thread must run and emit 'S' while thread 1 waits for a host read");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&captured).contains("ASYNC_OK"),
        "expected ASYNC_OK in live stdout, got {:?}",
        String::from_utf8_lossy(&captured)
    );
    assert_eq!(host.slow_reads(), 1);
    host.assert_off_workers();
}

#[tokio::test]
async fn sibling_process_runs_while_child_blocked_in_host_fs() {
    let host = SlowHost::new(b"CHILD_OK");
    let gate = host.hold_reads();

    let mut parent = WasmProg::new();
    let child_path = parent.cstr("/bin/child");
    let child_argv = parent.str_vec(&["/bin/child"]);
    let child_envp = parent.str_vec(&["PATH=/bin"]);
    let p_ch = parent.data(b"P");
    let wstatus = parent.scratch(8);
    let f_write = parent.import_sys("SYS_write");
    let f_yield = parent.import_sys("SYS_sched_yield");
    let f_wait4 = parent.import_sys("SYS_wait4");

    let child_pid = call_save(
        &mut parent,
        "SYS_spawn",
        &[Arg::I64(child_path), Arg::I64(child_argv), Arg::I64(child_envp), Arg::I64(0)],
    );
    // Loop: write(1, "P", 1); sched_yield(); if wait4(child, &wstatus, WNOHANG, 0) > 0 break;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_i32(&mut body, 1);
    emit_i64(&mut body, p_ch);
    emit_i64(&mut body, 1);
    emit_call(&mut body, f_write);
    body.push(0x1a);
    emit_call(&mut body, f_yield);
    body.push(0x1a);
    body.push(0x20);
    push_uleb(&mut body, u64::from(child_pid));
    body.push(0xa7); // i32.wrap_i64
    emit_i64(&mut body, wstatus);
    emit_i32(&mut body, linux::WNOHANG);
    emit_i64(&mut body, 0);
    emit_call(&mut body, f_wait4);
    emit_i64(&mut body, 0);
    body.extend_from_slice(&[0x55, 0x0d, 0x01, 0x0c, 0x00, 0x0b, 0x0b]); // i64.gt_s -> br_if 1; br 0
    parent.raw(&body);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/child", 0o755, build_slow_reader_wasm());

    let (out_tx, watcher) = spawn_gate_watcher(Arc::clone(&gate), b'P');
    let cfg = base_cfg(base, "/bin/parent", &host, live_output(out_tx));

    let run = tokio::time::timeout(Duration::from_secs(10), run_os(&single_worker_host(), cfg))
        .await;
    gate.release();
    let out = run
        .unwrap_or_else(|_| panic!("timed out: parent stalled while child waited for a host read"))
        .unwrap_or_else(|e| panic!("run failed: {e:?}"));
    let (saw_parent, captured) = watcher.await.unwrap_or((false, Vec::new()));

    assert!(saw_parent, "parent process must run syscalls while child waits for a host read");
    assert_eq!(out.exit_code, 0);
    assert!(
        String::from_utf8_lossy(&captured).contains("CHILD_OK"),
        "expected CHILD_OK in live stdout, got {:?}",
        String::from_utf8_lossy(&captured)
    );
    assert_eq!(host.slow_reads(), 1);
    host.assert_off_workers();
}

#[tokio::test]
async fn single_thread_os_in_host_fs_does_not_false_deadlock() {
    let host = SlowHost::new(b"ASYNC_OK");
    // The read takes 80 ms, and then looks at the kernel lock of the OS it is made for.
    let os = Arc::new(OsSlot::new());
    let saw_kernel_unlocked = Arc::new(AtomicBool::new(false));
    let (slot, unlocked) = (Arc::clone(&os), Arc::clone(&saw_kernel_unlocked));
    host.probe.before(is_slow_read, move |_, _| {
        std::thread::sleep(Duration::from_millis(80));
        if slot.get().is_some_and(|active| !active.is_kernel_locked()) {
            unlocked.store(true, Ordering::Release);
        }
    });
    let mut base = BaseImage::new();
    base.insert_file("/bin/reader", 0o755, build_slow_reader_wasm());

    let cfg = base_cfg(base, "/bin/reader", &host, Console::default());

    let (out, leak) = tokio::time::timeout(Duration::from_secs(10), async {
        let handle = start_os(&single_worker_host(), cfg).await;
        os.bind(handle.os());
        let leak = LeakCheck::of(&handle);
        (handle.wait().await.unless_faulted(), leak)
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for single-thread host read"));
    let out = out.unwrap_or_else(|e| panic!("wait failed: {e:?}"));

    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"ASYNC_OK");
    assert_eq!(host.slow_reads(), 1);
    assert!(
        saw_kernel_unlocked.load(Ordering::Acquire),
        "a host read must observe Os::is_kernel_locked() == false"
    );
    host.assert_off_workers();
    leak.assert_released();
}

#[tokio::test]
async fn sigkill_during_in_flight_host_fs_exits_promptly_and_leaks_zero_budget() {
    let host = SlowHost::new(b"NEVER_DELIVERED");
    let gate = host.hold_reads();
    // Counts the held read once it has been let through.
    let let_through = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&let_through);
    host.probe.before(is_slow_read, move |_, _| {
        counter.fetch_add(1, Ordering::Release);
    });

    let mut parent = WasmProg::new();
    let child_path = parent.cstr("/bin/child");
    let child_argv = parent.str_vec(&["/bin/child"]);
    let child_envp = parent.str_vec(&["PATH=/bin"]);
    let in_buf = parent.scratch(16);
    let wstatus = parent.scratch(8);

    let child_pid = call_save(
        &mut parent,
        "SYS_spawn",
        &[Arg::I64(child_path), Arg::I64(child_argv), Arg::I64(child_envp), Arg::I64(0)],
    );
    // Wait for host trigger on stdin, then SIGKILL child and reap it BEFORE gate is released.
    call_drop(&mut parent, "SYS_read", &[Arg::I32(0), Arg::I64(in_buf), Arg::I64(4)]);
    call_drop(&mut parent, "SYS_kill", &[Arg::WrapLocalI64(child_pid), Arg::I32(9)]);
    call_drop(
        &mut parent,
        "SYS_wait4",
        &[Arg::WrapLocalI64(child_pid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/child", 0o755, build_slow_reader_wasm());

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let gate_watch = Arc::clone(&gate);
    let trigger = tokio::spawn(async move {
        while !gate_watch.entered() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let _ = in_tx.send(VmInputEvent::Input(b"K\n".to_vec()));
    });

    let console = Console { tty: true, input: Some(in_rx), ..Console::default() };
    let cfg = base_cfg(base, "/bin/parent", &host, console);

    let (out, budget) = tokio::time::timeout(Duration::from_secs(10), async {
        let handle = start_os(&single_worker_host(), cfg).await;
        let budget = Arc::clone(handle.budget());
        (handle.wait().await.unless_faulted(), budget)
    })
    .await
    .unwrap_or_else(|_| panic!("SIGKILL during a host read must not wait for the read"));
    let out = out.unwrap_or_else(|e| panic!("wait failed: {e:?}"));
    let _ = trigger.await;
    assert_eq!(out.exit_code, 0);

    // The OS is gone and the read is still held: let it go on and confirm zero budget leak.
    assert_eq!(let_through.load(Ordering::Acquire), 0);
    gate.release();
    for _ in 0..200 {
        if let_through.load(Ordering::Acquire) >= 1 && budget.used() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(let_through.load(Ordering::Acquire), 1, "the held read never went on");
    assert_eq!(budget.used(), 0);
    host.assert_off_workers();
}
