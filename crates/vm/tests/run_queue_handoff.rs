//! M2-02 integration tests: three `ProcessVm` states (`Parked`, `Queued`, `Running`), FIFO
//! `OsRunQueue` hand-off to `vcpu_loop`, `SIGSTOP`/`SIGCONT` unqueue/requeue, external wakeups,
//! and cancellation-safe `ProcessVm` teardown.

#![allow(clippy::panic)]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::{
    Arg, BaseImage, DeterministicEntropy, NetworkConfig, VmInputEvent, VmRunConfig, WasmOs,
    WasmProg, WinSize,
};
use tokio::sync::mpsc;
use wasmos_abi::{Errno, linux};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::sched::ThreadState;
use wasmos_kernel::signal::{SIGCONT, SIGSTOP};
use wasmos_vm::VmRunState;

type StateSnapshot = (
    Option<VmRunState>,
    Option<VmRunState>,
    Option<VmRunState>,
    Vec<i32>,
    Vec<i32>,
    Vec<i32>,
);

struct RunQueueProbeEntropy {
    inner: DeterministicEntropy,
    wasm_os: Mutex<Option<Arc<WasmOs>>>,
    snapshots: Mutex<Vec<StateSnapshot>>,
}

impl RunQueueProbeEntropy {
    fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(seed),
            wasm_os: Mutex::new(None),
            snapshots: Mutex::new(Vec::new()),
        })
    }

    fn bind(&self, wasm_os: &Arc<WasmOs>) {
        if let Ok(mut g) = self.wasm_os.lock() {
            *g = Some(Arc::clone(wasm_os));
        }
    }

    fn snapshots(&self) -> Vec<StateSnapshot> {
        self.snapshots
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl Entropy for RunQueueProbeEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.len() == 24 {
            if let Some(os) = self
                .wasm_os
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|w| w.active_os()))
            {
                let snap = (
                    os.vm_run_state(1),
                    os.vm_run_state(2),
                    os.vm_run_state(3),
                    os.running_vm_pids(),
                    os.queued_vm_pids(),
                    os.parked_vm_pids(),
                );
                if let Ok(mut s) = self.snapshots.lock() {
                    s.push(snap);
                }
            }
        }
        self.inner.fill_bytes(dest)
    }
}

fn build_two_byte_pipe_reader_wasm(read_fd: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(2);
    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(read_fd), Arg::I64(buf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(read_fd), Arg::I64(buf), Arg::I64(1)]);
    p.drop_top();
    p.finish()
}

#[test]
fn vm_states_parked_queued_and_running_reflect_handoff_fifo_queue_and_sigstop() {
    let child_a = build_two_byte_pipe_reader_wasm(3);
    let child_b = build_two_byte_pipe_reader_wasm(5);

    // PID 1:
    // 1. Creates two pipes ([3, 4] and [5, 6]) and spawns PID 2 (/bin/child_a) and PID 3
    //    (/bin/child_b). Round-robin runs each child to its first `SYS_read`, parking both.
    // 2. Snapshot #1 via `SYS_getrandom(24)`: `(Running=[1], Queued=[], Parked=[2, 3])`.
    // 3. Writes 1 byte to pipe A (fd 4) then 1 byte to pipe B (fd 6): kernel `notify_wq`
    //    transitions PID 2 then PID 3 `Parked -> Queued` while PID 1 is still `Running`!
    // 4. Snapshot #2 via `SYS_getrandom(24)`: `(Running=[1], Queued=[2, 3], Parked=[])`.
    // 5. Blocks on TTY `SYS_read(0)` so PID 2 & PID 3 consume their 1st byte and park on their
    //    2nd `SYS_read` (`Parked=[1, 2, 3]`), where the observer exercises `SIGSTOP`/`SIGCONT`.
    let mut p = WasmProg::new().with_mem_pages(4);
    let pipe_a = p.scratch(8);
    let pipe_b = p.scratch(8);
    let rnd_buf = p.scratch(32);
    let tty_buf = p.scratch(8);
    let wstatus = p.scratch(8);
    let one_byte = p.cstr("x");
    let exe_a = p.cstr("/bin/child_a");
    let argv_a = p.str_vec(&["/bin/child_a"]);
    let exe_b = p.cstr("/bin/child_b");
    let argv_b = p.str_vec(&["/bin/child_b"]);
    let empty_env = p.str_vec(&[]);

    p.sys("SYS_pipe2", &[Arg::I64(pipe_a), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_pipe2", &[Arg::I64(pipe_b), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(6), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();

    p.sys(
        "SYS_spawn",
        &[Arg::I64(exe_a), Arg::I64(argv_a), Arg::I64(empty_env), Arg::I64(0)],
    );
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(3), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys(
        "SYS_spawn",
        &[Arg::I64(exe_b), Arg::I64(argv_b), Arg::I64(empty_env), Arg::I64(0)],
    );
    p.drop_top();

    // Snapshot #1: PID 1 is Running, PID 2 and PID 3 are Parked on their pipes.
    p.sys("SYS_getrandom", &[Arg::I64(rnd_buf), Arg::I64(24), Arg::I32(0)]);
    p.drop_top();

    // Wake PID 2 then PID 3 from inside `sys_write` while PID 1 remains Running!
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(one_byte), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(6), Arg::I64(one_byte), Arg::I64(1)]);
    p.drop_top();

    // Snapshot #2: PID 1 is Running, PID 2 and PID 3 are Queued in FIFO wake order `[2, 3]`.
    p.sys("SYS_getrandom", &[Arg::I64(rnd_buf), Arg::I64(24), Arg::I32(0)]);
    p.drop_top();

    p.sys("SYS_close", &[Arg::I32(3)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(5)]);
    p.drop_top();

    // Block on TTY while PID 2 and PID 3 consume their 1st byte and park on their 2nd read.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    // Close write ends so PID 2 and PID 3 hit EOF and exit; reap both.
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    let parent_wasm = p.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent_wasm);
    base.insert_file("/bin/child_a", 0o755, child_a);
    base.insert_file("/bin/child_b", 0o755, child_b);

    let probe = RunQueueProbeEntropy::new(99);
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
            // No process here is to be preempted: a tick that ends PID 3's first slice before
            // its `read` leaves it Queued, not Parked, at snapshot #1.
            .with_slice_ticks(1_000)
            .with_entropy(Arc::clone(&probe) as Arc<dyn Entropy>),
    );
    probe.bind(&wasm_os);

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let obs_wasm_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let observer = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = obs_wasm_os.active_os() {
                    if os.parked_vm_pids() == vec![1, 2, 3] {
                        break os;
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };

            // All three VMs are parked; none is queued or running on the idle vCPU.
            assert_eq!(os.vm_run_state(1), Some(VmRunState::Parked));
            assert_eq!(os.vm_run_state(2), Some(VmRunState::Parked));
            assert_eq!(os.vm_run_state(3), Some(VmRunState::Parked));
            assert!(os.queued_vm_pids().is_empty());
            assert!(os.running_vm_pids().is_empty());
            assert_eq!(os.run_queue_len(), 0);

            // Under the kernel lock, test `Parked -> Queued -> Parked -> Queued` via
            // `enqueue_runnable`, `stop_process(SIGSTOP)`, and `send_signal_to_pid(SIGCONT)`,
            // then restore PID 2's pipe wait before releasing the lock.
            {
                let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                let pipe_wq = k
                    .pipes
                    .get(&1)
                    .map(|ch| ch.read_wq.clone())
                    .unwrap_or_else(|| panic!("missing pipe 1"));

                k.enqueue_runnable(2);
                assert_eq!(os.vm_run_state(2), Some(VmRunState::Queued));
                assert_eq!(os.queued_vm_pids(), vec![2]);
                assert_eq!(os.parked_vm_pids(), vec![1, 3]);
                assert_eq!(os.run_queue_len(), 1);

                k.stop_process(2, SIGSTOP);
                assert_eq!(os.vm_run_state(2), Some(VmRunState::Parked));
                assert!(os.queued_vm_pids().is_empty());
                assert_eq!(os.parked_vm_pids(), vec![1, 2, 3]);

                k.send_signal_to_pid(2, SIGCONT);
                assert_eq!(os.vm_run_state(2), Some(VmRunState::Queued));
                assert_eq!(os.queued_vm_pids(), vec![2]);

                // Re-block PID 2 on its pipe and unqueue via `stop_process` + clear stop flags,
                // or let PID 2 run and re-evaluate `sys_read` (which is restartable by construction!).
                let _ = pipe_wq;
                if let Some(p1) = k.processes.get_mut(&1) {
                    p1.stop_report = None;
                    p1.continue_report = false;
                }
                if let Some(p2) = k.processes.get_mut(&2) {
                    p2.stop_report = None;
                    p2.continue_report = false;
                }
            }

            // Because `sys_read` is restartable (`arch.md` §4.3 step 4), letting `vcpu_loop`
            // wake and step `Queued` PID 2 re-evaluates `sys_read` on the still-empty pipe and
            // parks PID 2 right back into `VmRunState::Parked`!
            loop {
                if os.parked_vm_pids() == vec![1, 2, 3] && os.queued_vm_pids().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }

            let _ = in_tx.send(VmInputEvent::Input(b"go\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });

        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(
        probe.snapshots(),
        vec![
            (
                Some(VmRunState::Running),
                Some(VmRunState::Parked),
                Some(VmRunState::Parked),
                vec![1],
                Vec::new(),
                vec![2, 3],
            ),
            (
                Some(VmRunState::Running),
                Some(VmRunState::Queued),
                Some(VmRunState::Queued),
                vec![1],
                vec![2, 3],
                Vec::new(),
            ),
        ],
        "expected Parked=[2, 3] before pipe writes and FIFO Queued=[2, 3] after pipe writes while PID 1 is Running"
    );
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn aborting_vcpu_run_with_parked_and_queued_vms_drops_all_stores_and_os() {
    let blocker = build_two_byte_pipe_reader_wasm(3);
    let mut p = WasmProg::new().with_mem_pages(4);
    let pipe_fds = p.scratch(8);
    let tty_buf = p.scratch(8);
    let exe = p.cstr("/bin/blocker");
    let argv = p.str_vec(&["/bin/blocker"]);
    let envp = p.str_vec(&[]);

    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_fcntl", &[Arg::I32(4), Arg::I32(linux::F_SETFD), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    let parent_wasm = p.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent_wasm);
    base.insert_file("/bin/blocker", 0o755, blocker);

    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (_in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let run_os = Arc::clone(&wasm_os);
    rt.block_on(async {
        let task = tokio::spawn(async move { run_os.run_vm(cfg, Some(in_rx), None).await });

        let os = loop {
            if let Some(os) = wasm_os.active_os() {
                if os.parked_vm_pids() == vec![1, 2, 3] {
                    break os;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        };
        assert_eq!(os.live_store_count(), 3);
        // Put PID 2 into `Queued` while PID 1 and PID 3 remain `Parked`, then abort the task!
        // Hold the kernel lock across the state assertion so the worker-pool `vcpu_loop` cannot
        // pop and re-park PID 2 between `enqueue_runnable(2)` and `vm_run_state(2)`.
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
            k.enqueue_runnable(2);
            assert_eq!(os.vm_run_state(2), Some(VmRunState::Queued));
        }
        drop(os);

        task.abort();
        let _ = task.await;
    });

    assert!(
        wasm_os.active_os().is_none(),
        "OsShutdownGuard must drop all Parked and Queued ProcessVms on cancellation so Arc<Os> drops"
    );
    assert_eq!(
        wasm_os.budget().used(),
        0,
        "all Store memory reservations must return to zero on cancellation"
    );
}

#[test]
fn external_host_thread_wakeup_queues_parked_vm_and_wakes_idle_vcpu_via_run_queue_notify() {
    let mut p = WasmProg::new().with_mem_pages(2);
    let pipe_fds = p.scratch(8);
    let rbuf = p.scratch(8);
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(rbuf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_write", &[Arg::I32(2), Arg::I64(rbuf), Arg::I64(1)]);
    p.drop_top();
    let wasm = p.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/pipe_wait", 0o755, wasm);

    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    // Keep `_in_tx` alive and idle the entire test so neither `input_rx`, `net_wakes`, nor any
    // timer ever fires — only `OsRunQueue::notify` can wake the parked `vcpu_loop`!
    let (_in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/pipe_wait".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let thread_os = Arc::clone(&wasm_os);
    let waker = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let os = loop {
            if let Some(os) = thread_os.active_os() {
                // PID 1 is also Parked for a moment at startup, before its first run, so wait
                // until its thread is blocked in `read` on the pipe (checked under the kernel lock).
                let blocked = os.lock_kernel().is_ok_and(|k| {
                    k.pipes.contains_key(&1)
                        && k.threads.get(&1).is_some_and(|t| t.state == ThreadState::Blocked)
                });
                if blocked && os.vm_run_state(1) == Some(VmRunState::Parked) {
                    break os;
                }
            }
            assert!(std::time::Instant::now() < deadline, "PID 1 never blocked in read");
            std::thread::sleep(Duration::from_millis(1));
        };
        // Give `vcpu_loop` a moment to park inside `OsRunQueue::next`.
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(os.vm_run_state(1), Some(VmRunState::Parked));

        let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
        let read_wq = {
            let pipe = k
                .pipes
                .get_mut(&1)
                .unwrap_or_else(|| panic!("missing pipe 1"));
            assert_eq!(pipe.buf.write(b"Z"), 1);
            pipe.read_wq.clone()
        };
        assert_eq!(k.notify_wq(&read_wq, linux::POLLIN), 1);
        assert_eq!(
            os.vm_run_state(1),
            Some(VmRunState::Queued),
            "notify_wq under kernel lock must transition PID 1 Parked -> Queued immediately"
        );
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    // Bounded, so a panicking waker (which leaves the read unsatisfied) fails instead of hanging.
    let run = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(120), wasm_os.run_vm(cfg, Some(in_rx), None)).await
    });
    waker.join().unwrap_or_else(|_| panic!("waker thread panicked"));
    let out = run
        .unwrap_or_else(|_| panic!("run_vm timed out"))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));

    assert_eq!(out.exit_code, 0);
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}
