//! Unit and in-fiber tests for `epoch.rs` (`EpochTicker`, slice-duration helpers, `HostYieldHook`,
//! and in-fiber `host_yield_if_expired` / `host_yield_now`) (`docs/arch-plan.md` M2-06).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use wasmos_abi::PAGE_SIZE;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::signal::{KSigAction, SIGUSR1, SignalActions};
use wasmos_kernel::state::{ProcessEntry, ThreadEntry};
use wasmos_wasm_engine::{Extern, FuncType, Module, Progress};

use super::{
    DEFAULT_EPOCH_TICK_INTERVAL, DEFAULT_SLICE_TICKS, HostYieldHook, HostYieldOutcome,
    MAX_SLICE_TICKS, duration_to_slice_ticks, prepare_step, slice_ticks_to_duration,
    validate_slice_ticks,
};
use crate::error::KernelError;
use crate::host::{Host, HostConfig};
use crate::linker::{host_slice_expired, host_yield_if_expired, host_yield_now};
use crate::memory::{allocate_image_memory, init_kernel_block_at};
use crate::os::Os;
use crate::os_config::OsConfig;
use crate::proc_store::host_func;
use crate::process_vm::{
    ChargedFiber, ProcessVm, ProcessVmParts, instantiate_in_store, new_process_store, reserve_fiber_stack,
};
use crate::state::DEFAULT_PROCESS_STORE_LIMITS;

fn make_test_host(tick_interval: Duration) -> Arc<Host> {
    Arc::new(
        Host::new(HostConfig {
            workers: 2,
            epoch_tick_interval: tick_interval,
            ..HostConfig::default()
        })
        .unwrap_or_else(|e| panic!("Host::new failed: {e:?}")),
    )
}

fn make_minimal_os(host: Arc<Host>, slice_ticks: u64) -> Arc<Os> {
    let config = OsConfig {
        memory_max: 32 << 20,
        slice_ticks,
        store_limits: DEFAULT_PROCESS_STORE_LIMITS,
        ..OsConfig::default()
    };
    Arc::new(host.create_os(config).unwrap_or_else(|e| panic!("create_os: {e:?}")))
}

/// Minimal valid Wasm module importing `test.spin() -> ()` and exporting `run() -> ()`.
fn build_host_call_wasm() -> Vec<u8> {
    let mut b = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section (id 1): 1 func type `() -> ()`
    b.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    // Import section (id 2): `test.spin` : type 0
    b.extend_from_slice(&[
        0x02, 0x0d, 0x01, 0x04, b't', b'e', b's', b't', 0x04, b's', b'p', b'i', b'n', 0x00, 0x00,
    ]);
    // Function section (id 3): 1 defined func (idx 1) : type 0
    b.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // Export section (id 7): export `run` -> func 1
    b.extend_from_slice(&[0x07, 0x07, 0x01, 0x03, b'r', b'u', b'n', 0x00, 0x01]);
    // Code section (id 10): body calls func 0 (`test.spin`).
    b.extend_from_slice(&[0x0a, 0x06, 0x01, 0x04, 0x00, 0x10, 0x00, 0x0b]);
    b
}

#[test]
fn slice_duration_conversion_and_validation() {
    let tick = DEFAULT_EPOCH_TICK_INTERVAL;
    assert_eq!(DEFAULT_SLICE_TICKS, 1);
    assert_eq!(duration_to_slice_ticks(Duration::ZERO, tick), 0);
    assert_eq!(duration_to_slice_ticks(Duration::from_micros(1), tick), 1);
    assert_eq!(duration_to_slice_ticks(Duration::from_millis(2), tick), 1);
    assert_eq!(duration_to_slice_ticks(Duration::from_millis(5), tick), 2);
    assert_eq!(duration_to_slice_ticks(Duration::from_millis(10), tick), 5);

    assert_eq!(
        slice_ticks_to_duration(5, Duration::from_millis(2)),
        Duration::from_millis(10)
    );
    assert_eq!(
        slice_ticks_to_duration(3, Duration::from_millis(5)),
        Duration::from_millis(15)
    );

    assert!(validate_slice_ticks(1).is_ok());
    assert!(validate_slice_ticks(MAX_SLICE_TICKS).is_ok());
    for bad in [0, MAX_SLICE_TICKS.saturating_add(1)] {
        match validate_slice_ticks(bad) {
            Err(KernelError::InvalidConfig(_)) => {}
            other => panic!("expected EINVAL for slice_ticks={bad}, got {other:?}"),
        }
    }
}

#[test]
fn host_epoch_ticker_parks_when_idle_and_ticks_at_single_cadence() {
    let host = make_test_host(Duration::from_millis(5));
    assert_eq!(host.epoch_tick_interval(), Duration::from_millis(5));
    assert_eq!(host.active_epoch_runs(), 0);
    assert_eq!(host.epoch_ticker_ticks(), 0);

    // Idle Host: ticker thread stays parked and emits zero ticks.
    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(host.epoch_ticker_ticks(), 0);
    assert_eq!(host.current_epoch(), 0);

    // Overlapping OS runs share ONE ticker thread: it ticks, and never faster than its cadence.
    // Neither bound assumes how long a sleep takes, because a busy runner stretches sleeps and
    // starves the ticker thread. The lower bound waits for the ticks. The upper bound follows
    // from a tick being a full interval after the one before it, so the count cannot exceed
    // the wall-clock time measured around it.
    let interval = host.epoch_tick_interval();
    let started = Instant::now();
    let g1 = host.enter_epoch_run();
    assert_eq!(host.active_epoch_runs(), 1);
    std::thread::sleep(Duration::from_millis(12));
    let g2 = host.enter_epoch_run();
    assert_eq!(host.active_epoch_runs(), 2);
    std::thread::sleep(Duration::from_millis(30));
    let deadline = Instant::now() + Duration::from_secs(10);
    while host.epoch_ticker_ticks() < 4 {
        assert!(
            Instant::now() < deadline,
            "ticker made only {} ticks in 10s at a 5ms cadence",
            host.epoch_ticker_ticks()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    let ticks_active = host.epoch_ticker_ticks();
    let most = started.elapsed().as_nanos() / interval.as_nanos();
    assert!(
        u128::from(ticks_active) <= most,
        "two runs must not double the cadence: {ticks_active} ticks where at most {most} fit"
    );

    drop(g1);
    assert_eq!(host.active_epoch_runs(), 1);
    drop(g2);
    assert_eq!(host.active_epoch_runs(), 0);

    // Allow any in-flight tick at drop boundary to settle, then verify zero ticks while idle.
    std::thread::sleep(Duration::from_millis(10));
    let frozen = host.epoch_ticker_ticks();
    std::thread::sleep(Duration::from_millis(25));
    assert_eq!(
        host.epoch_ticker_ticks(),
        frozen,
        "ticker must park with zero ticks once all runs end"
    );
    // Compared once the ticker is parked: while it runs, a tick can land between the two reads.
    assert_eq!(host.current_epoch(), frozen);
}

#[test]
fn host_yield_hook_checkpoints_and_async_yields_on_slice_expiry() {
    let host = make_test_host(Duration::from_millis(4));
    let _run = host.enter_epoch_run();

    let mut hook = HostYieldHook::new(Arc::clone(&host), 3);
    assert_eq!(hook.slice_ticks(), 3);
    assert!(!hook.should_yield());
    assert!(hook.remaining_ticks() > 0);

    let mut yields = 0_u32;
    let mut fast_checks = 0_u64;
    let start = Instant::now();
    while yields < 2 {
        let yielded = hook
            .checkpoint_with(|| {
                yields = yields.saturating_add(1);
                Ok::<(), ()>(())
            })
            .unwrap_or_else(|()| panic!("checkpoint_with failed"));
        if !yielded {
            fast_checks = fast_checks.saturating_add(1);
            std::thread::yield_now();
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "HostYieldHook failed to trigger within 2s"
        );
    }
    assert!(fast_checks > 0, "expected fast-path checks before first yield");
    assert_eq!(yields, 2);
    assert!(!hook.should_yield(), "reset_slice should arm a fresh deadline");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    rt.block_on(async {
        let mut async_hook = HostYieldHook::new(Arc::clone(&host), 2);
        let mut yielded = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while !yielded {
            assert!(Instant::now() < deadline, "maybe_yield_async timed out");
            yielded = async_hook.maybe_yield_async().await;
            if !yielded {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
        assert!(!async_hook.should_yield());
    });
}

#[test]
fn in_fiber_host_yield_hook_preempts_host_loop_and_delivers_signal_pending_flag() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));

    rt.block_on(async {
        let host = make_test_host(Duration::from_millis(4));
        let slice_ticks = 3_u64;
        let os = make_minimal_os(Arc::clone(&host), slice_ticks);
        let _run_guard = host.enter_epoch_run();

        let (mut store, store_id) = new_process_store(&os, 1, 1);
        let mem = allocate_image_memory(&store, 2)
            .unwrap_or_else(|e| panic!("allocate_image_memory failed: {e:?}"));

        let kb_addr = PAGE_SIZE;
        init_kernel_block_at(&store, mem, kb_addr)
            .unwrap_or_else(|e| panic!("init_kernel_block_at: {e:?}"));
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("lock: {e:?}"));
            let fd_table = k.alloc_fd_table(BTreeMap::new());
            let mut t1 = ThreadEntry::new(1, 1, kb_addr);
            t1.fd_table = fd_table;
            k.threads.insert(1, t1);
            let mut sig_actions = SignalActions::default();
            sig_actions
                .set(SIGUSR1, KSigAction { handler: 2, flags: 0, restorer: 0, mask: 0 })
                .unwrap_or_else(|e| panic!("sig_actions.set: {e:?}"));
            k.processes.insert(
                1,
                ProcessEntry {
                    pid: 1,
                    ppid: 0,
                    pgid: 1,
                    sid: 1,
                    exe_path: "/bin/test".to_string(),
                    argv: vec!["/bin/test".to_string()],
                    env: Vec::new(),
                    wasm_bytes: Arc::from(Vec::<u8>::new()),
                    wasm_budget: None,
                    charge: None,
                    is_dynamic: false,
                    loaded_dsos: Vec::new(),
                    fork_info: wasmos_kernel::fork_policy::ProcessForkInfo::default_instrumented(
                        "/bin/test",
                    ),
                    mem_id: 1,
                    mm: wasmos_kernel::mm::AddressSpace::new_flat(
                        PAGE_SIZE.saturating_mul(2),
                        wasmos_abi::DEFAULT_TASK_SIZE,
                    ),
                    dying_fd_tables: Vec::new(),
                    rlimits: wasmos_kernel::rlimit::Rlimits::DEFAULT,
                    cwd: "/".to_string(),
                    umask: 0o022,
                    sig_actions,
                    sig_pending: wasmos_kernel::signal::SigPending::default(),
                    stopped: false,
                    stop_report: None,
                    continue_report: false,
                    threads: vec![1],
                    run_state: ProcRunState::Parked,
                    runnable_threads: VecDeque::new(),
                    child_wq: WaitQueue::new(),
                    group_exit_status: None,
                    child_subreaper: false,
                    oom_score_adj: 0,
                    dyncall_counts: wasmos_kernel::dyncall_counts::DyncallCounts::default(),
                    cpu: wasmos_kernel::cputime::ProcessCpuTime::default(),
                },
            );
        }

        let module = Module::new(os.engine(), &build_host_call_wasm())
            .unwrap_or_else(|e| panic!("Module::new failed: {e}"));

        let continue_iters = Arc::new(AtomicU64::new(0));
        let yields_done = Arc::new(AtomicUsize::new(0));
        let saw_signal_on_resume = Arc::new(AtomicBool::new(false));
        let saw_clear_on_next_resume = Arc::new(AtomicBool::new(false));
        let forced_yield_done = Arc::new(AtomicBool::new(false));

        let c_iters = Arc::clone(&continue_iters);
        let y_done = Arc::clone(&yields_done);
        let sig_seen = Arc::clone(&saw_signal_on_resume);
        let clr_seen = Arc::clone(&saw_clear_on_next_resume);
        let forced_seen = Arc::clone(&forced_yield_done);

        let spin_fn = host_func(&store, FuncType::new([], []), move |caller, _args, _results| {
            // 1. Spin cooperatively until 2 slice-driven yields occur.
            while y_done.load(Ordering::Acquire) < 2 {
                match host_yield_if_expired(caller)? {
                    HostYieldOutcome::Continue => {
                        c_iters.fetch_add(1, Ordering::Relaxed);
                        std::thread::yield_now();
                    }
                    HostYieldOutcome::Yielded { signal_pending } => {
                        let n = y_done.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                        if n == 1 && signal_pending {
                            sig_seen.store(true, Ordering::Release);
                        } else if n == 2 && !signal_pending {
                            clr_seen.store(true, Ordering::Release);
                        }
                    }
                }
            }
            // 2. Also verify unconditional cooperative yield (`host_yield_now`).
            let out = host_yield_now(caller)?;
            if matches!(out, HostYieldOutcome::Yielded { .. }) {
                forced_seen.store(true, Ordering::Release);
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("host_func: {e}"));

        let instance = instantiate_in_store(&mut store, &module, &[Extern::Func(spin_fn)])
            .unwrap_or_else(|e| panic!("instantiate failed: {e:?}"));
        let run_fn = instance
            .func(&store, "run")
            .unwrap_or_else(|e| panic!("get run: {e}"))
            .unwrap_or_else(|| panic!("the module exports no `run`"));
        // A thread of the engine that starts at `run` with its first step.
        let thread = store.new_thread().unwrap_or_else(|e| panic!("new_thread: {e}"));
        let stack_guard =
            reserve_fiber_stack(&os, 1, "test").unwrap_or_else(|e| panic!("reserve_fiber_stack: {e:?}"));
        let mut fiber = ChargedFiber::spawn(thread, run_fn, Vec::new(), stack_guard);

        let mut proc_vm = ProcessVm::new(
            Arc::clone(&os),
            ProcessVmParts { pid: 1, store_id, store, module, memory: mem, dyn_state: None, elf: None },
        );

        // Step 1: host loop runs for 1 full slice (`slice_ticks = 3`), then yields.
        let epoch_before_step1 = host.current_epoch();
        prepare_step(&os, &mut proc_vm, 1).unwrap_or_else(|e| panic!("prepare_step 1: {e:?}"));
        let step1 = fiber.step().unwrap_or_else(|e| panic!("step 1: {e:?}"));
        assert_eq!(step1, Progress::Suspended);
        let elapsed_ticks_1 = host.current_epoch().saturating_sub(epoch_before_step1);
        assert!(
            elapsed_ticks_1 >= slice_ticks,
            "step 1 must run for at least slice_ticks={slice_ticks}, elapsed={elapsed_ticks_1}"
        );
        assert!(
            continue_iters.load(Ordering::Relaxed) > 0,
            "host loop should execute fast-path Continue iterations before slice expires"
        );

        // Step 2: deliver a pending handled SIGUSR1 before resuming; host loop must observe
        // `HostYieldOutcome::Yielded { signal_pending: true }` and then yield after 1 more slice.
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("lock: {e:?}"));
            if let Some(t) = k.threads.get_mut(&1) {
                t.sig_pending.insert_bit(SIGUSR1);
            }
        }
        let epoch_before_step2 = host.current_epoch();
        prepare_step(&os, &mut proc_vm, 1).unwrap_or_else(|e| panic!("prepare_step 2: {e:?}"));
        let step2 = fiber.step().unwrap_or_else(|e| panic!("step 2: {e:?}"));
        assert_eq!(step2, Progress::Suspended);
        assert!(
            saw_signal_on_resume.load(Ordering::Acquire),
            "host_yield_if_expired must report signal_pending=true on resume"
        );
        assert!(
            host.current_epoch().saturating_sub(epoch_before_step2) >= slice_ticks,
            "step 2 must also honor slice_ticks={slice_ticks}"
        );

        // Step 3: clear signal -> resumes with `signal_pending: false`, then calls `host_yield_now`.
        {
            let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("lock: {e:?}"));
            if let Some(t) = k.threads.get_mut(&1) {
                t.sig_pending.clear();
            }
        }
        prepare_step(&os, &mut proc_vm, 1).unwrap_or_else(|e| panic!("prepare_step 3: {e:?}"));
        let step3 = fiber.step().unwrap_or_else(|e| panic!("step 3: {e:?}"));
        assert_eq!(step3, Progress::Suspended, "host_yield_now must suspend immediately");
        assert!(
            saw_clear_on_next_resume.load(Ordering::Acquire),
            "host_yield_if_expired must report signal_pending=false when no signal is pending"
        );

        // Step 4: completes cleanly after `host_yield_now` resumes.
        prepare_step(&os, &mut proc_vm, 1).unwrap_or_else(|e| panic!("prepare_step 4: {e:?}"));
        let step4 = fiber.step().unwrap_or_else(|e| panic!("step 4: {e:?}"));
        assert_eq!(step4, Progress::Returned(Vec::new()));
        assert!(forced_yield_done.load(Ordering::Acquire));

        // Verify `host_slice_expired` reacts immediately to OS shutdown even with huge slice_ticks.
        os.sched.shutdown();
        let expired_on_shutdown = Arc::new(AtomicBool::new(false));
        let exp_flag = Arc::clone(&expired_on_shutdown);
        let check_fn = host_func(&proc_vm.store, FuncType::new([], []), move |caller, _args, _results| {
            exp_flag.store(host_slice_expired(caller), Ordering::Release);
            Ok(())
        })
        .unwrap_or_else(|e| panic!("host_func 2: {e}"));
        let module = proc_vm.module.clone();
        let inst2 = instantiate_in_store(&mut proc_vm.store, &module, &[Extern::Func(check_fn)])
            .unwrap_or_else(|e| panic!("instantiate 2: {e:?}"));
        let run2 = inst2
            .func(&proc_vm.store, "run")
            .unwrap_or_else(|e| panic!("get run2: {e}"))
            .unwrap_or_else(|| panic!("the module exports no `run`"));
        proc_vm.slice_state.begin(u64::MAX, false);
        proc_vm.store.call(run2, &[]).unwrap_or_else(|e| panic!("call run2: {e:?}"));
        assert!(
            expired_on_shutdown.load(Ordering::Acquire),
            "host_slice_expired must return true immediately once OS shutdown begins"
        );
    });
}
