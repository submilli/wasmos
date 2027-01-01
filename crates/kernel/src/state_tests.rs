//! Engine-free unit tests and test helpers for [`super::KernelState`].

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmos_abi::linux::POLLIN;

use super::*;
use crate::entropy::DeterministicEntropy;
use crate::event::NetWakeQueue;
use crate::net::NetworkConfig;
use crate::signal::{KSigAction, SA_RESTART, SIGUSR1, sig_bit};
use crate::vfs::BaseImage;

pub(crate) fn test_kernel_state() -> KernelState {
    let budget = MemoryBudget::new(16 << 20);
    let clock: Arc<dyn crate::clock::Clock> = Arc::new(crate::clock::FakeClock::default());
    let mut vfs = Vfs::from_base_image(&BaseImage::new(), Arc::clone(&budget));
    vfs.set_clock(Arc::clone(&clock));
    let net_wakes = NetWakeQueue::new();
    KernelState {
        budget: Arc::clone(&budget),
        shm: crate::mm::SharedObjectTable::in_memory(),
        ipc: Default::default(),
        vcpu_count: 1,
        pids_max: crate::state::DEFAULT_PIDS_MAX,
        pids_max_events: 0,
        fiber_stack_bytes: 0,
        clock,
        vfs,
        fs_async: FsAsyncQueue::new(net_wakes.clone()),
        tty: Tty::new(false, false),
        tty_wq: WaitQueue::new(),
        ptys: Default::default(),
        net: NetSubsystem::new(NetworkConfig::default(), Arc::clone(&budget), net_wakes),
        current_pid: 1,
        current_tid: 1,
        next_pid: 2,
        main_pid: 1,
        next_mem_id: 2,
        next_pipe_id: 1,
        next_ofd_id: 1,
        next_fd_table_id: 1,
        open_files: BTreeMap::new(),
        fd_tables: BTreeMap::new(),
        processes: BTreeMap::new(),
        threads: BTreeMap::new(),
        futex_queues: FutexTable::new(),
        timers: TimerHeap::new(),
        timer_objs: Default::default(),
        inotify: Default::default(),
        pidfds: Default::default(),
        zombies: BTreeMap::new(),
        pipes: BTreeMap::new(),
        proc_run_queue: VecDeque::new(),
        sched_hook: None,
        console: crate::console::ConsoleState::captured(&budget, Vec::new()),
        entropy: Arc::new(DeterministicEntropy::new(42)),
        sig2: SignalsV2::default(),
        crashes: CrashLog::new(),
        fork_refusals: crate::fork_policy::ForkRefusalLog::new(),
        uts: crate::uts::Uts::default(),
    }
}

pub(crate) fn insert_test_proc_and_thread(
    k: &mut KernelState,
    pid: i32,
    tid: i32,
    kb_addr: u64,
) {
    let fd_table = k
        .processes
        .get(&pid)
        .and_then(|p| p.threads.iter().find_map(|&t| k.thread_fd_table(t)))
        .and_then(|id| k.share_fd_table(id).ok())
        .unwrap_or_else(|| k.alloc_fd_table(BTreeMap::new()));
    let mut thread = ThreadEntry::new(tid, pid, kb_addr);
    thread.fd_table = fd_table;
    k.threads.insert(tid, thread);
    k.processes
        .entry(pid)
        .and_modify(|p| p.threads.push(tid))
        .or_insert_with(|| ProcessEntry {
            pid,
            ppid: 0,
            pgid: pid,
            sid: pid,
            exe_path: "/bin/sh".to_string(),
            argv: vec!["/bin/sh".to_string()],
            env: Vec::new(),
            wasm_bytes: Arc::from(&b"\0asm\x01\0\0\0"[..]),
            wasm_budget: None, charge: None,
            is_dynamic: false,
            loaded_dsos: Vec::new(),
            fork_info: crate::fork_policy::ProcessForkInfo::default_instrumented("/bin/sh"),
            mem_id: u64::try_from(pid).unwrap_or(1),
            mm: crate::mm::AddressSpace::new_flat(0x4_0000, wasmos_abi::DEFAULT_TASK_SIZE),
            dying_fd_tables: Vec::new(),
            rlimits: crate::rlimit::Rlimits::DEFAULT,
            cwd: "/".to_string(),
            umask: 0o022,
            sig_actions: SignalActions::default(),
            sig_pending: crate::signal::SigPending::default(),
            stopped: false,
            stop_report: None,
            continue_report: false,
            threads: vec![tid],
            run_state: ProcRunState::Parked,
            runnable_threads: VecDeque::new(),
            child_wq: WaitQueue::new(),
            group_exit_status: None,
            child_subreaper: false,
            oom_score_adj: 0,
            dyncall_counts: crate::dyncall_counts::DyncallCounts::default(),
            cpu: crate::cputime::ProcessCpuTime::default(),
        });
    k.enqueue_runnable(tid);
}

#[test]
fn kernel_state_operates_without_engine() {
    let mut k = test_kernel_state();
    insert_test_proc_and_thread(&mut k, 1, 1, 0x2_0000);
    let child_wq = k
        .processes
        .get(&1)
        .map_or_else(WaitQueue::new, |p| p.child_wq.clone());
    let _ = k.pop_next_runnable_step();
    k.block_thread(1, &[(child_wq, POLLIN)], None);
    k.finish_process_step(1, 1);
    assert_eq!(k.threads.get(&1).map(|t| t.state), Some(ThreadState::Blocked));

    if let Some(p) = k.processes.get_mut(&1) {
        let _ = p.sig_actions.set(
            SIGUSR1,
            KSigAction { handler: 4, flags: SA_RESTART, restorer: 0, mask: 0 },
        );
    }

    k.send_signal_to_pid(1, SIGUSR1);
    assert_eq!(k.deliverable_signals(1, 1), sig_bit(SIGUSR1));
    assert!(k.is_thread_runnable(1));
    assert!(k.interrupts_wait(true, false));
    assert!(k.sig2.restart.contains(&1));

    if let Ok(chan) = PipeChannel::new(&k.budget, PIPE_CAPACITY_BYTES) {
        k.pipes.insert(1, chan);
        let (r_ofd, w_ofd) = (
            k.alloc_ofd(OpenFileKind::PipeRead(1), 0).unwrap_or_default(),
            k.alloc_ofd(OpenFileKind::PipeWrite(1), 1).unwrap_or_default(),
        );
        let fds = BTreeMap::from([
            (3, FdEntry { ofd_id: r_ofd, cloexec: false }),
            (4, FdEntry { ofd_id: w_ofd, cloexec: false }),
        ]);
        // The pipe's buffer and channel, its two descriptions, and the queued signal.
        let descriptions = 2 * (crate::charge::OPEN_FILE_BYTES + crate::charge::FD_BYTES);
        assert_eq!(
            k.budget.used(),
            (PIPE_CAPACITY_BYTES as u64)
                .saturating_add(crate::charge::PIPE_BYTES)
                .saturating_add(descriptions)
                .saturating_add(crate::signal::QUEUED_SIGNAL_BYTES)
        );
        k.release_fd_table(fds);
        if let Some(p) = k.processes.get_mut(&1) {
            p.sig_pending.clear();
        }
        assert!(k.pipes.is_empty() && k.budget.used() == 0);
    }

    let _ = k.pop_next_runnable_step();
    k.block_thread_futex(1, FutexKey::private(1, 0x1000), u32::MAX, None);
    k.finish_process_step(1, 1);
    assert_eq!(
        k.futex_requeue(FutexKey::private(1, 0x1000), FutexKey::private(1, 0x2000), 1),
        1
    );
    assert_eq!(k.futex_wake(FutexKey::private(1, 0x2000), u32::MAX, 1), 1);
    assert!(k.is_thread_runnable(1));
    assert_eq!(k.build_proc_view().procs.get(&1).map(|p| p.comm.as_str()), Some("sh"));
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for p in entries.flatten().map(|e| e.path()) {
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn kernel_modules_contain_no_engine_crate_references() {
    let src_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = concat!("wasm", "time");
    let required_roots = [
        "budget.rs", "clock.rs", "dylink.rs", "entropy.rs", "event.rs", "fd", "lib.rs",
        "mem.rs", "mm", "net", "sched", "signal", "state.rs", "sync.rs", "syscall",
        "tty", "vfs",
    ];
    for req in required_roots {
        assert!(src_dir.join(req).exists(), "expected `{req}` in src/");
    }

    let mut rs_files = Vec::new();
    collect_rs_files(&src_dir, &mut rs_files);
    rs_files.sort();

    for path in rs_files {
        let rel = path
            .strip_prefix(&src_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(!content.is_empty(), "{rel} must exist and be non-empty");
        for (line_no, line) in content.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            assert!(
                !code.contains(forbidden),
                "kernel module `{rel}` line {} references `{forbidden}`: {line}",
                line_no.saturating_add(1)
            );
        }
    }
}
