//! M1-06 integration tests: `Os` kernel lock discipline (Invariant I5) and minimal `StoreData`
//! (`(os, pid, current_tid, limiter)`) task isolation across suspensions, yields, and `fork`.

#![allow(clippy::panic)]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::{
    Arg, BaseImage, DeterministicEntropy, NetworkConfig, TargetHeader, VmInputEvent, VmRunConfig,
    WasmOs, WasmProg, WinSize, decode_i64s, kernel_block, linux, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_abi::Errno;
use wasmos_abi::signal::{SS_ONSTACK, StackT};
use wasmos_kernel::entropy::Entropy;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::signal::SIGKILL;

struct LockObservingEntropy {
    inner: DeterministicEntropy,
    wasm_os: Mutex<Option<Arc<WasmOs>>>,
    observed_locked: Mutex<Vec<bool>>,
}

impl LockObservingEntropy {
    fn new(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(seed),
            wasm_os: Mutex::new(None),
            observed_locked: Mutex::new(Vec::new()),
        })
    }

    fn bind_wasm_os(&self, wasm_os: &Arc<WasmOs>) {
        if let Ok(mut slot) = self.wasm_os.lock() {
            *slot = Some(Arc::clone(wasm_os));
        }
    }

    fn observations(&self) -> Vec<bool> {
        self.observed_locked
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl Entropy for LockObservingEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        let locked = self
            .wasm_os
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|w| w.active_os()))
            .is_some_and(|os| os.is_kernel_locked());
        if let Ok(mut obs) = self.observed_locked.lock() {
            obs.push(locked);
        }
        self.inner.fill_bytes(dest)
    }
}

#[test]
fn handlers_run_under_os_kernel_lock_and_drop_os_on_completion() {
    let probe = LockObservingEntropy::new(7);
    let wasm_os = Arc::new(
        WasmOs::new(64 << 20)
            .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
            .with_entropy(Arc::clone(&probe) as Arc<dyn Entropy>),
    );
    probe.bind_wasm_os(&wasm_os);

    let mut p = WasmProg::new();
    let urandom = p.cstr("/dev/urandom");
    let buf1 = p.scratch(8);
    let buf2 = p.scratch(8);
    let _ = p.record_sys("SYS_getrandom", &[Arg::I64(buf1), Arg::I64(8), Arg::I32(0)]);
    let fd = p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(urandom), Arg::I32(0), Arg::I32(0)],
    );
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf2), Arg::I64(8)]);
    let wasm = p.finish();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(wasm_os.run_command(&wasm, &["/bin/lock_probe"], &[], b""))
        .unwrap_or_else(|e| panic!("run_command: {e:?}"));
    assert_eq!(out.exit_code, 0);
    assert_eq!(decode_i64s(&out.stdout), vec![8, 3, 8]);

    // 1st entropy call: `AT_RANDOM` during loader stack layout (unlocked).
    // 2nd & 3rd calls: `SYS_getrandom` and `SYS_read("/dev/urandom")` handlers (locked!).
    assert_eq!(
        probe.observations(),
        vec![false, true, true],
        "expected loader AT_RANDOM unlocked and syscall handlers locked under Os::lock_kernel"
    );
    assert!(
        wasm_os.active_os().is_none(),
        "Arc<Os> must drop once the VM run finishes"
    );
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn kernel_lock_is_released_before_blocking_suspension() {
    let mut p = WasmProg::new();
    let buf = p.scratch(8);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(buf), Arg::I64(4)]);
    let n_loc = p.local_i64();
    p.local_set(n_loc);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n_loc)]);
    p.drop_top();
    let wasm = p.finish();

    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let mut base = BaseImage::new();
    base.insert_file("/bin/block_tty", 0o755, Arc::<[u8]>::from(wasm));

    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/block_tty".to_string()],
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

    let os_for_driver = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let feeder = tokio::spawn(async move {
            let mut ticks = 0_u32;
            loop {
                ticks = ticks.saturating_add(1);
                assert!(
                    ticks < 2_500,
                    "kernel lock must not be held across fiber suspension / wakeup wait"
                );
                if let Some(os) = os_for_driver.active_os() {
                    // `vcpu_loop` runs on `Host`'s worker pool (`M2-03`), so skip transient
                    // synchronous critical sections before PID 1 finishes parking on `tty_wq`
                    // without ever blocking indefinitely on a leaked lock.
                    if !os.is_kernel_locked() {
                        let blocked_and_parked = {
                            let k = os
                                .lock_kernel()
                                .unwrap_or_else(|e| panic!("lock_kernel: {e}"));
                            k.threads
                                .get(&1)
                                .is_some_and(|t| t.is_waiting_on(&k.tty_wq))
                                && k.processes
                                    .get(&1)
                                    .is_some_and(|p| p.run_state == ProcRunState::Parked)
                        };
                        if blocked_and_parked {
                            // Let the worker-pool `vcpu_loop` enter `wait_for_wakeup`, then
                            // confirm `is_kernel_locked()` stays false and `lock_kernel()`
                            // succeeds while the guest fiber remains suspended in `SYS_read`.
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            let mut wait_spins = 0_u32;
                            while os.is_kernel_locked() {
                                wait_spins = wait_spins.saturating_add(1);
                                assert!(
                                    wait_spins < 500,
                                    "kernel lock must not be held across fiber suspension / wakeup wait"
                                );
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                            let still_blocked = {
                                let k = os
                                    .lock_kernel()
                                    .unwrap_or_else(|e| panic!("lock_kernel: {e}"));
                                k.threads
                                    .get(&1)
                                    .is_some_and(|t| t.is_waiting_on(&k.tty_wq))
                            };
                            assert!(still_blocked, "PID 1 must still be blocked on tty_wq");
                            let _ = in_tx.send(VmInputEvent::Input(b"LOCK\n".to_vec()));
                            let _ = in_tx.send(VmInputEvent::Eof);
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let res = wasm_os
            .run_vm(cfg, Some(in_rx), Some(out_tx))
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        feeder.await.unwrap_or_else(|e| panic!("feeder join: {e}"));
        res
    });

    let mut streamed = Vec::new();
    while let Ok(chunk) = out_rx.try_recv() {
        streamed.extend_from_slice(&chunk);
    }
    assert_eq!(out.exit_code, 0);
    assert!(
        streamed.ends_with(b"LOCK"),
        "expected streamed TTY output ending with `LOCK`, got {streamed:?}"
    );
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn kernel_lock_is_not_held_while_guest_wasm_executes_and_external_signal_wakes() {
    // Pure infinite Wasm loop (`loop { br 0 }`) with zero syscalls.
    let mut p = WasmProg::new();
    p.raw(&[0x03, 0x40, 0x0c, 0x00, 0x0b]);
    let wasm = p.finish_raw();

    let wasm_os = Arc::new(WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let os_for_thread = Arc::clone(&wasm_os);

    let inspector = std::thread::spawn(move || {
        let os = loop {
            if let Some(active) = os_for_thread.active_os() {
                let has_pid1 = active
                    .lock_kernel()
                    .map(|k| k.processes.contains_key(&1))
                    .unwrap_or(false);
                if has_pid1 {
                    break active;
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        };

        // Acquire the kernel lock repeatedly from another host thread while the guest loop runs
        // across multiple 2ms epoch slices; holding the lock during Wasm execution would deadlock.
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(2));
            let guard = os
                .lock_kernel()
                .unwrap_or_else(|e| panic!("lock_kernel: {e}"));
            assert!(guard.processes.contains_key(&1));
            drop(guard);
        }

        let mut guard = os
            .lock_kernel()
            .unwrap_or_else(|e| panic!("lock_kernel: {e}"));
        guard.send_signal_to_pid(1, SIGKILL);
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(wasm_os.run_command(&wasm, &["/bin/spin"], &[], b""))
        .unwrap_or_else(|e| panic!("run_command: {e:?}"));
    inspector
        .join()
        .unwrap_or_else(|_| panic!("inspector thread panicked"));

    assert_eq!(out.exit_code, 128 + i32::from(SIGKILL));
    assert!(wasm_os.active_os().is_none());
    assert_eq!(wasm_os.budget().used(), 0);
}

#[test]
fn store_data_isolates_pid_tid_and_stack_pointer_across_fork_and_yield() {
    // Static fork-instrumented module:
    // 1. Sets up an alternate signal stack via `SYS_sigaltstack` before `fork`.
    // 2. Unwinds & rewinds through `SYS_fork`.
    // 3. Both parent and child call `SYS_sched_yield`, `SYS_getpid`, `SYS_gettid`, and
    //    `SYS_sigaltstack(0, old_ss)` (which reads `sp` via `Os::thread_stack_pointer(tid)`,
    //    exercising static-fork `stack_pointer` rebinding and explicit `(pid, tid)` epilogues).
    let mut p = WasmProg::new()
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let alt_mem = p.scratch(16_384);
    let new_ss = p.scratch(StackT::BYTES);
    let old_ss = p.scratch(StackT::BYTES);
    let wstatus = p.scratch(4);
    let child_buf = p.scratch(32);

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_sigaltstack");
    let _ = p.import_sys("SYS_sched_yield");
    let _ = p.import_sys("SYS_getpid");
    let _ = p.import_sys("SYS_gettid");
    let _ = p.import_sys("SYS_wait4");
    let fork_res = p.local_i64();

    // Check `submilli.__kernel_block.state == STATE_REWINDING (2)`.
    p.raw(&[0x23, 0x00]); // global.get 0 (__kernel_block)
    p.raw(&[0x28, 0x02]);
    push_uleb(&mut Vec::new(), 0);
    p.raw(&[0x00]); // i32.load offset=0 (STATE_OFFSET)
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]); // i32.eq; if
    // Rewinding: read fork_result, reset state = STATE_RUNNING (0)
    p.raw(&[0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
    p.raw(&[0x05]); // else (initial run before fork)
    // Configure sigaltstack(ss_sp = alt_mem, ss_flags = 0, ss_size = 16384)
    p.store_i64_at(new_ss, alt_mem);
    p.store_i32_at(new_ss + 8, 0);
    p.store_i64_at(new_ss + 16, 16_384);
    p.sys("SYS_sigaltstack", &[Arg::I64(new_ss), Arg::I64(0)]);
    p.drop_top();
    // Call SYS_fork() and return immediately while unwinding (`state == 1`)
    p.body_call(f_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1);
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b]); // if state == 1 { return }
    p.raw(&[0x0b]); // end if/else

    // Both parent and child yield, then query pid, tid, and sigaltstack(0, old_ss).
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();

    // Branch on `fork_res == 0` (child vs parent)
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]); // i64.eqz; if (child)
    p.sys("SYS_getpid", &[]);
    let c_pid = p.local_i64();
    p.local_set(c_pid);
    p.sys("SYS_gettid", &[]);
    let c_tid = p.local_i64();
    p.local_set(c_tid);
    p.sys("SYS_sigaltstack", &[Arg::I64(0), Arg::I64(old_ss)]);
    let c_ss_rc = p.local_i64();
    p.local_set(c_ss_rc);
    p.store_local_i64_at(child_buf, c_pid);
    p.store_local_i64_at(child_buf + 8, c_tid);
    p.store_local_i64_at(child_buf + 16, c_ss_rc);
    // Record old_ss.ss_flags (must NOT have SS_ONSTACK set since SP is on main stack)
    p.load_i32_sext_at(old_ss + 8);
    let c_flags = p.local_i64();
    p.local_set(c_flags);
    p.store_local_i64_at(child_buf + 24, c_flags);
    p.write_stdout(child_buf, 32);
    p.exit_group(0);
    p.raw(&[0x05]); // else (parent)
    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    let waited = p.local_i64();
    p.local_set(waited);
    let _ = p.record_sys("SYS_getpid", &[]);
    let _ = p.record_sys("SYS_gettid", &[]);
    p.record_local_i64(waited);
    let _ = p.record_sys("SYS_sigaltstack", &[Arg::I64(0), Arg::I64(old_ss)]);
    p.load_i32_sext_at(old_ss + 8);
    let p_flags = p.local_i64();
    p.local_set(p_flags);
    p.record_local_i64(p_flags);
    p.exit_group(0);
    p.raw(&[0x0b]);

    let wasm = p.finish_raw();
    let out = support::run_wasm(&wasm, &["/bin/fork_id"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&out.stdout);
    // Child writes [pid=2, tid=2, sigaltstack_rc=0, ss_flags=0], then parent writes
    // [pid=1, tid=1, waited=2, sigaltstack_rc=0, ss_flags=0].
    assert_eq!(vals.len(), 9, "unexpected output words: {vals:?}");
    assert_eq!(vals.get(0..3), Some([2_i64, 2, 0].as_slice()));
    assert_eq!(vals.get(3).map(|v| *v & i64::from(SS_ONSTACK)), Some(0));
    assert_eq!(vals.get(4..8), Some([1_i64, 1, 2, 0].as_slice()));
    assert_eq!(vals.get(8).map(|v| *v & i64::from(SS_ONSTACK)), Some(0));
}

trait WasmProgCallExt {
    fn body_call(&mut self, fn_idx: u32);
}

impl WasmProgCallExt for WasmProg {
    fn body_call(&mut self, fn_idx: u32) {
        let mut buf = vec![0x10];
        push_uleb(&mut buf, u64::from(fn_idx));
        self.raw(&buf);
    }
}
