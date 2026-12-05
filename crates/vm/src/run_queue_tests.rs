//! Model-checking, multi-threaded handoff invariant tests, and concurrency regression tests for
//! [`OsRunQueue`] (`docs/arch.md` §4.2, §4.3, §4.8; `docs/arch-plan.md` M2-10).

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use wasmos_abi::TargetHeader;
use wasmos_abi::linux::POLLIN;
use wasmos_abi::signal::{SIGCONT, SIGSTOP};
use wasmos_abi::wire::Timespec;
use wasmos_kernel::event::WaitQueue;
use wasmos_kernel::net::NetworkConfig;
use wasmos_kernel::sched::ProcRunState;
use wasmos_kernel::tty::WinSize;
use wasmos_kernel::vfs::BaseImage;

use super::VmRunState;
use crate::error::{OsOutcome, VmInputEvent, VmRunConfig};
use crate::host::Host;
use crate::module_cache::DEFAULT_MODULE_CACHE_BYTES;
use crate::os::WasmOs;

fn encode_uleb(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_sleb(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let b = u8::try_from(v & 0x7f).unwrap_or(0);
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if done {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

fn push_sec(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    encode_uleb(out, u64::try_from(payload.len()).unwrap_or(0));
    out.extend_from_slice(payload);
}

fn push_name(out: &mut Vec<u8>, s: &str) {
    encode_uleb(out, u64::try_from(s.len()).unwrap_or(0));
    out.extend_from_slice(s.as_bytes());
}

fn build_min_abi_v2_module(
    imports: &[(&str, &[u8], &[u8])],
    locals: &[u8],
    body: &[u8],
    passive_seg: Option<(i64, &[u8])>,
) -> Vec<u8> {
    let mut m = Vec::from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

    let hdr = TargetHeader {
        major: 2,
        minor: 0,
        profile: 0,
        flags: 0,
    }
    .encode();
    let mut custom = Vec::new();
    push_name(&mut custom, "submilli.target");
    custom.extend_from_slice(&hdr);
    push_sec(&mut m, 0, &custom);

    let imp_count = u64::try_from(imports.len()).unwrap_or(0);
    let mut types = Vec::new();
    encode_uleb(&mut types, imp_count.saturating_add(1));
    for (_, params, results) in imports {
        types.push(0x60);
        encode_uleb(&mut types, u64::try_from(params.len()).unwrap_or(0));
        types.extend_from_slice(params);
        encode_uleb(&mut types, u64::try_from(results.len()).unwrap_or(0));
        types.extend_from_slice(results);
    }
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    push_sec(&mut m, 1, &types);

    let mut imps = Vec::new();
    encode_uleb(&mut imps, imp_count.saturating_add(1));
    push_name(&mut imps, "submilli");
    push_name(&mut imps, "memory");
    imps.extend_from_slice(&[0x02, 0x04, 0x04]);
    for (idx, (name, _, _)) in imports.iter().enumerate() {
        push_name(&mut imps, "linux");
        push_name(&mut imps, name);
        imps.push(0x00);
        encode_uleb(&mut imps, u64::try_from(idx).unwrap_or(0));
    }
    push_sec(&mut m, 2, &imps);

    let mut funcs = Vec::new();
    encode_uleb(&mut funcs, 1);
    encode_uleb(&mut funcs, imp_count);
    push_sec(&mut m, 3, &funcs);

    let mut globs = Vec::new();
    encode_uleb(&mut globs, 2);
    for init in [0x2_0000_i64, 0x3_0000_i64] {
        globs.extend_from_slice(&[0x7e, 0x01, 0x42]);
        encode_sleb(&mut globs, init);
        globs.push(0x0b);
    }
    push_sec(&mut m, 6, &globs);

    let mut exps = Vec::new();
    encode_uleb(&mut exps, 3);
    push_name(&mut exps, "_start");
    exps.push(0x00);
    encode_uleb(&mut exps, imp_count);
    push_name(&mut exps, "__stack_pointer");
    exps.extend_from_slice(&[0x03, 0x00]);
    push_name(&mut exps, "__tls_base");
    exps.extend_from_slice(&[0x03, 0x01]);
    push_sec(&mut m, 7, &exps);

    if passive_seg.is_some() {
        push_sec(&mut m, 12, &[0x01]);
    }

    let mut full_body = Vec::new();
    encode_uleb(&mut full_body, u64::try_from(locals.len()).unwrap_or(0));
    for &lt in locals {
        full_body.extend_from_slice(&[0x01, lt]);
    }
    if let Some((dst, bytes)) = passive_seg {
        full_body.push(0x42);
        encode_sleb(&mut full_body, dst);
        full_body.extend_from_slice(&[0x41, 0x00, 0x41]);
        encode_sleb(&mut full_body, i64::try_from(bytes.len()).unwrap_or(0));
        full_body.extend_from_slice(&[0xfc, 0x08, 0x00, 0x00, 0xfc, 0x09, 0x00]);
    }
    full_body.extend_from_slice(body);
    full_body.push(0x0b);

    let mut code = Vec::new();
    encode_uleb(&mut code, 1);
    encode_uleb(&mut code, u64::try_from(full_body.len()).unwrap_or(0));
    code.extend_from_slice(&full_body);
    push_sec(&mut m, 10, &code);

    if let Some((_, bytes)) = passive_seg {
        let mut data = Vec::new();
        encode_uleb(&mut data, 1);
        data.push(0x01);
        encode_uleb(&mut data, u64::try_from(bytes.len()).unwrap_or(0));
        data.extend_from_slice(bytes);
        push_sec(&mut m, 11, &data);
    }
    m
}

#[test]
fn embedder_sigstop_on_parked_timer_child_wakes_vcpus_into_deadlock_immediately() {
    let ts_bytes = Timespec { secs: 60, nsecs: 0 }.encode();
    let mut child_body = Vec::new();
    child_body.push(0x42);
    encode_sleb(&mut child_body, 0x2_0100);
    child_body.extend_from_slice(&[0x42, 0x00, 0x10, 0x00, 0x1a]);
    child_body.extend_from_slice(&[0x41, 0x00, 0x10, 0x01, 0x1a]);
    let child_wasm = build_min_abi_v2_module(
        &[
            ("SYS_nanosleep", &[0x7e, 0x7e], &[0x7e]),
            ("SYS_exit_group", &[0x7f], &[0x7e]),
        ],
        &[],
        &child_body,
        Some((0x2_0100, &ts_bytes)),
    );

    let mut init_data = Vec::new();
    init_data.extend_from_slice(b"/bin/child\0");
    init_data.resize(16, 0);
    init_data.extend_from_slice(&0x2_0100_i64.to_le_bytes());
    init_data.extend_from_slice(&0_i64.to_le_bytes());
    init_data.extend_from_slice(&0_i64.to_le_bytes());

    let mut p1 = Vec::new();
    p1.push(0x42);
    encode_sleb(&mut p1, 0x2_0200);
    p1.extend_from_slice(&[0x41, 0x00, 0x10, 0x00, 0x1a]);
    for ptr in [0x2_0100_i64, 0x2_0110, 0x2_0120, 0] {
        p1.push(0x42);
        encode_sleb(&mut p1, ptr);
    }
    p1.extend_from_slice(&[0x10, 0x01, 0x1a]);
    p1.extend_from_slice(&[0x41, 0x04, 0x10, 0x02, 0x1a]);
    p1.extend_from_slice(&[0x41, 0x03, 0x42]);
    encode_sleb(&mut p1, 0x2_0210);
    p1.extend_from_slice(&[0x42, 0x01, 0x10, 0x03, 0x1a]);
    p1.extend_from_slice(&[0x41, 0x00, 0x10, 0x04, 0x1a]);
    let pid1_wasm = build_min_abi_v2_module(
        &[
            ("SYS_pipe2", &[0x7e, 0x7f], &[0x7e]),
            ("SYS_spawn", &[0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]),
            ("SYS_close", &[0x7f], &[0x7e]),
            ("SYS_read", &[0x7f, 0x7e, 0x7e], &[0x7e]),
            ("SYS_exit_group", &[0x7f], &[0x7e]),
        ],
        &[],
        &p1,
        Some((0x2_0100, &init_data)),
    );

    let mut base = BaseImage::new();
    base.insert_file("/bin/pid1", 0o755, pid1_wasm);
    base.insert_file("/bin/child", 0o755, child_wasm);
    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, 1 << 30, 2)
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let wasm_os = Arc::new(WasmOs::with_host(host, 32 << 20).with_vcpus(2));
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/pid1".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("{e}"));
    let obs_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), async {
            let stopper = tokio::spawn(async move {
                let os = loop {
                    if let Some(os) = obs_os.active_os() {
                        if os.parked_vcpu_count() == 2 && os.parked_vm_pids() == vec![1, 2] {
                            break os;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                };
                assert!(matches!(os.send_signal_to_pid(2, SIGSTOP), Ok(true)));
            });
            let res = wasm_os
                .run_vm(cfg, None, None)
                .await
                .unwrap_or_else(|e| panic!("run_vm: {e}"));
            stopper.await.unwrap_or_else(|e| panic!("stopper: {e}"));
            res
        })
        .await
        .unwrap_or_else(|_| {
            panic!("OS hung instead of detecting IdleDeadlock immediately after embedder SIGSTOP")
        })
    });
    assert_eq!(out.outcome, OsOutcome::Deadlocked);
}

#[test]
fn os_run_queue_maintains_partition_invariants_under_four_thread_contention() {
    // Boot a parked 4-process OS (`PID 1` + 3 children parked on TTY `read(0)`), then hammer the
    // real `OsRunQueue` (`try_pop_next`, `checkin_after_step`, `on_queued`, `on_unqueued_to_parked`,
    // `SIGSTOP`/`SIGCONT`) from 4 host OS threads in parallel while checking partition invariants!
    let mut child_body = Vec::new();
    child_body.extend_from_slice(&[0x41, 0x00, 0x42]);
    encode_sleb(&mut child_body, 0x2_0100);
    child_body.extend_from_slice(&[0x42, 0x01, 0x10, 0x00, 0x1a]); // read(0, 0x20100, 1)
    child_body.extend_from_slice(&[0x41, 0x00, 0x10, 0x01, 0x1a]);
    let child_wasm = build_min_abi_v2_module(
        &[
            ("SYS_read", &[0x7f, 0x7e, 0x7e], &[0x7e]),
            ("SYS_exit_group", &[0x7f], &[0x7e]),
        ],
        &[],
        &child_body,
        None,
    );

    let mut init_data = Vec::new();
    init_data.extend_from_slice(b"/bin/c\0");
    init_data.resize(16, 0);
    init_data.extend_from_slice(&0x2_0100_i64.to_le_bytes());
    init_data.extend_from_slice(&0_i64.to_le_bytes());
    init_data.extend_from_slice(&0_i64.to_le_bytes());

    let mut p1 = Vec::new();
    for _ in 0..3 {
        for ptr in [0x2_0100_i64, 0x2_0110, 0x2_0120, 0] {
            p1.push(0x42);
            encode_sleb(&mut p1, ptr);
        }
        p1.extend_from_slice(&[0x10, 0x00, 0x1a]); // SYS_spawn
    }
    p1.extend_from_slice(&[0x41, 0x00, 0x42]);
    encode_sleb(&mut p1, 0x2_0200);
    p1.extend_from_slice(&[0x42, 0x02, 0x10, 0x01, 0x1a]); // SYS_read(0, 0x20200, 2)
    for _ in 0..3 {
        p1.extend_from_slice(&[0x41, 0x7f, 0x42, 0x00, 0x41, 0x00, 0x42, 0x00, 0x10, 0x02, 0x1a]);
    }
    p1.extend_from_slice(&[0x41, 0x00, 0x10, 0x03, 0x1a]);
    let pid1_wasm = build_min_abi_v2_module(
        &[
            ("SYS_spawn", &[0x7e, 0x7e, 0x7e, 0x7e], &[0x7e]),
            ("SYS_read", &[0x7f, 0x7e, 0x7e], &[0x7e]),
            ("SYS_wait4", &[0x7f, 0x7e, 0x7f, 0x7e], &[0x7e]),
            ("SYS_exit_group", &[0x7f], &[0x7e]),
        ],
        &[],
        &p1,
        Some((0x2_0100, &init_data)),
    );

    let mut base = BaseImage::new();
    base.insert_file("/bin/pid1", 0o755, pid1_wasm);
    base.insert_file("/bin/c", 0o755, child_wasm);
    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, 1 << 30, 2)
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let wasm_os = Arc::new(WasmOs::with_host(host, 64 << 20).with_vcpus(1));
    let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/pid1".to_string()],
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
        .unwrap_or_else(|e| panic!("{e}"));
    let obs_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let exerciser = tokio::task::spawn_blocking(move || {
            let os = loop {
                if let Some(os) = obs_os.active_os() {
                    if os.parked_vcpu_count() == 1 && os.parked_vm_pids() == vec![1, 2, 3, 4] {
                        break os;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            };

            // Detach PIDs 2, 3, 4 from `tty_wq` onto dedicated `WaitQueue`s so the parked vCPU
            // stays parked only when we release `notify`, while 4 OS threads contend directly on
            // `os.lock_kernel()` + `os.sched` (`try_pop_next` / `checkin_after_step` / `SIGSTOP`).
            let wqs = [WaitQueue::new(), WaitQueue::new(), WaitQueue::new()];
            {
                let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                for (i, pid) in [2_i32, 3, 4].into_iter().enumerate() {
                    if let Some(wq) = wqs.get(i) {
                        k.block_thread(pid, &[(wq.clone(), POLLIN)], None);
                    }
                }
            }

            let barrier = Arc::new(Barrier::new(4));
            let mut handles = Vec::new();
            for worker_id in 0..4_usize {
                let os_c = Arc::clone(&os);
                let bar_c = Arc::clone(&barrier);
                let wqs_c = wqs.clone();
                handles.push(std::thread::spawn(move || {
                    bar_c.wait();
                    for step in 0..250_u32 {
                        let target_idx = usize::try_from(step).unwrap_or(0)
                            .saturating_add(worker_id)
                            .checked_rem(3)
                            .unwrap_or(0);
                        let target_pid = i32::try_from(target_idx).unwrap_or(0).saturating_add(2);

                        // Interleave wakeups, stops/continues, and vCPU checkout/checkin!
                        match step.checked_rem(4).unwrap_or(0) {
                            0 => {
                                let mut k = os_c.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                if let Some(wq) = wqs_c.get(target_idx) {
                                    let _ = k.notify_wq(wq, POLLIN);
                                }
                            }
                            1 => {
                                let checked_out = {
                                    let mut k = os_c.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                    os_c.sched.try_pop_next(&mut k)
                                };
                                if let Some((vm, tid)) = checked_out {
                                    let pid = vm.pid;
                                    assert_eq!(os_c.vm_run_state(pid), Some(VmRunState::Running));
                                    let displaced = {
                                        let mut k =
                                            os_c.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                        if let Ok(idx) = usize::try_from(pid.saturating_sub(2)) {
                                            if let Some(wq) = wqs_c.get(idx) {
                                                k.block_thread(tid, &[(wq.clone(), POLLIN)], None);
                                            }
                                        }
                                        k.finish_process_step(pid, tid);
                                        let st = k
                                            .processes
                                            .get(&pid)
                                            .map_or(ProcRunState::Parked, |p| p.run_state);
                                        os_c.sched.checkin_after_step(vm, st)
                                    };
                                    assert!(displaced.is_none());
                                }
                            }
                            2 => {
                                let mut k = os_c.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                if target_pid != 1 {
                                    k.send_signal_to_pid(target_pid, SIGSTOP);
                                    k.send_signal_to_pid(target_pid, SIGCONT);
                                }
                            }
                            _ => {
                                let mut k = os_c.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                                let parked: BTreeSet<i32> =
                                    os_c.sched.parked_pids().into_iter().collect();
                                let queued_vec = os_c.sched.queued_pids();
                                let queued: BTreeSet<i32> = queued_vec.iter().copied().collect();
                                let running: BTreeSet<i32> =
                                    os_c.sched.running_pids().into_iter().collect();
                                assert_eq!(queued.len(), queued_vec.len());
                                assert!(parked.is_disjoint(&queued));
                                assert!(parked.is_disjoint(&running));
                                assert!(queued.is_disjoint(&running));
                                let union: BTreeSet<i32> = parked
                                    .iter()
                                    .chain(&queued)
                                    .chain(&running)
                                    .copied()
                                    .collect();
                                let k_pids: BTreeSet<i32> = k.processes.keys().copied().collect();
                                assert_eq!(union, k_pids);
                                let _ = &mut k;
                            }
                        }
                    }
                }));
            }
            for h in handles {
                h.join().unwrap_or_else(|_| panic!("worker panicked"));
            }

            // Re-park any remaining queued children onto `tty_wq` and feed EOF/bytes so all 4 exit.
            {
                let mut k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                let tty_wq = k.tty_wq.clone();
                for pid in [2_i32, 3, 4] {
                    k.send_signal_to_pid(pid, SIGCONT);
                    k.block_thread(pid, &[(tty_wq.clone(), POLLIN)], None);
                }
                while let Some((vm, tid)) = os.sched.try_pop_next(&mut k) {
                    let pid = vm.pid;
                    k.block_thread(tid, &[(tty_wq.clone(), POLLIN)], None);
                    k.finish_process_step(pid, tid);
                    let _ = os.sched.checkin_after_step(vm, ProcRunState::Parked);
                }
            }
            let _ = in_tx.send(VmInputEvent::Input(b"abcdef\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });
        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e}"));
        exerciser.await.unwrap_or_else(|e| panic!("exerciser: {e}"));
        res
    });
    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
}

#[path = "run_queue_stop_tests.rs"]
mod stop;
