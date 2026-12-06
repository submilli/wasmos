//! Multi-vCPU Wasm atomics and futex contention stress tests (plan issue M5-08).
//!
//! Spawns multiple concurrent processes across 4 vCPUs, each running 6 worker threads that
//! hammer Wasm `0xFE`-prefixed atomic instructions (`i32`/`i64` `rmw.{add,sub,and,or,xor,xchg,cmpxchg}`
//! and `atomic.fence`) alongside a futex-backed mutex and `SYS_sched_yield` preemption, asserting
//! exact final counts, strict mutual exclusion, and zero `MemoryBudget` / `hostmem` leaks.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s, linux,
    push_sleb, push_uleb,
};
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, Host};

const THREAD_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn i32_u32(v: u32) -> i32 {
    i32::from_ne_bytes(v.to_ne_bytes())
}

fn emit_i32(b: &mut Vec<u8>, v: i32) {
    b.push(0x41);
    push_sleb(b, i64::from(v));
}

fn emit_i64(b: &mut Vec<u8>, v: i64) {
    b.push(0x42);
    push_sleb(b, v);
}

fn emit_call(b: &mut Vec<u8>, idx: u32) {
    b.push(0x10);
    push_uleb(b, u64::from(idx));
}

fn emit_join_ctid(p: &mut WasmProg, ctid_addr: i64) {
    let cur = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(ctid_addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(cur);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(ctid_addr),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::LocalI32(cur),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

/// Builds a guest executable where `N` worker threads each run `iters` iterations of:
/// - `i32.atomic.rmw.add` / `i64.atomic.rmw.add` / `i64.atomic.rmw.sub`
/// - `i32.atomic.rmw.or` / `i32.atomic.rmw.and` / `i32.atomic.rmw.xor`
/// - `i64.atomic.rmw.cmpxchg` retry loop
/// - `atomic.fence`
/// - futex-backed 3-state mutex (`0=free, 1=locked, 2=contended`) protecting a non-atomic
///   counter and an `in_cs` overlap detector, using `i32.atomic.rmw.cmpxchg` + `xchg` + `SYS_futex`.
#[allow(clippy::too_many_lines)]
fn build_atomics_stress_binary(n_threads: usize, iters: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(16).with_kernel_block();
    let f_futex = p.import_sys("SYS_futex");
    let f_yield = p.import_sys("SYS_sched_yield");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");

    let addr_add32 = p.scratch(16);
    let addr_add64 = p.scratch(16);
    let addr_sub64 = p.scratch(16);
    let addr_or32 = p.scratch(16);
    let addr_and32 = p.scratch(16);
    let addr_xor32 = p.scratch(16);
    let addr_cas64 = p.scratch(16);
    let addr_mu = p.scratch(16);
    let addr_in_cs = p.scratch(16);
    let addr_cs_err = p.scratch(16);
    let addr_cs_sum = p.scratch(16);

    let mut slots = Vec::with_capacity(n_threads);
    for idx in 0..n_threads {
        let boot = p.scratch(16);
        let stack = p.scratch(4096);
        let ctid = p.scratch(16);
        slots.push((i32::try_from(idx).unwrap_or(0), boot, stack, ctid));
    }

    // Worker: param 0 = boot_ptr (i64); locals: 1=tid (i32), 2=iter (i32), 3=tmp32 (i32), 4=tmp64 (i64)
    let mut th = Vec::new();
    // tid = *(i32*)boot_ptr
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);
    // iter = 0
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x21, 0x02]);

    // block { loop { if iter >= iters break; ... } }
    th.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    th.extend_from_slice(&[0x20, 0x02]);
    emit_i32(&mut th, iters);
    th.extend_from_slice(&[0x4e, 0x0d, 0x01]);

    // 1. i32.atomic.rmw.add(addr_add32, 1)
    emit_i64(&mut th, addr_add32);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a]);

    // 2. i64.atomic.rmw.add(addr_add64, (i64)(tid + 1))
    emit_i64(&mut th, addr_add64);
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x6a, 0xac]); // i64.extend_i32_s(tid + 1)
    th.extend_from_slice(&[0xfe, 0x1f, 0x03, 0x00, 0x1a]);

    // 3. i64.atomic.rmw.sub(addr_sub64, 1)
    emit_i64(&mut th, addr_sub64);
    emit_i64(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x26, 0x03, 0x00, 0x1a]);

    // 4. i32.atomic.rmw.or(addr_or32, 1 << tid)
    emit_i64(&mut th, addr_or32);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x20, 0x01, 0x74]); // shl
    th.extend_from_slice(&[0xfe, 0x33, 0x02, 0x00, 0x1a]);

    // 5. i32.atomic.rmw.and(addr_and32, ~(1 << (tid + 8)))
    emit_i64(&mut th, addr_and32);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x08, 0x6a, 0x74]);
    emit_i32(&mut th, -1);
    th.push(0x73); // xor with -1
    th.extend_from_slice(&[0xfe, 0x2c, 0x02, 0x00, 0x1a]);

    // 6. i32.atomic.rmw.xor(addr_xor32, tid + 1)
    emit_i64(&mut th, addr_xor32);
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x6a]);
    th.extend_from_slice(&[0xfe, 0x3a, 0x02, 0x00, 0x1a]);

    // 7. i64.atomic.rmw.cmpxchg retry loop: (*addr_cas64)++
    th.extend_from_slice(&[0x03, 0x40]);
    emit_i64(&mut th, addr_cas64);
    th.extend_from_slice(&[0xfe, 0x11, 0x03, 0x00, 0x21, 0x04]); // tmp64 = atomic.load64
    emit_i64(&mut th, addr_cas64);
    th.extend_from_slice(&[0x20, 0x04, 0x20, 0x04, 0x42, 0x01, 0x7c]); // expected, expected+1
    th.extend_from_slice(&[0xfe, 0x49, 0x03, 0x00]); // i64.atomic.rmw.cmpxchg
    th.extend_from_slice(&[0x20, 0x04, 0x52, 0x0d, 0x00, 0x0b]); // if old != expected br 0

    // 8. atomic.fence
    th.extend_from_slice(&[0xfe, 0x03, 0x00]);

    // 9. Futex mutex lock: cmpxchg(mu, 0 -> 1); if != 0 slow-path loop with xchg(mu, 2) + FUTEX_WAIT
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, 0);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x48, 0x02, 0x00, 0x22, 0x03]); // tmp32 = old
    th.extend_from_slice(&[0x04, 0x40]); // if tmp32 != 0
    th.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    // if tmp32 != 2: cmpxchg(mu, 1 -> 2)
    th.extend_from_slice(&[0x20, 0x03, 0x41, 0x02, 0x47, 0x04, 0x40]);
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, 1);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0xfe, 0x48, 0x02, 0x00, 0x1a, 0x0b]);
    // FUTEX_WAIT(mu, 2)
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAIT));
    emit_i32(&mut th, 2);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);
    // tmp32 = xchg(mu, 2); if tmp32 == 0 break (acquired!)
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0xfe, 0x41, 0x02, 0x00, 0x22, 0x03, 0x45, 0x0d, 0x01]);
    th.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b, 0x0b]);

    // Critical section: verify in_cs was 0, increment non-atomic cs_sum, clear in_cs.
    emit_i64(&mut th, addr_in_cs);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x04, 0x40]); // if prev != 0
    emit_i64(&mut th, addr_cs_err);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a, 0x0b]);

    emit_i64(&mut th, addr_cs_sum);
    emit_i64(&mut th, addr_cs_sum);
    th.extend_from_slice(&[0x29, 0x03, 0x00]); // i64.load
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x6a, 0xac, 0x7c]); // + (tid + 1)
    th.extend_from_slice(&[0x37, 0x03, 0x00]); // i64.store

    emit_i64(&mut th, addr_in_cs);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0xfe, 0x25, 0x02, 0x00, 0x1a]); // i32.atomic.rmw.sub(in_cs, 1)

    // Unlock: if xchg(mu, 0) == 2 => FUTEX_WAKE(mu, 1)
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0xfe, 0x41, 0x02, 0x00, 0x41, 0x02, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, addr_mu);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAKE));
    emit_i32(&mut th, 1);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // Periodic sched_yield every 64 iterations to force scheduling switches.
    th.extend_from_slice(&[0x20, 0x02, 0x41, 0x3f, 0x71, 0x45, 0x04, 0x40]);
    emit_call(&mut th, f_yield);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // iter += 1; continue
    th.extend_from_slice(&[0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, 0x0c, 0x00, 0x0b, 0x0b]);

    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);

    let _ = p.add_exported_func(
        "__submilli_thread_start",
        &[0x7e],
        &[],
        &[(3, 0x7f), (1, 0x7e)],
        th,
    );

    // Initialize addr_sub64 = total_ops + 99, addr_and32 = -1.
    let total_ops = i64::try_from(n_threads).unwrap_or(0).saturating_mul(i64::from(iters));
    p.store_i64_at(addr_sub64, total_ops.saturating_add(99));
    p.store_i32_at(addr_and32, -1);

    for &(tid_idx, boot, stack, ctid) in &slots {
        p.store_i32_at(boot, tid_idx);
        p.sys(
            "SYS_thread_clone",
            &[
                Arg::U64(THREAD_FLAGS),
                Arg::I64(stack.saturating_add(4096)),
                Arg::I64(0),
                Arg::I64(boot),
                Arg::I64(ctid),
            ],
        );
        p.drop_top();
    }
    for &(_, _, _, ctid) in &slots {
        emit_join_ctid(&mut p, ctid);
    }

    let expected_sum = i64::from(iters).saturating_mul(
        i64::try_from(n_threads)
            .unwrap_or(0)
            .saturating_mul(i64::try_from(n_threads.saturating_add(1)).unwrap_or(0))
            / 2,
    );
    let expected_or = i32::try_from((1_u32 << n_threads).saturating_sub(1)).unwrap_or(0);
    let expected_and = !((1_i32.wrapping_shl(u32::try_from(n_threads).unwrap_or(0))
        .saturating_sub(1))
    .wrapping_shl(8));
    let expected_xor = if (iters & 1) != 0 {
        let mut x = 0_i32;
        for i in 0..n_threads {
            x ^= i32::try_from(i.saturating_add(1)).unwrap_or(0);
        }
        x
    } else {
        0
    };

    // Compare every final value; exit 0 only if all 9 invariants hold.
    let ok = p.local_i32();
    p.i32_const(1);
    p.local_set(ok);

    fn check_i32(p: &mut WasmProg, ok: u32, addr: i64, exp: i32) {
        p.local_get(ok);
        p.i64_const(addr);
        p.raw(&[0x28, 0x02, 0x00]);
        p.i32_const(exp);
        p.raw(&[0x46, 0x71]); // eq, and
        p.local_set(ok);
    }
    fn check_i64(p: &mut WasmProg, ok: u32, addr: i64, exp: i64) {
        p.local_get(ok);
        p.i64_const(addr);
        p.raw(&[0x29, 0x03, 0x00]);
        p.i64_const(exp);
        p.raw(&[0x51, 0x71]); // eq, and
        p.local_set(ok);
    }

    check_i32(&mut p, ok, addr_add32, i32::try_from(total_ops).unwrap_or(0));
    check_i64(&mut p, ok, addr_add64, expected_sum);
    check_i64(&mut p, ok, addr_sub64, 99);
    check_i32(&mut p, ok, addr_or32, expected_or);
    check_i32(&mut p, ok, addr_and32, expected_and);
    check_i32(&mut p, ok, addr_xor32, expected_xor);
    check_i64(&mut p, ok, addr_cas64, total_ops);
    check_i32(&mut p, ok, addr_cs_err, 0);
    check_i64(&mut p, ok, addr_cs_sum, expected_sum);

    p.local_get(ok);
    p.raw(&[0x04, 0x40]);
    p.exit_group(0);
    p.raw(&[0x0b]);
    p.exit_group(1);
    p.finish()
}

#[test]
fn multi_vcpu_multi_process_atomics_and_futex_mutex_stress() {
    let mut parent = WasmProg::new().with_kernel_block();
    let worker_path = parent.cstr("/bin/atomics_worker");
    let worker_argv = parent.str_vec(&["/bin/atomics_worker"]);
    let envp = parent.str_vec(&[]);
    let wstatus = parent.scratch(16);
    let pids_slot = parent.scratch(32);

    // 4 parallel processes x 6 threads x 2000 iterations = 48,000 atomic+futex rounds across 4 vCPUs.
    for i in 0..4_i64 {
        let pid_l = parent.local_i64();
        parent.sys(
            "SYS_spawn",
            &[Arg::I64(worker_path), Arg::I64(worker_argv), Arg::I64(envp), Arg::I64(0)],
        );
        parent.local_set(pid_l);
        parent.store_local_i64_at(pids_slot.saturating_add(i.saturating_mul(8)), pid_l);
    }
    for i in 0..4_i64 {
        let pid_l = parent.local_i64();
        parent.load_i64_at(pids_slot.saturating_add(i.saturating_mul(8)));
        parent.local_set(pid_l);
        parent.sys(
            "SYS_wait4",
            &[Arg::WrapLocalI64(pid_l), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
        );
        parent.drop_top();
        let st_l = parent.local_i64();
        parent.load_i32_sext_at(wstatus);
        parent.local_set(st_l);
        parent.record_local_i64(st_l);
    }
    parent.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/atomics_worker", 0o755, build_atomics_stress_binary(6, 2000));

    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, 4)
            .unwrap_or_else(|e| panic!("Host::with_workers: {e}")),
    );
    let os = WasmOs::with_host(host, 256 << 20).with_vcpus(4);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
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
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));

    assert_eq!(out.exit_code, 0, "atomics stress parent exited non-zero");
    assert_eq!(decode_i64s(&out.stdout), vec![0, 0, 0, 0], "all 4 worker processes must exit 0");
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked after atomics stress");
    assert_eq!(os.host().live_address_spaces(), 0, "hostmem reservation leaked");
}
