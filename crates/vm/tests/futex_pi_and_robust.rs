//! End-to-end VM multi-thread tests for priority-inheritance futexes (`FUTEX_LOCK_PI`,
//! `FUTEX_UNLOCK_PI`, `FUTEX_WAIT_REQUEUE_PI`, `FUTEX_CMP_REQUEUE_PI`), robust futex cleanup on
//! thread exit, and structural guards against full-waiter scans (`docs/arch-plan.md` M5-02).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use support::{Arg, WasmOs, WasmProg, decode_i64s, linux, push_sleb, push_uleb};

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

/// Spins with `SYS_sched_yield` until `(*addr & mask) != 0` in `b`.
fn emit_spin_until_mask_in_fn(b: &mut Vec<u8>, addr: i64, mask: u32, f_yield: u32) {
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block $done { loop $again {
    emit_i64(b, addr);
    b.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
    emit_i32(b, i32_u32(mask));
    b.push(0x71); // i32.and
    b.extend_from_slice(&[0x0d, 0x01]); // br_if $done (non-zero)
    emit_call(b, f_yield);
    b.push(0x1a); // drop
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]); // br $again } }
}

/// Spins with `SYS_sched_yield` until `(*addr & mask) != 0` in `_start`.
fn emit_spin_until_mask_in_main(p: &mut WasmProg, addr: i64, mask: u32) {
    let _ = p.import_sys("SYS_sched_yield");
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.i32_const(i32_u32(mask));
    p.raw(&[0x71, 0x0d, 0x01]);
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

/// Waits via `FUTEX_WAIT` while `*addr == val` in `_start`.
fn emit_futex_wait_while_eq(p: &mut WasmProg, addr: i64, expected: i32) {
    let cur = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(cur);
    p.i32_const(expected);
    p.raw(&[0x47, 0x0d, 0x01]); // i32.ne -> br_if $done
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(addr),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(expected),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

fn load_u32_to_slot(p: &mut WasmProg, src_addr: i64, dst_slot: i64) {
    p.i64_const(dst_slot);
    p.i64_const(src_addr);
    p.raw(&[0x35, 0x02, 0x00]); // i64.load32_u
    p.raw(&[0x37, 0x03, 0x00]); // i64.store
}

fn run_2vcpu(wasm: &[u8]) -> support::RunOutput {
    let os = WasmOs::new(128 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
        .with_vcpus(2);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_command(wasm, &["/bin/futex_pi_vm"], &[], b""))
        .unwrap_or_else(|e| panic!("run_command: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked after run");
    out
}

#[test]
fn pi_futex_handoff_and_owner_death_across_threads_in_vm() {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let pi_lock1 = p.scratch(16);
    let pi_lock2 = p.scratch(16);
    let ready = p.scratch(16);
    // Robust list head (24 bytes: list, futex_offset=8, list_op_pending=0) + node (next, futex_word).
    let rob_head = p.scratch(32);
    let rob_node = p.scratch(16);
    let rob_futex = rob_node.saturating_add(8);
    let boot = p.scratch(32);
    let ctid = p.scratch(16);
    let th_stack = p.scratch(16_384);
    let out_buf = p.scratch(64); // 6 x i64 results

    let f_futex = p.import_sys("SYS_futex");
    let f_set_robust = p.import_sys("SYS_set_robust_list");
    let f_gettid = p.import_sys("SYS_gettid");
    let f_yield = p.import_sys("SYS_sched_yield");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");

    // Worker `__submilli_thread_start(boot_ptr)`:
    // 1. Contended `FUTEX_LOCK_PI(pi_lock1)` -> acquires from main, records `*pi_lock1` into `out_buf[0]`, unlocks.
    // 2. Registers `rob_head` via `SYS_set_robust_list(rob_head, 24)` and owns `rob_futex = tid`.
    // 3. Acquires `pi_lock2` via `FUTEX_LOCK_PI`, sets `ready = 1` + `FUTEX_WAKE`, spins until main
    //    sets `FUTEX_WAITERS` on `pi_lock2`, then exits via `SYS_exit(0)` WITHOUT unlocking either!
    let mut th = Vec::new();
    // my_tid (local 1: i32) = i32.wrap_i64(SYS_gettid())
    emit_call(&mut th, f_gettid);
    th.extend_from_slice(&[0xa7, 0x21, 0x01]);

    // SYS_futex(pi_lock1, FUTEX_LOCK_PI, 0, 0, 0, 0)
    emit_i64(&mut th, pi_lock1);
    emit_i32(&mut th, i32_u32(linux::FUTEX_LOCK_PI));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);

    // out_buf[0] = i64.load32_u(pi_lock1)
    emit_i64(&mut th, out_buf);
    emit_i64(&mut th, pi_lock1);
    th.extend_from_slice(&[0x35, 0x02, 0x00, 0x37, 0x03, 0x00]);

    // SYS_futex(pi_lock1, FUTEX_UNLOCK_PI, 0, 0, 0, 0)
    emit_i64(&mut th, pi_lock1);
    emit_i32(&mut th, i32_u32(linux::FUTEX_UNLOCK_PI));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);

    // Set up robust list: rob_head = [rob_node, 8, 0], rob_node = [rob_head, my_tid]
    emit_i64(&mut th, rob_head);
    emit_i64(&mut th, rob_node);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, rob_head.saturating_add(8));
    emit_i64(&mut th, 8);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, rob_node);
    emit_i64(&mut th, rob_head);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, rob_futex);
    th.extend_from_slice(&[0x20, 0x01, 0x36, 0x02, 0x00]);
    emit_i64(&mut th, rob_head);
    emit_i64(&mut th, 24);
    emit_call(&mut th, f_set_robust);
    th.push(0x1a);

    // Acquire pi_lock2 via FUTEX_LOCK_PI
    emit_i64(&mut th, pi_lock2);
    emit_i32(&mut th, i32_u32(linux::FUTEX_LOCK_PI));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);

    // ready = 1; FUTEX_WAKE(ready, 1)
    emit_i64(&mut th, ready);
    emit_i32(&mut th, 1);
    th.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i64(&mut th, ready);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAKE));
    emit_i32(&mut th, 1);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);

    // Wait until main blocks on `pi_lock2` (`FUTEX_WAITERS`), then exit thread without unlocking!
    emit_spin_until_mask_in_fn(&mut th, pi_lock2, linux::FUTEX_WAITERS, f_yield);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    // Main thread (`tid 1`):
    // 1. Lock `pi_lock1` via `FUTEX_LOCK_PI`, spawn worker, spin until worker sets `FUTEX_WAITERS` on `pi_lock1`,
    //    then `FUTEX_UNLOCK_PI(pi_lock1)` to hand off to worker.
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_lock1),
            Arg::I32(i32_u32(linux::FUTEX_LOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.store_i32_at(ctid, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();

    emit_spin_until_mask_in_main(&mut p, pi_lock1, linux::FUTEX_WAITERS);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_lock1),
            Arg::I32(i32_u32(linux::FUTEX_UNLOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();

    // 2. Wait for `ready == 1`, then block in `FUTEX_LOCK_PI(pi_lock2)` until worker dies!
    emit_futex_wait_while_eq(&mut p, ready, 0);
    let lock2_ret = p.local_i64();
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_lock2),
            Arg::I32(i32_u32(linux::FUTEX_LOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.local_set(lock2_ret);
    p.store_local_i64_at(out_buf.saturating_add(8), lock2_ret);
    load_u32_to_slot(&mut p, pi_lock2, out_buf.saturating_add(16));
    load_u32_to_slot(&mut p, rob_futex, out_buf.saturating_add(24));

    let unlock2_ret = p.local_i64();
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_lock2),
            Arg::I32(i32_u32(linux::FUTEX_UNLOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.local_set(unlock2_ret);
    p.store_local_i64_at(out_buf.saturating_add(32), unlock2_ret);
    load_u32_to_slot(&mut p, pi_lock2, out_buf.saturating_add(40));
    p.write_stdout(out_buf, 48);

    let out = run_2vcpu(&p.finish());
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            2,                                      // worker tid 2 received pi_lock1
            0,                                      // main FUTEX_LOCK_PI(pi_lock2) returned 0 on owner death
            i64::from(1 | linux::FUTEX_OWNER_DIED), // pi_lock2 handed to tid 1 with FUTEX_OWNER_DIED
            i64::from(linux::FUTEX_OWNER_DIED),     // non-PI robust futex marked FUTEX_OWNER_DIED
            0,                                      // main FUTEX_UNLOCK_PI(pi_lock2) returned 0
            0,                                      // pi_lock2 cleared back to 0
        ]
    );
}

#[test]
fn wait_requeue_pi_and_cmp_requeue_pi_end_to_end_in_vm() {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let cond = p.scratch(16);
    let pi_mtx = p.scratch(16);
    let boot = p.scratch(32);
    let ctid = p.scratch(16);
    let th_stack = p.scratch(16_384);
    let out_buf = p.scratch(32);

    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_sched_yield");

    // Worker (`tid 2`): blocks in `FUTEX_WAIT_REQUEUE_PI(cond, 7, 0, pi_mtx, 0)`, records return
    // and `*pi_mtx` (`2`), then unlocks `pi_mtx` via `FUTEX_UNLOCK_PI` and exits.
    let mut th = Vec::new();
    emit_i64(&mut th, out_buf);
    emit_i64(&mut th, cond);
    emit_i32(&mut th, i32_u32(linux::FUTEX_WAIT_REQUEUE_PI));
    emit_i32(&mut th, 7);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, pi_mtx);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.extend_from_slice(&[0x37, 0x03, 0x00]); // out_buf[0] = wait_requeue_pi ret

    emit_i64(&mut th, out_buf.saturating_add(8));
    emit_i64(&mut th, pi_mtx);
    th.extend_from_slice(&[0x35, 0x02, 0x00, 0x37, 0x03, 0x00]); // out_buf[1] = *pi_mtx

    emit_i64(&mut th, pi_mtx);
    emit_i32(&mut th, i32_u32(linux::FUTEX_UNLOCK_PI));
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_futex);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    // Main (`tid 1`): set `*cond = 7`, lock `pi_mtx`, spawn worker, yield until `CMP_REQUEUE_PI`
    // requeues 1 waiter onto `pi_mtx`, record `*pi_mtx` (`1 | FUTEX_WAITERS`), unlock `pi_mtx`,
    // join worker via `ctid`, and record final `*pi_mtx` (`0`).
    p.store_i32_at(cond, 7);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_mtx),
            Arg::I32(i32_u32(linux::FUTEX_LOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.store_i32_at(ctid, 2);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(th_stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();

    let req_ret = p.local_i64();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(cond),
            Arg::I32(i32_u32(linux::FUTEX_CMP_REQUEUE_PI)),
            Arg::I32(1),
            Arg::I64(0),
            Arg::I64(pi_mtx),
            Arg::I32(7),
        ],
    );
    p.local_tee(req_ret);
    p.i64_const(1);
    p.raw(&[0x51, 0x0d, 0x01]); // i64.eq -> br_if $done
    p.sys("SYS_sched_yield", &[]);
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    load_u32_to_slot(&mut p, pi_mtx, out_buf.saturating_add(16));
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(pi_mtx),
            Arg::I32(i32_u32(linux::FUTEX_UNLOCK_PI)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();

    // Join worker via `CLONE_CHILD_CLEARTID` (`*ctid` cleared from `2 -> 0` + `FUTEX_WAKE`).
    emit_futex_wait_while_eq(&mut p, ctid, 2);
    load_u32_to_slot(&mut p, pi_mtx, out_buf.saturating_add(24));
    p.write_stdout(out_buf, 32);

    let out = run_2vcpu(&p.finish());
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            0,                                   // worker FUTEX_WAIT_REQUEUE_PI returned 0
            2,                                   // worker observed *pi_mtx == 2
            i64::from(1 | linux::FUTEX_WAITERS), // main observed *pi_mtx == 1 | FUTEX_WAITERS after requeue
            0,                                   // final *pi_mtx == 0 after worker unlock
        ]
    );
}

#[test]
fn futex_implementation_never_scans_all_waiters() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| panic!("workspace root"))
        .to_path_buf();
    let files = [
        "crates/kernel/src/sync.rs",
        "crates/kernel/src/sync_pi.rs",
        "crates/kernel/src/sync_robust.rs",
        "crates/kernel/src/syscall/sync.rs",
        "crates/kernel/src/syscall/futex_pi.rs",
    ];
    let forbidden = [
        "VecDeque<FutexWaiter>",
        ".retain(",
        "queues.iter",
        "queues.values",
        "queues.keys",
        "pi_states.iter",
        "pi_states.values",
        "owner_pi_keys.iter",
        "owner_pi_keys.values",
    ];
    for rel in files {
        let raw = fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in forbidden {
                assert!(
                    !code.contains(pat),
                    "{rel}:{} uses linear scan pattern `{pat}` (M5-02)",
                    idx.saturating_add(1)
                );
            }
        }
    }
}
