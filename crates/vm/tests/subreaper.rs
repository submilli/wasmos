//! `prctl(PR_SET_CHILD_SUBREAPER)` end to end: orphans go to the nearest subreaper rather than to
//! PID 1, an adopted zombie is waitable there, and the mark survives `execve` but not `fork` or
//! `spawn` (`docs/arch.md` §12.4).

#![allow(clippy::panic)]

mod support;

use std::collections::BTreeMap;

use support::{Arg, BaseImage, Errno, NetworkConfig, TargetHeader, WasmProg, decode_i64s, linux};

const PR_SET: i32 = linux::PR_SET_CHILD_SUBREAPER;
const PR_GET: i32 = linux::PR_GET_CHILD_SUBREAPER;

/// Emits `prctl(PR_GET_CHILD_SUBREAPER, slot)` and leaves the `int` it stored, as an `i64`, in a
/// new local, which it returns. The call's own result is dropped.
fn get_subreaper(p: &mut WasmProg, slot: i64) -> u32 {
    p.sys("SYS_prctl", &[Arg::I32(PR_GET), Arg::I64(slot), Arg::I64(0), Arg::I64(0), Arg::I64(0)]);
    p.drop_top();
    let v = p.local_i64();
    p.load_i32_sext_at(slot);
    p.local_set(v);
    v
}

/// Emits `exit_group(base + local)`.
fn exit_with_sum(p: &mut WasmProg, base: i64, local: u32) {
    p.local_get(local);
    p.i64_const(base);
    p.raw(&[0x7c]); // i64.add
    p.local_set(local);
    p.sys("SYS_exit_group", &[Arg::WrapLocalI64(local)]);
    p.drop_top();
}

fn sleep_ms(p: &mut WasmProg, ts: i64) {
    p.sys("SYS_nanosleep", &[Arg::I64(ts), Arg::I64(0)]);
    p.drop_top();
}

/// `/bin/gc_slow`: waits until its parent changes, then exits with the new parent's pid.
fn build_gc_slow() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let ts: Vec<u8> = 0_i64.to_le_bytes().into_iter().chain(1_000_000_i64.to_le_bytes()).collect();
    let ts_ptr = p.data(&ts);
    let (first, cur) = (p.local_i64(), p.local_i64());
    p.sys("SYS_getppid", &[]);
    p.local_set(first);
    p.raw(&[0x03, 0x40]); // loop
    sleep_ms(&mut p, ts_ptr);
    p.sys("SYS_getppid", &[]);
    p.local_tee(cur);
    p.local_get(first);
    p.raw(&[0x51, 0x0d, 0x00, 0x0b]); // i64.eq; br_if 0; end
    p.sys("SYS_exit_group", &[Arg::WrapLocalI64(cur)]);
    p.drop_top();
    p.finish_raw()
}

/// `/bin/mid`: spawns `/bin/gc_fast` and `/bin/gc_slow`, prints their pids, waits until
/// `gc_fast` is a zombie without reaping it, and exits with `20 + PR_GET_CHILD_SUBREAPER`.
fn build_mid() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let empty = p.str_vec(&[]);
    let (fast_exe, fast_argv) = (p.cstr("/bin/gc_fast"), p.str_vec(&["/bin/gc_fast"]));
    let (slow_exe, slow_argv) = (p.cstr("/bin/gc_slow"), p.str_vec(&["/bin/gc_slow"]));
    let (slot, info) = (p.scratch(8), p.scratch(128));
    let fast = p.record_sys("SYS_spawn", &[Arg::I64(fast_exe), Arg::I64(fast_argv), Arg::I64(empty), Arg::I64(0)]);
    let _ = p.record_sys("SYS_spawn", &[Arg::I64(slow_exe), Arg::I64(slow_argv), Arg::I64(empty), Arg::I64(0)]);
    p.sys(
        "SYS_waitid",
        &[
            Arg::I32(linux::P_PID),
            Arg::WrapLocalI64(fast),
            Arg::I64(info),
            Arg::I32(linux::WEXITED | linux::WNOWAIT),
            Arg::I64(0),
        ],
    );
    p.drop_top();
    let v = get_subreaper(&mut p, slot);
    exit_with_sum(&mut p, 20, v);
    p.finish_raw()
}

/// `/bin/owner`: reports `PR_GET_CHILD_SUBREAPER` and its pid, forks a child that exits with
/// `10 + PR_GET_CHILD_SUBREAPER`, then runs `/bin/mid` and reaps everything left, orphans
/// included, until `wait4` reports `ECHILD`.
fn build_owner() -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block()
        .with_mem_pages(4);
    for s in ["SYS_prctl", "SYS_getpid", "SYS_wait4", "SYS_spawn", "SYS_exit_group", "SYS_write"] {
        let _ = p.import_sys(s);
    }
    let empty = p.str_vec(&[]);
    let (mid_exe, mid_argv) = (p.cstr("/bin/mid"), p.str_vec(&["/bin/mid"]));
    let (slot, ws) = (p.scratch(8), p.scratch(8));
    let fork_res = p.fork_after(|p| {
        let _ = p.record_sys("SYS_prctl", &[Arg::I32(PR_GET), Arg::I64(slot), Arg::I64(0), Arg::I64(0), Arg::I64(0)]);
        let v = p.local_i64();
        p.load_i32_sext_at(slot);
        p.local_set(v);
        p.record_local_i64(v);
        let _ = p.record_sys("SYS_getpid", &[]);
    });
    p.in_child(fork_res, |p| {
        let v = get_subreaper(p, slot);
        exit_with_sum(p, 10, v);
    });
    let status = p.local_i64();
    let record_status = |p: &mut WasmProg| {
        p.load_i32_sext_at(ws);
        p.local_set(status);
        p.record_local_i64(status);
    };
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    record_status(&mut p);

    let mid = p.local_i64();
    p.sys("SYS_spawn", &[Arg::I64(mid_exe), Arg::I64(mid_argv), Arg::I64(empty), Arg::I64(0)]);
    p.local_set(mid);
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(mid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    record_status(&mut p);
    for _ in 0..2_usize {
        let _ = p.record_sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
        record_status(&mut p);
    }
    let _ = p.record_sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.finish()
}

/// `/bin/pre_owner`: marks itself a subreaper and executes `/bin/owner`.
fn build_pre_owner() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let (exe, argv, env) = (p.cstr("/bin/owner"), p.str_vec(&["/bin/owner"]), p.str_vec(&[]));
    p.sys("SYS_prctl", &[Arg::I32(PR_SET), Arg::I64(1), Arg::I64(0), Arg::I64(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_execve", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(env)]);
    p.drop_top();
    p.exit_group(99);
    p.finish_raw()
}

#[test]
fn orphans_go_to_the_subreaper_which_keeps_the_mark_across_exec_but_not_fork() {
    // PID 1: runs `/bin/pre_owner`, reports its status and then that it has no child left: no
    // orphan of the subtree reached it.
    let mut init = WasmProg::new().with_mem_pages(4);
    let empty = init.str_vec(&[]);
    let (exe, argv) = (init.cstr("/bin/pre_owner"), init.str_vec(&["/bin/pre_owner"]));
    let ws = init.scratch(8);
    let owner = init.local_i64();
    init.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(empty), Arg::I64(0)]);
    init.local_set(owner);
    init.sys("SYS_wait4", &[Arg::WrapLocalI64(owner), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    init.drop_top();
    let status = init.local_i64();
    init.load_i32_sext_at(ws);
    init.local_set(status);
    init.record_local_i64(status);
    let _ = init.record_sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);

    let mut base = BaseImage::new();
    base.insert_file("/bin/pre_owner", 0o755, build_pre_owner());
    base.insert_file("/bin/owner", 0o755, build_owner());
    base.insert_file("/bin/mid", 0o755, build_mid());
    let mut fast = WasmProg::new().with_mem_pages(4);
    fast.exit_group(3);
    base.insert_file("/bin/gc_fast", 0o755, fast.finish_raw());
    base.insert_file("/bin/gc_slow", 0o755, build_gc_slow());

    let out = support::run_wasm_with_env(
        &init.finish(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/test".to_string()],
        vec!["PATH=/bin".to_string()],
    );
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v = decode_i64s(&out.stdout);
    let echild = Errno::Echild.to_syscall_ret();
    let at = |i: usize| v.get(i).copied().unwrap_or(i64::MIN);
    assert_eq!(v.len(), 14, "{v:?}");
    // The owner: the mark set before `execve` is still there, under the same pid.
    assert_eq!((at(0), at(1)), (0, 1), "{v:?}");
    let owner_pid = at(2);
    // Its forked child does not inherit the mark: 10 + 0.
    assert_eq!(at(3), 10 << 8, "{v:?}");
    // `/bin/mid`, spawned by the owner, has no mark either: 20 + 0.
    let (fast_pid, slow_pid) = (at(4), at(5));
    assert_eq!(at(6), 20 << 8, "{v:?}");
    // Both grandchildren went to the owner when mid exited: the zombie `gc_fast` (status 3),
    // and the live `gc_slow`, which saw the owner become its parent.
    let reaped: BTreeMap<i64, i64> = [(at(7), at(8)), (at(9), at(10))].into_iter().collect();
    let expected: BTreeMap<i64, i64> =
        [(fast_pid, 3 << 8), (slow_pid, (owner_pid & 0xff) << 8)].into_iter().collect();
    assert_eq!(reaped, expected, "{v:?}");
    assert_eq!(at(11), echild, "{v:?}");
    // PID 1 reaped the owner and nothing else.
    assert_eq!((at(12), at(13)), (0, echild), "{v:?}");
}
