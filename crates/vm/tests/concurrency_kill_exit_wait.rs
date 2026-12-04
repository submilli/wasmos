//! Multi-vCPU races among `kill`, `exit`, `wait`, orphan reparenting, `setpgid`, and concurrent
//! multi-threaded atomics/locks (`docs/arch.md` §4.1–§4.3, §4.6; `docs/arch-plan.md` M2-10).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{Arg, BaseImage, Errno, WasmOs, WasmProg, decode_i64s, linux, push_sleb, push_uleb};
use wasmos_abi::signal::{SIGCONT, SIGKILL, SIGSTOP, SIGTSTP};
use wasmos_vm::{DEFAULT_MODULE_CACHE_BYTES, Host, OsOutcome};

const TASK_SIZE_1GIB: u64 = 1_u64 << 30;
const CHILD_EXIT_CODE: i32 = 42;
const CHILD_EXIT_WSTATUS: i32 = 42 << 8;
const MT_EXIT_CODE: i32 = 7;
const MT_EXIT_WSTATUS: i32 = 7 << 8;

const THREAD_FLAGS: u64 =
    linux::THREAD_CLONE_FLAGS | linux::CLONE_CHILD_SETTID | linux::CLONE_CHILD_CLEARTID;

fn fixture_bin(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures").join(rel)
}

fn make_4vcpu_os(budget_bytes: u64) -> (Arc<Host>, WasmOs) {
    let host = Arc::new(
        Host::with_epoch_tick_interval(None, DEFAULT_MODULE_CACHE_BYTES, TASK_SIZE_1GIB, 4, Duration::from_millis(1))
            .unwrap_or_else(|e| panic!("Host: {e}")),
    );
    (Arc::clone(&host), WasmOs::with_host(host, budget_bytes).with_vcpus(4).with_slice_ticks(1))
}

fn run_base_4vcpus(base: BaseImage, argv0: &str) -> support::RunOutput {
    let (host, os) = make_4vcpu_os(192 << 20);
    let cfg = support::VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![argv0.to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: support::WinSize::default(),
        initial_stdin: Vec::new(),
        network: support::NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(os.budget().used(), 0, "MemoryBudget leaked");
    assert_eq!(host.live_address_spaces(), 0, "hostmem reservation leaked");
    out
}

/// Pure-Wasm spin loop of `iters` iterations followed by `SYS_exit_group(exit_code)`.
fn build_spin_exit_wasm(iters: i32, exit_code: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    if iters > 0 {
        let i = p.local_i32();
        p.raw(&[0x03, 0x40]);
        p.local_get(i);
        p.i32_const(1);
        p.raw(&[0x6a]);
        p.local_tee(i);
        p.i32_const(iters);
        p.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    }
    p.exit_group(exit_code);
    p.finish_raw()
}

fn emit_wait_exact_cpid(p: &mut WasmProg, cpid: u32, ws: i64, wret: u32, err: i32) {
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.local_set(wret);
    p.local_get(wret);
    p.local_get(cpid);
    p.raw(&[0x52, 0x04, 0x40]);
    p.exit_group(err);
    p.raw(&[0x0b]);
}
fn emit_assert_wstatus_either(p: &mut WasmProg, ws_addr: i64, wstatus_a: i32, wstatus_b: i32, err: i32) {
    let ws = p.local_i32();
    p.i64_const(ws_addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(ws);
    p.i32_const(wstatus_a);
    p.raw(&[0x47]); // ws != a
    p.local_get(ws);
    p.i32_const(wstatus_b);
    p.raw(&[0x47, 0x71, 0x04, 0x40]); // (ws != a) & (ws != b); if
    p.exit_group(err);
    p.raw(&[0x0b]);
}

/// Builds one of 4 concurrent racer families (`mode` 0..4), each running `rounds` iterations:
/// - `0`: varied parent spin + `SIGKILL` vs child `exit_group(42)` + blocking `wait4`.
/// - `1`: `SIGSTOP` + `wait4(WUNTRACED | WNOHANG)` + `SIGCONT` + blocking `wait4` vs `exit_group(42)`.
/// - `2`: `SIGSTOP` + `sched_yield` + `SIGKILL` + blocking `wait4` vs `exit_group(42)`.
/// - `3`: `SIGTSTP` + `SIGCONT` + `wait4(WNOHANG)` polling loop vs `exit_group(42)`.
fn build_racer_wasm(mode: usize, rounds: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_spawn", "SYS_kill", "SYS_wait4", "SYS_sched_yield"] {
        let _ = p.import_sys(s);
    }
    let child_path = if mode == 2 { "/bin/spin_med" } else { "/bin/spin_short" };
    let (exe, argv, envp) = (p.cstr(child_path), p.str_vec(&[child_path]), p.str_vec(&[]));
    let (ws, out_rec) = (p.scratch(8), p.scratch(16));
    let (rnd, spin_i) = (p.local_i32(), p.local_i32());
    let (cpid, wret) = (p.local_i64(), p.local_i64());

    p.raw(&[0x03, 0x40]); // loop $round
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    p.local_tee(cpid);
    p.i64_const(0);
    p.raw(&[0x57, 0x04, 0x40]);
    p.exit_group(80);
    p.raw(&[0x0b]);

    // Stagger timing per round: spin `(rnd * 97) & 255` cycles before signalling.
    p.i32_const(0);
    p.local_set(spin_i);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(spin_i);
    p.local_get(rnd);
    p.i32_const(97);
    p.raw(&[0x6c]);
    p.i32_const(255);
    p.raw(&[0x71, 0x4b, 0x0d, 0x01]); // br_if $done (spin_i >=_s ((rnd*97)&255))
    p.local_get(spin_i);
    p.i32_const(1);
    p.raw(&[0x6a]);
    p.local_set(spin_i);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    match mode {
        0 => {
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGKILL))]);
            p.drop_top();
            emit_wait_exact_cpid(&mut p, cpid, ws, wret, 81);
            emit_assert_wstatus_either(&mut p, ws, CHILD_EXIT_WSTATUS, i32::from(SIGKILL), 82);
        }
        1 => {
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGSTOP))]);
            p.drop_top();
            p.sys(
                "SYS_wait4",
                &[
                    Arg::WrapLocalI64(cpid),
                    Arg::I64(ws),
                    Arg::I32(linux::WUNTRACED | linux::WNOHANG),
                    Arg::I64(0),
                ],
            );
            p.local_set(wret);
            let need_reap = p.local_i32();
            p.local_get(wret);
            p.local_get(cpid);
            p.raw(&[0x52]);
            p.i64_const(ws);
            p.raw(&[0x28, 0x02, 0x00]);
            p.i32_const(0xff);
            p.raw(&[0x71]);
            p.i32_const(0x7f);
            p.raw(&[0x46, 0x72]);
            p.local_tee(need_reap);
            p.raw(&[0x04, 0x40]);
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGCONT))]);
            p.drop_top();
            emit_wait_exact_cpid(&mut p, cpid, ws, wret, 83);
            p.raw(&[0x0b]);
            emit_assert_wstatus_either(&mut p, ws, CHILD_EXIT_WSTATUS, CHILD_EXIT_WSTATUS, 84);
        }
        2 => {
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGSTOP))]);
            p.drop_top();
            p.sys("SYS_sched_yield", &[]);
            p.drop_top();
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGKILL))]);
            p.drop_top();
            emit_wait_exact_cpid(&mut p, cpid, ws, wret, 85);
            emit_assert_wstatus_either(&mut p, ws, CHILD_EXIT_WSTATUS, i32::from(SIGKILL), 86);
        }
        _ => {
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGTSTP))]);
            p.drop_top();
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGCONT))]);
            p.drop_top();
            p.raw(&[0x02, 0x40, 0x03, 0x40]);
            p.sys(
                "SYS_wait4",
                &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(linux::WNOHANG), Arg::I64(0)],
            );
            p.local_tee(wret);
            p.local_get(cpid);
            p.raw(&[0x51, 0x0d, 0x01]); // br_if $reaped (wret == cpid)
            p.local_get(wret);
            p.i64_const(0);
            p.raw(&[0x52, 0x04, 0x40]); // if wret != 0 -> unexpected error
            p.exit_group(87);
            p.raw(&[0x0b]);
            // Keep sending SIGCONT in case SIGTSTP landed after the initial SIGCONT.
            p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGCONT))]);
            p.drop_top();
            p.sys("SYS_sched_yield", &[]);
            p.drop_top();
            p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
            emit_assert_wstatus_either(&mut p, ws, CHILD_EXIT_WSTATUS, CHILD_EXIT_WSTATUS, 88);
        }
    }

    p.local_get(rnd);
    p.i32_const(1);
    p.raw(&[0x6a]);
    p.local_tee(rnd);
    p.i32_const(rounds);
    p.raw(&[0x49, 0x0d, 0x00, 0x0b]);

    p.store_i64_at(out_rec, i64::try_from(mode).unwrap_or(0));
    p.store_i64_at(out_rec.saturating_add(8), i64::from(rounds));
    p.write_stdout(out_rec, 16);
    p.finish()
}

#[test]
fn concurrent_kill_stop_cont_exit_and_wait4_races_across_four_vcpus() {
    const ROUNDS: i32 = 60;
    let mut sup = WasmProg::new().with_mem_pages(4);
    let _ = sup.import_sys("SYS_spawn");
    let _ = sup.import_sys("SYS_wait4");
    let ws = sup.scratch(8);
    let empty_env = sup.str_vec(&[]);
    for mode in 0..4_usize {
        let path = format!("/bin/racer_{mode}");
        let (exe, argv) = (sup.cstr(&path), sup.str_vec(&[&path]));
        sup.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(empty_env), Arg::I64(0)]);
        sup.drop_top();
    }
    for _ in 0..4_usize {
        sup.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
        sup.drop_top();
        sup.i64_const(ws);
        sup.raw(&[0x28, 0x02, 0x00, 0x41, 0x00, 0x47, 0x04, 0x40]);
        sup.exit_group(90);
        sup.raw(&[0x0b]);
    }

    let mut base = BaseImage::new();
    base.insert_file("/bin/sup", 0o755, sup.finish());
    base.insert_file("/bin/spin_short", 0o755, build_spin_exit_wasm(300, CHILD_EXIT_CODE));
    base.insert_file("/bin/spin_med", 0o755, build_spin_exit_wasm(6000, CHILD_EXIT_CODE));
    for mode in 0..4_usize {
        base.insert_file(&format!("/bin/racer_{mode}"), 0o755, build_racer_wasm(mode, ROUNDS));
    }

    let out = run_base_4vcpus(base, "/bin/sup");
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&out.stdout);
    assert_eq!(vals.len(), 8);
    let mut pairs: Vec<(i64, i64)> = vals
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[mode, count]| (mode, count))
        .collect();
    pairs.sort_by_key(|r| r.0);
    let exp = i64::from(ROUNDS);
    assert_eq!(pairs, vec![(0, exp), (1, exp), (2, exp), (3, exp)]);
}

/// Multi-threaded child spawning 3 threads via `SYS_thread_clone` that race `SYS_exit(0)` against
/// `SYS_exit_group(MT_EXIT_CODE)` while external callers also race `SIGKILL`.
fn build_mt_exit_racer_child_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let f_exit = p.import_sys("SYS_exit");
    let f_exit_grp = p.import_sys("SYS_exit_group");
    let _ = p.import_sys("SYS_thread_clone");

    // `__submilli_thread_start(arg)`: if `*(i32*)arg == 2` -> `exit_group(MT_EXIT_CODE)` else `exit(0)`.
    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00]); // *(i32*)arg
    th.extend_from_slice(&[0x41, 0x02, 0x46, 0x04, 0x40]); // if == 2
    th.push(0x41);
    push_sleb(&mut th, i64::from(MT_EXIT_CODE));
    th.push(0x10);
    push_uleb(&mut th, u64::from(f_exit_grp));
    th.extend_from_slice(&[0x1a, 0x05]); // drop; else
    th.extend_from_slice(&[0x41, 0x00, 0x10]);
    push_uleb(&mut th, u64::from(f_exit));
    th.extend_from_slice(&[0x1a, 0x0b]);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    for idx in 0..3_i32 {
        let (arg, ctid, stk) = (p.scratch(32), p.scratch(16), p.scratch(8192));
        p.store_i32_at(arg, idx);
        let top = stk.saturating_add(8192);
        p.sys("SYS_thread_clone", &[Arg::U64(THREAD_FLAGS), Arg::I64(top), Arg::I64(0), Arg::I64(arg), Arg::I64(ctid)]);
        p.drop_top();
    }
    p.exit_group(MT_EXIT_CODE);
    p.finish_raw()
}

#[test]
fn orphan_reparenting_setpgid_and_multithreaded_exit_kill_races_on_four_vcpus() {
    // `/bin/mid_exit` and `/bin/mid_kill`: each spawns 3 `/bin/grandchild` processes and then
    // immediately exits (`exit_group(0)`) or self-kills (`kill(getpid(), SIGKILL)`) without waiting.
    let build_mid = |self_kill: bool| {
        let mut mid = WasmProg::new().with_mem_pages(4);
        let (gc_exe, gc_argv, gc_env) =
            (mid.cstr("/bin/grandchild"), mid.str_vec(&["/bin/grandchild"]), mid.str_vec(&[]));
        for _ in 0..3_usize {
            mid.sys("SYS_spawn", &[Arg::I64(gc_exe), Arg::I64(gc_argv), Arg::I64(gc_env), Arg::I64(0)]);
            mid.drop_top();
        }
        if self_kill {
            let my_pid = mid.local_i64();
            mid.sys("SYS_getpid", &[]);
            mid.local_set(my_pid);
            mid.sys("SYS_kill", &[Arg::WrapLocalI64(my_pid), Arg::I32(i32::from(SIGKILL))]);
            mid.drop_top();
        }
        mid.finish()
    };

    // `/bin/pgid_changer`: sleeps 5ms so PID 1 blocks in `wait4(0)`, calls `setpgid(0, 0)`, then
    // blocks reading `fd 0` (sync pipe) until PID 1 wakes with `-ECHILD` and closes the pipe.
    let mut pgc = WasmProg::new().with_mem_pages(4);
    let mut ts5 = [0_u8; 16];
    ts5[8..16].copy_from_slice(&5_000_000_i64.to_le_bytes());
    let ts_ptr = pgc.data(&ts5);
    let rbuf = pgc.scratch(8);
    pgc.sys("SYS_nanosleep", &[Arg::I64(ts_ptr), Arg::I64(0)]);
    pgc.drop_top();
    pgc.sys("SYS_setpgid", &[Arg::I32(0), Arg::I32(0)]);
    pgc.drop_top();
    pgc.sys("SYS_read", &[Arg::I32(0), Arg::I64(rbuf), Arg::I64(1)]);
    pgc.drop_top();
    let pgc_wasm = pgc.finish();

    let mut sup = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_spawn", "SYS_kill", "SYS_wait4", "SYS_pipe2", "SYS_dup3", "SYS_close"] {
        let _ = sup.import_sys(s);
    }
    let (ws, pfds, out_buf) = (sup.scratch(8), sup.scratch(8), sup.scratch(24));
    let empty_env = sup.str_vec(&[]);
    let (me_exe, me_argv) = (sup.cstr("/bin/mid_exit"), sup.str_vec(&["/bin/mid_exit"]));
    let (mk_exe, mk_argv) = (sup.cstr("/bin/mid_kill"), sup.str_vec(&["/bin/mid_kill"]));
    let (p_exe, p_argv) = (sup.cstr("/bin/pgid_changer"), sup.str_vec(&["/bin/pgid_changer"]));
    let (t_exe, t_argv) = (sup.cstr("/bin/mt_child"), sup.str_vec(&["/bin/mt_child"]));
    let (cpid, wret, reaped) = (sup.local_i64(), sup.local_i64(), sup.local_i64());
    let (pr, pw) = (sup.local_i32(), sup.local_i32());

    for idx in 0..4_usize {
        let (exe, argv) = if (idx & 1) == 0 { (me_exe, me_argv) } else { (mk_exe, mk_argv) };
        sup.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(empty_env), Arg::I64(0)]);
        sup.drop_top();
    }
    sup.raw(&[0x02, 0x40, 0x03, 0x40]);
    sup.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    sup.local_tee(wret);
    sup.i64_const(Errno::Echild.to_syscall_ret());
    sup.raw(&[0x51, 0x0d, 0x01]); // br_if $done (wret == -ECHILD)
    sup.local_get(wret);
    sup.i64_const(0);
    sup.raw(&[0x57, 0x04, 0x40]);
    sup.exit_group(91);
    sup.raw(&[0x0b]);
    sup.local_get(reaped);
    sup.i64_const(1);
    sup.raw(&[0x7c]);
    sup.local_set(reaped);
    sup.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Step 2: `setpgid` vs `wait4(0)` across vCPUs.
    sup.sys("SYS_dup3", &[Arg::I32(0), Arg::I32(11), Arg::I32(linux::O_CLOEXEC)]);
    sup.drop_top();
    sup.sys("SYS_pipe2", &[Arg::I64(pfds), Arg::I32(linux::O_CLOEXEC)]);
    sup.drop_top();
    sup.i64_const(pfds);
    sup.raw(&[0x28, 0x02, 0x00]);
    sup.local_set(pr);
    sup.i64_const(pfds.saturating_add(4));
    sup.raw(&[0x28, 0x02, 0x00]);
    sup.local_set(pw);
    sup.sys("SYS_dup3", &[Arg::LocalI32(pr), Arg::I32(0), Arg::I32(0)]);
    sup.drop_top();
    sup.sys("SYS_spawn", &[Arg::I64(p_exe), Arg::I64(p_argv), Arg::I64(empty_env), Arg::I64(0)]);
    sup.local_set(cpid);
    sup.sys("SYS_close", &[Arg::LocalI32(pr)]);
    sup.drop_top();
    sup.sys("SYS_dup3", &[Arg::I32(11), Arg::I32(0), Arg::I32(0)]);
    sup.drop_top();

    let wait0_ret = sup.local_i64();
    sup.sys("SYS_wait4", &[Arg::I32(0), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    sup.local_set(wait0_ret);
    sup.sys("SYS_close", &[Arg::LocalI32(pw)]);
    sup.drop_top();
    sup.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    sup.drop_top();

    // Step 3: 16 multi-threaded exit/kill races (4 batches of 4 concurrent MT processes).
    let mt_reaped = sup.local_i64();
    for _ in 0..4_usize {
        let mut batch_pids = Vec::new();
        for b in 0..4_usize {
            let lpid = sup.local_i64();
            sup.sys("SYS_spawn", &[Arg::I64(t_exe), Arg::I64(t_argv), Arg::I64(empty_env), Arg::I64(0)]);
            sup.local_set(lpid);
            if (b & 1) == 0 {
                sup.sys("SYS_kill", &[Arg::WrapLocalI64(lpid), Arg::I32(i32::from(SIGKILL))]);
                sup.drop_top();
            }
            batch_pids.push(lpid);
        }
        for lpid in batch_pids {
            sup.sys("SYS_wait4", &[Arg::WrapLocalI64(lpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
            sup.drop_top();
            emit_assert_wstatus_either(&mut sup, ws, MT_EXIT_WSTATUS, i32::from(SIGKILL), 92);
            sup.local_get(mt_reaped);
            sup.i64_const(1);
            sup.raw(&[0x7c]);
            sup.local_set(mt_reaped);
        }
    }

    sup.store_local_i64_at(out_buf, reaped);
    sup.store_local_i64_at(out_buf.saturating_add(8), wait0_ret);
    sup.store_local_i64_at(out_buf.saturating_add(16), mt_reaped);
    sup.write_stdout(out_buf, 24);

    let mut base = BaseImage::new();
    base.insert_file("/bin/sup", 0o755, sup.finish());
    base.insert_file("/bin/mid_exit", 0o755, build_mid(false));
    base.insert_file("/bin/mid_kill", 0o755, build_mid(true));
    base.insert_file("/bin/grandchild", 0o755, build_spin_exit_wasm(2000, 0));
    base.insert_file("/bin/pgid_changer", 0o755, pgc_wasm);
    base.insert_file("/bin/mt_child", 0o755, build_mt_exit_racer_child_wasm());

    let out = run_base_4vcpus(base, "/bin/sup");
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(decode_i64s(&out.stdout), vec![16, Errno::Echild.to_syscall_ret(), 16]);
}

#[test]
fn parallel_multithreaded_atomics_and_locks_across_four_vcpus() {
    let atomics_mt = fs::read(fixture_bin("atomics/atomics_mt.wasm"))
        .unwrap_or_else(|e| panic!("read atomics_mt.wasm: {e}"));
    let busybox = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));

    let (host, mut os) = make_4vcpu_os(256 << 20);
    os.register_multicall_binary("/bin/busybox", &["/bin/sh", "/bin/cat"], &busybox)
        .unwrap_or_else(|e| panic!("register busybox: {e:?}"));
    os.register_binary("/bin/atomics_mt", &atomics_mt)
        .unwrap_or_else(|e| panic!("register atomics_mt: {e:?}"));

    // Launch 4 concurrent 5-thread `atomics_mt` processes (20 threads total contending across 4 vCPUs).
    let script = "\
        /bin/atomics_mt > /tmp/m0 & p0=$!; \
        /bin/atomics_mt > /tmp/m1 & p1=$!; \
        /bin/atomics_mt > /tmp/m2 & p2=$!; \
        /bin/atomics_mt > /tmp/m3 & p3=$!; \
        wait $p0 && wait $p1 && wait $p2 && wait $p3 && \
        cat /tmp/m0 /tmp/m1 /tmp/m2 /tmp/m3";

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_registered("/bin/sh", &["/bin/sh", "-c", script], &["PATH=/bin"], b""))
        .unwrap_or_else(|e| panic!("parallel atomics_mt: {e:?}"));

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0);
    let single = "fetch_add=20000\ncas=20000\nu128_hi=20000 u128_lo=20000\nmutex=20000\nspin=20000\n";
    assert_eq!(String::from_utf8_lossy(&out.stdout), single.repeat(4));
    assert_eq!(os.budget().used(), 0);
    assert_eq!(host.live_address_spaces(), 0);
}
