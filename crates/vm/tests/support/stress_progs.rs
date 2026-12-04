//! Guest ABI v2 workload builders for `concurrency_stress.rs` (`docs/arch-plan.md` M2-10).

use super::support::{
    Arg, BaseImage, DYN_BASE, DynMod, PAGE_SIZE, TargetHeader, WasmProg, kernel_block, linux,
    push_uleb,
};
use wasmos_abi::signal::{SIGCONT, SIGKILL, SIGSTOP};

const STATIC_EXIT: i32 = 42;
const DYN_EXIT: i32 = 43;
const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;

/// Short static child: maps 1 RW anonymous page, commits it with an `i64.store`, exits `42`.
fn build_short_static_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let addr = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[Arg::I64(0), Arg::U64(PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)],
    );
    p.local_tee(addr);
    p.u64_const(DYN_BASE);
    p.raw(&[0x54, 0x04, 0x40]);
    p.exit_group(95);
    p.raw(&[0x0b]);
    p.local_get(addr);
    p.i64_const(0x5A5A_CAFE_1234_5678);
    p.raw(&[0x37, 0x03, 0x00]);
    p.exit_group(STATIC_EXIT);
    p.finish_raw()
}

/// Short 2-module `dylink.0` child (`/bin/short_dyn` + `/lib/libshort.so`), exits `43`.
fn build_short_dyn_wasms() -> (Vec<u8>, Vec<u8>) {
    let mut lib = DynMod::default();
    let ty_ret = lib.add_ty(&[], &[0x7f]);
    lib.add_fn(ty_ret, &[], "short_status", vec![0x41, u8::try_from(DYN_EXIT).unwrap_or(43)]);

    let mut pie = DynMod {
        needed: vec!["libshort.so"],
        ..DynMod::default()
    };
    let f_exit = pie.import_sys("SYS_exit_group");
    let ty_s = pie.add_ty(&[], &[0x7f]);
    let f_s = pie.import_fn("env", "short_status", ty_s);
    let ty_start = pie.add_ty(&[], &[]);
    let mut body = vec![0x10];
    push_uleb(&mut body, u64::from(f_s));
    body.push(0x10);
    push_uleb(&mut body, u64::from(f_exit));
    body.push(0x1a);
    pie.add_fn(ty_start, &[], "_start", body);
    (pie.encode(), lib.encode())
}

fn build_short_spin_wasm(iters: i32) -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    let i = p.local_i32();
    p.raw(&[0x03, 0x40]);
    p.local_get(i);
    p.i32_const(1);
    p.raw(&[0x6a]);
    p.local_tee(i);
    p.i32_const(iters);
    p.raw(&[0x49, 0x0d, 0x00, 0x0b]);
    p.exit_group(STATIC_EXIT);
    p.finish_raw()
}

/// Emits `br_if $done` (`depth = 1`) when `/tmp/stop` exists (`SYS_faccessat == 0`).
fn emit_break_if_stopped(p: &mut WasmProg, stop_path: i64) {
    p.sys("SYS_faccessat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(stop_path), Arg::I32(0), Arg::I32(0)]);
    p.raw(&[0x50, 0x0d, 0x01]);
}

/// Worker 0: spawns static + dynamic short children in parallel and reaps both in a loop.
fn build_spawn_churn_worker_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_spawn", "SYS_wait4", "SYS_faccessat"] {
        let _ = p.import_sys(s);
    }
    let (ws, out_rec) = (p.scratch(8), p.scratch(16));
    let stop = p.cstr("/tmp/stop");
    let empty_env = p.str_vec(&[]);
    let (s_exe, s_argv) = (p.cstr("/bin/short_static"), p.str_vec(&["/bin/short_static"]));
    let (d_exe, d_argv) = (p.cstr("/bin/short_dyn"), p.str_vec(&["/bin/short_dyn"]));
    let (ps, pd, iters) = (p.local_i64(), p.local_i64(), p.local_i64());

    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.sys("SYS_spawn", &[Arg::I64(s_exe), Arg::I64(s_argv), Arg::I64(empty_env), Arg::I64(0)]);
    p.local_set(ps);
    p.sys("SYS_spawn", &[Arg::I64(d_exe), Arg::I64(d_argv), Arg::I64(empty_env), Arg::I64(0)]);
    p.local_set(pd);

    for (cpid, exp_ws, err) in [(ps, STATIC_EXIT << 8, 81), (pd, DYN_EXIT << 8, 82)] {
        p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
        p.local_get(cpid);
        p.raw(&[0x52, 0x04, 0x40]);
        p.exit_group(err);
        p.raw(&[0x0b]);
        p.i64_const(ws);
        p.raw(&[0x28, 0x02, 0x00]);
        p.i32_const(exp_ws);
        p.raw(&[0x47, 0x04, 0x40]);
        p.exit_group(err);
        p.raw(&[0x0b]);
    }
    p.local_get(iters);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(iters);
    emit_break_if_stopped(&mut p, stop);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.store_i64_at(out_rec, 0);
    p.store_local_i64_at(out_rec.saturating_add(8), iters);
    p.write_stdout(out_rec, 16);
    p.finish()
}

/// Worker 1: fork-instrumented `fork` + `execve` (alternating static and `dylink.0`) + `wait4`.
fn build_fork_exec_worker_wasm() -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let f_fork = p.import_sys("SYS_fork");
    for s in ["SYS_execve", "SYS_wait4", "SYS_faccessat"] {
        let _ = p.import_sys(s);
    }
    let (iter_slot, ws, out_rec) = (p.scratch(8), p.scratch(8), p.scratch(16));
    let stop = p.cstr("/tmp/stop");
    let envp = p.str_vec(&["STRESS=1"]);
    let (s_exe, s_argv) = (p.cstr("/bin/short_static"), p.str_vec(&["/bin/short_static"]));
    let (d_exe, d_argv) = (p.cstr("/bin/short_dyn"), p.str_vec(&["/bin/short_dyn"]));
    let (fork_res, waited) = (p.local_i64(), p.local_i64());

    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]);
    p.raw(&[0x23, 0x00, 0x29, 0x03]);
    let mut off_buf = Vec::new();
    push_uleb(&mut off_buf, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off_buf);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);

    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.load_i64_at(iter_slot);
    p.i64_const(1);
    p.raw(&[0x83, 0x50, 0x04, 0x40]);
    p.sys("SYS_execve", &[Arg::I64(s_exe), Arg::I64(s_argv), Arg::I64(envp)]);
    p.drop_top();
    p.raw(&[0x05]);
    p.sys("SYS_execve", &[Arg::I64(d_exe), Arg::I64(d_argv), Arg::I64(envp)]);
    p.drop_top();
    p.raw(&[0x0b]);
    p.exit_group(83);
    p.raw(&[0x0b]);

    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.local_set(waited);
    p.local_get(waited);
    p.local_get(fork_res);
    p.raw(&[0x52, 0x04, 0x40]);
    p.exit_group(84);
    p.raw(&[0x0b]);

    p.i64_const(iter_slot);
    p.load_i64_at(iter_slot);
    p.i64_const(1);
    p.raw(&[0x7c, 0x37, 0x03, 0x00]);
    p.raw(&[0x0b]);

    p.load_i64_at(iter_slot);
    p.raw(&[0x50]);
    p.sys("SYS_faccessat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(stop), Arg::I32(0), Arg::I32(0)]);
    p.i64_const(0);
    p.raw(&[0x52, 0x72, 0x04, 0x40]);
    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1);
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b]);
    p.exit_group(85);
    p.raw(&[0x0b]);

    let done_iters = p.local_i64();
    p.load_i64_at(iter_slot);
    p.local_set(done_iters);
    p.store_i64_at(out_rec, 1);
    p.store_local_i64_at(out_rec.saturating_add(8), done_iters);
    p.write_stdout(out_rec, 16);
    p.exit_group(0);
    p.finish_raw()
}

/// Worker 2: races `SIGSTOP` + `wait4(WUNTRACED|WNOHANG)` + `SIGCONT` / `SIGKILL` vs `exit_group`.
fn build_kill_wait_worker_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_spawn", "SYS_kill", "SYS_wait4", "SYS_faccessat"] {
        let _ = p.import_sys(s);
    }
    let (ws, out_rec) = (p.scratch(8), p.scratch(16));
    let stop = p.cstr("/tmp/stop");
    let (exe, argv, envp) = (p.cstr("/bin/short_spin"), p.str_vec(&["/bin/short_spin"]), p.str_vec(&[]));
    let (cpid, wret, iters) = (p.local_i64(), p.local_i64(), p.local_i64());

    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
    p.local_set(cpid);
    p.local_get(iters);
    p.i64_const(1);
    p.raw(&[0x83, 0x50, 0x04, 0x40]);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGSTOP))]);
    p.drop_top();
    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(linux::WUNTRACED | linux::WNOHANG), Arg::I64(0)],
    );
    p.local_set(wret);
    p.local_get(wret);
    p.local_get(cpid);
    p.raw(&[0x52]);
    p.i64_const(ws);
    p.raw(&[0x28, 0x02, 0x00]);
    p.i32_const(0xff);
    p.raw(&[0x71]);
    p.i32_const(0x7f);
    p.raw(&[0x46, 0x72, 0x04, 0x40]);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGCONT))]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.raw(&[0x0b]);
    p.raw(&[0x05]);
    p.sys("SYS_kill", &[Arg::WrapLocalI64(cpid), Arg::I32(i32::from(SIGKILL))]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.raw(&[0x0b]);

    p.local_get(iters);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(iters);
    emit_break_if_stopped(&mut p, stop);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.store_i64_at(out_rec, 2);
    p.store_local_i64_at(out_rec.saturating_add(8), iters);
    p.write_stdout(out_rec, 16);
    p.finish()
}

/// Worker 3 + short pipe producer/consumer children (32 KiB per short pipeline iteration).
fn build_pipe_churn_programs() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut prod = WasmProg::new().with_mem_pages(4);
    let blk = prod.data(&vec![0xCD_u8; 4096]);
    let bi = prod.local_i32();
    prod.raw(&[0x03, 0x40]);
    prod.sys("SYS_write", &[Arg::I32(1), Arg::I64(blk), Arg::I64(4096)]);
    prod.drop_top();
    prod.local_get(bi);
    prod.i32_const(1);
    prod.raw(&[0x6a]);
    prod.local_tee(bi);
    prod.i32_const(8);
    prod.raw(&[0x49, 0x0d, 0x00, 0x0b]);

    let mut cons = WasmProg::new().with_mem_pages(4);
    let rbuf = cons.scratch(4096);
    let (nr, tot) = (cons.local_i64(), cons.local_i64());
    cons.raw(&[0x02, 0x40, 0x03, 0x40]);
    cons.sys("SYS_read", &[Arg::I32(0), Arg::I64(rbuf), Arg::I64(3001)]);
    cons.local_tee(nr);
    cons.i64_const(0);
    cons.raw(&[0x57, 0x0d, 0x01]);
    cons.local_get(tot);
    cons.local_get(nr);
    cons.raw(&[0x7c]);
    cons.local_set(tot);
    cons.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    cons.local_get(tot);
    cons.i64_const(32768);
    cons.raw(&[0x52, 0x04, 0x40]);
    cons.exit_group(86);
    cons.raw(&[0x0b]);

    let mut w = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_pipe2", "SYS_dup3", "SYS_close", "SYS_spawn", "SYS_wait4", "SYS_faccessat"] {
        let _ = w.import_sys(s);
    }
    let (pfds, ws, out_rec) = (w.scratch(8), w.scratch(8), w.scratch(16));
    let stop = w.cstr("/tmp/stop");
    let envp = w.str_vec(&[]);
    let (p_exe, p_argv) = (w.cstr("/bin/pipe_prod"), w.str_vec(&["/bin/pipe_prod"]));
    let (c_exe, c_argv) = (w.cstr("/bin/pipe_cons"), w.str_vec(&["/bin/pipe_cons"]));
    let (pr, pw) = (w.local_i32(), w.local_i32());
    let (pp, pc, iters) = (w.local_i64(), w.local_i64(), w.local_i64());

    w.sys("SYS_dup3", &[Arg::I32(1), Arg::I32(10), Arg::I32(linux::O_CLOEXEC)]);
    w.drop_top();
    w.sys("SYS_dup3", &[Arg::I32(0), Arg::I32(11), Arg::I32(linux::O_CLOEXEC)]);
    w.drop_top();

    w.raw(&[0x02, 0x40, 0x03, 0x40]);
    w.sys("SYS_pipe2", &[Arg::I64(pfds), Arg::I32(linux::O_CLOEXEC)]);
    w.drop_top();
    w.i64_const(pfds);
    w.raw(&[0x28, 0x02, 0x00]);
    w.local_set(pr);
    w.i64_const(pfds.saturating_add(4));
    w.raw(&[0x28, 0x02, 0x00]);
    w.local_set(pw);

    w.sys("SYS_dup3", &[Arg::I32(11), Arg::I32(0), Arg::I32(0)]);
    w.drop_top();
    w.sys("SYS_dup3", &[Arg::LocalI32(pw), Arg::I32(1), Arg::I32(0)]);
    w.drop_top();
    w.sys("SYS_spawn", &[Arg::I64(p_exe), Arg::I64(p_argv), Arg::I64(envp), Arg::I64(0)]);
    w.local_set(pp);

    w.sys("SYS_dup3", &[Arg::LocalI32(pr), Arg::I32(0), Arg::I32(0)]);
    w.drop_top();
    w.sys("SYS_dup3", &[Arg::I32(10), Arg::I32(1), Arg::I32(0)]);
    w.drop_top();
    w.sys("SYS_spawn", &[Arg::I64(c_exe), Arg::I64(c_argv), Arg::I64(envp), Arg::I64(0)]);
    w.local_set(pc);

    w.sys("SYS_close", &[Arg::LocalI32(pr)]);
    w.drop_top();
    w.sys("SYS_close", &[Arg::LocalI32(pw)]);
    w.drop_top();
    w.sys("SYS_dup3", &[Arg::I32(11), Arg::I32(0), Arg::I32(0)]);
    w.drop_top();

    for cpid in [pp, pc] {
        w.sys("SYS_wait4", &[Arg::WrapLocalI64(cpid), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
        w.drop_top();
        w.i64_const(ws);
        w.raw(&[0x28, 0x02, 0x00, 0x41, 0x00, 0x47, 0x04, 0x40]);
        w.exit_group(87);
        w.raw(&[0x0b]);
    }
    w.local_get(iters);
    w.i64_const(1);
    w.raw(&[0x7c]);
    w.local_set(iters);
    emit_break_if_stopped(&mut w, stop);
    w.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    w.store_i64_at(out_rec, 3);
    w.store_local_i64_at(out_rec.saturating_add(8), iters);
    w.write_stdout(out_rec, 16);
    (prod.finish(), cons.finish(), w.finish())
}

fn build_supervisor_wasm() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(4);
    for s in ["SYS_spawn", "SYS_read", "SYS_openat", "SYS_close", "SYS_wait4"] {
        let _ = p.import_sys(s);
    }
    let (tty_buf, ws) = (p.scratch(8), p.scratch(8));
    let stop = p.cstr("/tmp/stop");
    let envp = p.str_vec(&[]);
    let stop_fd = p.local_i64();

    for idx in 0..4_usize {
        let path = format!("/bin/worker_{idx}");
        let (exe, argv) = (p.cstr(&path), p.str_vec(&[&path]));
        p.sys("SYS_spawn", &[Arg::I64(exe), Arg::I64(argv), Arg::I64(envp), Arg::I64(0)]);
        p.drop_top();
    }
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(1)]);
    p.drop_top();
    p.sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(stop),
            Arg::I32(linux::O_CREAT | linux::O_WRONLY),
            Arg::I32(0o644),
        ],
    );
    p.local_set(stop_fd);
    p.sys("SYS_close", &[Arg::WrapLocalI64(stop_fd)]);
    p.drop_top();

    for _ in 0..4_usize {
        p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
        p.drop_top();
        p.i64_const(ws);
        p.raw(&[0x28, 0x02, 0x00, 0x41, 0x00, 0x47, 0x04, 0x40]);
        p.exit_group(89);
        p.raw(&[0x0b]);
    }
    p.finish()
}

pub(super) fn build_stress_base_image() -> BaseImage {
    let (dyn_pie, dyn_lib) = build_short_dyn_wasms();
    let (pipe_prod, pipe_cons, worker_3) = build_pipe_churn_programs();
    let mut base = BaseImage::new();
    base.insert_file("/bin/sup", 0o755, build_supervisor_wasm());
    base.insert_file("/bin/short_static", 0o755, build_short_static_wasm());
    base.insert_file("/bin/short_dyn", 0o755, dyn_pie);
    base.insert_file("/lib/libshort.so", 0o755, dyn_lib);
    base.insert_file("/bin/short_spin", 0o755, build_short_spin_wasm(400));
    base.insert_file("/bin/pipe_prod", 0o755, pipe_prod);
    base.insert_file("/bin/pipe_cons", 0o755, pipe_cons);
    base.insert_file("/bin/worker_0", 0o755, build_spawn_churn_worker_wasm());
    base.insert_file("/bin/worker_1", 0o755, build_fork_exec_worker_wasm());
    base.insert_file("/bin/worker_2", 0o755, build_kill_wait_worker_wasm());
    base.insert_file("/bin/worker_3", 0o755, worker_3);
    base
}
