//! End-to-end VM integration tests for M5-06 CPU time accounting:
//! - per-thread & per-process CPU clocks advance during execution and freeze during sleep;
//! - multi-threaded process isolates blocked sibling threads and retains exited worker CPU time;
//! - `wait4` `rusage`, `getrusage(RUSAGE_SELF/CHILDREN/THREAD)`, `times(2)`, and `execve` preservation;
//! - `SIGSTOP`/`SIGCONT` freezes CPU clocks on a multi-vCPU OS (`docs/arch-plan.md` M5-06).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s,
    linux, push_sleb, push_uleb,
};
use wasmos_abi::signal::{SIGCONT, SIGSTOP};
use wasmos_abi::wire::{RUsage, Timespec, Tms};
use wasmos_kernel::cputime::make_thread_cpu_clock_id;
use wasmos_vm::Host;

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

fn ptr_array(p: &mut WasmProg, ptrs: &[i64]) -> i64 {
    let mut raw = Vec::with_capacity(ptrs.len().saturating_mul(8));
    for &addr in ptrs {
        raw.extend_from_slice(&addr.to_le_bytes());
    }
    p.data(&raw)
}

fn base_with(entries: &[(&str, Vec<u8>)]) -> BaseImage {
    let mut base = BaseImage::new();
    for (path, bytes) in entries {
        base.insert_file(path, 0o755, bytes.clone());
    }
    base
}

fn slice_at(buf: &[u8], off: usize, len: usize) -> &[u8] {
    buf.get(off..off.saturating_add(len))
        .unwrap_or_else(|| panic!("short stdout at {off}..+{}", len))
}

fn ts_ns(buf: &[u8], off: usize) -> u64 {
    let ts = Timespec::decode(slice_at(buf, off, 16))
        .unwrap_or_else(|e| panic!("decode Timespec at {off}: {e:?}"));
    u64::try_from(ts.secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(ts.nsecs.max(0)).unwrap_or(0))
}

fn ru_at(buf: &[u8], off: usize) -> RUsage {
    RUsage::decode(slice_at(buf, off, 144))
        .unwrap_or_else(|e| panic!("decode RUsage at {off}: {e:?}"))
}

fn tv_us(secs: i64, usecs: i64) -> u64 {
    u64::try_from(secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000)
        .saturating_add(u64::try_from(usecs.max(0)).unwrap_or(0))
}

fn ru_total_us(ru: &RUsage) -> u64 {
    tv_us(ru.utime.secs, ru.utime.usecs).saturating_add(tv_us(ru.stime.secs, ru.stime.usecs))
}

fn run_base(base: BaseImage, argv0: &str, vcpus: usize) -> support::RunOutput {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host::new: {e:?}")));
    let os = WasmOs::with_host(host, 64 << 20).with_vcpus(vcpus);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio rt: {e}"));
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![argv0.to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked");
    out
}

/// Emits Wasm instructions that spin in user mode until `clock_gettime(clk_id)` advances by at
/// least `target_ns` nanoseconds from loop entry.
fn emit_spin_for_clock_ns(
    b: &mut Vec<u8>,
    f_clock: u32,
    clk_id: i32,
    ts_buf: i64,
    target_ns: i64,
    start_loc: u32,
    ctr_loc: u32,
) {
    let read_ns = |out: &mut Vec<u8>| {
        emit_i32(out, clk_id);
        emit_i64(out, ts_buf);
        emit_call(out, f_clock);
        out.push(0x1a);
        emit_i64(out, ts_buf);
        out.extend_from_slice(&[0x29, 0x03, 0x00]);
        emit_i64(out, 1_000_000_000);
        out.push(0x7e);
        emit_i64(out, ts_buf.saturating_add(8));
        out.extend_from_slice(&[0x29, 0x03, 0x00]);
        out.push(0x7c);
    };
    read_ns(b);
    b.push(0x21);
    push_uleb(b, u64::from(start_loc));
    b.extend_from_slice(&[0x03, 0x40]);
    emit_i64(b, 2_000_000);
    b.push(0x21);
    push_uleb(b, u64::from(ctr_loc));
    b.extend_from_slice(&[0x03, 0x40]);
    b.push(0x20);
    push_uleb(b, u64::from(ctr_loc));
    emit_i64(b, 1);
    b.push(0x7d);
    b.push(0x22);
    push_uleb(b, u64::from(ctr_loc));
    b.extend_from_slice(&[0x50, 0x45, 0x0d, 0x00, 0x0b]);
    read_ns(b);
    b.push(0x20);
    push_uleb(b, u64::from(start_loc));
    b.push(0x7d);
    emit_i64(b, target_ns);
    b.extend_from_slice(&[0x53, 0x0d, 0x00, 0x0b]);
}

fn emit_clock_triple(p: &mut WasmProg, m: i64, pr: i64, th: i64) {
    for (clk, dst) in [
        (linux::CLOCK_MONOTONIC, m),
        (linux::CLOCK_PROCESS_CPUTIME_ID, pr),
        (linux::CLOCK_THREAD_CPUTIME_ID, th),
    ] {
        p.sys("SYS_clock_gettime", &[Arg::I32(clk), Arg::I64(dst)]);
        p.drop_top();
    }
}

fn build_burner_wasm(burn_ns: i64) -> Vec<u8> {
    let mut p = WasmProg::new();
    let f_clock = p.import_sys("SYS_clock_gettime");
    let ts_init = p.scratch(16);
    let ts_tmp = p.scratch(16);
    let (start_loc, ctr_loc) = (p.local_i64(), p.local_i64());
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(ts_init)]);
    p.drop_top();
    let mut spin = Vec::new();
    emit_spin_for_clock_ns(&mut spin, f_clock, linux::CLOCK_THREAD_CPUTIME_ID, ts_tmp, burn_ns, start_loc, ctr_loc);
    p.raw(&spin);
    p.write_stdout(ts_init, 16);
    p.finish()
}

#[test]
fn cpu_clocks_advance_during_burn_and_freeze_during_sleep() {
    let mut p = WasmProg::new();
    let f_clock = p.import_sys("SYS_clock_gettime");
    let (m0, p0, t0) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (m1, p1, t1) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (m2, p2, t2) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (ru_self1, ru_thr1, tms1) = (p.scratch(144), p.scratch(144), p.scratch(32));
    let ts_tmp = p.scratch(16);
    let req_80ms = p.data(&Timespec { secs: 0, nsecs: 80_000_000 }.encode());
    let (start_loc, ctr_loc) = (p.local_i64(), p.local_i64());

    emit_clock_triple(&mut p, m0, p0, t0);
    let mut spin = Vec::new();
    emit_spin_for_clock_ns(&mut spin, f_clock, linux::CLOCK_THREAD_CPUTIME_ID, ts_tmp, 25_000_000, start_loc, ctr_loc);
    p.raw(&spin);
    emit_clock_triple(&mut p, m1, p1, t1);
    p.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_SELF), Arg::I64(ru_self1)]);
    p.drop_top();
    p.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_THREAD), Arg::I64(ru_thr1)]);
    p.drop_top();
    p.sys("SYS_times", &[Arg::I64(tms1)]);
    p.drop_top();
    p.sys("SYS_nanosleep", &[Arg::I64(req_80ms), Arg::I64(0)]);
    p.drop_top();
    emit_clock_triple(&mut p, m2, p2, t2);

    for (buf, len) in [
        (m0, 16), (p0, 16), (t0, 16), (m1, 16), (p1, 16), (t1, 16),
        (m2, 16), (p2, 16), (t2, 16), (ru_self1, 144), (ru_thr1, 144), (tms1, 32),
    ] {
        p.write_stdout(buf, len);
    }

    let out = run_base(base_with(&[("/bin/app", p.finish())]), "/bin/app", 1);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let b = &out.stdout;
    assert_eq!(b.len(), 9 * 16 + 144 + 144 + 32);

    let (mono0, proc0, thr0) = (ts_ns(b, 0), ts_ns(b, 16), ts_ns(b, 32));
    let (mono1, proc1, thr1) = (ts_ns(b, 48), ts_ns(b, 64), ts_ns(b, 80));
    let (mono2, proc2, thr2) = (ts_ns(b, 96), ts_ns(b, 112), ts_ns(b, 128));
    let (ru_s, ru_t) = (ru_at(b, 144), ru_at(b, 288));
    let tms = Tms::decode(slice_at(b, 432, 32)).unwrap_or_default();

    assert!(mono1 >= mono0);
    assert!(thr1.saturating_sub(thr0) >= 25_000_000, "burn thread cpu: {thr0} -> {thr1}");
    assert!(proc1.saturating_sub(proc0) >= 25_000_000, "burn proc cpu: {proc0} -> {proc1}");
    assert!(ru_total_us(&ru_s) >= 25_000 && ru_total_us(&ru_t) >= 25_000 && ru_s.maxrss > 0);
    assert!(tms.utime.saturating_add(tms.stime) >= 2, "times: {tms:?}");

    let sleep_wall_ns = mono2.saturating_sub(mono1);
    let sleep_thr_ns = thr2.saturating_sub(thr1);
    let sleep_proc_ns = proc2.saturating_sub(proc1);
    assert!(sleep_wall_ns >= 70_000_000, "sleep wall: {sleep_wall_ns}");
    assert!(thr2 >= thr1 && proc2 >= proc1, "CPU clocks went backwards");
    assert!(sleep_thr_ns < 20_000_000, "thread CPU moved during sleep: +{sleep_thr_ns} ns");
    assert!(sleep_proc_ns < 20_000_000, "process CPU moved during sleep: +{sleep_proc_ns} ns");
}

#[test]
fn multithreaded_clocks_isolate_blocked_thread_and_retain_exited_worker_cpu() {
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    let f_clock = p.import_sys("SYS_clock_gettime");
    let f_exit = p.import_sys("SYS_exit");
    let (ctid, boot) = (p.scratch(8), p.scratch(16));
    let (worker_ts, worker_tmp) = (p.scratch(16), p.scratch(16));
    let (main_t0, main_p0, main_t1, main_p1) =
        (p.scratch(16), p.scratch(16), p.scratch(16), p.scratch(16));
    let (ru_self, ru_thr, dead_ts) = (p.scratch(144), p.scratch(144), p.scratch(16));
    let w_stack = p.scratch(16_384);

    let mut wb = Vec::new();
    emit_spin_for_clock_ns(&mut wb, f_clock, linux::CLOCK_THREAD_CPUTIME_ID, worker_tmp, 25_000_000, 1, 2);
    emit_i32(&mut wb, linux::CLOCK_THREAD_CPUTIME_ID);
    emit_i64(&mut wb, worker_ts);
    emit_call(&mut wb, f_clock);
    wb.push(0x1a);
    emit_i32(&mut wb, 0);
    emit_call(&mut wb, f_exit);
    wb.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(2, 0x7e)], wb);

    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_THREAD_CPUTIME_ID), Arg::I64(main_t0)]);
    p.drop_top();
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(main_p0)]);
    p.drop_top();
    let _ = p.record_sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(w_stack.saturating_add(16_384)),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );

    let cur = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(ctid);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(cur);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(ctid),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::LocalI32(cur),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_THREAD_CPUTIME_ID), Arg::I64(main_t1)]);
    p.drop_top();
    p.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(main_p1)]);
    p.drop_top();
    p.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_SELF), Arg::I64(ru_self)]);
    p.drop_top();
    p.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_THREAD), Arg::I64(ru_thr)]);
    p.drop_top();
    let dead_clk = make_thread_cpu_clock_id(2, linux::CPUCLOCK_SCHED);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(dead_clk), Arg::I64(dead_ts)]);

    for (buf, len) in [
        (main_t0, 16), (main_p0, 16), (worker_ts, 16),
        (main_t1, 16), (main_p1, 16), (ru_self, 144), (ru_thr, 144),
    ] {
        p.write_stdout(buf, len);
    }

    let out = run_base(base_with(&[("/bin/mt", p.finish())]), "/bin/mt", 2);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let b = &out.stdout;
    assert_eq!(b.len(), 16 + 5 * 16 + 288);
    assert_eq!(decode_i64s(slice_at(b, 0, 16)), vec![2, Errno::Einval.to_syscall_ret()]);

    let (mt0, mp0, w_ns, mt1, mp1) =
        (ts_ns(b, 16), ts_ns(b, 32), ts_ns(b, 48), ts_ns(b, 64), ts_ns(b, 80));
    let (rs, rt) = (ru_at(b, 96), ru_at(b, 240));

    assert!(w_ns >= 25_000_000, "worker CPU too small: {w_ns}");
    assert!(mt1.saturating_sub(mt0) < 15_000_000, "blocked main CPU grew: {} ns", mt1.saturating_sub(mt0));
    assert!(mp1.saturating_sub(mp0) >= w_ns, "process CPU lost exited worker: {} < {w_ns}", mp1.saturating_sub(mp0));
    assert!(ru_total_us(&rs) >= 25_000 && ru_total_us(&rt) < 15_000);
}

#[test]
fn spawn_wait4_rusage_children_times_and_execve_preserve_cpu_time() {
    let burner_wasm = build_burner_wasm(35_000_000);

    let mut after = WasmProg::new();
    let (a_proc, a_thr, a_ru_self, a_ru_ch) =
        (after.scratch(16), after.scratch(16), after.scratch(144), after.scratch(144));
    after.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(a_proc)]);
    after.drop_top();
    after.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_THREAD_CPUTIME_ID), Arg::I64(a_thr)]);
    after.drop_top();
    after.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_SELF), Arg::I64(a_ru_self)]);
    after.drop_top();
    after.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_CHILDREN), Arg::I64(a_ru_ch)]);
    after.drop_top();
    for (buf, len) in [(a_proc, 16), (a_thr, 16), (a_ru_self, 144), (a_ru_ch, 144)] {
        after.write_stdout(buf, len);
    }

    let mut parent = WasmProg::new();
    let f_clock = parent.import_sys("SYS_clock_gettime");
    let burner_path = parent.cstr("/bin/burner");
    let burner_argv = ptr_array(&mut parent, &[burner_path, 0]);
    let after_path = parent.cstr("/bin/after");
    let after_argv = ptr_array(&mut parent, &[after_path, 0]);
    let empty_env = ptr_array(&mut parent, &[0]);
    let (status, wait_ru, ch_ru, tms_buf) =
        (parent.scratch(8), parent.scratch(144), parent.scratch(144), parent.scratch(32));
    let (before_exec, ts_tmp) = (parent.scratch(16), parent.scratch(16));
    let (start_loc, ctr_loc) = (parent.local_i64(), parent.local_i64());

    parent.sys("SYS_spawn", &[Arg::I64(burner_path), Arg::I64(burner_argv), Arg::I64(empty_env), Arg::I64(0)]);
    parent.drop_top();
    parent.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(wait_ru)]);
    parent.drop_top();
    parent.sys("SYS_getrusage", &[Arg::I32(linux::RUSAGE_CHILDREN), Arg::I64(ch_ru)]);
    parent.drop_top();
    parent.sys("SYS_times", &[Arg::I64(tms_buf)]);
    parent.drop_top();

    let mut spin = Vec::new();
    emit_spin_for_clock_ns(&mut spin, f_clock, linux::CLOCK_THREAD_CPUTIME_ID, ts_tmp, 20_000_000, start_loc, ctr_loc);
    parent.raw(&spin);
    parent.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(before_exec)]);
    parent.drop_top();

    for (buf, len) in [(wait_ru, 144), (ch_ru, 144), (tms_buf, 32), (before_exec, 16)] {
        parent.write_stdout(buf, len);
    }
    parent.sys("SYS_execve", &[Arg::I64(after_path), Arg::I64(after_argv), Arg::I64(empty_env)]);
    parent.drop_top();

    let base = base_with(&[
        ("/bin/parent", parent.finish()),
        ("/bin/burner", burner_wasm),
        ("/bin/after", after.finish()),
    ]);
    let out = run_base(base, "/bin/parent", 2);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let b = &out.stdout;
    assert_eq!(b.len(), 16 + 336 + 320);

    let child_init_ns = ts_ns(b, 0);
    let (w_ru, c_ru) = (ru_at(b, 16), ru_at(b, 160));
    let tms = Tms::decode(slice_at(b, 304, 32)).unwrap_or_default();
    let (pre_exec_ns, post_proc_ns, post_thr_ns) = (ts_ns(b, 336), ts_ns(b, 352), ts_ns(b, 368));
    let (post_self_ru, post_ch_ru) = (ru_at(b, 384), ru_at(b, 528));

    assert!(child_init_ns < 15_000_000, "fresh child CPU too high: {child_init_ns}");
    assert!(ru_total_us(&w_ru) >= 30_000 && c_ru == w_ru);
    assert!(tms.cutime.saturating_add(tms.cstime) >= 3, "times: {tms:?}");
    assert!(pre_exec_ns >= 20_000_000);
    assert!(post_proc_ns >= pre_exec_ns && post_thr_ns >= pre_exec_ns);
    assert!(ru_total_us(&post_self_ru) >= 20_000 && post_ch_ru == c_ru);
}

#[test]
fn sigstop_freezes_cpu_clock_under_multi_vcpu() {
    let mut child = WasmProg::new();
    let f_clock = child.import_sys("SYS_clock_gettime");
    let ready_byte = child.data(b"R");
    let (m0, c0, m1, c1, ts_tmp) = (
        child.scratch(16), child.scratch(16), child.scratch(16), child.scratch(16), child.scratch(16),
    );
    let (start_loc, ctr_loc) = (child.local_i64(), child.local_i64());

    child.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(m0)]);
    child.drop_top();
    child.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_THREAD_CPUTIME_ID), Arg::I64(c0)]);
    child.drop_top();
    child.sys("SYS_write", &[Arg::I32(4), Arg::I64(ready_byte), Arg::I64(1)]);
    child.drop_top();

    let mut spin = Vec::new();
    emit_spin_for_clock_ns(&mut spin, f_clock, linux::CLOCK_MONOTONIC, ts_tmp, 100_000_000, start_loc, ctr_loc);
    child.raw(&spin);
    child.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(m1)]);
    child.drop_top();
    child.sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_THREAD_CPUTIME_ID), Arg::I64(c1)]);
    child.drop_top();
    for buf in [m0, c0, m1, c1] {
        child.write_stdout(buf, 16);
    }

    let mut parent = WasmProg::new();
    let (pipe_fds, ready_buf, status) = (parent.scratch(8), parent.scratch(8), parent.scratch(8));
    let req_65ms = parent.data(&Timespec { secs: 0, nsecs: 65_000_000 }.encode());
    let child_path = parent.cstr("/bin/stoppable");
    let child_argv = ptr_array(&mut parent, &[child_path, 0]);
    let empty_env = ptr_array(&mut parent, &[0]);

    parent.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    parent.drop_top();
    let cpid = parent.local_i64();
    parent.sys("SYS_spawn", &[Arg::I64(child_path), Arg::I64(child_argv), Arg::I64(empty_env), Arg::I64(0)]);
    parent.local_set(cpid);
    parent.sys("SYS_close", &[Arg::I32(4)]);
    parent.drop_top();
    parent.sys("SYS_read", &[Arg::I32(3), Arg::I64(ready_buf), Arg::I64(1)]);
    parent.drop_top();
    let cpid_i32 = parent.local_i32();
    parent.local_get(cpid);
    parent.raw(&[0xa7]);
    parent.local_set(cpid_i32);
    parent.sys("SYS_kill", &[Arg::LocalI32(cpid_i32), Arg::I32(i32::from(SIGSTOP))]);
    parent.drop_top();
    parent.sys("SYS_nanosleep", &[Arg::I64(req_65ms), Arg::I64(0)]);
    parent.drop_top();
    parent.sys("SYS_kill", &[Arg::LocalI32(cpid_i32), Arg::I32(i32::from(SIGCONT))]);
    parent.drop_top();
    parent.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(status), Arg::I32(0), Arg::I64(0)]);
    parent.drop_top();

    let base = base_with(&[("/bin/parent", parent.finish()), ("/bin/stoppable", child.finish())]);
    let out = run_base(base, "/bin/parent", 2);
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.stdout.len(), 64);

    let mono_delta = ts_ns(&out.stdout, 32).saturating_sub(ts_ns(&out.stdout, 0));
    let cpu_delta = ts_ns(&out.stdout, 48).saturating_sub(ts_ns(&out.stdout, 16));
    assert!(mono_delta >= 95_000_000, "mono_delta: {mono_delta}");
    assert!(
        cpu_delta.saturating_add(35_000_000) < mono_delta,
        "CPU clock did not freeze during 65 ms SIGSTOP: cpu={cpu_delta} ns vs mono={mono_delta} ns"
    );
}
