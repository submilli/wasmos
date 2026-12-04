//! End-to-end multi-vCPU VM tests for M5-05 thread exit paths:
//! `set_tid_address`, `clear_child_tid` wakeups (across `SYS_exit`, normal fiber return,
//! overriding/clearing/unmapped/read-only addresses, and main-thread exit while workers survive),
//! `exit` vs `exit_group` races, and process-directed signal retargeting on non-last thread exit
//! (`docs/arch-plan.md` M5-05).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s, linux,
    push_sleb, push_uleb,
};
use wasmos_abi::signal::{SA_SIGINFO, SIGUSR1, SigFrame};
use wasmos_abi::wire::KSigAction;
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

fn emit_wake_flag(b: &mut Vec<u8>, addr: i64, f_futex: u32) {
    emit_i64(b, addr);
    emit_i32(b, 1);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    emit_i64(b, addr);
    emit_i32(b, i32_u32(linux::FUTEX_WAKE));
    emit_i32(b, 1);
    emit_i64(b, 0);
    emit_i64(b, 0);
    emit_i32(b, 0);
    emit_call(b, f_futex);
    b.push(0x1a);
}

fn emit_wait_while_eq_body(b: &mut Vec<u8>, addr: i64, expected: i32, f_futex: u32) {
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_i64(b, addr);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    emit_i32(b, expected);
    b.extend_from_slice(&[0x47, 0x0d, 0x01]);
    emit_i64(b, addr);
    emit_i32(b, i32_u32(linux::FUTEX_WAIT));
    emit_i32(b, expected);
    emit_i64(b, 0);
    emit_i64(b, 0);
    emit_i32(b, 0);
    emit_call(b, f_futex);
    b.push(0x1a);
    b.extend_from_slice(&[0x0c, 0x00, 0x0b, 0x0b]);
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

fn emit_clone_mode(p: &mut WasmProg, boot: i64, mode: i32, stack_top: i64, ctid: i64) {
    p.store_i32_at(boot, mode);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_FLAGS),
            Arg::I64(stack_top),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();
}

fn run_base_on_vcpus(base: BaseImage, argv0: &str, vcpus: usize) -> support::RunOutput {
    let host = Arc::new(
        Host::with_workers(None, DEFAULT_MODULE_CACHE_BYTES, DEFAULT_TASK_SIZE, vcpus)
            .unwrap_or_else(|e| panic!("Host::with_workers: {e}")),
    );
    // Six race children of five threads each live at once, and every thread is charged its
    // fiber stack (4 MiB): 128 MiB left the OOM killer to end PID 1 when all were up together.
    let os = WasmOs::with_host(host, 256 << 20).with_vcpus(vcpus);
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
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(os.budget().used(), 0, "OS memory budget leaked");
    assert_eq!(os.host().live_address_spaces(), 0, "hostmem reservation leaked");
    out
}

#[test]
fn set_tid_address_clear_child_tid_and_main_thread_exit_survival() {
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    let f_set_tid = p.import_sys("SYS_set_tid_address");
    let f_exit = p.import_sys("SYS_exit");
    let f_futex = p.import_sys("SYS_futex");
    let f_write = p.import_sys("SYS_write");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_mmap");

    let (ctid_orig1, ctid_override1, ret_tid1) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (ctid2, done2, ctid3, done3) = (p.scratch(16), p.scratch(16), p.scratch(16), p.scratch(16));
    let (ctid4, done4, ro_page_slot) = (p.scratch(16), p.scratch(16), p.scratch(16));
    let (ctid5, main_ctid, out_buf) = (p.scratch(16), p.scratch(16), p.scratch(64));
    let boots = [p.scratch(32), p.scratch(32), p.scratch(32), p.scratch(32), p.scratch(32), p.scratch(32)];
    let stacks = [p.scratch(8192), p.scratch(8192), p.scratch(8192), p.scratch(8192), p.scratch(8192), p.scratch(8192)];

    let mut th = Vec::new();
    // local 1 = mode (`*(i32*)boot_ptr`)
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);

    // mode 1: override `clear_child_tid` via `set_tid_address`, record tid, `SYS_exit(0)`.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, ret_tid1);
    emit_i64(&mut th, ctid_override1);
    emit_call(&mut th, f_set_tid);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // mode 2: clear `clear_child_tid` to 0, wake `done2`, return.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x02, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_set_tid);
    th.push(0x1a);
    emit_wake_flag(&mut th, done2, f_futex);
    th.extend_from_slice(&[0x0f, 0x0b]);

    // mode 3: unmapped `clear_child_tid`, wake `done3`, `SYS_exit(0)` (safe EFAULT ignore).
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x03, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, 0x0000_0000_dead_beef);
    emit_call(&mut th, f_set_tid);
    th.push(0x1a);
    emit_wake_flag(&mut th, done3, f_futex);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // mode 4: read-only page `clear_child_tid`, wake `done4`, `SYS_exit(0)` (safe EFAULT ignore).
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x04, 0x46, 0x04, 0x40]);
    emit_i64(&mut th, ro_page_slot);
    th.extend_from_slice(&[0x29, 0x03, 0x00]);
    emit_call(&mut th, f_set_tid);
    th.push(0x1a);
    emit_wake_flag(&mut th, done4, f_futex);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // mode 5: return cleanly without `SYS_exit` -> `clear_child_tid` still fires.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x05, 0x46, 0x04, 0x40, 0x0f, 0x0b]);

    // mode 6: join main thread on `main_ctid`, emit 6 i64 results, `SYS_exit(22)`.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x06, 0x46, 0x04, 0x40]);
    emit_wait_while_eq_body(&mut th, main_ctid, 1, f_futex);
    emit_i64(&mut th, out_buf);
    emit_i64(&mut th, ret_tid1);
    th.extend_from_slice(&[0x29, 0x03, 0x00, 0x37, 0x03, 0x00]);
    for (idx, addr) in [ctid_orig1, ctid_override1, ctid2, ctid5, main_ctid]
        .into_iter()
        .enumerate()
    {
        let off = i64::try_from(idx.saturating_add(1).saturating_mul(8)).unwrap_or(8);
        emit_i64(&mut th, out_buf.saturating_add(off));
        emit_i64(&mut th, addr);
        th.extend_from_slice(&[0x35, 0x02, 0x00, 0x37, 0x03, 0x00]);
    }
    emit_i32(&mut th, 1);
    emit_i64(&mut th, out_buf);
    emit_i64(&mut th, 48);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 22);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    // Map one read-only page for mode 4.
    let ro_loc = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(65_536),
            Arg::I32(linux::PROT_READ),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(ro_loc);
    p.store_local_i64_at(ro_page_slot, ro_loc);

    let [b0, b1, b2, b3, b4, b5] = boots;
    let [s0, s1, s2, s3, s4, s5] = stacks;
    p.store_i32_at(ctid_override1, 777);
    emit_clone_mode(&mut p, b0, 1, s0.saturating_add(8192), ctid_orig1);
    emit_join_ctid(&mut p, ctid_override1);

    for (boot, stack, mode, ctid, done) in [
        (b1, s1, 2, ctid2, done2),
        (b2, s2, 3, ctid3, done3),
        (b3, s3, 4, ctid4, done4),
    ] {
        emit_clone_mode(&mut p, boot, mode, stack.saturating_add(8192), ctid);
        let mut wait_b = Vec::new();
        emit_wait_while_eq_body(&mut wait_b, done, 0, f_futex);
        p.raw(&wait_b);
    }

    emit_clone_mode(&mut p, b4, 5, s4.saturating_add(8192), ctid5);
    emit_join_ctid(&mut p, ctid5);

    p.store_i32_at(main_ctid, 1);
    p.sys("SYS_set_tid_address", &[Arg::I64(main_ctid)]);
    p.drop_top();
    emit_clone_mode(&mut p, b5, 6, s5.saturating_add(8192), 0);
    p.sys("SYS_exit", &[Arg::I32(11)]);
    p.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/tid_exit", 0o755, p.finish());
    let out = run_base_on_vcpus(base, "/bin/tid_exit", 2);

    assert_eq!(out.exit_code, 22, "last surviving thread's exit code must win");
    let vals = decode_i64s(&out.stdout);
    let [v0, v1, v2, v3, v4, v5] = <[i64; 6]>::try_from(vals.as_slice())
        .unwrap_or_else(|_| panic!("expected 6 output words, got {vals:?}"));
    assert!(v0 > 1, "worker 1 set_tid_address must return its own tid (>1)");
    assert_eq!(v1, v0, "overridden original ctid must remain untouched");
    assert_eq!(v2, 0, "overridden ctid must be cleared to 0");
    assert!(v3 > 1, "set_tid_address(0) must leave ctid2 untouched");
    assert_eq!(v4, 0, "fiber return must clear ctid5 to 0");
    assert_eq!(v5, 0, "main thread SYS_exit must clear main_ctid to 0");
}

fn build_exit_race_child() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let f_exit = p.import_sys("SYS_exit");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let f_yield = p.import_sys("SYS_sched_yield");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_futex");

    let fut_forever = p.scratch(16);
    let workers = [
        (p.scratch(32), p.scratch(4096), 1_i32),
        (p.scratch(32), p.scratch(4096), 2),
        (p.scratch(32), p.scratch(4096), 2),
        (p.scratch(32), p.scratch(4096), 3),
    ];

    let mut th = Vec::new();
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);
    // mode 1: spin forever in pure Wasm until sibling's `exit_group(42)`.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x46, 0x04, 0x40, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b]);
    // mode 2: yield twice, then `SYS_exit(3)`.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x02, 0x46, 0x04, 0x40]);
    emit_call(&mut th, f_yield);
    th.push(0x1a);
    emit_call(&mut th, f_yield);
    th.push(0x1a);
    emit_i32(&mut th, 3);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);
    // mode 3: yield once, then `SYS_exit_group(42)`.
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x03, 0x46, 0x04, 0x40]);
    emit_call(&mut th, f_yield);
    th.push(0x1a);
    emit_i32(&mut th, 42);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x0b]);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    for (boot, stack, mode) in workers {
        emit_clone_mode(&mut p, boot, mode, stack.saturating_add(4096), 0);
    }
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(fut_forever),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.exit_group(99);
    p.finish()
}

fn build_retarget_signal_child() -> Vec<u8> {
    let mut p = WasmProg::new().with_mem_pages(8).with_kernel_block();
    let f_kill = p.import_sys("SYS_kill");
    let f_getpid = p.import_sys("SYS_getpid");
    let f_exit = p.import_sys("SYS_exit");
    let f_futex = p.import_sys("SYS_futex");
    let _ = p.import_sys("SYS_sigdeliver");
    let _ = p.import_sys("SYS_rt_sigreturn");
    let _ = p.import_sys("SYS_rt_sigaction");
    let _ = p.import_sys("SYS_thread_clone");

    let (ready, fut, boot, stack) = (p.scratch(16), p.scratch(16), p.scratch(32), p.scratch(4096));

    // Worker waits for `ready == 1`, sends process-directed `kill(getpid(), SIGUSR1)`, and
    // immediately exits via `SYS_exit(0)` without consuming the signal.
    let mut th = Vec::new();
    emit_wait_while_eq_body(&mut th, ready, 0, f_futex);
    emit_call(&mut th, f_getpid);
    th.push(0xa7);
    emit_i32(&mut th, i32::from(SIGUSR1));
    emit_call(&mut th, f_kill);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[], th);

    let act = p.data(&KSigAction { handler: 2, flags: SA_SIGINFO, restorer: 0, mask: 0 }.encode());
    p.sys(
        "SYS_rt_sigaction",
        &[Arg::I32(i32::from(SIGUSR1)), Arg::I64(act), Arg::I64(0), Arg::I64(8)],
    );
    p.drop_top();
    emit_clone_mode(&mut p, boot, 0, stack.saturating_add(4096), 0);

    let mut wake_b = Vec::new();
    emit_wake_flag(&mut wake_b, ready, f_futex);
    p.raw(&wake_b);

    p.sys(
        "SYS_futex",
        &[
            Arg::I64(fut),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();

    // Dequeue SIGUSR1 via `SYS_sigdeliver(sp)` and exit with its signo.
    let sp_l = p.local_i64();
    p.raw(&[0x23, 0x01]);
    p.local_set(sp_l);
    let fr = p.local_i64();
    p.sys("SYS_sigdeliver", &[Arg::LocalI64(sp_l)]);
    p.local_set(fr);
    p.local_get(fr);
    p.raw(&[0x50, 0x04, 0x40]);
    p.exit_group(99);
    p.raw(&[0x0b]);
    p.local_get(fr);
    p.raw(&[0x28, 0x02]);
    let mut off_b = Vec::new();
    push_uleb(&mut off_b, u64::try_from(SigFrame::SIGNO_OFFSET).unwrap_or(12));
    p.raw(&off_b);
    let sig_loc = p.local_i32();
    p.local_set(sig_loc);
    p.sys("SYS_rt_sigreturn", &[Arg::LocalI64(fr)]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::LocalI32(sig_loc)]);
    p.drop_top();
    p.finish()
}

#[test]
fn exit_vs_exit_group_races_and_signal_retargeting_on_4_vcpus() {
    let mut parent = WasmProg::new().with_kernel_block();
    let race_path = parent.cstr("/bin/race");
    let race_argv = parent.str_vec(&["/bin/race"]);
    let retarget_path = parent.cstr("/bin/retarget");
    let retarget_argv = parent.str_vec(&["/bin/retarget"]);
    let envp = parent.str_vec(&[]);
    let wstatus = parent.scratch(16);
    let pids_slot = parent.scratch(64);

    for i in 0..6_i64 {
        let pid_l = parent.local_i64();
        parent.sys(
            "SYS_spawn",
            &[Arg::I64(race_path), Arg::I64(race_argv), Arg::I64(envp), Arg::I64(0)],
        );
        parent.local_set(pid_l);
        parent.store_local_i64_at(pids_slot.saturating_add(i.saturating_mul(8)), pid_l);
    }
    for i in 0..6_i64 {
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

    let rpid = parent.local_i64();
    parent.sys(
        "SYS_spawn",
        &[Arg::I64(retarget_path), Arg::I64(retarget_argv), Arg::I64(envp), Arg::I64(0)],
    );
    parent.local_set(rpid);
    parent.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(rpid), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    parent.drop_top();
    let rst = parent.local_i64();
    parent.load_i32_sext_at(wstatus);
    parent.local_set(rst);
    parent.record_local_i64(rst);
    parent.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, parent.finish());
    base.insert_file("/bin/race", 0o755, build_exit_race_child());
    base.insert_file("/bin/retarget", 0o755, build_retarget_signal_child());

    let out = run_base_on_vcpus(base, "/bin/parent", 4);
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![42 << 8, 42 << 8, 42 << 8, 42 << 8, 42 << 8, 42 << 8, i64::from(SIGUSR1) << 8]
    );
}
