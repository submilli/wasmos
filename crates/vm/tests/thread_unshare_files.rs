//! End-to-end VM tests for per-thread descriptor tables:
//! `SYS_thread_clone` without `CLONE_FILES`, `SYS_unshare(CLONE_FILES)`, and `SYS_spawn` /
//! `SYS_fork` / `SYS_execve` from a non-main thread owning an unshared descriptor table
//! (`docs/abi.md` §5.4, §7.1, §16.3; `docs/arch.md` §3.2).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, TargetHeader, WasmProg, decode_i64s, kernel_block, linux,
    push_sleb, push_uleb, run_wasm, run_wasm_with_env, strs,
};

const THREAD_SHARED_FILES: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

const THREAD_PRIVATE_FILES: u64 = THREAD_SHARED_FILES & !linux::CLONE_FILES;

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

fn emit_set_and_wake(b: &mut Vec<u8>, addr: i64, val: i32, f_futex: u32) {
    emit_i64(b, addr);
    emit_i32(b, val);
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

fn emit_wait_while_eq(b: &mut Vec<u8>, addr: i64, expected: i32, f_futex: u32) {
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

fn emit_prog_set_and_wake(p: &mut WasmProg, addr: i64, val: i32) {
    p.store_i32_at(addr, val);
    let wake = i32_u32(linux::FUTEX_WAKE);
    p.sys("SYS_futex", &[Arg::I64(addr), Arg::I32(wake), Arg::I32(1), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
    p.drop_top();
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

fn emit_unshare_call(b: &mut Vec<u8>, flags: u64, slot: i64, f_unshare: u32) {
    emit_i64(b, slot);
    emit_i64(b, i64::from_ne_bytes(flags.to_ne_bytes()));
    for _ in 0..5 {
        emit_i64(b, 0);
    }
    emit_call(b, f_unshare);
    b.extend_from_slice(&[0x37, 0x03, 0x00]);
}

#[test]
fn thread_clone_without_clone_files_and_sys_unshare_isolate_fd_tables() {
    let mut p = WasmProg::new().with_mem_pages(10).with_kernel_block();
    let f_close = p.import_sys("SYS_close");
    let f_dup3 = p.import_sys("SYS_dup3");
    let f_write = p.import_sys("SYS_write");
    let f_unshare = p.import_sys("SYS_unshare");
    let f_futex = p.import_sys("SYS_futex");
    let f_exit = p.import_sys("SYS_exit");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_thread_clone");

    let pipe_fds = p.scratch(16);
    let (start1, step2, ctid1, ctid2) = (p.scratch(8), p.scratch(8), p.scratch(8), p.scratch(8));
    let (boot1, boot2) = (p.scratch(32), p.scratch(32));
    let (stack1, stack2) = (p.scratch(8192), p.scratch(8192));
    let payload1 = p.data(&0x1122_3344_5566_7788_i64.to_le_bytes());
    let payload2 = p.data(&0x5348_4152_5052_4956_i64.to_le_bytes());
    let read_buf = p.scratch(16);
    let worker_out = p.scratch(64); // 7 * i64 results from workers

    let mut th = Vec::new();
    // local 1 = mode (`*(i32*)boot_ptr`)
    th.extend_from_slice(&[0x20, 0x00, 0x28, 0x02, 0x00, 0x21, 0x01]);

    // Mode 1 (`!CLONE_FILES`): wait for main to close its fd 4, close worker's fd 3, retarget
    // worker's fd 3 to worker's still-open fd 4, write 8 bytes via fd 3, and `SYS_exit(0)`
    // (dropping worker's private table and closing the last pipe writers).
    th.extend_from_slice(&[0x20, 0x01, 0x41, 0x01, 0x46, 0x04, 0x40]);
    emit_wait_while_eq(&mut th, start1, 0, f_futex);
    emit_i64(&mut th, worker_out);
    emit_i32(&mut th, 3);
    emit_call(&mut th, f_close);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, worker_out.saturating_add(8));
    emit_i32(&mut th, 4);
    emit_i32(&mut th, 3);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_dup3);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i64(&mut th, worker_out.saturating_add(16));
    emit_i32(&mut th, 3);
    emit_i64(&mut th, payload1);
    emit_i64(&mut th, 8);
    emit_call(&mut th, f_write);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);

    // Mode 2 (`CLONE_FILES` -> `SYS_unshare(CLONE_FILES)`):
    // 1. While shared, `dup3(4, 7, 0)` makes fd 7 visible to main.
    // 2. After main verifies fd 7, test `unshare(CLONE_FS) == -EINVAL`, `unshare(0) == 0`,
    //    `unshare(CLONE_FILES) == 0`, then close fds 3, 4, 7 in worker's detached table and check
    //    `write(7)` fails with `-EBADF` for worker.
    emit_i32(&mut th, 4);
    emit_i32(&mut th, 7);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_dup3);
    th.push(0x1a);
    emit_set_and_wake(&mut th, step2, 1, f_futex);
    emit_wait_while_eq(&mut th, step2, 1, f_futex);
    emit_unshare_call(&mut th, linux::CLONE_FS, worker_out.saturating_add(24), f_unshare);
    emit_unshare_call(&mut th, 0, worker_out.saturating_add(32), f_unshare);
    emit_unshare_call(&mut th, linux::CLONE_FILES, worker_out.saturating_add(40), f_unshare);
    for fd in [3, 4, 7] {
        emit_i32(&mut th, fd);
        emit_call(&mut th, f_close);
        th.push(0x1a);
    }
    emit_i64(&mut th, worker_out.saturating_add(48));
    emit_i32(&mut th, 7);
    emit_i64(&mut th, payload2);
    emit_i64(&mut th, 8);
    emit_call(&mut th, f_write);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.push(0x1a);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7f)], th);

    // Part A: spawn worker 1 without `CLONE_FILES`, close main's fd 4, wake worker 1, join, and
    // verify main's fd 3 reads the 8 bytes followed by EOF (`0`).
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.store_i32_at(boot1, 1);
    p.store_i32_at(ctid1, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_PRIVATE_FILES),
            Arg::I64(stack1.saturating_add(8192) & !15),
            Arg::I64(0),
            Arg::I64(boot1),
            Arg::I64(ctid1),
        ],
    );
    p.drop_top();
    let _ = p.record_sys("SYS_close", &[Arg::I32(4)]);
    emit_prog_set_and_wake(&mut p, start1, 1);
    emit_join_ctid(&mut p, ctid1);
    let _ = p.record_sys("SYS_read", &[Arg::I32(3), Arg::I64(read_buf), Arg::I64(8)]);
    p.write_stdout(read_buf, 8);
    let _ = p.record_sys("SYS_read", &[Arg::I32(3), Arg::I64(read_buf), Arg::I64(8)]);
    let _ = p.record_sys("SYS_close", &[Arg::I32(3)]);

    // Part B: spawn worker 2 with `CLONE_FILES`, observe shared `dup3(4 -> 7)`, let worker 2
    // `unshare(CLONE_FILES)` and close 3/4/7, join, and verify main's 3/4/7 remain open.
    p.sys("SYS_pipe2", &[Arg::I64(pipe_fds), Arg::I32(0)]);
    p.drop_top();
    p.store_i32_at(boot2, 2);
    p.store_i32_at(ctid2, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_SHARED_FILES),
            Arg::I64(stack2.saturating_add(8192) & !15),
            Arg::I64(0),
            Arg::I64(boot2),
            Arg::I64(ctid2),
        ],
    );
    p.drop_top();
    let step_cur = p.local_i32();
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(step2);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(step_cur);
    p.raw(&[0x45, 0x04, 0x40]);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(step2),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x01, 0x0b, 0x0b, 0x0b]);

    let _ = p.record_sys("SYS_write", &[Arg::I32(7), Arg::I64(payload2), Arg::I64(8)]);
    let _ = p.record_sys("SYS_read", &[Arg::I32(3), Arg::I64(read_buf), Arg::I64(8)]);
    emit_prog_set_and_wake(&mut p, step2, 2);
    emit_join_ctid(&mut p, ctid2);
    let _ = p.record_sys("SYS_write", &[Arg::I32(7), Arg::I64(payload2), Arg::I64(8)]);
    let _ = p.record_sys("SYS_read", &[Arg::I32(3), Arg::I64(read_buf), Arg::I64(8)]);
    p.write_stdout(worker_out, 56);

    let out = run_wasm(&p.finish(), &["/bin/thread_unshare"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let words = decode_i64s(&out.stdout);
    let einval = Errno::Einval.to_syscall_ret();
    let ebadf = Errno::Ebadf.to_syscall_ret();
    assert_eq!(
        words,
        vec![
            0,                     // main close(4)
            8,                     // main read(3) count
            0x1122_3344_5566_7788, // main read(3) payload from worker's retargeted fd 3
            0,                     // main read(3) EOF after worker SYS_exit dropped private table
            0,                     // main close(3)
            8,                     // main write(7) while table was shared
            8,                     // main read(3) while table was shared
            8,                     // main write(7) after worker unshared and closed 3, 4, 7
            8,                     // main read(3) after worker unshared and closed 3, 4, 7
            0,                     // worker1 close(3)
            3,                     // worker1 dup3(4, 3, 0)
            8,                     // worker1 write(3)
            einval,                // worker2 unshare(CLONE_FS)
            0,                     // worker2 unshare(0)
            0,                     // worker2 unshare(CLONE_FILES)
            ebadf,                 // worker2 write(7) after closing 7 in detached table
        ]
    );
}

fn build_probe_target() -> Vec<u8> {
    let mut t = WasmProg::new();
    let tag = t.data(b"PING");
    for fd in [6, 8, 9] {
        let _ = t.record_sys("SYS_write", &[Arg::I32(fd), Arg::I64(tag), Arg::I64(4)]);
    }
    t.finish()
}

#[test]
fn non_main_thread_with_private_fd_table_spawns_forks_and_execs_with_its_own_descriptors() {
    let target_wasm = build_probe_target();

    let mut p = WasmProg::new()
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_mem_pages(10)
        .with_kernel_block();
    let f_pipe2 = p.import_sys("SYS_pipe2");
    let f_dup3 = p.import_sys("SYS_dup3");
    let f_close = p.import_sys("SYS_close");
    let f_write = p.import_sys("SYS_write");
    let f_futex = p.import_sys("SYS_futex");
    let f_spawn = p.import_sys("SYS_spawn");
    let f_fork = p.import_sys("SYS_fork");
    let f_wait4 = p.import_sys("SYS_wait4");
    let f_execve = p.import_sys("SYS_execve");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let _ = p.import_sys("SYS_thread_clone");

    let _ = p.add_exported_func("__wasm_init_tls", &[0x7e], &[], &[], vec![0x20, 0x00, 0x24, 0x02]);

    let exe_path = p.cstr("/bin/target");
    let argv = p.str_vec(&["/bin/target"]);
    let envp = p.str_vec(&[]);
    let tag = p.data(b"FORK");
    let (go_flag, park_flag, ctid) = (p.scratch(8), p.scratch(8), p.scratch(8));
    let (pipe_fds, wstatus, fork_out) = (p.scratch(16), p.scratch(8), p.scratch(24));
    let boot = p.scratch(32);
    let stack = p.scratch(16_384);

    let mut off_res = Vec::new();
    push_uleb(&mut off_res, kernel_block::FORK_RESULT_OFFSET);

    let mut th = Vec::new();
    // Rewind path after `SYS_fork` from worker thread:
    // Child (`fork_res == 0`) probes fds 6, 8, 9, writes the 3 i64 results to stdout, exits 0.
    // Parent (`fork_res > 0`) reaps child and calls `SYS_execve("/bin/target", argv, envp)`.
    th.extend_from_slice(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0x46, 0x04, 0x40]);
    th.extend_from_slice(&[0x23, 0x00, 0x29, 0x03]);
    th.extend_from_slice(&off_res);
    th.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x36, 0x02, 0x00]);
    th.extend_from_slice(&[0x20, 0x01, 0x50, 0x04, 0x40]);
    for (idx, fd) in [6, 8, 9].into_iter().enumerate() {
        let off = i64::try_from(idx).unwrap_or(0).saturating_mul(8);
        emit_i64(&mut th, fork_out.saturating_add(off));
        emit_i32(&mut th, fd);
        emit_i64(&mut th, tag);
        emit_i64(&mut th, 4);
        emit_call(&mut th, f_write);
        th.extend_from_slice(&[0x37, 0x03, 0x00]);
    }
    emit_i32(&mut th, 1);
    emit_i64(&mut th, fork_out);
    emit_i64(&mut th, 24);
    emit_call(&mut th, f_write);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x05]);
    emit_i32(&mut th, -1);
    emit_i64(&mut th, wstatus);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_wait4);
    th.push(0x1a);
    emit_i64(&mut th, exe_path);
    emit_i64(&mut th, argv);
    emit_i64(&mut th, envp);
    emit_call(&mut th, f_execve);
    th.extend_from_slice(&[0x1a, 0x0f, 0x0b, 0x0b]);

    // Initial worker path: wait for main to install fd 6 in main's table, create worker-private
    // pipe (3, 4), dup 4 -> 8 (`O_CLOEXEC`) and 4 -> 9 (kept across exec), close 4, then run
    // `SYS_spawn` + `wait4` followed by `SYS_fork` (whose parent rewind runs `SYS_execve`).
    emit_wait_while_eq(&mut th, go_flag, 0, f_futex);
    emit_i64(&mut th, pipe_fds);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_pipe2);
    th.push(0x1a);
    emit_i32(&mut th, 4);
    emit_i32(&mut th, 8);
    emit_i32(&mut th, linux::O_CLOEXEC);
    emit_call(&mut th, f_dup3);
    th.push(0x1a);
    emit_i32(&mut th, 4);
    emit_i32(&mut th, 9);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_dup3);
    th.push(0x1a);
    emit_i32(&mut th, 4);
    emit_call(&mut th, f_close);
    th.push(0x1a);
    emit_i64(&mut th, exe_path);
    emit_i64(&mut th, argv);
    emit_i64(&mut th, envp);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_spawn);
    th.push(0x1a);
    emit_i32(&mut th, -1);
    emit_i64(&mut th, wstatus);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_wait4);
    th.push(0x1a);
    emit_call(&mut th, f_fork);
    th.push(0x1a);

    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(1, 0x7e)], th);

    // Main thread spawns worker without `CLONE_FILES`, installs fd 6 in main's own table, wakes
    // worker, and parks on `park_flag` until worker's `SYS_execve` tears down main's thread/table.
    p.store_i64_at(boot.saturating_add(16), 0x6_4000);
    p.store_i32_at(ctid, 1);
    p.sys(
        "SYS_thread_clone",
        &[
            Arg::U64(THREAD_PRIVATE_FILES),
            Arg::I64(stack.saturating_add(16_384) & !15),
            Arg::I64(0),
            Arg::I64(boot),
            Arg::I64(ctid),
        ],
    );
    p.drop_top();
    p.sys("SYS_dup3", &[Arg::I32(1), Arg::I32(6), Arg::I32(0)]);
    p.drop_top();
    emit_prog_set_and_wake(&mut p, go_flag, 1);
    p.sys(
        "SYS_futex",
        &[
            Arg::I64(park_flag),
            Arg::I32(i32_u32(linux::FUTEX_WAIT)),
            Arg::I32(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I32(0),
        ],
    );
    p.drop_top();

    let mut base = BaseImage::new();
    base.insert_file("/bin/target", 0o755, Arc::<[u8]>::from(target_wasm));
    let out = run_wasm_with_env(
        &p.finish(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        strs(&["/bin/driver"]),
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0);
    let ebadf = Errno::Ebadf.to_syscall_ret();
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![
            ebadf, ebadf, 4, // SYS_spawn child: no main fd 6, O_CLOEXEC fd 8 closed, worker fd 9 open
            ebadf, 4, 4, // SYS_fork child: no main fd 6, both worker fds 8 and 9 open
            ebadf, ebadf, 4, // SYS_execve image: main table dropped, fd 8 closed, worker fd 9 open
        ]
    );
}
