//! M3-05 end-to-end tests: commit accounting, `OomPolicy::{KillOs, Fail}`, `OsOutcome::OomKilled`
//! with diagnosis (exit code 137), oversized-request `ENOMEM`, `tmpfs` `ENOSPC`, `/proc/meminfo`
//! and `/sys/fs/cgroup/memory.*`, sparse `TASK_SIZE` linear memory, and per-OS VMA cap
//! (`docs/arch.md` §6.2–§6.5, Appendix D risk 8).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, DYN_BASE, Errno, Host, LeakCheck, Os, OsConfig, PAGE_SIZE, TargetHeader, WasmProg,
    decode_i64s, kernel_block, linux, new_host, push_uleb, test_runtime, wasm_config,
};
use wasmos_vm::{DEFAULT_TASK_SIZE, OOM_KILLED_EXIT_CODE, OomPolicy, OsOutcome, RunOutput};

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;

/// The configuration of an OS with a `memory_max` limit whose command is `wasm` at `name`.
fn config(wasm: &[u8], name: &str, memory_max: u64) -> OsConfig {
    OsConfig { memory_max, ..wasm_config(wasm, &[name], &[], b"") }
}

/// Creates an OS from `config` on a Host of its own.
fn create_os(config: OsConfig) -> Os {
    new_host().create_os(config).unwrap_or_else(|e| panic!("create_os: {e:?}"))
}

/// Runs `os` to its end, then checks that it gave back everything it held.
fn run_on_os(os: Os) -> RunOutput {
    let host = Arc::clone(os.host());
    let (out, leak) = test_runtime().block_on(async {
        let handle = os.start().await.unwrap_or_else(|e| panic!("start: {e:?}"));
        let leak = LeakCheck::of(&handle);
        (handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}")), leak)
    });
    assert_zero_after_run(&leak, &host);
    out
}

fn assert_zero_after_run(leak: &LeakCheck, host: &Host) {
    assert_eq!(leak.budget.used(), 0, "budget must return to 0 after run");
    assert_eq!(leak.budget.vma_count(), 0, "vma_count must return to 0 after run");
    assert_eq!(
        host.live_address_spaces(),
        0,
        "all hostmem reservations must be unmapped"
    );
    assert_eq!(
        host.committed_address_space_bytes(),
        0,
        "committed hostmem bytes must return to 0"
    );
}

#[test]
fn kill_os_memory_hog_ends_as_oom_killed_with_diagnosis_and_returns_budget_to_zero() {
    let limit = 8 << 20; // 8 MiB (4 MiB fiber stack + ~4 MiB mmap headroom)
    let mut p = WasmProg::new().with_mem_pages(4);
    let i = p.local_i64();
    p.i64_const(0);
    p.local_set(i);
    // Loop mapping 256 KiB RW anonymous chunks until the OS crosses 4 MiB.
    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    p.local_get(i);
    p.i64_const(32);
    p.raw(&[0x55, 0x0d, 0x01]); // i64.ge_s -> br 1 (break)
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE.saturating_mul(4)),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.drop_top();
    p.local_get(i);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(i);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]); // br 0 (continue) } }

    let os = create_os(config(&p.finish(), "/bin/memhog", limit));
    assert_eq!(os.oom_policy(), OomPolicy::KillOs);
    let out = run_on_os(os);
    assert_eq!(out.exit_code, OOM_KILLED_EXIT_CODE);
    assert!(out.oom_count >= 1, "oom_count should increment");
    match &out.outcome {
        OsOutcome::OomKilled(diag) => {
            assert_eq!(diag.pid, 1);
            assert_eq!(diag.process_name, "/bin/memhog");
            assert_eq!(diag.operation, "mmap");
            assert_eq!(diag.limit_bytes, limit);
            assert!(diag.requested_bytes >= PAGE_SIZE.saturating_mul(4));
            assert!(diag.used_bytes > 0);
            assert!(
                !diag.largest_consumers.is_empty(),
                "OomDiagnosis must list largest consumers: {diag}"
            );
            assert!(diag.to_string().contains("OS out of memory:"));
            assert!(out.outcome.to_string().contains("oom-killed("));
        }
        other => panic!("expected OsOutcome::OomKilled, got {other:?}"),
    }
}

#[test]
fn fail_policy_returns_enomem_exposes_oom_counter_in_cgroup_and_continues() {
    let limit = 8 << 20; // 8 MiB (4 MiB fiber stack + ~4 MiB mmap headroom)
    let mut p = WasmProg::new().with_mem_pages(4);
    let buf = p.scratch(2048);
    let p_max = p.cstr("/sys/fs/cgroup/memory.max");
    let p_cur = p.cstr("/sys/fs/cgroup/memory.current");
    let p_evt = p.cstr("/sys/fs/cgroup/memory.events");
    let p_mem = p.cstr("/proc/meminfo");
    let p_ctl = p.cstr("/sys/fs/cgroup/cgroup.controllers");

    // Loop mapping 512 KiB RW chunks until -ENOMEM; remember the last successful address.
    let last_ok = p.local_i64();
    let fail_ret = p.local_i64();
    p.i64_const(0);
    p.local_set(last_ok);
    p.i64_const(0);
    p.local_set(fail_ret);
    p.raw(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    let res = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE.saturating_mul(8)),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(res);
    p.local_get(res);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]); // if res < 0
    p.local_get(res);
    p.local_set(fail_ret);
    p.raw(&[0x0c, 0x02, 0x0b]); // br 2 (break out of block)
    p.local_get(res);
    p.local_set(last_ok);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    // Unmap the last 512 KiB chunk and map 256 KiB -> proves budget was released and OS continues.
    p.sys(
        "SYS_munmap",
        &[Arg::LocalI64(last_ok), Arg::U64(PAGE_SIZE.saturating_mul(8))],
    );
    p.drop_top();
    let recovered = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE.saturating_mul(4)),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(recovered);
    // Fail exit if fail_ret != -ENOMEM or recovered < DYN_BASE.
    p.local_get(fail_ret);
    p.i64_const(Errno::Enomem.to_syscall_ret());
    p.raw(&[0x52, 0x04, 0x40]);
    p.exit_group(11);
    p.raw(&[0x0b]);
    p.local_get(recovered);
    p.u64_const(DYN_BASE);
    p.raw(&[0x54, 0x04, 0x40]);
    p.exit_group(12);
    p.raw(&[0x0b]);

    // Dump all cgroup/proc memory files to stdout.
    for path_ptr in [p_ctl, p_max, p_cur, p_evt, p_mem] {
        let fd = p.local_i32();
        p.sys(
            "SYS_openat",
            &[
                Arg::I32(linux::AT_FDCWD),
                Arg::I64(path_ptr),
                Arg::I32(linux::O_RDONLY),
                Arg::I32(0),
            ],
        );
        p.raw(&[0xa7]); // i32.wrap_i64
        p.local_set(fd);
        let n = p.local_i64();
        p.sys("SYS_read", &[Arg::LocalI32(fd), Arg::I64(buf), Arg::I64(2048)]);
        p.local_set(n);
        p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::LocalI32(fd)]);
        p.drop_top();
    }
    p.exit_group(0);

    let os = create_os(OsConfig {
        oom_policy: OomPolicy::Fail,
        ..config(&p.finish_raw(), "/bin/fail_policy", limit)
    });
    assert_eq!(os.oom_policy(), OomPolicy::Fail);
    let out = run_on_os(os);
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0);
    assert!(out.oom_count >= 1);
    let txt = String::from_utf8(out.stdout).unwrap_or_default();
    assert!(txt.contains("cpu memory pids\n"), "controllers missing memory/pids: {txt}");
    assert!(txt.contains(&format!("{limit}\n")), "memory.max missing: {txt}");
    assert!(txt.contains("oom 1\n"), "memory.events missing oom 1: {txt}");
    assert!(txt.contains("oom_kill 0\n"), "memory.events should have oom_kill 0: {txt}");
    assert!(txt.contains("MemTotal:           8192 kB"), "meminfo MemTotal: {txt}");
    assert!(txt.contains("CommitLimit:        8192 kB"), "meminfo CommitLimit: {txt}");
}

#[test]
fn oversize_request_free_prot_none_and_tmpfs_enospc_do_not_kill_os() {
    let limit = 8 << 20; // 8 MiB under default KillOs
    let mut p = WasmProg::new().with_mem_pages(4);
    let path = p.cstr("/tmp/big");
    let chunk_buf = p.scratch(65_536);

    // 1. Single RW request larger than the OS limit -> ENOMEM without ending OS.
    let _ = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(16 << 20),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );

    // 2. Huge 64 MiB PROT_NONE anonymous mapping (> 4 MiB limit) succeeds because it is free!
    let guard_addr = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(64 << 20),
            Arg::I32(linux::PROT_NONE),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(guard_addr), Arg::U64(64 << 20)]);

    // 3. tmpfs write exceeding remaining budget returns ENOSPC without killing OS.
    let fd = p.local_i32();
    p.sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(path),
            Arg::I32(linux::O_CREAT | linux::O_RDWR),
            Arg::I32(0o644),
        ],
    );
    p.raw(&[0xa7]); // i32.wrap_i64
    p.local_set(fd);
    let last_err = p.local_i64();
    p.i64_const(0);
    p.local_set(last_err);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    let wr = p.local_i64();
    p.sys("SYS_write", &[Arg::LocalI32(fd), Arg::I64(chunk_buf), Arg::I64(65_536)]);
    p.local_set(wr);
    p.local_get(wr);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]);
    p.local_get(wr);
    p.local_set(last_err);
    p.raw(&[0x0c, 0x02, 0x0b]);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
    p.record_local_i64(last_err);
    p.sys("SYS_close", &[Arg::LocalI32(fd)]);
    p.drop_top();

    let out = run_on_os(create_os(config(&p.finish(), "/bin/oversize_and_tmpfs", limit)));
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let rets = decode_i64s(&out.stdout);
    let dyn_base_i64 = i64::try_from(DYN_BASE).unwrap_or(0);
    assert_eq!(
        rets,
        vec![
            Errno::Enomem.to_syscall_ret(),
            dyn_base_i64,
            0,
            Errno::Enospc.to_syscall_ret(),
        ]
    );
}

#[test]
fn sparse_task_size_bound_and_vma_cap_return_enomem_without_killing_os() {
    let mut p = WasmProg::new().with_mem_pages(4);
    // Record memory.size (in 64 KiB Wasm pages) -> must equal DEFAULT_TASK_SIZE / PAGE_SIZE!
    let mem_pages = p.local_i64();
    p.raw(&[0x3f, 0x00]); // memory.size 0
    p.local_set(mem_pages);
    p.record_local_i64(mem_pages);

    // Alternate PROT_NONE and PROT_READ so adjacent VMAs never coalesce; hit max_vmas = 12.
    let first_addr = p.local_i64();
    let hit_ret = p.local_i64();
    let i = p.local_i64();
    p.i64_const(0);
    p.local_set(first_addr);
    p.i64_const(0);
    p.local_set(hit_ret);
    p.i64_const(0);
    p.local_set(i);
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.local_get(i);
    p.i64_const(24);
    p.raw(&[0x55, 0x0d, 0x01]);
    let prot_i32 = p.local_i32();
    p.local_get(i);
    p.i64_const(1);
    p.raw(&[0x83, 0xa7]); // (i & 1) as i32 -> 0 (PROT_NONE) or 1 (PROT_READ)
    p.local_set(prot_i32);
    let r = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::LocalI32(prot_i32),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(r);
    p.local_get(r);
    p.i64_const(0);
    p.raw(&[0x53, 0x04, 0x40]);
    p.local_get(r);
    p.local_set(hit_ret);
    p.raw(&[0x0c, 0x02, 0x0b]);
    p.local_get(i);
    p.raw(&[0x50, 0x04, 0x40]); // if i == 0 { first_addr = r; }
    p.local_get(r);
    p.local_set(first_addr);
    p.raw(&[0x0b]);
    p.local_get(i);
    p.i64_const(1);
    p.raw(&[0x7c]);
    p.local_set(i);
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);

    p.record_local_i64(first_addr);
    p.record_local_i64(hit_ret);

    // Unmap the first VMA and verify a new mapping succeeds again!
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(first_addr), Arg::U64(PAGE_SIZE)]);
    let after_free = p.record_sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(PAGE_SIZE),
            Arg::I32(linux::PROT_NONE),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    let _ = after_free;

    let os = create_os(OsConfig { max_vmas: 12, ..config(&p.finish(), "/bin/vma_cap", 8 << 20) });
    assert_eq!(os.budget().max_vmas(), 12);
    let out = run_on_os(os);
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let rets = decode_i64s(&out.stdout);
    let expected_pages = i64::try_from(DEFAULT_TASK_SIZE / PAGE_SIZE).unwrap_or(0);
    let dyn_base_i64 = i64::try_from(DYN_BASE).unwrap_or(0);
    assert_eq!(rets.first().copied(), Some(expected_pages), "memory.size == TASK_SIZE");
    assert_eq!(rets.get(1).copied(), Some(dyn_base_i64), "sparse placement at DYN_BASE");
    assert_eq!(rets.get(2).copied(), Some(Errno::Enomem.to_syscall_ret()), "VMA cap -> ENOMEM");
    assert_eq!(rets.get(3).copied(), Some(0));
    assert_eq!(rets.get(4).copied(), Some(dyn_base_i64), "VMA slot reused after munmap");
}

#[test]
fn kill_os_ends_os_when_fork_crosses_limit_with_diagnosis() {
    let limit = 8 << 20; // 8 MiB under default KillOs (parent + 2 MiB mmap + 4 MiB fiber fits once)
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let f_fork = p.import_sys("SYS_fork");
    // Allocate 2 MiB RW (fits in 4 MiB, but parent + child = ~4.6 MiB > 4 MiB).
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(2 << 20),
            Arg::I32(RW),
            Arg::I32(ANON),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.drop_top();
    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(i32::try_from(kernel_block::STATE_UNWINDING).unwrap_or(1));
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b]);
    p.exit_group(0);

    let out = run_on_os(create_os(config(&p.finish_raw(), "/bin/fork_oom", limit)));
    assert_eq!(out.exit_code, OOM_KILLED_EXIT_CODE);
    match &out.outcome {
        OsOutcome::OomKilled(diag) => {
            assert_eq!(diag.pid, 1);
            assert_eq!(diag.process_name, "/bin/fork_oom");
            assert_eq!(diag.operation, "fork");
            assert_eq!(diag.limit_bytes, limit);
            assert!(!diag.largest_consumers.is_empty());
        }
        other => panic!("expected OomKilled from fork, got {other:?}"),
    }
}
