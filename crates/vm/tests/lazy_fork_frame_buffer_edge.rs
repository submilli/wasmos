//! M3-07 end-to-end edge-case tests: frame buffer reuse across forks, guest protection refusal,
//! first-fork frame-buffer OOM without unwinding, and dynamic (`dylink.0`) lazy allocation
//! (`docs/abi.md` §3, §6, §8.1; `docs/arch.md` §7.1; `docs/arch-plan.md` M3-07).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;

use support::{
    Arg, DYN_BASE, Errno, Host, OsConfig, PAGE_SIZE, TargetHeader, WasmProg, WasmScalar,
    decode_i64s, kernel_block, linux, lookup_by_import_name, new_host, passive_data, push_section,
    push_sleb, push_str, push_uleb, start_os, test_runtime, wasm_config,
};
use wasmos_abi::DEFAULT_FORK_FRAME_BUF_BYTES;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_vm::{OomPolicy, OsOutcome, RunOutput};

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;

/// What a finished run leaves to check: the OS's own budget and the Host it ran on.
struct Ran {
    budget: Arc<MemoryBudget>,
    host: Arc<Host>,
}

fn assert_zero_after_run(ran: &Ran) {
    assert_eq!(ran.budget.used(), 0, "budget must return to 0");
    assert_eq!(ran.budget.vma_count(), 0, "vma_count must return to 0");
    assert_eq!(ran.host.live_address_spaces(), 0, "reservations must drop");
    assert_eq!(ran.host.committed_address_space_bytes(), 0, "committed bytes must be 0");
}

/// Runs `wasm`, installed at `name`, on an OS of `memory_max` bytes with `oom_policy`.
fn run_on_os(memory_max: u64, oom_policy: OomPolicy, wasm: &[u8], name: &str) -> (RunOutput, Ran) {
    let host = new_host();
    let cfg = OsConfig { memory_max, oom_policy, ..wasm_config(wasm, &[name], &[], b"") };
    test_runtime().block_on(async {
        let handle = start_os(&host, cfg).await;
        let budget = Arc::clone(handle.budget());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("run({name}) failed: {e:?}"));
        (out, Ran { budget, host: Arc::clone(&host) })
    })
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

fn emit_kb_load_i64(b: &mut Vec<u8>, kb_global: u32, off: u64) {
    b.push(0x23);
    push_uleb(b, u64::from(kb_global));
    b.extend_from_slice(&[0x29, 0x03]);
    push_uleb(b, off);
}

#[test]
fn second_fork_reuses_frame_buffer_and_first_fork_fb_oom_returns_enomem_without_unwind() {
    // Part A: two consecutive forks reuse the same frame buffer and refuse guest munmap/mprotect.
    let mut p = WasmProg::new()
        .with_mem_pages(6)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let phase = p.scratch(8);
    let wstatus = p.scratch(8);
    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_munmap");
    let _ = p.import_sys("SYS_mprotect");
    let fork_res = p.local_i64();
    let fb_start = p.local_i64();
    let fb_end = p.local_i64();

    // if kb.state == STATE_REWINDING (2)
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]);
    let mut rd = Vec::new();
    emit_kb_load_i64(&mut rd, 0, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&rd);
    p.local_set(fork_res);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.exit_group(0);
    p.raw(&[0x0b]);
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    let mut ld = Vec::new();
    emit_kb_load_i64(&mut ld, 0, kernel_block::FRAME_BUF_START_OFFSET);
    p.raw(&ld);
    p.local_set(fb_start);
    let mut ld2 = Vec::new();
    emit_kb_load_i64(&mut ld2, 0, kernel_block::FRAME_BUF_END_OFFSET);
    p.raw(&ld2);
    p.local_set(fb_end);
    p.record_local_i64(fb_start);
    let fb_len = p.local_i64();
    p.local_get(fb_end);
    p.local_get(fb_start);
    p.raw(&[0x7d]);
    p.local_set(fb_len);
    p.record_local_i64(fb_len);
    p.load_i64_at(phase);
    p.i64_const(1);
    p.raw(&[0x51, 0x04, 0x40]);
    p.record_sys("SYS_munmap", &[Arg::LocalI64(fb_start), Arg::LocalI64(fb_len)]);
    p.record_sys(
        "SYS_mprotect",
        &[Arg::LocalI64(fb_start), Arg::LocalI64(fb_len), Arg::I32(linux::PROT_NONE)],
    );
    p.store_i64_at(phase, 2);
    let mut cf2 = Vec::new();
    emit_call(&mut cf2, f_fork);
    p.raw(&cf2);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);
    p.exit_group(0);
    p.raw(&[0x05]);
    let mut ld0 = Vec::new();
    emit_kb_load_i64(&mut ld0, 0, kernel_block::FRAME_BUF_START_OFFSET);
    p.raw(&ld0);
    p.local_set(fb_start);
    p.record_local_i64(fb_start);
    p.store_i64_at(phase, 1);
    let mut cf1 = Vec::new();
    emit_call(&mut cf1, f_fork);
    p.raw(&cf1);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);

    let (out, os) = run_on_os(12 << 20, OomPolicy::default(), &p.finish_raw(), "/bin/reuse_fb");
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let vals = decode_i64s(&out.stdout);
    let &[init_fb, fb1, len1, munmap_r, mprot_r, fb2, len2] = vals.as_slice() else {
        panic!("expected 7 words, got {vals:?}");
    };
    assert_eq!(init_fb, 0, "initial frame_buf_start must be 0");
    assert!(u64::try_from(fb1).is_ok_and(|a| a >= DYN_BASE));
    assert_eq!(u64::try_from(len1).ok(), Some(DEFAULT_FORK_FRAME_BUF_BYTES));
    assert_eq!(munmap_r, Errno::Einval.to_syscall_ret());
    assert_eq!(mprot_r, Errno::Eacces.to_syscall_ret());
    assert_eq!(fb2, fb1, "second fork must reuse the same frame buffer");
    assert_eq!(len2, len1);
    assert_zero_after_run(&os);

    // Part B: OomPolicy::Fail with < 512 KiB headroom fails SYS_fork directly (no unwind),
    // then succeeds after munmap.
    let mut oom = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let ws = oom.scratch(8);
    let f_fork_o = oom.import_sys("SYS_fork");
    let _ = oom.import_sys("SYS_mmap");
    let _ = oom.import_sys("SYS_munmap");
    let _ = oom.import_sys("SYS_wait4");
    let fres = oom.local_i64();
    let mptr = oom.local_i64();
    let st = oom.local_i64();

    oom.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    oom.i32_const(2);
    oom.raw(&[0x46, 0x04, 0x40]);
    let mut rdo = Vec::new();
    emit_kb_load_i64(&mut rdo, 0, kernel_block::FORK_RESULT_OFFSET);
    oom.raw(&rdo);
    oom.local_set(fres);
    oom.raw(&[0x23, 0x00]);
    oom.i32_const(0);
    oom.raw(&[0x36, 0x02, 0x00]);
    oom.local_get(fres);
    oom.raw(&[0x50, 0x04, 0x40]);
    oom.exit_group(0);
    oom.raw(&[0x0b]);
    oom.sys("SYS_wait4", &[Arg::WrapLocalI64(fres), Arg::I64(ws), Arg::I32(0), Arg::I64(0)]);
    oom.drop_top();
    let ok_pid = oom.local_i64();
    oom.local_get(fres);
    oom.i64_const(1);
    oom.raw(&[0x56, 0xad]);
    oom.local_set(ok_pid);
    oom.record_local_i64(ok_pid);
    oom.exit_group(0);
    oom.raw(&[0x05]);
    oom.sys(
        "SYS_mmap",
        &[Arg::I64(0), Arg::U64(86 * PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)],
    );
    oom.local_set(mptr);
    let mut cfo1 = Vec::new();
    emit_call(&mut cfo1, f_fork_o);
    oom.raw(&cfo1);
    oom.local_set(fres);
    oom.record_local_i64(fres);
    oom.raw(&[0x23, 0x00, 0x28, 0x02, 0x00, 0xad]);
    oom.local_set(st);
    oom.record_local_i64(st);
    let mut ldo = Vec::new();
    emit_kb_load_i64(&mut ldo, 0, kernel_block::FRAME_BUF_START_OFFSET);
    oom.raw(&ldo);
    oom.local_set(st);
    oom.record_local_i64(st);
    oom.sys("SYS_munmap", &[Arg::LocalI64(mptr), Arg::U64(86 * PAGE_SIZE)]);
    oom.drop_top();
    let mut cfo2 = Vec::new();
    emit_call(&mut cfo2, f_fork_o);
    oom.raw(&cfo2);
    oom.drop_top();
    oom.raw(&[0x0f, 0x0b]);

    let (oom_out, tight_os) = run_on_os(10 << 20, OomPolicy::Fail, &oom.finish_raw(), "/bin/fb_oom");
    assert_eq!(oom_out.outcome, OsOutcome::Exited(0));
    assert_eq!(
        decode_i64s(&oom_out.stdout),
        vec![Errno::Enomem.to_syscall_ret(), 0, 0, 1],
        "failed first fork must return -ENOMEM with STATE_RUNNING & fb_start=0, then succeed after munmap"
    );
    assert_zero_after_run(&tight_os);
}

#[test]
fn dynamic_image_starts_without_frame_buffer_and_allocates_on_fork() {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut dy = Vec::new();
    push_str(&mut dy, "dylink.0");
    let mut mem_sub = Vec::new();
    for v in [128_u64, 4, 0, 0] {
        push_uleb(&mut mem_sub, v);
    }
    dy.push(1);
    push_uleb(&mut dy, u64::try_from(mem_sub.len()).unwrap_or(0));
    dy.extend_from_slice(&mem_sub);
    push_section(&mut wasm, 0, &dy);

    let mut tgt = Vec::new();
    push_str(&mut tgt, "submilli.target");
    tgt.extend_from_slice(
        &TargetHeader {
            major: 2,
            minor: 0,
            profile: 0,
            flags: TargetHeader::FLAG_FORK_INSTRUMENTED,
        }
        .encode(),
    );
    push_section(&mut wasm, 0, &tgt);

    let sys_names = ["SYS_fork", "SYS_wait4", "SYS_write", "SYS_exit_group"];
    let mut types = Vec::new();
    push_uleb(&mut types, 5);
    for name in sys_names {
        let spec = lookup_by_import_name(name).unwrap_or_else(|| panic!("unknown {name}"));
        types.push(0x60);
        push_uleb(&mut types, u64::try_from(spec.params.len()).unwrap_or(0));
        for s in spec.params {
            types.push(if *s == WasmScalar::I32 { 0x7f } else { 0x7e });
        }
        types.extend_from_slice(&[0x01, 0x7e]);
    }
    types.extend_from_slice(&[0x60, 0x00, 0x00]);
    push_section(&mut wasm, 1, &types);

    let mut imps = Vec::new();
    push_uleb(&mut imps, 9);
    for (m, n, d) in [
        ("env", "memory", vec![0x02, 0x04, 0x01]),
        ("env", "__memory_base", vec![0x03, 0x7e, 0x00]),
        ("env", "__table_base", vec![0x03, 0x7e, 0x00]),
        ("env", "__stack_pointer", vec![0x03, 0x7e, 0x01]),
        ("submilli", "__kernel_block", vec![0x03, 0x7e, 0x01]),
    ] {
        push_str(&mut imps, m);
        push_str(&mut imps, n);
        imps.extend_from_slice(&d);
    }
    for (i, name) in sys_names.iter().enumerate() {
        push_str(&mut imps, "linux");
        push_str(&mut imps, name);
        imps.push(0x00);
        push_uleb(&mut imps, u64::try_from(i).unwrap_or(0));
    }
    push_section(&mut wasm, 2, &imps);
    push_section(&mut wasm, 3, &[1, 4]);

    let mut exps = Vec::new();
    push_uleb(&mut exps, 1);
    push_str(&mut exps, "_start");
    exps.extend_from_slice(&[0x00, 4]);
    push_section(&mut wasm, 7, &exps);

    let mut b = Vec::new();
    b.extend_from_slice(&[0x23, 0x03, 0x28, 0x02, 0]);
    emit_i32(&mut b, 2);
    b.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_kb_load_i64(&mut b, 3, kernel_block::FORK_RESULT_OFFSET);
    b.extend_from_slice(&[0x21, 0x00, 0x23, 0x03]);
    emit_i32(&mut b, 0);
    b.extend_from_slice(&[0x36, 0x02, 0]);
    b.extend_from_slice(&[0x20, 0x00, 0x50, 0x04, 0x40]);
    emit_i32(&mut b, 0);
    emit_call(&mut b, 3);
    b.extend_from_slice(&[0x1a, 0x0b]);
    b.extend_from_slice(&[0x20, 0x00, 0xa7, 0x23, 0x00]);
    emit_i64(&mut b, 40);
    b.push(0x7c);
    emit_i32(&mut b, 0);
    emit_i64(&mut b, 0);
    emit_call(&mut b, 1);
    b.push(0x1a);
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 24);
    b.push(0x7c);
    emit_kb_load_i64(&mut b, 3, kernel_block::FRAME_BUF_START_OFFSET);
    b.extend_from_slice(&[0x37, 0x03, 0]);
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 32);
    b.push(0x7c);
    emit_kb_load_i64(&mut b, 3, kernel_block::FRAME_BUF_END_OFFSET);
    emit_kb_load_i64(&mut b, 3, kernel_block::FRAME_BUF_START_OFFSET);
    b.extend_from_slice(&[0x7d, 0x37, 0x03, 0]);
    emit_i32(&mut b, 1);
    b.extend_from_slice(&[0x23, 0x00]);
    emit_i64(&mut b, 40);
    emit_call(&mut b, 2);
    b.push(0x1a);
    emit_i32(&mut b, 0);
    emit_call(&mut b, 3);
    b.extend_from_slice(&[0x1a, 0x05]);
    for (i, off) in [
        kernel_block::FRAME_BUF_START_OFFSET,
        kernel_block::FRAME_BUF_END_OFFSET,
        kernel_block::FRAME_BUF_TOP_OFFSET,
    ]
    .into_iter()
    .enumerate()
    {
        b.extend_from_slice(&[0x23, 0x00]);
        emit_i64(&mut b, i64::try_from(i).unwrap_or(0) * 8);
        b.push(0x7c);
        emit_kb_load_i64(&mut b, 3, off);
        b.extend_from_slice(&[0x37, 0x03, 0]);
    }
    emit_call(&mut b, 0);
    b.extend_from_slice(&[0x1a, 0x0f, 0x0b]);

    let mut fn_body = vec![1, 1, 0x7e];
    fn_body.extend_from_slice(&b);
    fn_body.push(0x0b);
    let mut code = vec![1];
    push_uleb(&mut code, u64::try_from(fn_body.len()).unwrap_or(0));
    code.extend_from_slice(&fn_body);
    push_section(&mut wasm, 10, &code);
    let wasm = passive_data(&wasm);

    let (out, os) = run_on_os(32 << 20, OomPolicy::default(), &wasm, "/usr/bin/dyn_lazy_fb");
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let vals = decode_i64s(&out.stdout);
    let &[s0, e0, t0, s1, len1] = vals.as_slice() else {
        panic!("expected 5 words, got {vals:?}");
    };
    assert_eq!((s0, e0, t0), (0, 0, 0), "dynamic process must start with zero frame buffer");
    assert!(u64::try_from(s1).is_ok_and(|a| a >= DYN_BASE));
    assert_eq!(u64::try_from(len1).ok(), Some(DEFAULT_FORK_FRAME_BUF_BYTES));
    assert_zero_after_run(&os);
}
