//! M3-06 end-to-end tests: fork by VMA, private-only copy after budget check, and failure rewind
//! (`docs/arch.md` §6.2–§6.4, §7.1; `docs/arch-plan.md` M3-06):
//! - Under `OomPolicy::Fail`, a `fork` that cannot fit returns `-ENOMEM` to the caller, keeps the
//!   parent and OS alive, and succeeds once memory is released.
//! - Under default `OomPolicy::KillOs`, a `fork` hitting the per-OS VMA cap returns `-ENOMEM` to
//!   the caller and the OS continues.
//! - `MADV_DONTFORK`, uncommitted `PROT_NONE`, `MADV_WIPEONFORK` (RW and `PROT_NONE`), and sparse
//!   high-address mappings are handled strictly by VMA: `MADV_DONTFORK` and uncommitted `PROT_NONE`
//!   are never charged, backed, or copied, and child committed hostmem bytes match `child_mm`
//!   exactly.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent, VmRunConfig,
    WasmOs, WasmProg, WinSize, decode_i64s, kernel_block, linux, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_vm::{OomPolicy, OsOutcome, RunOutput};

const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
const PAT_SENTINEL: i64 = 0x1122_3344_5566_7788;
const PAT_DONTFORK: i64 = 0x2233_4455_6677_8899;
const PAT_WIPE_RW: i64 = 0x3344_5566_7788_99AA;
const PAT_WIPE_NONE: i64 = 0x4455_6677_8899_AABB;
const PAT_SPARSE_HI: i64 = 0x55AA_55AA_1122_3344;
const SPARSE_HI_ADDR: i64 = 0x1_0000_0000; // 4 GiB inside 16 GiB TASK_SIZE

fn run_on_os(os: &WasmOs, wasm: &[u8], name: &str) -> RunOutput {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    rt.block_on(os.run_command(wasm, &[name], &[], b""))
        .unwrap_or_else(|e| panic!("run_command({name}) failed: {e:?}"))
}

fn assert_zero_after_run(os: &WasmOs) {
    assert_eq!(os.budget().used(), 0, "budget must return to 0 after run");
    assert_eq!(os.budget().vma_count(), 0, "vma_count must return to 0 after run");
    assert_eq!(os.host().live_address_spaces(), 0, "all hostmem reservations must drop");
    assert_eq!(os.host().committed_address_space_bytes(), 0, "committed hostmem bytes must be 0");
}

fn emit_call(p: &mut WasmProg, fn_idx: u32) {
    let mut call = vec![0x10];
    push_uleb(&mut call, u64::from(fn_idx));
    p.raw(&call);
}

fn emit_read_fork_result_and_clear(p: &mut WasmProg, out_local: u32) {
    p.raw(&[0x23, 0x00, 0x29, 0x03]);
    let mut off = Vec::new();
    push_uleb(&mut off, kernel_block::FORK_RESULT_OFFSET);
    p.raw(&off);
    p.local_set(out_local);
    p.raw(&[0x23, 0x00]);
    p.i32_const(0);
    p.raw(&[0x36, 0x02, 0x00]);
}

/// Builds a two-phase static program:
/// - Phase 0: runs `setup`, sets `phase=1`, and calls `SYS_fork` (expected `-ENOMEM`).
/// - Phase 1 rewind: records Fork #1 result, runs `release`, sets `phase=2`, and forks again.
/// - Phase 2 rewind: child verifies `sentinel_slot` and exits 0; parent reaps child, records
///   `(child_pid > 1)`, `wstatus`, and `sentinel_slot`, then exits 0.
fn build_two_phase_fork_recovery(
    setup: impl FnOnce(&mut WasmProg, i64),
    release: impl FnOnce(&mut WasmProg, i64),
) -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let phase_slot = p.scratch(8);
    let sentinel_slot = p.scratch(8);
    let saved_addr = p.scratch(8);
    let wstatus = p.scratch(8);

    let f_fork = p.import_sys("SYS_fork");
    let _ = p.import_sys("SYS_wait4");
    let fork_res = p.local_i64();
    let cur_phase = p.local_i64();

    // if kernel_block.state == STATE_REWINDING (2)
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(2);
    p.raw(&[0x46, 0x04, 0x40]);
    emit_read_fork_result_and_clear(&mut p, fork_res);

    p.load_i64_at(phase_slot);
    p.local_set(cur_phase);
    p.local_get(cur_phase);
    p.i64_const(1);
    p.raw(&[0x51, 0x04, 0x40]);
    p.record_local_i64(fork_res);
    release(&mut p, saved_addr);
    p.store_i64_at(phase_slot, 2);
    emit_call(&mut p, f_fork);
    p.drop_top();
    p.raw(&[0x0f, 0x05]);

    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.load_i64_at(sentinel_slot);
    p.i64_const(PAT_SENTINEL);
    p.raw(&[0x52, 0x04, 0x40]);
    p.exit_group(42);
    p.raw(&[0x0b]);
    p.exit_group(0);
    p.raw(&[0x0b]);

    p.sys(
        "SYS_wait4",
        &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)],
    );
    p.drop_top();
    let ok_pid = p.local_i64();
    p.local_get(fork_res);
    p.i64_const(1);
    p.raw(&[0x56, 0xad]);
    p.local_set(ok_pid);
    p.record_local_i64(ok_pid);
    let ws_val = p.local_i64();
    p.load_i32_sext_at(wstatus);
    p.local_set(ws_val);
    p.record_local_i64(ws_val);
    let sent_val = p.local_i64();
    p.load_i64_at(sentinel_slot);
    p.local_set(sent_val);
    p.record_local_i64(sent_val);
    p.exit_group(0);
    p.raw(&[0x0b, 0x05]);

    p.store_i64_at(sentinel_slot, PAT_SENTINEL);
    setup(&mut p, saved_addr);
    p.store_i64_at(phase_slot, 1);
    emit_call(&mut p, f_fork);
    p.drop_top();
    p.raw(&[0x0f, 0x0b]);

    p.finish_raw()
}

#[test]
fn fork_enomem_rewinds_parent_and_recovers_after_munmap() {
    let wasm = build_two_phase_fork_recovery(
        |p, saved_addr| {
            let m = p.local_i64();
            p.sys(
                "SYS_mmap",
                &[Arg::I64(0), Arg::U64(2 << 20), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)],
            );
            p.local_set(m);
            p.store_local_i64_at(saved_addr, m);
        },
        |p, saved_addr| {
            let m = p.local_i64();
            p.load_i64_at(saved_addr);
            p.local_set(m);
            p.sys("SYS_munmap", &[Arg::LocalI64(m), Arg::U64(2 << 20)]);
            p.drop_top();
        },
    );

    let os = WasmOs::new(4 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
        .with_oom_policy(OomPolicy::Fail);
    let out = run_on_os(&os, &wasm, "/bin/fork_oom_recover");
    assert_eq!(out.outcome, OsOutcome::Exited(0));
    assert_eq!(out.exit_code, 0);
    assert!(out.oom_count >= 1, "oom counter must record failed fork");
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![Errno::Enomem.to_syscall_ret(), 1, 0, PAT_SENTINEL],
        "first fork must return -ENOMEM, second fork must succeed after munmap"
    );
    assert_zero_after_run(&os);
}

#[test]
fn fork_hitting_vma_cap_under_default_kill_os_returns_enomem_and_continues() {
    const VMA_COUNT: i64 = 10;
    let wasm = build_two_phase_fork_recovery(
        |p, saved_addr| {
            let i = p.local_i64();
            let first = p.local_i64();
            p.i64_const(0);
            p.local_set(i);
            p.i64_const(0);
            p.local_set(first);
            p.raw(&[0x02, 0x40, 0x03, 0x40]);
            p.local_get(i);
            p.i64_const(VMA_COUNT);
            p.raw(&[0x55, 0x0d, 0x01]);
            let prot_i32 = p.local_i32();
            p.local_get(i);
            p.i64_const(1);
            p.raw(&[0x83, 0xa7]);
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
            p.local_get(i);
            p.raw(&[0x50, 0x04, 0x40]);
            p.local_get(r);
            p.local_set(first);
            p.raw(&[0x0b]);
            p.local_get(i);
            p.i64_const(1);
            p.raw(&[0x7c]);
            p.local_set(i);
            p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
            p.store_local_i64_at(saved_addr, first);
        },
        |p, saved_addr| {
            let first = p.local_i64();
            p.load_i64_at(saved_addr);
            p.local_set(first);
            p.sys(
                "SYS_munmap",
                &[Arg::LocalI64(first), Arg::U64(PAGE_SIZE.saturating_mul(10))],
            );
            p.drop_top();
        },
    );

    let os = WasmOs::new(8 << 20)
        .unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"))
        .with_max_vmas(18);
    assert_eq!(os.oom_policy(), OomPolicy::KillOs);
    let out = run_on_os(&os, &wasm, "/bin/fork_vma_cap");
    assert_eq!(out.outcome, OsOutcome::Exited(0), "VMA cap on fork must not kill OS");
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![Errno::Enomem.to_syscall_ret(), 1, 0, PAT_SENTINEL]
    );
    assert_zero_after_run(&os);
}

#[test]
fn fork_by_vma_skips_dontfork_and_prot_none_and_copies_sparse_high_address() {
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let slot_df = p.scratch(8);
    let slot_wrw = p.scratch(8);
    let slot_wnone = p.scratch(8);
    let pipe_report = p.scratch(8); // fds 3, 4
    let pipe_gate = p.scratch(8); // fds 5, 6
    let tty_buf = p.scratch(8);
    let child_buf = p.scratch(40);
    let wstatus = p.scratch(8);

    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_close");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_madvise");
    let _ = p.import_sys("SYS_mprotect");

    let fork_res = p.fork_after(|p| {
        let df = p.local_i64();
        p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(40 * PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)]);
        p.local_set(df);
        p.store_local_i64_at(slot_df, df);
        p.local_get(df);
        p.i64_const(PAT_DONTFORK);
        p.raw(&[0x37, 0x03, 0x00]);
        p.sys("SYS_madvise", &[Arg::LocalI64(df), Arg::U64(40 * PAGE_SIZE), Arg::I32(linux::MADV_DONTFORK)]);
        p.drop_top();

        // 64 MiB uncommitted PROT_NONE reservation (12x+ the 5 MiB OS limit).
        p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(64 << 20), Arg::I32(linux::PROT_NONE), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)]);
        p.drop_top();

        // MADV_WIPEONFORK RW page (must be fresh zeros in child without copying parent bytes).
        let wrw = p.local_i64();
        p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)]);
        p.local_set(wrw);
        p.store_local_i64_at(slot_wrw, wrw);
        p.local_get(wrw);
        p.i64_const(PAT_WIPE_RW);
        p.raw(&[0x37, 0x03, 0x00]);
        p.sys("SYS_madvise", &[Arg::LocalI64(wrw), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_WIPEONFORK)]);
        p.drop_top();

        // MADV_WIPEONFORK PROT_NONE page (committed in parent, uncommitted & zero in child).
        let wnone = p.local_i64();
        p.sys("SYS_mmap", &[Arg::I64(0), Arg::U64(PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON), Arg::I32(-1), Arg::I64(0)]);
        p.local_set(wnone);
        p.store_local_i64_at(slot_wnone, wnone);
        p.local_get(wnone);
        p.i64_const(PAT_WIPE_NONE);
        p.raw(&[0x37, 0x03, 0x00]);
        p.sys("SYS_mprotect", &[Arg::LocalI64(wnone), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_NONE)]);
        p.drop_top();
        p.sys("SYS_madvise", &[Arg::LocalI64(wnone), Arg::U64(PAGE_SIZE), Arg::I32(linux::MADV_WIPEONFORK)]);
        p.drop_top();

        // High sparse MAP_FIXED page at 4 GiB, then made RO.
        p.sys("SYS_mmap", &[Arg::I64(SPARSE_HI_ADDR), Arg::U64(PAGE_SIZE), Arg::I32(RW), Arg::I32(ANON | linux::MAP_FIXED), Arg::I32(-1), Arg::I64(0)]);
        p.drop_top();
        p.store_i64_at(SPARSE_HI_ADDR, PAT_SPARSE_HI);
        p.sys("SYS_mprotect", &[Arg::I64(SPARSE_HI_ADDR), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);
        p.drop_top();

        p.sys("SYS_pipe2", &[Arg::I64(pipe_report), Arg::I32(0)]);
        p.drop_top();
        p.sys("SYS_pipe2", &[Arg::I64(pipe_gate), Arg::I32(0)]);
        p.drop_top();
    });

    p.in_child(fork_res, |p| {
        p.sys("SYS_close", &[Arg::I32(3)]);
        p.drop_top();
        p.sys("SYS_close", &[Arg::I32(6)]);
        p.drop_top();
        p.sys("SYS_read", &[Arg::I32(5), Arg::I64(tty_buf), Arg::I64(1)]);
        p.drop_top();

        let (df, wrw, wnone) = (p.local_i64(), p.local_i64(), p.local_i64());
        p.load_i64_at(slot_df);
        p.local_set(df);
        p.load_i64_at(slot_wrw);
        p.local_set(wrw);
        p.load_i64_at(slot_wnone);
        p.local_set(wnone);

        p.i64_const(child_buf);
        p.local_get(wrw);
        p.raw(&[0x29, 0x03, 0x00, 0x37, 0x03, 0x00]);
        p.i64_const(child_buf.saturating_add(8));
        p.load_i64_at(SPARSE_HI_ADDR);
        p.raw(&[0x37, 0x03, 0x00]);
        let df_ret = p.local_i64();
        p.sys("SYS_write", &[Arg::I32(4), Arg::LocalI64(df), Arg::I64(8)]);
        p.local_set(df_ret);
        p.store_local_i64_at(child_buf.saturating_add(16), df_ret);
        let wn_ret = p.local_i64();
        p.sys("SYS_write", &[Arg::I32(4), Arg::LocalI64(wnone), Arg::I64(8)]);
        p.local_set(wn_ret);
        p.store_local_i64_at(child_buf.saturating_add(24), wn_ret);
        p.sys("SYS_mprotect", &[Arg::LocalI64(wnone), Arg::U64(PAGE_SIZE), Arg::I32(linux::PROT_READ)]);
        p.drop_top();
        p.i64_const(child_buf.saturating_add(32));
        p.local_get(wnone);
        p.raw(&[0x29, 0x03, 0x00, 0x37, 0x03, 0x00]);
        p.sys("SYS_write", &[Arg::I32(4), Arg::I64(child_buf), Arg::I64(40)]);
        p.drop_top();
    });

    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(5)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(6)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(child_buf), Arg::I64(40)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::WrapLocalI64(fork_res), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.write_stdout(child_buf, 40);
    let (p_df, p_wrw) = (p.local_i64(), p.local_i64());
    p.load_i64_at(slot_df);
    p.raw(&[0x29, 0x03, 0x00]);
    p.local_set(p_df);
    p.record_local_i64(p_df);
    p.load_i64_at(slot_wrw);
    p.raw(&[0x29, 0x03, 0x00]);
    p.local_set(p_wrw);
    p.record_local_i64(p_wrw);
    p.exit_group(0);

    // 5 MiB (80 pages): parent + child without MADV_DONTFORK (~75 pages) fits cleanly;
    // copying the 40-page (2.5 MiB) MADV_DONTFORK region would exceed 5 MiB and OOM-kill.
    let mut base = BaseImage::new();
    base.insert_file("/bin/fork_vma_sel", 0o755, p.finish_raw());
    let wasm_os = Arc::new(WasmOs::new(5 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/fork_vma_sel".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(20), async {
            let observer = tokio::spawn(async move {
                loop {
                    if let Some(os) = driver_os.active_os() {
                        let ready = {
                            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
                            let cpid = k.processes.keys().copied().find(|&pid| pid != 1);
                            let p_tty = k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq));
                            let c_pipe = cpid.is_some_and(|cp| {
                                k.threads.get(&cp).is_some_and(|t| {
                                    k.pipes.values().any(|pipe| t.is_waiting_on(&pipe.read_wq))
                                })
                            });
                            if p_tty && c_pipe {
                                cpid.and_then(|cp| {
                                    Some((
                                        cp,
                                        k.processes.get(&1)?.mm.committed_bytes(),
                                        k.processes.get(&cp)?.mm.committed_bytes(),
                                    ))
                                })
                            } else {
                                None
                            }
                        };
                        if let Some((cpid, p_mm, c_mm)) = ready {
                            let p_host = os
                                .process_address_space(1)
                                .unwrap_or_else(|| panic!("parent reservation"));
                            let c_host = os
                                .process_address_space(cpid)
                                .unwrap_or_else(|| panic!("child reservation"));
                            assert_eq!(p_host.committed_bytes, p_mm.saturating_add(PAGE_SIZE));
                            assert_eq!(c_host.committed_bytes, c_mm.saturating_add(PAGE_SIZE));
                            assert_eq!(
                                p_mm.saturating_sub(c_mm),
                                41 * PAGE_SIZE,
                                "child must drop MADV_DONTFORK (40p) + wipeonfork PROT_NONE (1p)"
                            );
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let _ = in_tx.send(VmInputEvent::Input(b"go\n".to_vec()));
                let _ = in_tx.send(VmInputEvent::Eof);
            });
            let res = wasm_os
                .run_vm(cfg, Some(in_rx), None)
                .await
                .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
            observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
            res
        })
        .await
        .unwrap_or_else(|_| panic!("fork_by_vma test timed out"))
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0));
    let efault = Errno::Efault.to_syscall_ret();
    let tail = out.stdout.get(out.stdout.len().saturating_sub(56)..).unwrap_or(&[]);
    assert_eq!(
        decode_i64s(tail),
        vec![0, PAT_SPARSE_HI, efault, efault, 0, PAT_DONTFORK, PAT_WIPE_RW]
    );
    assert_zero_after_run(&wasm_os);
}
