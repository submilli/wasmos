//! M3-07 end-to-end tests: lazy per-thread `fork` frame buffer allocation
//! (`docs/abi.md` §3, §6, §8.1; `docs/arch.md` §7.1; `docs/arch-plan.md` M3-07):
//! - Starting a process and creating worker threads maps zero `ForkFrameBuffer` VMAs and leaves
//!   `frame_buf_{start,end,top} == 0` in every thread's kernel block.
//! - A thread's 512 KiB frame buffer is allocated on its first `fork()`, reused on subsequent
//!   forks, protected from guest `munmap`/`mprotect`, inherited by the forked child (which drops
//!   dead sibling kernel blocks/frame buffers), and freed when the thread exits.
//! - When the frame-buffer allocation itself hits `OomPolicy::Fail`, `SYS_fork` returns `-ENOMEM`
//!   directly with `state == STATE_RUNNING` (no unwind) and recovers once memory is freed.
//! - Dynamic (`dylink.0`) processes likewise start with zero frame buffer and allocate on fork.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, DYN_BASE, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent, VmRunConfig,
    WasmOs, WasmProg, WinSize, kernel_block, linux, push_sleb, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_abi::DEFAULT_FORK_FRAME_BUF_BYTES;
use wasmos_vm::OsOutcome;

const THREAD_CLONE_FLAGS: u64 = linux::CLONE_VM
    | linux::CLONE_FS
    | linux::CLONE_FILES
    | linux::CLONE_SIGHAND
    | linux::CLONE_THREAD
    | linux::CLONE_CHILD_SETTID
    | linux::CLONE_CHILD_CLEARTID;

fn assert_zero_after_run(os: &WasmOs) {
    assert_eq!(os.budget().used(), 0, "budget must return to 0");
    assert_eq!(os.budget().vma_count(), 0, "vma_count must return to 0");
    assert_eq!(os.host().live_address_spaces(), 0, "reservations must drop");
    assert_eq!(os.host().committed_address_space_bytes(), 0, "committed bytes must be 0");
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

fn emit_futex_wait_eq(b: &mut Vec<u8>, f_futex: u32, addr: i64, eq_val: i32) {
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    emit_i64(b, addr);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    emit_i32(b, eq_val);
    b.extend_from_slice(&[0x47, 0x0d, 0x01]);
    emit_i64(b, addr);
    emit_i32(b, 0);
    emit_i32(b, eq_val);
    emit_i64(b, 0);
    emit_i64(b, 0);
    emit_i32(b, 0);
    emit_call(b, f_futex);
    b.extend_from_slice(&[0x1a, 0x0c, 0x00, 0x0b, 0x0b]);
}

fn emit_wait_zero(p: &mut WasmProg, addr: i64, tmp: u32) {
    p.raw(&[0x02, 0x40, 0x03, 0x40]);
    p.i64_const(addr);
    p.raw(&[0x28, 0x02, 0x00]);
    p.local_tee(tmp);
    p.raw(&[0x45, 0x0d, 0x01]);
    p.sys(
        "SYS_futex",
        &[Arg::I64(addr), Arg::I32(0), Arg::LocalI32(tmp), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();
    p.raw(&[0x0c, 0x00, 0x0b, 0x0b]);
}

fn make_tty_cfg(base: BaseImage, exe: &str) -> VmRunConfig {
    VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec![exe.to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: true,
        raw_host_tty: true,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    }
}

async fn wait_until<T>(
    wasm_os: &WasmOs,
    mut pred: impl FnMut(&wasmos_vm::Os) -> Option<T>,
) -> T {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(os) = wasm_os.active_os() {
                if let Some(v) = pred(&os) {
                    return v;
                }
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("observer checkpoint timed out"))
}

#[test]
fn process_start_and_thread_creation_map_no_frame_buffer_until_first_fork() {
    const N_WORKERS: i64 = 4;
    let mut p = WasmProg::new()
        .with_mem_pages(10)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let tty_buf = p.scratch(8);
    let boot = p.scratch(32 * 4); // slot i: [0]=worker_id (0..3)
    let ctids = p.scratch(8 * 4);
    let stacks = p.scratch(4096 * 4);
    let gate_fork = p.scratch(8); // 0 -> wait, 1 -> worker 0 forks
    let gate_exit = p.scratch(8); // 0 -> wait, 1 -> workers exit
    let pipe_child = p.scratch(8); // fds 3, 4: child waits until parent releases
    let wstatus = p.scratch(8);
    let report = p.scratch(8 * 16); // [0..3]=main kb, [3..15]=workers pre-fork kb, [15]=w0 post-fork fb_start

    let f_futex = p.import_sys("SYS_futex");
    let f_fork = p.import_sys("SYS_fork");
    let f_read = p.import_sys("SYS_read");
    let f_wait4 = p.import_sys("SYS_wait4");
    let f_exit = p.import_sys("SYS_exit");
    let f_exit_group = p.import_sys("SYS_exit_group");
    let _ = p.import_sys("SYS_pipe2");
    let _ = p.import_sys("SYS_thread_clone");
    let _ = p.import_sys("SYS_close");

    // Worker `__submilli_thread_start(boot_ptr)`:
    // Local 1 = fork_res (i64), Local 2 = worker_id (i64)
    let mut th = Vec::new();
    // Rewind check: if kb.state == 2 -> read fork_result, clear state, branch to child/parent
    th.extend_from_slice(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    emit_i32(&mut th, 2);
    th.extend_from_slice(&[0x46, 0x04, 0x40]);
    emit_kb_load_i64(&mut th, 0, kernel_block::FORK_RESULT_OFFSET);
    th.extend_from_slice(&[0x21, 0x01, 0x23, 0x00]);
    emit_i32(&mut th, 0);
    th.extend_from_slice(&[0x36, 0x02, 0x00]);
    // If child (fork_res == 0): block on pipe_child[0] (fd 3) until parent closes fd 4, then exit_group(0)
    th.extend_from_slice(&[0x20, 0x01, 0x50, 0x04, 0x40]);
    emit_i32(&mut th, 3);
    emit_i64(&mut th, tty_buf);
    emit_i64(&mut th, 1);
    emit_call(&mut th, f_read);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit_group);
    th.extend_from_slice(&[0x1a, 0x05]);
    // Parent worker 0 post-fork: store its new kb.frame_buf_start in report[15], wait on gate_exit,
    // wait4 child, exit(0).
    emit_i64(&mut th, report.saturating_add(15 * 8));
    emit_kb_load_i64(&mut th, 0, kernel_block::FRAME_BUF_START_OFFSET);
    th.extend_from_slice(&[0x37, 0x03, 0x00]);
    emit_futex_wait_eq(&mut th, f_futex, gate_exit, 0);
    th.extend_from_slice(&[0x20, 0x01, 0xa7]);
    emit_i64(&mut th, wstatus);
    emit_i32(&mut th, 0);
    emit_i64(&mut th, 0);
    emit_call(&mut th, f_wait4);
    th.push(0x1a);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b, 0x05]);

    // Normal entry: worker_id = *(i64*)boot_ptr; record pre-fork frame_buf_{start,end,top}.
    th.extend_from_slice(&[0x20, 0x00, 0x29, 0x03, 0x00, 0x21, 0x02]);
    for (fi, off) in [
        kernel_block::FRAME_BUF_START_OFFSET,
        kernel_block::FRAME_BUF_END_OFFSET,
        kernel_block::FRAME_BUF_TOP_OFFSET,
    ]
    .into_iter()
    .enumerate()
    {
        // addr = report + 24 + (worker_id * 3 + fi) * 8
        emit_i64(&mut th, report.saturating_add(24).saturating_add(i64::try_from(fi).unwrap_or(0) * 8));
        th.extend_from_slice(&[0x20, 0x02]);
        emit_i64(&mut th, 24);
        th.extend_from_slice(&[0x7e, 0x7c]);
        emit_kb_load_i64(&mut th, 0, off);
        th.extend_from_slice(&[0x37, 0x03, 0x00]);
    }
    // Wait on gate_fork (worker 0 will fork; workers 1..3 wait on gate_exit and exit).
    emit_futex_wait_eq(&mut th, f_futex, gate_fork, 0);
    th.extend_from_slice(&[0x20, 0x02, 0x50, 0x04, 0x40]);
    emit_call(&mut th, f_fork);
    th.extend_from_slice(&[0x1a, 0x0f, 0x0b]);
    emit_futex_wait_eq(&mut th, f_futex, gate_exit, 0);
    emit_i32(&mut th, 0);
    emit_call(&mut th, f_exit);
    th.extend_from_slice(&[0x1a, 0x0b]);
    let _ = p.add_exported_func("__submilli_thread_start", &[0x7e], &[], &[(2, 0x7e)], th);

    // Main thread: record its own pre-fork frame_buf_{start,end,top} into report[0..3].
    for (fi, off) in [
        kernel_block::FRAME_BUF_START_OFFSET,
        kernel_block::FRAME_BUF_END_OFFSET,
        kernel_block::FRAME_BUF_TOP_OFFSET,
    ]
    .into_iter()
    .enumerate()
    {
        p.i64_const(report.saturating_add(i64::try_from(fi).unwrap_or(0) * 8));
        let mut ld = Vec::new();
        emit_kb_load_i64(&mut ld, 0, off);
        p.raw(&ld);
        p.raw(&[0x37, 0x03, 0x00]);
    }
    p.sys("SYS_pipe2", &[Arg::I64(pipe_child), Arg::I32(0)]);
    p.drop_top();

    // Checkpoint 1: main thread alone, paused on TTY read.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    // Spawn 4 worker threads.
    for slot in 0..N_WORKERS {
        let b = boot.saturating_add(slot.saturating_mul(32));
        let c = ctids.saturating_add(slot.saturating_mul(8));
        let sp = stacks.saturating_add(slot.saturating_add(1).saturating_mul(4096)) & !15;
        p.store_i64_at(b, slot);
        p.store_i32_at(c, 1);
        p.sys(
            "SYS_thread_clone",
            &[Arg::U64(THREAD_CLONE_FLAGS), Arg::I64(sp), Arg::I64(0), Arg::I64(b), Arg::I64(c)],
        );
        p.drop_top();
    }

    // Checkpoint 2: all 5 threads live, zero forks yet.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    // Release gate_fork so worker 0 forks; Checkpoint 3 pauses until observer verifies parent+child.
    p.store_i32_at(gate_fork, 1);
    p.sys(
        "SYS_futex",
        &[Arg::I64(gate_fork), Arg::I32(1), Arg::I32(4), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();

    // Release child pipe and all 4 workers, then join all 4 workers.
    p.sys("SYS_write", &[Arg::I32(4), Arg::I64(tty_buf), Arg::I64(1)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.store_i32_at(gate_exit, 1);
    p.sys(
        "SYS_futex",
        &[Arg::I64(gate_exit), Arg::I32(1), Arg::I32(4), Arg::I64(0), Arg::I64(0), Arg::I32(0)],
    );
    p.drop_top();
    let tmp = p.local_i32();
    for slot in 0..N_WORKERS {
        emit_wait_zero(&mut p, ctids.saturating_add(slot.saturating_mul(8)), tmp);
    }

    // Checkpoint 4: all 4 workers exited; main thread verifies everything in report.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    // Assert report[0..15] are all 0 (no thread saw a frame buffer before fork) and report[15] >= DYN_BASE.
    for slot in 0..15_i64 {
        p.load_i64_at(report.saturating_add(slot.saturating_mul(8)));
        p.raw(&[0x42, 0x00, 0x52, 0x04, 0x40]);
        p.exit_group(i32::try_from(20 + slot).unwrap_or(99));
        p.raw(&[0x0b]);
    }
    p.load_i64_at(report.saturating_add(15 * 8));
    p.i64_const(i64::try_from(DYN_BASE).unwrap_or(0));
    p.raw(&[0x54, 0x04, 0x40]);
    p.exit_group(40);
    p.raw(&[0x0b]);
    p.exit_group(0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/lazy_fb", 0o755, p.finish_raw());
    let wasm_os = Arc::new(WasmOs::new(32 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("rt: {e}"));
    let obs_os = Arc::clone(&wasm_os);

    let out = rt.block_on(async {
        let obs = tokio::spawn(async move {
            // Checkpoint 1: main thread alone -> zero ForkFrameBuffer VMAs.
            let c1_mm = wait_until(&obs_os, |os| {
                let k = os.lock_kernel().ok()?;
                if k.threads.len() != 1 || !k.threads.get(&1)?.is_waiting_on(&k.tty_wq) {
                    return None;
                }
                let p1 = k.processes.get(&1)?;
                assert_eq!(k.threads.get(&1)?.frame_buf_addr, None);
                assert_eq!(p1.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count(), 0);
                let host = os.process_address_space(1)?;
                assert_eq!(host.committed_bytes, p1.mm.committed_bytes().saturating_add(PAGE_SIZE));
                Some(p1.mm.committed_bytes())
            })
            .await;
            let _ = in_tx.send(VmInputEvent::Input(b"1\n".to_vec()));

            // Checkpoint 2: 5 live threads (1 main + 4 workers) -> still ZERO ForkFrameBuffer VMAs;
            // committed memory grew by exactly 4 * PAGE_SIZE (4 kernel blocks, no 512 KiB buffers).
            wait_until(&obs_os, |os| {
                let k = os.lock_kernel().ok()?;
                if k.threads.len() != 5 || !k.threads.get(&1)?.is_waiting_on(&k.tty_wq) {
                    return None;
                }
                let p1 = k.processes.get(&1)?;
                for t in k.threads.values() {
                    assert_eq!(t.frame_buf_addr, None, "tid {} must have no frame buffer", t.tid);
                }
                assert_eq!(p1.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count(), 0);
                assert_eq!(
                    p1.mm.committed_bytes(),
                    c1_mm.saturating_add(4 * PAGE_SIZE),
                    "4 threads must add 4 kernel-block pages only, not 4 * 512 KiB frame buffers"
                );
                let host = os.process_address_space(1)?;
                assert_eq!(host.committed_bytes, p1.mm.committed_bytes().saturating_add(PAGE_SIZE));
                Some(())
            })
            .await;
            let _ = in_tx.send(VmInputEvent::Input(b"2\n".to_vec()));

            // Checkpoint 3: worker 0 forked -> parent has 1 ForkFrameBuffer VMA (only worker 0),
            // child has 1 ForkFrameBuffer VMA and 1 KernelBlock VMA (all 4 dead siblings dropped).
            wait_until(&obs_os, |os| {
                let k = os.lock_kernel().ok()?;
                let cpid = k.processes.keys().copied().find(|&pid| pid != 1)?;
                if !k.threads.get(&1)?.is_waiting_on(&k.tty_wq) {
                    return None;
                }
                let c_blocked = k
                    .threads
                    .get(&cpid)
                    .is_some_and(|t| k.pipes.values().any(|pipe| t.is_waiting_on(&pipe.read_wq)));
                if !c_blocked {
                    return None;
                }
                let p1 = k.processes.get(&1)?;
                let pc = k.processes.get(&cpid)?;
                let fb_threads: Vec<i32> = k
                    .threads
                    .values()
                    .filter(|t| t.pid == 1 && t.frame_buf_addr.is_some())
                    .map(|t| t.tid)
                    .collect();
                assert_eq!(fb_threads.len(), 1, "only the forking worker gets a frame buffer");
                let fb_addr = k.threads.get(fb_threads.first()?)?.frame_buf_addr?;
                assert_eq!(p1.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count(), 1);
                assert_eq!(
                    p1.mm.committed_bytes(),
                    c1_mm
                        .saturating_add(4 * PAGE_SIZE)
                        .saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES)
                );
                assert_eq!(k.threads.get(&cpid)?.frame_buf_addr, Some(fb_addr));
                assert_eq!(pc.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count(), 1);
                assert_eq!(
                    pc.mm.committed_bytes(),
                    c1_mm.saturating_add(DEFAULT_FORK_FRAME_BUF_BYTES),
                    "child must drop all 4 dead sibling kernel blocks and keep only its own KB + FB"
                );
                let p_host = os.process_address_space(1)?;
                let c_host = os.process_address_space(cpid)?;
                assert_eq!(p_host.committed_bytes, p1.mm.committed_bytes().saturating_add(PAGE_SIZE));
                assert_eq!(c_host.committed_bytes, pc.mm.committed_bytes().saturating_add(PAGE_SIZE));
                Some(())
            })
            .await;
            let _ = in_tx.send(VmInputEvent::Input(b"3\n".to_vec()));

            // Checkpoint 4: all 4 workers exited -> worker 0's 512 KiB FB and all 4 worker KBs freed.
            wait_until(&obs_os, |os| {
                let k = os.lock_kernel().ok()?;
                if k.threads.len() != 1
                    || k.processes.len() != 1
                    || !k.threads.get(&1)?.is_waiting_on(&k.tty_wq)
                {
                    return None;
                }
                let p1 = k.processes.get(&1)?;
                assert_eq!(p1.mm.iter_vmas().filter(|v| v.is_fork_frame_buffer()).count(), 0);
                assert_eq!(p1.mm.committed_bytes(), c1_mm);
                let host = os.process_address_space(1)?;
                assert_eq!(host.committed_bytes, c1_mm.saturating_add(PAGE_SIZE));
                Some(())
            })
            .await;
            let _ = in_tx.send(VmInputEvent::Input(b"4\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });
        let res = wasm_os
            .run_vm(make_tty_cfg(base, "/bin/lazy_fb"), Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm failed: {e:?}"));
        obs.await.unwrap_or_else(|e| panic!("observer join: {e}"));
        res
    });

    assert_eq!(out.outcome, OsOutcome::Exited(0), "exit_code={}", out.exit_code);
    assert_zero_after_run(&wasm_os);
}
