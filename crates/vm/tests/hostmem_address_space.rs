//! M3-02 end-to-end tests: every process memory is a `hostmem` reservation of `TASK_SIZE`
//! bytes, committed only as far as the process has grown, and unmapped with its `Store`
//! (`docs/arch.md` §6.1, §6.2, I8).

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent, VmRunConfig, WasmOs,
    WasmProg, WinSize, kernel_block, linux, push_uleb,
};
use tokio::sync::mpsc;
use wasmos_vm::{AddressSpaceStats, DEFAULT_TASK_SIZE, Os};

const INIT_PAGES: u64 = 16;
const MMAP_PAGES: u64 = 64;

/// PID 1 forks PID 2, which blocks on a pipe. PID 1 then stops on the TTY three times: with both
/// processes alive, after mapping `MMAP_PAGES` more pages, and after reaping PID 2.
fn build_parent_wasm() -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_mem_pages(INIT_PAGES)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let pipe = p.scratch(8);
    let tty_buf = p.scratch(8);
    let wstatus = p.scratch(8);
    let f_fork = p.import_sys("SYS_fork");
    let fork_res = p.local_i64();

    // if kernel_block.state == STATE_REWINDING { fork_res = kernel_block.fork_result; state = 0 }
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
    // else { pipe2(); fork(); if kernel_block.state == STATE_UNWINDING { return } }
    p.raw(&[0x05]);
    p.sys("SYS_pipe2", &[Arg::I64(pipe), Arg::I32(0)]);
    p.drop_top();
    let mut call_fork = vec![0x10];
    push_uleb(&mut call_fork, u64::from(f_fork));
    p.raw(&call_fork);
    p.drop_top();
    p.raw(&[0x23, 0x00, 0x28, 0x02, 0x00]);
    p.i32_const(1);
    p.raw(&[0x46, 0x04, 0x40, 0x0f, 0x0b, 0x0b]);

    // Forked child: close the write end, block on the read end until PID 1 closes its copy.
    p.local_get(fork_res);
    p.raw(&[0x50, 0x04, 0x40]);
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(3), Arg::I64(tty_buf), Arg::I64(1)]);
    p.drop_top();
    p.exit_group(0);
    // Parent.
    p.raw(&[0x05]);
    p.sys("SYS_close", &[Arg::I32(3)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    let mapped = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::U64(MMAP_PAGES.saturating_mul(PAGE_SIZE)),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_PRIVATE | linux::MAP_ANONYMOUS),
            Arg::I32(-1),
            Arg::I64(0),
        ],
    );
    p.local_set(mapped);
    // Touch the last byte of the new mapping: it must be committed, not merely reserved.
    p.local_get(mapped);
    p.u64_const(MMAP_PAGES.saturating_mul(PAGE_SIZE).saturating_sub(8));
    p.raw(&[0x7c]);
    p.i64_const(0x5A5A_5A5A);
    p.raw(&[0x37, 0x00, 0x00]);
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.sys("SYS_close", &[Arg::I32(4)]);
    p.drop_top();
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(wstatus), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
    p.drop_top();
    p.exit_group(0);
    p.raw(&[0x0b]);
    p.finish_raw()
}

fn stats(os: &Os, pid: i32) -> AddressSpaceStats {
    os.process_address_space(pid)
        .unwrap_or_else(|| panic!("pid {pid} has no hostmem reservation"))
}

fn assert_task_sized(s: AddressSpaceStats, task_size: u64) {
    assert_eq!(s.reserved_bytes, task_size, "the whole TASK_SIZE is reserved");
    assert_eq!(s.page_bytes, PAGE_SIZE);
    assert!(s.guard_bytes > 0, "a guard follows the reservation");
    assert_eq!(s.committed_bytes % PAGE_SIZE, 0);
    assert!(s.committed_bytes >= INIT_PAGES.saturating_mul(PAGE_SIZE));
    assert!(
        s.committed_bytes < task_size / 4,
        "only what the process uses is committed ({} of {task_size})",
        s.committed_bytes
    );
}

/// Waits until PID 1 is blocked on the TTY and `cond` holds, then returns.
async fn wait_for_tty_stop(os: &Os, cond: impl Fn(&wasmos_kernel::state::KernelState) -> bool) {
    loop {
        {
            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
            if k.threads.get(&1).is_some_and(|t| t.is_waiting_on(&k.tty_wq)) && cond(&k) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn run_scenario(wasm_os: Arc<WasmOs>, task_size: u64) {
    assert_eq!(wasm_os.task_size(), task_size);
    assert_eq!(wasm_os.host().live_address_spaces(), 0);

    let mut base = BaseImage::new();
    base.insert_file("/bin/parent", 0o755, build_parent_wasm());
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/parent".to_string()],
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
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    let driver_os = Arc::clone(&wasm_os);
    let out = rt.block_on(async {
        let observer = tokio::spawn(async move {
            let os = loop {
                if let Some(os) = driver_os.active_os() {
                    break os;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            };
            let host = Arc::clone(driver_os.host());

            // Stage 1: PID 1 and its forked child are alive.
            wait_for_tty_stop(&os, |k| {
                k.threads
                    .get(&2)
                    .is_some_and(|t| k.pipes.values().any(|p| t.is_waiting_on(&p.read_wq)))
            })
            .await;
            let (parent, child) = (stats(&os, 1), stats(&os, 2));
            assert_task_sized(parent, task_size);
            assert_task_sized(child, task_size);
            assert_eq!(
                child.committed_bytes, parent.committed_bytes,
                "a forked child starts with as much committed as its parent had"
            );
            assert_eq!(host.live_address_spaces(), 2, "one reservation per process");
            assert_eq!(
                host.committed_address_space_bytes(),
                parent.committed_bytes.saturating_add(child.committed_bytes)
            );
            assert!(os.budget().used() >= host.committed_address_space_bytes());
            assert_eq!(os.process_address_space(3), None);

            // Stage 2: PID 1 mapped and touched more memory. Only its reservation grew.
            let _ = in_tx.send(VmInputEvent::Input(b"a\n".to_vec()));
            wait_for_tty_stop(&os, |_| stats(&os, 1).committed_bytes > parent.committed_bytes).await;
            let grown = stats(&os, 1);
            assert_task_sized(grown, task_size);
            let delta = grown.committed_bytes.saturating_sub(parent.committed_bytes);
            assert!(
                delta >= PAGE_SIZE && delta <= MMAP_PAGES.saturating_mul(PAGE_SIZE),
                "mapping {MMAP_PAGES} pages commits at most that many ({delta} bytes)"
            );
            assert_eq!(stats(&os, 2), child, "another process's reservation is untouched");
            assert_eq!(host.live_address_spaces(), 2);

            // Stage 3: PID 2 exited and was reaped. Its reservation is gone with its `Store`.
            let _ = in_tx.send(VmInputEvent::Input(b"b\n".to_vec()));
            wait_for_tty_stop(&os, |k| !k.processes.contains_key(&2) && !k.zombies.contains_key(&2))
                .await;
            assert_eq!(os.process_address_space(2), None);
            assert_eq!(host.live_address_spaces(), 1);
            assert_eq!(host.committed_address_space_bytes(), grown.committed_bytes);
            assert_eq!(stats(&os, 1), grown);

            let _ = in_tx.send(VmInputEvent::Input(b"c\n".to_vec()));
            let _ = in_tx.send(VmInputEvent::Eof);
        });

        let res = wasm_os
            .run_vm(cfg, Some(in_rx), None)
            .await
            .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
        observer.await.unwrap_or_else(|e| panic!("observer: {e}"));
        res
    });

    assert_eq!(out.exit_code, 0);
    assert_eq!(wasm_os.budget().used(), 0);
    assert_eq!(wasm_os.host().live_address_spaces(), 0, "no reservation outlives its OS");
    assert_eq!(wasm_os.host().committed_address_space_bytes(), 0);
}

#[test]
fn every_process_memory_is_a_hostmem_reservation_of_the_default_task_size() {
    let wasm_os = WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    run_scenario(Arc::new(wasm_os), DEFAULT_TASK_SIZE);
}

#[test]
fn the_reservation_follows_a_configured_task_size() {
    let task_size = 1_u64 << 30;
    let wasm_os = WasmOs::with_cache_and_task_size(128 << 20, task_size, None)
        .unwrap_or_else(|e| panic!("WasmOs::with_cache_and_task_size: {e:?}"));
    run_scenario(Arc::new(wasm_os), task_size);
}

#[test]
fn many_short_lived_processes_leave_no_reservation_behind() {
    let wasm_os = WasmOs::new(64 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}"));
    let wasm = WasmProg::new().with_mem_pages(4).finish();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("tokio runtime: {e}"));
    for _ in 0..64 {
        let out = rt
            .block_on(wasm_os.run_command(&wasm, &["/bin/test"], &[], &[]))
            .unwrap_or_else(|e| panic!("run_command: {e:?}"));
        assert_eq!(out.exit_code, 0);
        assert_eq!(wasm_os.host().live_address_spaces(), 0);
        assert_eq!(wasm_os.host().committed_address_space_bytes(), 0);
    }
    assert_eq!(wasm_os.budget().used(), 0);
}
