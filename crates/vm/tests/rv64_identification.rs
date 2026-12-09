//! M4-06: executable mappings, and what a guest sees of the RV64 machine (`docs/arch.md` §8.9,
//! `docs/abi.md` §3, §12.5).
//!
//! - `PROT_EXEC` is allowed only at or above `DYN_BASE`, and the pages of such a mapping are
//!   executable in the permission table, following `mprotect` and `fork`.
//! - `riscv_hwprobe` reports IMA, F, D and C and nothing optional, `riscv_flush_icache` accepts
//!   flags 0 and `LOCAL` only, and `/proc/cpuinfo` has an `isa` line starting `rv64imafdcv`.
//!   `AT_HWCAP` is checked in `abi_v2_validation.rs`.

#![allow(clippy::panic)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, DYN_BASE, Errno, NetworkConfig, PAGE_SIZE, TargetHeader, VmInputEvent,
    VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s, linux, run_wasm,
};
use tokio::sync::mpsc;
use wasmos_abi::linux::{
    RISCV_HWPROBE_BASE_BEHAVIOR_IMA, RISCV_HWPROBE_EXT_ZBA, RISCV_HWPROBE_EXT_ZBB,
    RISCV_HWPROBE_EXT_ZBS, RISCV_HWPROBE_IMA_C, RISCV_HWPROBE_IMA_FD, RISCV_HWPROBE_IMA_V,
    RISCV_HWPROBE_KEY_BASE_BEHAVIOR, RISCV_HWPROBE_KEY_IMA_EXT_0, RISCV_HWPROBE_KEY_TIME_CSR_FREQ,
    RISCV_HWPROBE_WHICH_CPUS,
};
use wasmos_vm::Os;

const RX: i32 = linux::PROT_READ | linux::PROT_EXEC;
const RW: i32 = linux::PROT_READ | linux::PROT_WRITE;
const ANON: i32 = linux::MAP_PRIVATE | linux::MAP_ANONYMOUS;
const AT_FDCWD: i32 = -100;

fn mmap(p: &mut WasmProg, addr: i64, pages: u64, prot: i32, flags: i32) {
    let len = Arg::U64(pages.saturating_mul(PAGE_SIZE));
    p.sys("SYS_mmap", &[Arg::I64(addr), len, Arg::I32(prot), Arg::I32(flags), Arg::I32(-1), Arg::I64(0)]);
}

fn record(p: &mut WasmProg) {
    let loc = p.local_i64();
    p.local_set(loc);
    p.record_local_i64(loc);
}

fn pair_bytes(pairs: &[(i64, u64)]) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|&(k, v)| k.to_le_bytes().into_iter().chain(v.to_le_bytes()))
        .collect()
}

#[test]
fn a_guest_sees_the_rv64_machine_of_the_abi() {
    let mut p = WasmProg::new();
    let keys = [RISCV_HWPROBE_KEY_BASE_BEHAVIOR, RISCV_HWPROBE_KEY_IMA_EXT_0, RISCV_HWPROBE_KEY_TIME_CSR_FREQ, 4_242];
    let pairs = p.data(&pair_bytes(&keys.map(|k| (k, 0))));
    let path = p.cstr("/proc/cpuinfo");
    let buf = p.scratch(4_096);
    let which = i32::try_from(RISCV_HWPROBE_WHICH_CPUS).unwrap_or(0);

    p.sys("SYS_riscv_hwprobe", &[Arg::I64(pairs), Arg::I64(4), Arg::I64(0), Arg::I64(0), Arg::I32(0)]);
    record(&mut p);
    p.write_stdout(pairs, 64);
    p.sys("SYS_riscv_hwprobe", &[Arg::I64(pairs), Arg::I64(4), Arg::I64(0), Arg::I64(0), Arg::I32(which)]);
    record(&mut p);
    p.sys("SYS_riscv_flush_icache", &[Arg::I64(0), Arg::I64(0), Arg::I64(0)]);
    record(&mut p);
    p.sys("SYS_riscv_flush_icache", &[Arg::I64(0), Arg::I64(0), Arg::I64(2)]);
    record(&mut p);
    // PROT_EXEC: placed at DYN_BASE; refused below it by mmap and by mprotect.
    mmap(&mut p, 0, 1, RX, ANON);
    record(&mut p);
    mmap(&mut p, 0x80_0000, 1, RX, ANON | linux::MAP_FIXED);
    record(&mut p);
    p.sys("SYS_mprotect", &[Arg::I64(0x2_0000), Arg::U64(PAGE_SIZE), Arg::I32(RX)]);
    record(&mut p);
    // /proc/cpuinfo, written after the records.
    let (fd, n) = (p.local_i64(), p.local_i64());
    p.sys("SYS_openat", &[Arg::I32(AT_FDCWD), Arg::I64(path), Arg::I32(0), Arg::I32(0)]);
    p.local_set(fd);
    p.sys("SYS_read", &[Arg::WrapLocalI64(fd), Arg::I64(buf), Arg::I64(4_096)]);
    p.local_set(n);
    p.sys("SYS_write", &[Arg::I32(1), Arg::I64(buf), Arg::LocalI64(n)]);
    p.drop_top();

    let out = run_wasm(&p.finish(), &["/bin/test"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let (records, cpuinfo) = out.stdout.split_at(out.stdout.len().min(15 * 8));
    let ext = RISCV_HWPROBE_IMA_FD
        | RISCV_HWPROBE_IMA_C
        | RISCV_HWPROBE_IMA_V
        | RISCV_HWPROBE_EXT_ZBA
        | RISCV_HWPROBE_EXT_ZBB
        | RISCV_HWPROBE_EXT_ZBS;
    let probed: Vec<i64> = [
        (RISCV_HWPROBE_KEY_BASE_BEHAVIOR, RISCV_HWPROBE_BASE_BEHAVIOR_IMA),
        (RISCV_HWPROBE_KEY_IMA_EXT_0, ext),
        (RISCV_HWPROBE_KEY_TIME_CSR_FREQ, 1_000_000_000),
        (-1, 0),
    ]
    .iter()
    .flat_map(|&(k, v)| [k, i64::try_from(v).unwrap_or(-1)])
    .collect();
    let mut expected = vec![0];
    expected.extend(probed);
    expected.extend([
        Errno::Einval.to_syscall_ret(),
        0,
        Errno::Einval.to_syscall_ret(),
        i64::try_from(DYN_BASE).unwrap_or(0),
        Errno::Eacces.to_syscall_ret(),
        Errno::Eacces.to_syscall_ret(),
    ]);
    assert_eq!(decode_i64s(records), expected);
    let cpuinfo = String::from_utf8_lossy(cpuinfo);
    let isa: Vec<&str> = cpuinfo.lines().filter(|l| l.starts_with("isa")).collect();
    assert!(!isa.is_empty(), "no isa line in {cpuinfo}");
    assert!(isa.iter().all(|l| *l == "isa\t\t: rv64imafdcv_zicsr_zifencei_zba_zbb_zbs"), "{isa:?}");
}

/// PID 1 maps code, makes part of it writable, then forks; each stops on the TTY with its umask
/// set to the stage so the test can look at the permission table.
fn build_exec_wasm() -> Vec<u8> {
    let mut p = WasmProg::new()
        .with_mem_pages(4)
        .with_flags(TargetHeader::FLAG_FORK_INSTRUMENTED)
        .with_kernel_block();
    let tty_buf = p.scratch(8);
    let _ = p.import_sys("SYS_umask");
    let _ = p.import_sys("SYS_read");
    let _ = p.import_sys("SYS_wait4");
    let _ = p.import_sys("SYS_mprotect");
    let stop = |p: &mut WasmProg, stage: i32| {
        p.sys("SYS_umask", &[Arg::I32(stage)]);
        p.drop_top();
        p.sys("SYS_read", &[Arg::I32(0), Arg::I64(tty_buf), Arg::I64(2)]);
        p.drop_top();
    };
    let fork_res = p.fork_after(|p| {
        mmap(p, 0, 2, RX, ANON); // at DYN_BASE
        p.drop_top();
        mmap(p, 0, 1, RW | linux::PROT_EXEC, ANON); // at DYN_BASE + 2 pages
        p.drop_top();
        stop(p, 1);
        let base = i64::try_from(DYN_BASE).unwrap_or(0);
        p.sys("SYS_mprotect", &[Arg::I64(base), Arg::U64(PAGE_SIZE), Arg::I32(RW)]);
        p.drop_top();
        stop(p, 2);
    });
    p.in_child(fork_res, |p| stop(p, 3));
    p.sys("SYS_wait4", &[Arg::I32(-1), Arg::I64(0), Arg::I32(0), Arg::I64(0)]);
    p.drop_top();
    p.finish()
}

/// Waits until a process whose umask is `stage` is blocked on the TTY and returns its pid.
async fn stopped_at(os: &Os, stage: u32) -> i32 {
    loop {
        {
            let k = os.lock_kernel().unwrap_or_else(|e| panic!("{e}"));
            let found = k.processes.values().find(|p| {
                p.umask == stage && k.threads.get(&p.pid).is_some_and(|t| t.is_waiting_on(&k.tty_wq))
            });
            if let Some(proc) = found {
                return proc.pid;
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Whether each of the first `pages` pages from `DYN_BASE` is executable in `pid`.
fn exec_pages(os: &Os, pid: i32, pages: u64) -> Vec<bool> {
    (0..pages)
        .map(|i| {
            let addr = DYN_BASE.saturating_add(i.saturating_mul(PAGE_SIZE));
            os.process_executable(pid, addr, PAGE_SIZE)
                .unwrap_or_else(|| panic!("pid {pid} has a reservation"))
        })
        .collect()
}

#[test]
fn prot_exec_pages_are_executable_through_mprotect_and_fork() {
    let wasm_os = Arc::new(WasmOs::new(128 << 20).unwrap_or_else(|e| panic!("WasmOs::new: {e:?}")));
    let mut base = BaseImage::new();
    base.insert_file("/bin/exec", 0o755, build_exec_wasm());
    let (in_tx, in_rx) = mpsc::unbounded_channel::<VmInputEvent>();
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/exec".to_string()],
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
            let pid = stopped_at(&os, 1).await;
            assert_eq!(exec_pages(&os, pid, 4), [true, true, true, false], "RX, RX, RWX, unmapped");
            assert_eq!(os.process_executable(pid, 0x2_0000, 8), Some(false), "the image");
            let _ = in_tx.send(VmInputEvent::Input(b"n\n".to_vec()));
            let pid = stopped_at(&os, 2).await;
            assert_eq!(exec_pages(&os, pid, 3), [false, true, true], "mprotect to RW");
            let _ = in_tx.send(VmInputEvent::Input(b"n\n".to_vec()));
            let child = stopped_at(&os, 3).await;
            assert_ne!(child, pid);
            assert_eq!(exec_pages(&os, child, 3), [false, true, true], "the child inherits");
            let _ = in_tx.send(VmInputEvent::Input(b"n\n".to_vec()));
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
}
