//! End-to-end verification for SUB-2753:
//! - A fast synchronous system call (`SYS_getpid`) takes a single kernel lock (merging
//!   `begin_syscall` into the syscall step) and reads `KernelState::clock` zero times.
//! - AArch64 own code keeps `FPCR.DN` (default-NaN mode) across non-blocking and blocking
//!   system calls (including fiber suspension and multi-vCPU worker migration) without writing
//!   `FPCR` in the syscall helper thunk.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::{
    Arg, BaseImage, DeterministicEntropy, OsConfig, OsSlot, WasmProg, decode_i64s, new_host,
    start_os, strs, test_runtime,
};
use wasmos_abi::Errno;
use wasmos_abi::syscalls::nr;
use wasmos_kernel::clock::Clock;
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::HostClock;

/// Host clock wrapper that counts every clock read made through `KernelState::clock`.
struct CountingClock {
    inner: HostClock,
    reads: AtomicU64,
}

impl CountingClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: HostClock::new(),
            reads: AtomicU64::new(0),
        })
    }

    fn count(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

impl Clock for CountingClock {
    fn monotonic_elapsed(&self) -> Duration {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.monotonic_elapsed()
    }

    fn realtime(&self) -> Duration {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.realtime()
    }

    fn boot_time(&self) -> Duration {
        self.inner.boot_time()
    }

    fn now_instant(&self) -> Instant {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.now_instant()
    }
}

/// Captures `(clock_reads, kernel_lock_acquisitions, context_switches)` on every 24-byte
/// `getrandom` probe.
struct ProbeEntropy {
    inner: DeterministicEntropy,
    clock: Arc<CountingClock>,
    os: OsSlot,
    samples: Mutex<Vec<(u64, u64, u64)>>,
}

impl ProbeEntropy {
    fn new(clock: Arc<CountingClock>) -> Arc<Self> {
        Arc::new(Self {
            inner: DeterministicEntropy::new(0x2753),
            clock,
            os: OsSlot::new(),
            samples: Mutex::new(Vec::new()),
        })
    }

    fn samples(&self) -> Vec<(u64, u64, u64)> {
        self.samples.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Entropy for ProbeEntropy {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), Errno> {
        if dest.len() == 24 {
            if let Some(os) = self.os.get() {
                let clocks = self.clock.count();
                let m = os.scheduler_metrics();
                if let Ok(mut s) = self.samples.lock() {
                    s.push((clocks, m.kernel_lock_acquisitions, m.context_switches));
                }
            }
        }
        self.inner.fill_bytes(dest)
    }
}

#[test]
fn wasm64_getpid_takes_one_kernel_lock_and_zero_clock_reads() {
    const ITERS: i32 = 1_000;
    let mut p = WasmProg::new().with_mem_pages(4);
    let probe_buf = p.scratch(32);
    let i = p.local_i32();

    p.sys("SYS_getrandom", &[Arg::I64(probe_buf), Arg::I64(24), Arg::I32(0)]);
    p.drop_top();
    p.i32_const(ITERS);
    p.local_set(i);
    p.raw(&[0x03, 0x40]); // loop
    p.sys("SYS_getpid", &[]);
    p.drop_top();
    p.local_get(i);
    p.i32_const(1);
    p.raw(&[0x6b]); // i32.sub
    p.local_tee(i);
    p.raw(&[0x0d, 0x00, 0x0b]); // br_if 0; end
    p.sys("SYS_getrandom", &[Arg::I64(probe_buf), Arg::I64(24), Arg::I32(0)]);
    p.drop_top();
    p.sys("SYS_exit_group", &[Arg::I32(0)]);
    p.drop_top();

    let clock = CountingClock::new();
    let probe = ProbeEntropy::new(Arc::clone(&clock));
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/getpid_loop", 0o755, p.finish());
    let cfg = OsConfig {
        rootfs,
        argv: strs(&["/bin/getpid_loop"]),
        memory_max: 32 << 20,
        vcpus: 1,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        entropy: Arc::clone(&probe) as Arc<dyn Entropy>,
        ..OsConfig::default()
    };

    let out = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        probe.os.bind(handle.os());
        handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"))
    });
    assert_eq!(out.exit_code, 0);

    let samples = probe.samples();
    let [(clocks_before, locks_before, switches_before), (clocks_after, locks_after, switches_after)] =
        samples.as_slice()
    else {
        panic!("expected 2 probes, got {samples:?}");
    };
    let clock_delta = clocks_after.saturating_sub(*clocks_before);
    let lock_delta = locks_after.saturating_sub(*locks_before);
    let slices = switches_after.saturating_sub(*switches_before);

    // Zero `KernelState::clock` reads per `getpid`: only vCPU time-slice boundaries read the clock.
    let max_slice_clocks = slices.saturating_mul(4).saturating_add(4);
    assert!(
        clock_delta <= max_slice_clocks,
        "expected 0 KernelState::clock reads per getpid across {ITERS} calls ({slices} slices), got {clock_delta}"
    );
    // One kernel lock per `getpid` (+1 for the closing probe + slice boundaries), never two.
    let max_locks = 1_001_u64.saturating_add(slices.saturating_mul(8)).saturating_add(8);
    assert!(
        (1_001..=max_locks).contains(&lock_delta),
        "expected ~1001 kernel lock acquisitions across {ITERS} getpid calls ({slices} slices), got {lock_delta}"
    );
}

fn wrap_aarch64_elf(code_words: &[u32], code_addr: u64, data_addr: u64) -> Vec<u8> {
    const ALIGN: u64 = 0x1_0000;
    let code_len = (code_words.len() * 4) as u64;
    let data_offset = (ALIGN + code_len).next_multiple_of(ALIGN);
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(code_addr.to_le_bytes()); // e_entry
    elf.extend(64_u64.to_le_bytes()); // e_phoff
    elf.extend(0_u64.to_le_bytes()); // e_shoff
    elf.extend(0_u32.to_le_bytes());
    for v in [64_u16, 56, 2, 0, 0, 0] {
        elf.extend(v.to_le_bytes());
    }
    let push_phdr = |elf: &mut Vec<u8>, flags: u32, off: u64, vaddr: u64, filesz: u64, memsz: u64| {
        elf.extend(1_u32.to_le_bytes()); // PT_LOAD
        elf.extend(flags.to_le_bytes());
        elf.extend(off.to_le_bytes());
        elf.extend(vaddr.to_le_bytes());
        elf.extend(vaddr.to_le_bytes());
        elf.extend(filesz.to_le_bytes());
        elf.extend(memsz.to_le_bytes());
        elf.extend(ALIGN.to_le_bytes());
    };
    push_phdr(&mut elf, 5, ALIGN, code_addr, code_len, code_len);
    push_phdr(&mut elf, 6, data_offset, data_addr, 0, 4096);
    elf.resize(ALIGN as usize, 0);
    elf.extend(code_words.iter().flat_map(|word| word.to_le_bytes()));
    elf
}

#[test]
fn aarch64_getpid_takes_one_kernel_lock_and_zero_clock_reads() {
    use wasmos_aarch64::encode::{asm, mov_imm};

    const CODE_ADDR: u64 = 0x41_0000;
    const DATA_ADDR: u64 = 0x42_0000;
    const SVC: u32 = 0xd400_0001;
    const ITERS: u64 = 1_000;

    let mut w: Vec<u32> = Vec::new();
    w.extend_from_slice(mov_imm(19, DATA_ADDR).as_slice());

    // Opening probe: getrandom(DATA_ADDR, 24, 0).
    w.push(asm::mov_reg(0, 19));
    w.push(asm::movz(1, 24, 0));
    w.push(asm::movz(2, 0, 0));
    w.push(asm::movz(8, nr::GETRANDOM as u16, 0));
    w.push(SVC);

    // Tight loop of 1,000 `getpid` syscalls.
    w.extend_from_slice(mov_imm(20, ITERS).as_slice());
    let loop_idx = w.len();
    w.push(asm::movz(8, nr::GETPID as u16, 0));
    w.push(SVC);
    w.push(asm::sub_imm(20, 20, 1, false));
    let back = (loop_idx as i32) - (w.len() as i32);
    w.push(asm::cbz(true, true, 20, back));

    // Closing probe: getrandom(DATA_ADDR, 24, 0).
    w.push(asm::mov_reg(0, 19));
    w.push(asm::movz(1, 24, 0));
    w.push(asm::movz(2, 0, 0));
    w.push(asm::movz(8, nr::GETRANDOM as u16, 0));
    w.push(SVC);

    // exit_group(0).
    w.push(asm::movz(0, 0, 0));
    w.push(asm::movz(8, nr::EXIT_GROUP as u16, 0));
    w.push(SVC);

    let clock = CountingClock::new();
    let probe = ProbeEntropy::new(Arc::clone(&clock));
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/a64_getpid", 0o755, wrap_aarch64_elf(&w, CODE_ADDR, DATA_ADDR));
    let cfg = OsConfig {
        rootfs,
        argv: strs(&["/bin/a64_getpid"]),
        memory_max: 64 << 20,
        vcpus: 1,
        clock: Arc::clone(&clock) as Arc<dyn Clock>,
        entropy: Arc::clone(&probe) as Arc<dyn Entropy>,
        ..OsConfig::default()
    };

    let out = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        probe.os.bind(handle.os());
        handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"))
    });
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let samples = probe.samples();
    let [(clocks_before, locks_before, switches_before), (clocks_after, locks_after, switches_after)] =
        samples.as_slice()
    else {
        panic!("expected 2 probes, got {samples:?}");
    };
    let clock_delta = clocks_after.saturating_sub(*clocks_before);
    let lock_delta = locks_after.saturating_sub(*locks_before);
    let slices = switches_after.saturating_sub(*switches_before);
    let max_slice_clocks = slices.saturating_mul(4).saturating_add(4);
    assert!(
        clock_delta <= max_slice_clocks,
        "expected 0 KernelState::clock reads per AArch64 getpid across {ITERS} calls ({slices} slices), got {clock_delta}"
    );
    let max_locks = 1_001_u64.saturating_add(slices.saturating_mul(8)).saturating_add(8);
    assert!(
        (1_001..=max_locks).contains(&lock_delta),
        "expected ~1001 kernel lock acquisitions across {ITERS} AArch64 getpid calls ({slices} slices), got {lock_delta}"
    );
}

#[test]
fn aarch64_own_code_preserves_default_nan_fpcr_across_syscalls_and_blocking() {
    use wasmos_aarch64::encode::{asm, mov_imm};

    const CODE_ADDR: u64 = 0x41_0000;
    const DATA_ADDR: u64 = 0x42_0000;
    const SVC: u32 = 0xd400_0001;
    // A64 FP encodings:
    //   fmov d1, x1: 0x9e67_0021
    //   fmov d2, x2: 0x9e67_0042
    //   fadd d0, d1, d2: 0x1e62_2820
    //   fmov x0, d0: 0x9e66_0000
    const FMOV_D1_X1: u32 = 0x9e67_0021;
    const FMOV_D2_X2: u32 = 0x9e67_0042;
    const FADD_D0_D1_D2: u32 = 0x1e62_2820;
    const FMOV_X0_D0: u32 = 0x9e66_0000;

    // Quiet NaN with non-zero payload (`0x1234`): with `FPCR.DN = 1`, `fadd` must return the
    // canonical default NaN `0x7ff8_0000_0000_0000` (payload cleared), whereas `FPCR.DN = 0`
    // would preserve `0x7ff8_0000_0000_1234`.
    const PAYLOAD_NAN: u64 = 0x7ff8_0000_0000_1234;
    const DEFAULT_NAN_BITS: u64 = 0x7ff8_0000_0000_0000;
    const ONE_F64_BITS: u64 = 0x3ff0_0000_0000_0000;

    let mut w: Vec<u32> = Vec::new();
    // x19 = output buffer (6 × u64 = 48 bytes), x20 = timespec (1 ms).
    w.extend_from_slice(mov_imm(19, DATA_ADDR).as_slice());
    w.extend_from_slice(mov_imm(20, DATA_ADDR + 256).as_slice());
    w.push(asm::movz(0, 0, 0));
    w.push(asm::str(0, 20, 0)); // tv_sec = 0
    w.extend_from_slice(mov_imm(0, 1_000_000).as_slice());
    w.push(asm::str(0, 20, 8)); // tv_nsec = 1_000_000 (1 ms)

    let emit_nan_check = |w: &mut Vec<u32>, out_off: u16| {
        w.extend_from_slice(mov_imm(1, PAYLOAD_NAN).as_slice());
        w.extend_from_slice(mov_imm(2, ONE_F64_BITS).as_slice());
        w.push(FMOV_D1_X1);
        w.push(FMOV_D2_X2);
        w.push(FADD_D0_D1_D2);
        w.push(FMOV_X0_D0);
        w.push(asm::str(0, 19, out_off));
    };

    // [0]: before any syscall.
    emit_nan_check(&mut w, 0);

    // [1]: after non-blocking `getpid`.
    w.push(asm::movz(8, nr::GETPID as u16, 0));
    w.push(SVC);
    emit_nan_check(&mut w, 8);

    // [2..5]: after 4 rounds of blocking `nanosleep(1ms)` + `sched_yield` (forces fiber
    // suspension and potential worker-thread migration across Tokio's pool).
    for slot in 0..4_u16 {
        w.push(asm::mov_reg(0, 20));
        w.push(asm::movz(1, 0, 0));
        w.push(asm::movz(8, nr::NANOSLEEP as u16, 0));
        w.push(SVC);

        w.push(asm::movz(8, nr::SCHED_YIELD as u16, 0));
        w.push(SVC);

        emit_nan_check(&mut w, 16 + slot * 8);
    }

    // write(1, DATA_ADDR, 48)
    w.push(asm::movz(0, 1, 0));
    w.push(asm::mov_reg(1, 19));
    w.push(asm::movz(2, 48, 0));
    w.push(asm::movz(8, nr::WRITE as u16, 0));
    w.push(SVC);

    // exit_group(0)
    w.push(asm::movz(0, 0, 0));
    w.push(asm::movz(8, nr::EXIT_GROUP as u16, 0));
    w.push(SVC);

    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/a64_fpcr", 0o755, wrap_aarch64_elf(&w, CODE_ADDR, DATA_ADDR));
    let cfg = OsConfig {
        rootfs,
        argv: strs(&["/bin/a64_fpcr"]),
        memory_max: 64 << 20,
        vcpus: 2,
        ..OsConfig::default()
    };

    let out = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"))
    });
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let got: Vec<u64> = decode_i64s(&out.stdout).into_iter().map(i64::cast_unsigned).collect();
    assert_eq!(got, vec![DEFAULT_NAN_BITS; 6], "FPCR.DN must stay active across getpid, nanosleep, and sched_yield");
}
