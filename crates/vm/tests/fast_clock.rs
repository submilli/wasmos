//! End-to-end tests for the lock-free `clock_gettime` and `gettimeofday` fast paths
//! (SUB-2752): verifies both wasm64 and AArch64 (own code on arm64, compiled elsewhere)
//! read `KernelState::clock` (`docs/arch.md` §5.4 / I12), acquire no kernel lock on wall or
//! monotonic clock calls, preserve guest registers/flags, handle `EFAULT` and CPU-clock
//! fallback identically, and observe `FakeClock::advance` immediately.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Console, OsConfig, WasmProg, decode_i64s, linux, new_host, push_uleb,
    start_os, strs, test_runtime, wasm_config,
};
use wasmos_abi::Errno;
use wasmos_abi::syscalls::nr;
use wasmos_vm::FakeClock;

const BOOT_SECS: u64 = 1_800_000_000;

#[test]
fn wasm64_fast_clock_uses_os_clock_and_takes_no_kernel_locks() {
    let clock = Arc::new(FakeClock::new(BOOT_SECS));
    clock.advance(Duration::new(42, 123_456_789));

    let mut p = WasmProg::new();
    let ts_mono = p.scratch(16);
    let ts_real = p.scratch(16);
    let ts_untyped = p.scratch(16);
    let ts_cpu = p.scratch(16);
    let tv_buf = p.scratch(16);
    let f_clock = p.import_sys("SYS_clock_gettime");
    let _ = p.import_sys("SYS_gettimeofday");
    let _ = p.import_sys("SYS__syscall");

    // Loop 5,000 times calling `SYS_clock_gettime(CLOCK_MONOTONIC, ts_mono)`.
    let i = p.local_i64();
    p.i64_const(5_000);
    p.local_set(i);
    p.raw(&[0x03, 0x40]); // loop
    p.i32_const(linux::CLOCK_MONOTONIC);
    p.i64_const(ts_mono);
    p.raw(&[0x10]); // call f_clock
    let mut idx_buf = Vec::new();
    push_uleb(&mut idx_buf, u64::from(f_clock));
    p.raw(&idx_buf);
    p.drop_top();
    p.local_get(i);
    p.i64_const(1);
    p.raw(&[0x7d]); // i64.sub
    p.local_tee(i);
    p.raw(&[0x50, 0x45, 0x0d, 0x00]); // i64.eqz; i32.eqz; br_if 0
    p.raw(&[0x0b]); // end loop

    // Record fast-path results, untyped fallback, error cases, and CPU clock fallback.
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_REALTIME), Arg::I64(ts_real)]);
    let _ = p.record_sys("SYS_gettimeofday", &[Arg::I64(tv_buf), Arg::I64(0)]);
    let _ = p.record_sys("SYS_gettimeofday", &[Arg::I64(0), Arg::I64(0)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(0)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::U64(u64::MAX)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_PROCESS_CPUTIME_ID), Arg::I64(ts_cpu)]);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(-1), Arg::I64(ts_cpu)]);
    let _ = p.record_sys(
        "SYS__syscall",
        &[
            Arg::I64(i64::from(nr::CLOCK_GETTIME)),
            Arg::I64(i64::from(linux::CLOCK_MONOTONIC)),
            Arg::I64(ts_untyped),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I64(0),
            Arg::I64(0),
        ],
    );

    // Emit the written timespec / timeval fields.
    for addr in [ts_mono, ts_mono + 8, ts_real, ts_real + 8, tv_buf, tv_buf + 8, ts_untyped, ts_untyped + 8] {
        p.load_i64_at(addr);
        let loc = p.local_i64();
        p.local_set(loc);
        p.record_local_i64(loc);
    }

    let wasm = p.finish();
    let cfg = OsConfig {
        clock,
        memory_max: 64 << 20,
        ..wasm_config(&wasm, &["/bin/fast_clock"], &[], b"")
    };
    let (out, locks) = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        let os = Arc::clone(handle.os());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        let locks = os.scheduler_metrics().kernel_lock_acquisitions;
        (out, locks)
    });

    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&out.stdout);
    let efault = Errno::Efault.to_syscall_ret();
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(
        vals,
        vec![
            0, 0, 0, efault, efault, 0, einval, 0,
            42, 123_456_789,
            (BOOT_SECS + 42) as i64, 123_456_789,
            (BOOT_SECS + 42) as i64, 123_456,
            42, 123_456_789,
        ]
    );
    // 5,000 `clock_gettime` calls must not acquire the kernel lock (without the fast path
    // they would add >= 10,000 acquisitions).
    assert!(locks < 500, "expected lock-free fast clock, saw {locks} kernel lock acquisitions");
}

#[test]
fn fast_clock_reflects_fake_clock_advance_immediately() {
    let clock = Arc::new(FakeClock::new(BOOT_SECS));
    clock.advance(Duration::new(10, 500));

    let mut p = WasmProg::new();
    let ts0 = p.scratch(16);
    let ts1 = p.scratch(16);
    let byte = p.scratch(8);
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts0)]);
    p.write_stdout(ts0, 16);
    // Block on stdin until the host advances `FakeClock` and feeds 1 byte.
    p.sys("SYS_read", &[Arg::I32(0), Arg::I64(byte), Arg::I64(1)]);
    p.drop_top();
    let _ = p.record_sys("SYS_clock_gettime", &[Arg::I32(linux::CLOCK_MONOTONIC), Arg::I64(ts1)]);
    p.write_stdout(ts1, 16);
    let wasm = p.finish();

    let mut base = BaseImage::new();
    base.insert_file("/bin/clock_adv", 0o755, Arc::<[u8]>::from(wasm));
    let (in_tx, in_rx) = wasmos_vm::console_input();
    let (out_tx, mut out_rx) = wasmos_vm::console_output();
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/clock_adv"]),
        memory_max: 64 << 20,
        clock: Arc::clone(&clock) as Arc<dyn wasmos_kernel::clock::Clock>,
        console: Console {
            input: Some(in_rx),
            stdout: Some(out_tx),
            ..Console::default()
        },
        ..OsConfig::default()
    };

    let (out, streamed) = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        let mut buf = Vec::new();
        // Wait for the first 24 bytes (i64 rc + 16-byte timespec).
        while buf.len() < 24 {
            let chunk = out_rx.recv().await.unwrap_or_else(|| panic!("stdout closed early"));
            buf.extend_from_slice(&chunk);
        }
        clock.advance(Duration::new(3, 123_456_789));
        let _ = in_tx.try_write(b"x");
        in_tx.close();
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        while let Some(chunk) = out_rx.recv().await {
            buf.extend_from_slice(&chunk);
        }
        (out, buf)
    });

    assert_eq!(out.exit_code, 0);
    let vals = decode_i64s(&streamed);
    assert_eq!(vals, vec![0, 10, 500, 0, 13, 123_457_289]);
}

/// Builds a minimal static `linux/aarch64` ELF executable that runs 5,000 `clock_gettime`
/// syscalls, tests `CLOCK_REALTIME`, `CLOCK_TAI`, upper-32-bit `clk_id` garbage, `EFAULT`,
/// CPU-clock fallback, and invalid `clk_id`, and checks that a caller-saved register (`x9`)
/// and `NZCV` survive the fast path.
fn build_aarch64_clock_elf() -> Vec<u8> {
    use wasmos_aarch64::encode::{asm, mov_imm};

    const CODE_ADDR: u64 = 0x41_0000;
    const DATA_ADDR: u64 = 0x42_0000;
    const ALIGN: u64 = 0x1_0000;
    const SVC: u32 = 0xd400_0001;

    let mut w: Vec<u32> = Vec::new();
    let emit_imm = |w: &mut Vec<u32>, rd: u8, val: u64| {
        w.extend_from_slice(mov_imm(rd, val).as_slice());
    };

    // x19 = DATA_ADDR (output buffer: 12 u64 words = 96 bytes).
    // x20 = DATA_ADDR + 256 (scratch timespec buffer).
    emit_imm(&mut w, 19, DATA_ADDR);
    emit_imm(&mut w, 20, DATA_ADDR + 256);

    // 1. Loop 5,000 times calling `clock_gettime(CLOCK_MONOTONIC, x20)`.
    emit_imm(&mut w, 21, 5_000);
    let loop_idx = w.len();
    w.push(asm::movz(0, 1, 0)); // CLOCK_MONOTONIC
    w.push(asm::mov_reg(1, 20));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::sub_imm(21, 21, 1, false));
    let back = (loop_idx as i32) - (w.len() as i32);
    w.push(asm::cbz(true, true, 21, back)); // cbnz x21, loop

    // Store [0]=mono_rc, [1]=mono_sec, [2]=mono_nsec.
    w.push(asm::str(0, 19, 0));
    w.push(asm::ldr(2, 20, 0));
    w.push(asm::str(2, 19, 8));
    w.push(asm::ldr(2, 20, 8));
    w.push(asm::str(2, 19, 16));

    // 2. Test CLOCK_REALTIME with sentinel in caller-saved x9 and NZCV = N=1 (0x8000_0000).
    emit_imm(&mut w, 9, 0x1122_3344_5566_7788);
    w.push(asm::movz(2, 0x8000, 1));
    w.push(asm::msr(wasmos_aarch64::decode::sysreg::SysReg::NZCV, 2));
    w.push(asm::movz(0, 0, 0)); // CLOCK_REALTIME
    w.push(asm::mov_reg(1, 20));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::mrs(10, wasmos_aarch64::decode::sysreg::SysReg::NZCV));
    // Store [3]=real_rc, [4]=real_sec, [5]=real_nsec, [6]=x9, [7]=nzcv.
    w.push(asm::str(0, 19, 24));
    w.push(asm::ldr(2, 20, 0));
    w.push(asm::str(2, 19, 32));
    w.push(asm::ldr(2, 20, 8));
    w.push(asm::str(2, 19, 40));
    w.push(asm::str(9, 19, 48));
    w.push(asm::str(10, 19, 56));

    // 3. Upper-32-bit garbage in x0 with low w0 = CLOCK_TAI (11) -> 0.
    emit_imm(&mut w, 0, 0xdead_0000_0000_000b);
    w.push(asm::mov_reg(1, 20));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::str(0, 19, 64)); // [8]

    // 4. Null pointer -> -EFAULT.
    w.push(asm::movz(0, 1, 0));
    w.push(asm::movz(1, 0, 0));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::str(0, 19, 72)); // [9]

    // 5. CLOCK_PROCESS_CPUTIME_ID (2) -> 0 (falls back to kernel).
    w.push(asm::movz(0, 2, 0));
    w.push(asm::mov_reg(1, 20));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::str(0, 19, 80)); // [10]

    // 6. Invalid clock ID (-1) -> -EINVAL (falls back to kernel).
    w.push(asm::movn(0, 0, 0));
    w.push(asm::mov_reg(1, 20));
    w.push(asm::movz(8, nr::CLOCK_GETTIME as u16, 0));
    w.push(SVC);
    w.push(asm::str(0, 19, 88)); // [11]

    // write(1, DATA_ADDR, 96)
    w.push(asm::movz(0, 1, 0));
    w.push(asm::mov_reg(1, 19));
    w.push(asm::movz(2, 96, 0));
    w.push(asm::movz(8, nr::WRITE as u16, 0));
    w.push(SVC);

    // exit_group(0)
    w.push(asm::movz(0, 0, 0));
    w.push(asm::movz(8, nr::EXIT_GROUP as u16, 0));
    w.push(SVC);

    let code_len = (w.len() * 4) as u64;
    let data_offset = (ALIGN + code_len).next_multiple_of(ALIGN);
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes()); // ET_EXEC
    elf.extend(183_u16.to_le_bytes()); // EM_AARCH64
    elf.extend(1_u32.to_le_bytes());
    elf.extend(CODE_ADDR.to_le_bytes()); // e_entry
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
    push_phdr(&mut elf, 5, ALIGN, CODE_ADDR, code_len, code_len);
    push_phdr(&mut elf, 6, data_offset, DATA_ADDR, 0, 4096);
    elf.resize(ALIGN as usize, 0);
    elf.extend(w.iter().flat_map(|word| word.to_le_bytes()));
    elf
}

#[test]
fn aarch64_fast_clock_uses_fake_clock_preserves_state_and_takes_no_kernel_locks() {
    let clock = Arc::new(FakeClock::new(BOOT_SECS));
    clock.advance(Duration::new(77, 555_666_777));

    let elf = build_aarch64_clock_elf();
    let mut rootfs = BaseImage::new();
    rootfs.insert_file("/bin/a64_clock", 0o755, elf);

    let cfg = OsConfig {
        rootfs,
        argv: strs(&["/bin/a64_clock"]),
        memory_max: 64 << 20,
        clock,
        ..OsConfig::default()
    };
    let (out, locks) = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        let os = Arc::clone(handle.os());
        let out = handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"));
        let locks = os.scheduler_metrics().kernel_lock_acquisitions;
        (out, locks)
    });

    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let vals = decode_i64s(&out.stdout);
    let efault = Errno::Efault.to_syscall_ret();
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(
        vals,
        vec![
            0, 77, 555_666_777,
            0, (BOOT_SECS + 77) as i64, 555_666_777,
            0x1122_3344_5566_7788, 0x8000_0000,
            0, efault, 0, einval,
        ]
    );
    assert!(locks < 500, "expected lock-free AArch64 fast clock, saw {locks} kernel lock acquisitions");
}
