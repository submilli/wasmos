//! End-to-end natural-alignment (`SIGBUS` / `BUS_ADRALN`) tests for `ldar`, `ldlar`, `ldapr`,
//! `stlr`, and `stllr` across compiled executables, arm64 own code, the interpreter, and
//! translated regions (`SUB-2926`).
//!
//! Specifically exercises misaligned offsets that do **not** cross a 16-byte boundary
//! (`DATA_ADDR + 1`, `+ 2`, `+ 4`), where `FEAT_LSE2` arm64 hardware would otherwise allow the
//! access without trapping.

use std::sync::Arc;

use crate::support::{OsConfig, RunOutput, run_os_blocking, wasm_config};
use wasmos_aarch64::encode::asm;
use wasmos_aarch64_aot::native::Host as NativeHost;
use wasmos_aarch64_aot::native_code;
use wasmos_abi::signal::{BUS_ADRALN, SA_NODEFER, SA_SIGINFO, SIGBUS};
use wasmos_vm::Host;

use super::{
    CODE_ADDR, COND_NE, DATA_ADDR, ExecPath, MAP_PRIVATE_ANON, PROT_EXEC, PROT_READ, PROT_WRITE,
    SVC, SYS_EXIT_GROUP, SYS_MMAP, SYS_MPROTECT, cmp_imm, cmp_reg, emit_mov64, encode_elf,
    store_limits_for_path,
};

const SYS_RT_SIGACTION: u16 = 134;

/// `ldar` (`0x08df_fc00 | size<<30`), `ldlar` (`0x08df_7c00 | size<<30`),
/// `ldapr` (`0x38bf_c000 | size<<30`), `stlr` (`0x089f_fc00 | size<<30`),
/// and `stllr` (`0x089f_7c00 | size<<30`).
const fn ldar(size: u8, rt: u8, rn: u8) -> u32 {
    0x08df_fc00 | ((size as u32 & 3) << 30) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}
const fn ldlar(size: u8, rt: u8, rn: u8) -> u32 {
    0x08df_7c00 | ((size as u32 & 3) << 30) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}
const fn ldapr(size: u8, rt: u8, rn: u8) -> u32 {
    0x38bf_c000 | ((size as u32 & 3) << 30) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}
const fn stlr(size: u8, rt: u8, rn: u8) -> u32 {
    0x089f_fc00 | ((size as u32 & 3) << 30) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}
const fn stllr(size: u8, rt: u8, rn: u8) -> u32 {
    0x089f_7c00 | ((size as u32 & 3) << 30) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}
const fn orr_reg(rd: u8, rn: u8, rm: u8) -> u32 {
    0xaa00_0000 | ((rm as u32 & 31) << 16) | ((rn as u32 & 31) << 5) | (rd as u32 & 31)
}

fn emit_exit(w: &mut Vec<u32>, code: u16) {
    w.extend([asm::movz(0, code, 0), asm::movz(8, SYS_EXIT_GROUP, 0), SVC]);
}

/// Wraps a position-independent `fn(base: u64) -> u64` worker so it runs either directly inside
/// the ELF (`ExecPath::Executable`) or copied into a `PROT_EXEC` page (`Interpreter` / `Region`).
fn build_single_worker_elf(
    worker: &[u32],
    setup_sigbus_handler: bool,
    arg0: u64,
    generated: bool,
) -> Vec<u8> {
    let mut words = Vec::new();

    // Optional SIGBUS handler at word 0:
    //   x0 = sig, x1 = siginfo_t*, x2 = ucontext_t*
    //   Verifies `x0 == SIGBUS` and `si_code ([x1, #8]) == BUS_ADRALN` and
    //   `si_addr ([x1, #16]) == uc_mcontext.fault_address ([x2, #176])`.
    //   Appends `si_addr` to the log array at `DATA_ADDR + 0x200 + count * 8`
    //   (where `count` is at `[DATA_ADDR + 0x1f8]`), increments `count`, advances
    //   `uc_mcontext.pc ([x2, #440])` by 4, and returns.
    let handler_word = words.len();
    if setup_sigbus_handler {
        words.push(cmp_imm(0, u16::from(SIGBUS)));
        let bad_sig = words.len();
        words.push(0);
        words.push(asm::ldr_w(9, 1, 8)); // si_code
        words.push(cmp_imm(9, BUS_ADRALN as u16));
        let bad_code = words.len();
        words.push(0);
        words.push(asm::ldr(10, 1, 16)); // si_addr
        words.push(asm::ldr(11, 2, 176)); // uc_mcontext.fault_address
        words.push(cmp_reg(10, 11));
        let bad_addr = words.len();
        words.push(0);

        emit_mov64(&mut words, 12, DATA_ADDR + 0x1f8);
        words.push(asm::ldr(13, 12, 0)); // count
        words.push(asm::add_imm(14, 13, 1, false));
        words.push(asm::str(14, 12, 0));
        // slot = DATA_ADDR + 0x200 + count * 8
        words.push(asm::add_imm(12, 12, 8, false));
        words.push(0xd37d_f1ad); // lsl x13, x13, #3
        words.push(asm::add_reg(12, 12, 13));
        words.push(asm::str(10, 12, 0));

        // uc_mcontext.pc += 4 (`PC = 568`, `UC = 128`, `568 - 128 = 440`)
        words.push(asm::ldr(11, 2, 440));
        words.push(asm::add_imm(11, 11, 4, false));
        words.push(asm::str(11, 2, 440));
        words.push(asm::RET);

        for (br_at, code) in [(bad_sig, 91), (bad_code, 92), (bad_addr, 93)] {
            let target = words.len() as i32;
            words[br_at] = asm::b_cond(COND_NE, target - br_at as i32);
            emit_exit(&mut words, code);
        }
    }

    let worker_word = if generated {
        0
    } else {
        let at = words.len();
        words.extend_from_slice(worker);
        at
    };

    let entry_word = words.len();
    if setup_sigbus_handler {
        let handler_addr = CODE_ADDR + 4 * handler_word as u64;
        emit_mov64(&mut words, 9, DATA_ADDR + 0x180);
        emit_mov64(&mut words, 10, handler_addr);
        words.push(asm::str(10, 9, 0)); // sa_handler
        emit_mov64(&mut words, 10, SA_SIGINFO | SA_NODEFER);
        words.push(asm::str(10, 9, 8)); // sa_flags
        words.extend([
            asm::movz(0, u16::from(SIGBUS), 0),
            asm::mov_reg(1, 9),
            asm::movz(2, 0, 0),
            asm::movz(3, 8, 0),
            asm::movz(8, SYS_RT_SIGACTION, 0),
            SVC,
        ]);
    }

    if generated {
        words.extend([
            asm::movz(0, 0, 0),
            asm::movz(1, 1, 1),
            asm::movz(2, PROT_READ | PROT_WRITE, 0),
            asm::movz(3, MAP_PRIVATE_ANON, 0),
            asm::movn(4, 0, 0),
            asm::movz(5, 0, 0),
            asm::movz(8, SYS_MMAP, 0),
            SVC,
            asm::mov_reg(20, 0),
        ]);
        emit_mov64(&mut words, 9, DATA_ADDR + 0x800);
        emit_mov64(&mut words, 10, worker.len() as u64);
        let loop_at = words.len();
        words.extend([
            asm::ldr_w(11, 9, 0),
            asm::str_w(11, 20, 0),
            asm::add_imm(9, 9, 4, false),
            asm::add_imm(20, 20, 4, false),
            asm::sub_imm(10, 10, 1, false),
        ]);
        let back = loop_at as i32 - words.len() as i32;
        words.push(asm::cbz(true, true, 10, back));
        words.push(asm::sub_imm(20, 20, (worker.len() * 4) as u16, false));
        words.extend([
            asm::mov_reg(0, 20),
            asm::movz(1, 1, 1),
            asm::movz(2, PROT_READ | PROT_EXEC, 0),
            asm::movz(8, SYS_MPROTECT, 0),
            SVC,
        ]);
    }

    emit_mov64(&mut words, 0, arg0);
    if generated {
        words.push(asm::blr(20));
    } else {
        let call_at = words.len();
        words.push(asm::bl(worker_word as i32 - call_at as i32));
    }
    // Exit with worker's return value in `x0`.
    words.extend([asm::movz(8, SYS_EXIT_GROUP, 0), SVC]);

    let mut data_bytes = Vec::new();
    if generated {
        data_bytes.resize(0x800, 0);
        data_bytes.extend(worker.iter().flat_map(|w| w.to_le_bytes()));
    }
    encode_elf(&words, entry_word, &data_bytes)
}

fn run_worker(
    host: &Arc<Host>,
    elf: &[u8],
    path: ExecPath,
    expect_own_code: bool,
) -> RunOutput {
    if expect_own_code && matches!(path, ExecPath::Executable) {
        let built = native_code(elf, NativeHost { address_bits: 38, lse: true }).expect("native_code");
        assert!(built.is_built(), "expected own code: {:?}", built.not_built());
        assert_eq!(built.stats.skipped, 0, "expected 0 skipped blocks: {:?}", built.stats.skip_reasons);
    }
    let cfg = OsConfig {
        memory_max: 64 << 20,
        store_limits: store_limits_for_path(path),
        ..wasm_config(elf, &["/bin/align"], &[], b"")
    };
    run_os_blocking(host, cfg).expect("run_os_blocking")
}

/// Verifies unhandled `SIGBUS` (`exit_code == 128 + SIGBUS`, exact `fault_address`) for
/// misaligned `ldar`, `ldlar`, `ldapr`, `stlr`, and `stllr` on `path`, and verifies that caught
/// `SIGBUS` (`SA_SIGINFO`) delivers `BUS_ADRALN` + exact `si_addr`, leaves memory unwritten on
/// misaligned `stlr`/`stllr`, and allows odd-addressed byte `ldarb`/`ldaprb`/`stlrb` without fault.
pub fn assert_ordered_alignment_on_path(host: &Arc<Host>, path: ExecPath, expect_own_code: bool) {
    let generated = !matches!(path, ExecPath::Executable);

    // 1. Unhandled SIGBUS across non-16B-crossing misaligned offsets (+1, +2, +4).
    for (label, inst, bad_addr) in [
        ("ldarh +1", ldar(1, 2, 0), DATA_ADDR + 1),
        ("ldaprh +3", ldapr(1, 2, 0), DATA_ADDR + 3),
        ("stlrh +5", stlr(1, 2, 0), DATA_ADDR + 5),
        ("ldar_w +2", ldar(2, 2, 0), DATA_ADDR + 2),
        ("ldapr_w +2", ldapr(2, 2, 0), DATA_ADDR + 2),
        ("stlr_w +6", stlr(2, 2, 0), DATA_ADDR + 6),
        ("ldar_x +4", ldar(3, 2, 0), DATA_ADDR + 4),
        ("ldlar_x +4", ldlar(3, 2, 0), DATA_ADDR + 4),
        ("ldapr_x +4", ldapr(3, 2, 0), DATA_ADDR + 4),
        ("stlr_x +4", stlr(3, 2, 0), DATA_ADDR + 4),
        ("stllr_x +4", stllr(3, 2, 0), DATA_ADDR + 4),
    ] {
        let worker = vec![asm::movz(2, 0x77, 0), inst, asm::movz(0, 0, 0), asm::RET];
        let elf = build_single_worker_elf(&worker, false, bad_addr, generated);
        let out = run_worker(host, &elf, path, expect_own_code);
        assert_eq!(
            out.exit_code,
            128 + i32::from(SIGBUS),
            "{label} on {path:?} must die with SIGBUS, got exit {}, crashes: {:#?}",
            out.exit_code,
            out.crashes
        );
        let crash = out.main_crash().expect("expected crash report");
        assert_eq!(crash.signal, SIGBUS, "{label} on {path:?}");
        assert_eq!(crash.fault_address, Some(bad_addr), "{label} on {path:?}");
    }

    // 2. Caught SIGBUS (`SA_SIGINFO` handler verifies `BUS_ADRALN` and `si_addr`, advances PC+4):
    //    - Byte `stlrb`/`ldarb`/`ldaprb` at odd `base + 3` succeeds with 0 faults.
    //    - Aligned 8-byte `stlr`/`ldar`/`ldapr` at `base + 0x10` succeeds with 0 faults.
    //    - Misaligned `ldarh [base+1]`, `ldapr w [base+2]`, `ldar x [base+4]`, `stlr x [base+4]`,
    //      `stllr x [base+6]` each raise SIGBUS at their exact address without modifying memory!
    let mut w = Vec::new();
    let mut fail_branches = Vec::new();
    // x0 = DATA_ADDR.
    // (a) Odd-address byte accesses at DATA_ADDR + 3: must NOT fault.
    w.push(asm::add_imm(1, 0, 3, false));
    w.push(asm::movz(2, 0xa5, 0));
    w.push(stlr(0, 2, 1)); // stlrb w2, [x1]
    w.push(ldar(0, 3, 1)); // ldarb w3, [x1]
    w.push(ldapr(0, 4, 1)); // ldaprb w4, [x1]
    w.push(cmp_imm(3, 0xa5));
    fail_branches.push(w.len());
    w.push(0);
    w.push(cmp_imm(4, 0xa5));
    fail_branches.push(w.len());
    w.push(0);
    w.push(stlr(0, asm::ZR, 1)); // clear byte back to 0 so [DATA_ADDR..+16] is all zero

    // (b) Aligned 8-byte accesses at DATA_ADDR + 0x10: must NOT fault.
    w.push(asm::add_imm(1, 0, 0x10, false));
    w.push(asm::movz(2, 0x0abc, 0));
    w.push(stlr(3, 2, 1));
    w.push(ldar(3, 3, 1));
    w.push(ldapr(3, 4, 1));
    w.push(cmp_imm(3, 0x0abc));
    fail_branches.push(w.len());
    w.push(0);
    w.push(cmp_imm(4, 0x0abc));
    fail_branches.push(w.len());
    w.push(0);

    // (c) Five misaligned accesses inside [DATA_ADDR, DATA_ADDR + 16):
    w.push(asm::movz(2, 0xbeef, 0));
    w.push(asm::add_imm(1, 0, 1, false));
    w.push(ldar(1, 3, 1)); // fault 0: DATA_ADDR + 1
    w.push(asm::add_imm(1, 0, 2, false));
    w.push(ldapr(2, 3, 1)); // fault 1: DATA_ADDR + 2
    w.push(asm::add_imm(1, 0, 4, false));
    w.push(ldar(3, 3, 1)); // fault 2: DATA_ADDR + 4
    w.push(stlr(3, 2, 1)); // fault 3: DATA_ADDR + 4 (must NOT write 0xbeef!)
    w.push(asm::add_imm(1, 0, 6, false));
    w.push(stllr(3, 2, 1)); // fault 4: DATA_ADDR + 6 (must NOT write 0xbeef!)

    // Return exact diagnostic code: 0 on success, 10..13 on early branch, 20+count if count != 5,
    // 40 if misaligned store leaked, 50+idx if logged si_addr mismatched.
    let mut checks = Vec::new();
    w.push(asm::ldr(5, 0, 0));
    checks.push((w.len(), true, 40_u16));
    w.push(0);
    w.push(asm::ldr(5, 0, 8));
    checks.push((w.len(), true, 41));
    w.push(0);
    w.push(asm::ldr(5, 0, 0x1f8));
    w.push(cmp_imm(5, 5));
    checks.push((w.len(), false, 20));
    w.push(0);
    for (idx, off) in [(0_u16, 1_u16), (1, 2), (2, 4), (3, 4), (4, 6)] {
        w.push(asm::ldr(5, 0, 0x200 + idx * 8));
        w.push(asm::add_imm(7, 0, off, false));
        w.push(cmp_reg(5, 7));
        checks.push((w.len(), false, 50 + idx));
        w.push(0);
    }
    w.push(asm::movz(0, 0, 0));
    w.push(asm::RET);

    for (i, at) in fail_branches.into_iter().enumerate() {
        let target = w.len() as i32;
        w[at] = asm::b_cond(COND_NE, target - at as i32);
        w.push(asm::movz(0, 10 + i as u16, 0));
        w.push(asm::RET);
    }
    for (at, is_cbnz, code) in checks {
        let target = w.len() as i32;
        w[at] = if is_cbnz {
            asm::cbz(true, true, 5, target - at as i32)
        } else {
            asm::b_cond(COND_NE, target - at as i32)
        };
        if code == 20 {
            w.push(asm::add_imm(0, 5, 20, false));
        } else {
            w.push(asm::movz(0, code, 0));
        }
        w.push(asm::RET);
    }

    let elf = build_single_worker_elf(&w, true, DATA_ADDR, generated);
    let out = run_worker(host, &elf, path, expect_own_code);
    assert_eq!(
        out.exit_code, 0,
        "caught SIGBUS alignment test failed on {path:?} with exit {}, crashes: {:#?}",
        out.exit_code, out.crashes
    );
}
