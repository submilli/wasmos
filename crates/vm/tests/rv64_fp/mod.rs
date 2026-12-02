//! The program `rv64_fp_differential.rs` runs twice, through the interpreter and through the
//! translator: a statically linked RISC-V executable, written out here, that executes every
//! floating-point instruction on a table of operands and writes every result to stdout.
//!
//! Each record of the table holds three doubles, three single-precision register values (most
//! of them NaN-boxed, some not) and an integer. For each record the program sets `fcsr` from
//! the integer, executes the cases of `cases`, and stores what each writes to its destination
//! register into an 8-byte slot of the output.

pub mod asm;
pub mod operands;

use asm::*;

/// Where the code is loaded, and the table and the output after it.
pub const TEXT: u64 = 0x1_0000;
pub const DATA: u64 = 0x10_0000;
const RECORD: usize = 56;

/// Registers: the record pointer, the output pointer and the records left.
const S0: u8 = 8;
const S1: u8 = 9;
const S2: u8 = 18;
const T0: u8 = 5;
const A0: u8 = 10;
const A1: u8 = 11;
const A2: u8 = 12;
const A7: u8 = 17;
/// Operands of the double-precision cases, then of the single-precision ones; the result.
const FD: [u8; 3] = [1, 2, 3];
const FS: [u8; 3] = [4, 5, 6];
const F10: u8 = 10;

/// Where a case leaves its result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    Float,
    Int,
    /// The case stores to the output itself.
    Memory,
}

pub struct Case {
    pub name: String,
    pub word: u32,
    pub dest: Dest,
}

fn case(name: impl Into<String>, word: u32, dest: Dest) -> Case {
    Case { name: name.into(), word, dest }
}

/// Every instruction of F and D, and the floating-point CSRs, as the cases of one record.
pub fn cases() -> Vec<Case> {
    let mut out = vec![
        // `fcsr` from the integer, then each field read back; `fflags` is cleared as it is read.
        case("fscsr", csr(1, 3, T0, 0), Dest::Memory),
        case("frcsr", csr(2, 3, 0, A0), Dest::Int),
        case("frrm", csr(2, 2, 0, A0), Dest::Int),
        case("csrrci fflags", csr(7, 1, 0x1f, A0), Dest::Int),
        case("frcsr after", csr(2, 3, 0, A0), Dest::Int),
    ];
    for (fmt, suffix, [r1, r2, r3]) in [(1, "d", FD), (0, "s", FS)] {
        let name = |op: &str| format!("{op}.{suffix}");
        let f = |funct5, rm, rs2| op_fp(funct5, fmt, rm, F10, r1, rs2);
        for (op, funct5) in [("fadd", 0x00), ("fsub", 0x01), ("fmul", 0x02), ("fdiv", 0x03)] {
            out.push(case(name(op), f(funct5, 0, r2), Dest::Float));
        }
        // A rounding mode other than nearest-even is ignored by arithmetic, static or dynamic.
        out.push(case(name("fadd dyn"), f(0x00, 7, r2), Dest::Float));
        out.push(case(name("fmul rtz"), f(0x02, 1, r2), Dest::Float));
        out.push(case(name("fdiv rup"), f(0x03, 3, r2), Dest::Float));
        out.push(case(name("fsqrt"), f(0x0b, 0, 0), Dest::Float));
        for (op, opcode) in [("fmadd", 0x43), ("fmsub", 0x47), ("fnmsub", 0x4b), ("fnmadd", 0x4f)] {
            out.push(case(name(op), fma(opcode, fmt, F10, r1, r2, r3), Dest::Float));
        }
        for (op, rm) in [("fsgnj", 0), ("fsgnjn", 1), ("fsgnjx", 2)] {
            out.push(case(name(op), f(0x04, rm, r2), Dest::Float));
            // The same register twice: `fmv`, `fneg` and `fabs`.
            out.push(case(name(&format!("{op} same")), f(0x04, rm, r1), Dest::Float));
        }
        out.push(case(name("fmin"), f(0x05, 0, r2), Dest::Float));
        out.push(case(name("fmax"), f(0x05, 1, r2), Dest::Float));
        for (op, rm) in [("feq", 2), ("flt", 1), ("fle", 0)] {
            out.push(case(name(op), op_fp(0x14, fmt, rm, A0, r1, r2), Dest::Int));
        }
        out.push(case(name("fclass"), op_fp(0x1c, fmt, 1, A0, r1, 0), Dest::Int));
        out.push(case(name("fmv.x"), op_fp(0x1c, fmt, 0, A0, r1, 0), Dest::Int));
        out.push(case(name("fmv.x from int"), op_fp(0x1e, fmt, 0, F10, T0, 0), Dest::Float));
        for (kind, int) in ["w", "wu", "l", "lu"].into_iter().enumerate() {
            for rm in [0, 1, 2, 3, 4, 7] {
                let word = op_fp(0x18, fmt, rm, A0, r1, kind as u8);
                out.push(case(format!("fcvt.{int}.{suffix} rm{rm}"), word, Dest::Int));
            }
            let word = op_fp(0x1a, fmt, 7, F10, T0, kind as u8);
            out.push(case(format!("fcvt.{suffix}.{int}"), word, Dest::Float));
        }
    }
    out.push(case("fcvt.s.d", op_fp(0x08, 0, 7, F10, FD[0], 1), Dest::Float));
    out.push(case("fcvt.d.s", op_fp(0x08, 1, 7, F10, FS[0], 0), Dest::Float));
    // A load of 4 bytes is boxed, whatever they are; a store of 4 keeps the low half.
    out.push(case("flw", fload(0, F10, S0, 0), Dest::Float));
    out.push(case("flw boxed", fload(0, F10, S0, 24), Dest::Float));
    out.push(case("fsw", fstore(0, FS[0], S1, 0), Dest::Memory));
    out.push(case("fsw unboxed", fstore(0, FD[0], S1, 4), Dest::Memory));
    out
}

/// The program: the loop over the records, then the output written to stdout in a loop of
/// `write` calls, then `exit(0)`.
pub fn program(records: usize) -> Vec<u32> {
    let cases = cases();
    let mut code = Vec::new();
    code.extend(li(S0, DATA as i64));
    code.extend(li(S1, output_addr(records) as i64));
    code.extend(li(S2, records as i64));
    let top = code.len();
    for (i, reg) in FD.into_iter().chain(FS).enumerate() {
        code.push(fload(1, reg, S0, (i * 8) as i32));
    }
    code.push(i_type(0x03, 3, T0, S0, 48));
    for case in &cases {
        code.push(case.word);
        match case.dest {
            Dest::Float => code.push(fstore(1, F10, S1, 0)),
            Dest::Int => code.push(s_type(0x23, 3, S1, A0, 0)),
            Dest::Memory => {}
        }
        code.push(addi(S1, S1, 8));
    }
    code.push(addi(S0, S0, RECORD as i32));
    code.push(addi(S2, S2, -1));
    code.push(b_type(0, S2, 0, 8));
    let back = (top as i64 - code.len() as i64) * 4;
    code.push(j_type(0, back as i32));

    let len = output_len(records) as i64;
    code.extend(li(S1, output_addr(records) as i64));
    code.extend(li(S2, len));
    let write = code.len();
    code.extend([addi(A0, 0, 1), addi(A1, S1, 0), addi(A2, S2, 0), addi(A7, 0, 64), ECALL]);
    // A write that fails or writes nothing ends the program with status 1.
    code.push(b_type(5, 0, A0, 24));
    code.push(r_type(0x33, 0, 0, S1, S1, A0));
    code.push(r_type(0x33, 0, 0x20, S2, S2, A0));
    let back = (write as i64 - code.len() as i64) * 4;
    code.push(b_type(1, S2, 0, back as i32));
    code.push(addi(A0, 0, 0));
    code.push(b_type(0, 0, 0, 8));
    code.push(addi(A0, 0, 1));
    code.extend([addi(A7, 0, 93), ECALL]);
    code
}

pub fn output_addr(records: usize) -> u64 {
    (DATA + (records * RECORD) as u64 + 0xfff) & !0xfff
}

pub fn output_len(records: usize) -> usize {
    records * cases().len() * 8
}

/// A statically linked `ET_EXEC` image of `code` at `TEXT` and the records at `DATA`, with
/// room for the output after them.
pub fn elf(code: &[u32], table: &[u8], records: usize) -> Vec<u8> {
    let text: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mem_end = output_addr(records) + output_len(records) as u64;
    let text_off = 0x1000_u64;
    let data_off = (text_off + text.len() as u64 + 0xfff) & !0xfff;
    let mut out = Vec::new();
    // ELF header: 64-bit, little-endian, version 1, `ET_EXEC`, `EM_RISCV`, double-float ABI.
    out.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend([0; 8]);
    out.extend(2_u16.to_le_bytes());
    out.extend(243_u16.to_le_bytes());
    out.extend(1_u32.to_le_bytes());
    out.extend(TEXT.to_le_bytes());
    out.extend(64_u64.to_le_bytes());
    out.extend(0_u64.to_le_bytes());
    out.extend(0x4_u32.to_le_bytes());
    for half in [64_u16, 56, 2, 64, 0, 0] {
        out.extend(half.to_le_bytes());
    }
    // Program headers: text read and execute, data read and write.
    for (flags, offset, vaddr, filesz, memsz) in [
        (5_u32, text_off, TEXT, text.len() as u64, text.len() as u64),
        (6, data_off, DATA, table.len() as u64, mem_end - DATA),
    ] {
        out.extend(1_u32.to_le_bytes());
        out.extend(flags.to_le_bytes());
        for word in [offset, vaddr, vaddr, filesz, memsz, 0x1000] {
            out.extend(word.to_le_bytes());
        }
    }
    out.resize(text_off as usize, 0);
    out.extend(&text);
    out.resize(data_off as usize, 0);
    out.extend(table);
    out
}
