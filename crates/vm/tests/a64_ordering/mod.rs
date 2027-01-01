//! Multi-vCPU AArch64 memory-ordering litmus tests and alignment tests (`SUB-2926`).
//!
//! Runs two processes concurrently across two vCPUs over a shared `MAP_SHARED | MAP_ANONYMOUS`
//! mapping and verifies that:
//! 1. **Message passing (`MP`)**: storing data then publishing a flag with `stlr`, `dmb ish`, or
//!    `dsb ish` is never observed out of order by a reader polling the flag with `ldar`, `ldapr`,
//!    `dmb ish`, or `dsb ish`.
//! 2. **Store buffering (`SB`)**: storing to one flag and loading another across `stlr` + `ldar`,
//!    `dmb ish`, or `dsb ish` never allows both sides to read the previous round's value.
//! 3. **Alignment (`SIGBUS`)**: misaligned `ldar`, `ldlar`, `ldapr`, `stlr`, and `stllr` raise
//!    `SIGBUS` (`BUS_ADRALN`) with exact `si_addr` on every path, even when not crossing a 16-byte
//!    boundary on `FEAT_LSE2` arm64 hosts.

#![allow(
    dead_code,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]

pub mod align;
pub mod litmus;

use std::sync::Arc;

use crate::support::{OsConfig, decode_i64s, run_os_blocking, wasm_config};
use wasmos_aarch64::encode::{asm, mov_imm};
use wasmos_vm::{DEFAULT_PROCESS_STORE_LIMITS, Host, HostConfig, StoreResourceLimits};

pub use align::assert_ordered_alignment_on_path;
pub use litmus::{message_passing_worker, store_buffering_worker};

pub const CODE_ADDR: u64 = 0x41_0000;
pub const DATA_ADDR: u64 = 0x42_0000;
pub const ALIGN: u64 = 0x1_0000;
pub const SVC: u32 = 0xd400_0001;

pub const SYS_WRITE: u16 = 64;
pub const SYS_EXIT_GROUP: u16 = 94;
pub const SYS_CLONE: u16 = 220;
pub const SYS_MMAP: u16 = 222;
pub const SYS_MPROTECT: u16 = 226;
pub const SYS_WAIT4: u16 = 260;

pub const SIGCHLD: u16 = 17;
pub const PROT_READ: u16 = 1;
pub const PROT_WRITE: u16 = 2;
pub const PROT_EXEC: u16 = 4;
pub const MAP_SHARED_ANON: u16 = 0x01 | 0x20;
pub const MAP_PRIVATE_ANON: u16 = 0x02 | 0x20;

pub const DMB_ISH: u32 = 0xd503_3bbf;
pub const DSB_ISH: u32 = 0xd503_3b9f;

pub const COND_EQ: u8 = 0;
pub const COND_NE: u8 = 1;
pub const COND_HS: u8 = 2;
pub const COND_LO: u8 = 3;
pub const COND_LS: u8 = 9;

#[derive(Clone, Copy, Debug)]
pub enum BarrierKind {
    /// `stlr` + `ldar`.
    AcqRel,
    /// `stlr` + `ldapr` (RCpc acquire load, valid for message passing).
    Ldapr,
    /// `dmb ish`.
    Dmb,
    /// `dsb ish`.
    Dsb,
}

#[derive(Clone, Copy, Debug)]
pub enum ExecPath {
    /// Runs the worker inside the ELF executable itself (compiled or own code).
    Executable,
    /// Runs the worker in `PROT_EXEC` generated memory on the interpreter (`regions: 0`).
    Interpreter,
    /// Runs the worker in `PROT_EXEC` generated memory as a translated region (`region_heat: 0`).
    Region,
}

pub const fn store_limits_for_path(path: ExecPath) -> StoreResourceLimits {
    match path {
        ExecPath::Executable => DEFAULT_PROCESS_STORE_LIMITS,
        ExecPath::Interpreter => StoreResourceLimits { regions: 0, ..DEFAULT_PROCESS_STORE_LIMITS },
        ExecPath::Region => StoreResourceLimits { region_heat: 0, ..DEFAULT_PROCESS_STORE_LIMITS },
    }
}

pub(crate) const fn ldar_x(rt: u8, rn: u8) -> u32 {
    0xc8df_fc00 | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}

pub(crate) const fn ldapr_x(rt: u8, rn: u8) -> u32 {
    0xf8bf_c000 | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}

pub(crate) const fn stlr_x(rt: u8, rn: u8) -> u32 {
    0xc89f_fc00 | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}

pub(crate) const fn ldaddal_x(rs: u8, rt: u8, rn: u8) -> u32 {
    0xf8e0_0000 | ((rs as u32 & 31) << 16) | ((rn as u32 & 31) << 5) | (rt as u32 & 31)
}

pub(crate) const fn lsl_x(rd: u8, rn: u8, shift: u8) -> u32 {
    let immr = (64 - (shift & 63)) & 63;
    let imms = 63 - (shift & 63);
    0xd340_0000 | ((immr as u32) << 16) | ((imms as u32) << 10) | ((rn as u32 & 31) << 5) | (rd as u32 & 31)
}

pub(crate) const fn lsr_x(rd: u8, rn: u8, shift: u8) -> u32 {
    asm::lsr(rd, rn, shift)
}

pub(crate) const fn cmp_reg(rn: u8, rm: u8) -> u32 {
    asm::sub_reg(asm::ZR, rn, rm) | (1 << 29)
}

pub(crate) const fn cmp_imm(rn: u8, imm: u16) -> u32 {
    asm::sub_imm(asm::ZR, rn, imm, false) | (1 << 29)
}

pub(crate) fn emit_mov64(words: &mut Vec<u32>, rd: u8, val: u64) {
    words.extend_from_slice(mov_imm(rd, val).as_slice());
}

/// Builds a static AArch64 ELF that maps 64 KiB `MAP_SHARED | MAP_ANONYMOUS`, optionally stages
/// `worker` into a `PROT_EXEC` generated-code page (`generated == true`), forks via `SYS_clone`,
/// runs `worker(shm, 0)` in parent and `worker(shm, 1)` in child concurrently across two vCPUs,
/// writes the 8-byte violation count to stdout, and exits 0 iff violations == 0.
pub fn build_litmus_elf(worker: &[u32], generated: bool) -> Vec<u8> {
    let mut words = Vec::new();
    let worker_word = if generated {
        0
    } else {
        let at = words.len();
        words.extend_from_slice(worker);
        at
    };

    let entry_word = words.len();
    words.extend([
        asm::movz(0, 0, 0),
        asm::movz(1, 1, 1), // 0x1_0000
        asm::movz(2, PROT_READ | PROT_WRITE, 0),
        asm::movz(3, MAP_SHARED_ANON, 0),
        asm::movn(4, 0, 0), // -1
        asm::movz(5, 0, 0),
        asm::movz(8, SYS_MMAP, 0),
        SVC,
        asm::mov_reg(19, 0),
    ]);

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
        emit_mov64(&mut words, 9, DATA_ADDR);
        emit_mov64(&mut words, 10, worker.len() as u64);
        let copy_loop = words.len();
        words.extend([
            asm::ldr_w(11, 9, 0),
            asm::str_w(11, 20, 0),
            asm::add_imm(9, 9, 4, false),
            asm::add_imm(20, 20, 4, false),
            asm::sub_imm(10, 10, 1, false),
        ]);
        let back = copy_loop as i32 - words.len() as i32;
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

    words.extend([
        asm::movz(0, SIGCHLD, 0),
        asm::movz(1, 0, 0),
        asm::movz(2, 0, 0),
        asm::movz(3, 0, 0),
        asm::movz(4, 0, 0),
        asm::movz(8, SYS_CLONE, 0),
        SVC,
    ]);
    let branch_child = words.len();
    words.push(0);

    // --- Parent (role = 0) ---
    words.push(asm::mov_reg(21, 0));
    words.push(asm::mov_reg(0, 19));
    words.push(asm::movz(1, 0, 0));
    if generated {
        words.push(asm::blr(20));
    } else {
        let call_at = words.len();
        words.push(asm::bl(worker_word as i32 - call_at as i32));
    }
    words.extend([
        asm::mov_reg(0, 21),
        asm::movz(1, 0, 0),
        asm::movz(2, 0, 0),
        asm::movz(3, 0, 0),
        asm::movz(8, SYS_WAIT4, 0),
        SVC,
        asm::movz(0, 1, 0),
        asm::add_imm(1, 19, 0x700, false),
        asm::movz(2, 8, 0),
        asm::movz(8, SYS_WRITE, 0),
        SVC,
        asm::ldr(9, 19, 0x700),
    ]);
    words.push(asm::cbz(true, true, 9, 4));
    words.extend([asm::movz(0, 0, 0), asm::movz(8, SYS_EXIT_GROUP, 0), SVC]);
    words.extend([asm::movz(0, 1, 0), asm::movz(8, SYS_EXIT_GROUP, 0), SVC]);

    // --- Child (role = 1) ---
    let child_at = words.len();
    words[branch_child] = asm::cbz(false, true, 0, child_at as i32 - branch_child as i32);
    words.push(asm::mov_reg(0, 19));
    words.push(asm::movz(1, 1, 0));
    if generated {
        words.push(asm::blr(20));
    } else {
        let call_at = words.len();
        words.push(asm::bl(worker_word as i32 - call_at as i32));
    }
    words.extend([
        asm::str(0, 19, 0x700),
        asm::movz(0, 0, 0),
        asm::movz(8, SYS_EXIT_GROUP, 0),
        SVC,
    ]);

    let data_bytes: Vec<u8> = if generated {
        worker.iter().flat_map(|w| w.to_le_bytes()).collect()
    } else {
        Vec::new()
    };
    encode_elf(&words, entry_word, &data_bytes)
}

pub(crate) fn encode_elf(words: &[u32], entry_word: usize, data_bytes: &[u8]) -> Vec<u8> {
    let entry = CODE_ADDR + 4 * entry_word as u64;
    let code_len = 4 * words.len() as u64;
    let data_file_off = ALIGN * 2;
    let data_filesz = data_bytes.len() as u64;
    let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
    elf.resize(16, 0);
    elf.extend(2_u16.to_le_bytes());
    elf.extend(183_u16.to_le_bytes());
    elf.extend(1_u32.to_le_bytes());
    elf.extend(entry.to_le_bytes());
    elf.extend(64_u64.to_le_bytes());
    elf.extend(0_u64.to_le_bytes());
    elf.extend(0_u32.to_le_bytes());
    for value in [64_u16, 56, 2, 0, 0, 0] {
        elf.extend(value.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes());
    elf.extend(5_u32.to_le_bytes());
    for value in [ALIGN, CODE_ADDR, CODE_ADDR, code_len, code_len, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes());
    elf.extend(6_u32.to_le_bytes());
    for value in [data_file_off, DATA_ADDR, DATA_ADDR, data_filesz, ALIGN, ALIGN] {
        elf.extend(value.to_le_bytes());
    }
    elf.resize(ALIGN as usize, 0);
    elf.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    if !data_bytes.is_empty() {
        elf.resize(data_file_off as usize, 0);
        elf.extend_from_slice(data_bytes);
    }
    elf
}

pub fn run_litmus(host: &Arc<Host>, worker: &[u32], path: ExecPath) -> i64 {
    let generated = !matches!(path, ExecPath::Executable);
    let elf = build_litmus_elf(worker, generated);
    let cfg = OsConfig {
        memory_max: 64 << 20,
        vcpus: 2,
        store_limits: store_limits_for_path(path),
        ..wasm_config(&elf, &["/bin/litmus"], &[], b"")
    };
    let out = run_os_blocking(host, cfg).expect("run_os_blocking");
    let counts = decode_i64s(&out.stdout);
    assert_eq!(
        counts.len(),
        1,
        "{path:?} unexpected stdout {:?}, exit {}, crashes: {:#?}",
        out.stdout,
        out.exit_code,
        out.crashes
    );
    counts[0]
}

pub fn make_parallel_host() -> Arc<Host> {
    Arc::new(Host::new(HostConfig { workers: 2, ..HostConfig::default() }).expect("Host::new"))
}
