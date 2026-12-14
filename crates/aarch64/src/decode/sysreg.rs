//! The system registers user code reads and writes with `mrs` and `msr`.
//!
//! An [`Inst`](super::Inst) carries a register as the fifteen bits of its encoding: `o0`,
//! `op1`, `CRn`, `CRm`, `op2`. The registers here are the ones EL0 has, and the identification
//! registers Linux answers for it by emulation; any other is an illegal instruction.

/// Encodings, as `Inst::imm` holds them.
pub struct SysReg;

const fn key(o0: i64, op1: i64, crn: i64, crm: i64, op2: i64) -> i64 {
    (o0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

impl SysReg {
    pub const NZCV: i64 = key(1, 3, 4, 2, 0);
    pub const FPCR: i64 = key(1, 3, 4, 4, 0);
    pub const FPSR: i64 = key(1, 3, 4, 4, 1);
    pub const TPIDR_EL0: i64 = key(1, 3, 13, 0, 2);
    pub const TPIDRRO_EL0: i64 = key(1, 3, 13, 0, 3);
    pub const CTR_EL0: i64 = key(1, 3, 0, 0, 1);
    pub const DCZID_EL0: i64 = key(1, 3, 0, 0, 7);
    pub const CNTFRQ_EL0: i64 = key(1, 3, 14, 0, 0);
    pub const CNTPCT_EL0: i64 = key(1, 3, 14, 0, 1);
    pub const CNTVCT_EL0: i64 = key(1, 3, 14, 0, 2);
    pub const MIDR_EL1: i64 = key(1, 0, 0, 0, 0);
    pub const MPIDR_EL1: i64 = key(1, 0, 0, 0, 5);
    pub const REVIDR_EL1: i64 = key(1, 0, 0, 0, 6);
}

/// `CTR_EL0`: 64-byte cache lines for instructions and data (`IminLine`, `DminLine` and the
/// reservation granule are 4, in words). `IDC` and `DIC` are clear, so a program that writes code
/// says so with `ic ivau`, which is how translated regions learn of it.
pub const CTR_VALUE: u64 = 0x0000_0000_8444_c004;
/// Bytes one `ic ivau` says have changed: the instruction cache line of [`CTR_VALUE`].
pub const ICACHE_LINE: u64 = 64;
const _: () = assert!(ICACHE_LINE == 4 << (CTR_VALUE & 0xf));
/// `DCZID_EL0`: `dc zva` is allowed and zeroes 64 bytes (16 words).
pub const DCZID_VALUE: u64 = 4;
/// Bytes one `dc zva` zeroes.
pub const ZVA_BYTES: u64 = 64;
/// `CNTFRQ_EL0`: the counters count nanoseconds of the monotonic clock.
pub const COUNTER_HZ: u64 = 1_000_000_000;
/// `MIDR_EL1`: an implementation of no vendor (`Implementer` 0), architecture by feature
/// registers.
pub const MIDR_VALUE: u64 = 0x000f_0000;

/// `NZCV` holds the flags in bits 31..28.
pub const NZCV_MASK: u64 = 0xf000_0000;
/// The bits of `FPCR` that exist here: `AHP`, `DN`, `FZ` and `RMode`. They are stored and
/// read back; none changes how an instruction computes (`docs/abi.md` §18.9).
pub const FPCR_MASK: u64 = 0x07c0_0000;
/// The bits of `FPSR` that exist: `QC` and the cumulative exception flags.
pub const FPSR_MASK: u64 = 0x0800_009f;

/// What reading a register that is not part of the thread's state gives, if user code may
/// read it. The identification registers are the ones Linux emulates for EL0: `MIDR_EL1`
/// and the feature registers in `op0 = 3, op1 = 0, CRn = 0, CRm = 4..=7`, which describe the
/// instruction set this crate decodes.
#[must_use]
pub const fn constant(register: i64) -> Option<u64> {
    const ISAR0: i64 = key(1, 0, 0, 6, 0);
    const ISAR1: i64 = key(1, 0, 0, 6, 1);
    const PFR0: i64 = key(1, 0, 0, 4, 0);
    match register {
        SysReg::CTR_EL0 => Some(CTR_VALUE),
        SysReg::DCZID_EL0 => Some(DCZID_VALUE),
        SysReg::CNTFRQ_EL0 => Some(COUNTER_HZ),
        SysReg::TPIDRRO_EL0 | SysReg::MPIDR_EL1 | SysReg::REVIDR_EL1 => Some(0),
        SysReg::MIDR_EL1 => Some(MIDR_VALUE),
        // CRC32 (bits 19..16 = 1) and the LSE atomics (bits 23..20 = 2).
        ISAR0 => Some(0x0021_0000),
        ISAR1 => Some(0),
        // Floating point and Advanced SIMD without half precision (0 in bits 23..16), EL0
        // and EL1 in AArch64 only.
        PFR0 => Some(0x11),
        _ if is_id_space(register) => Some(0),
        _ => None,
    }
}

/// The feature registers Linux answers for EL0: `op0 = 3, op1 = 0, CRn = 0, CRm = 4..=7`.
const fn is_id_space(register: i64) -> bool {
    let (o0, op1, crn, crm) = (register >> 14, (register >> 11) & 7, (register >> 7) & 15, (register >> 3) & 15);
    o0 == 1 && op1 == 0 && crn == 0 && crm >= 4 && crm <= 7
}

/// Whether `register` is one of the counters, which read the monotonic clock.
#[must_use]
pub const fn is_counter(register: i64) -> bool {
    register == SysReg::CNTVCT_EL0 || register == SysReg::CNTPCT_EL0
}
