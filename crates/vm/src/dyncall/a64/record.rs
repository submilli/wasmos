//! The record a frame of the AArch64 interpreter leaves in the fork frame buffer
//! (`docs/abi.md` §12.9, `docs/arch.md` §8.7): the hart and what it was waiting for, as
//! `dyncall::record` is for RV64 code. Nothing here touches the engine or guest memory: a
//! record is bytes.
//!
//! The layout is private to the kernel. A record is written and read back by the same
//! kernel, in a parent and in the child it forked.

#![forbid(unsafe_code)]

use wasmos_aarch64::Cpu;
use wasmos_aarch64::decode::SP;
use wasmos_aarch64::simd::Vregs;
use wasmos_abi::DYN_BASE;

use super::super::record::Pending;

/// The size of a record: 40 words of scalar state, then the SIMD registers
/// (`Vregs::to_bytes`). A multiple of 16, like every frame `postlink` writes, so the top of
/// the frame buffer stays aligned.
pub(super) const BYTES: usize = SCALAR_BYTES + Vregs::STATE_BYTES;
const SCALAR_BYTES: usize = WORDS * 8;
const WORDS: usize = 40;
const _: () = assert!(BYTES.is_multiple_of(16));

/// The first word of a record, less its low byte, which says what was pending. It differs
/// from the one of a record of RV64 code, so a gate entered while its thread rewinds can
/// tell whose frame is on top of the frame buffer.
const MAGIC: u64 = u64::from_le_bytes(*b"\0a64rec\0");
const KIND_CALL: u64 = 1;
const KIND_FORK: u64 = 2;

// The words of a record. The general registers follow: `x0` to `x30`.
const TAG: usize = 0;
const INDEX: usize = 1;
const CALLERS: usize = 2;
const PC: usize = 3;
const STACK: usize = 4;
const NZCV: usize = 5;
const FPCR: usize = 6;
const FPSR: usize = 7;
const TPIDR: usize = 8;
const X: usize = 9;
const _: () = assert!(X + 31 == WORDS);

/// The record of `cpu`, stopped for `pending`: every register.
///
/// The count of instructions and the reservation of an exclusive load are not in it. Nothing
/// the code can observe depends on the first, and the second never outlives a return from
/// the interpreter.
pub(super) fn encode(cpu: &Cpu, pending: Pending) -> Vec<u8> {
    let (kind, index, callers) = match pending {
        Pending::Call { index, callers } => (KIND_CALL, index, callers),
        Pending::Fork => (KIND_FORK, 0, 0),
    };
    let head =
        [MAGIC | kind, index, callers, cpu.pc(), cpu.x(SP), cpu.nzcv(), cpu.fpcr(), cpu.fpsr(), cpu.tpidr()];
    let x = (0..31).map(|reg| cpu.x(reg));
    let mut bytes: Vec<u8> = head.into_iter().chain(x).flat_map(u64::to_le_bytes).collect();
    bytes.extend_from_slice(&cpu.vregs().to_bytes());
    bytes
}

/// Whether `word`, the first of the [`BYTES`] on top of a frame buffer, starts a record.
pub(super) const fn is_tag(word: u64) -> bool {
    word & !0xff == MAGIC && matches!(word & 0xff, KIND_CALL | KIND_FORK)
}

/// The hart and what it was waiting for, from the bytes [`encode`] wrote. `None` if they are
/// not a record.
pub(super) fn decode(bytes: &[u8]) -> Option<(Cpu, Pending)> {
    if bytes.len() != BYTES {
        return None;
    }
    let (scalar, vector) = bytes.split_at(SCALAR_BYTES);
    let words: Vec<u64> = scalar.as_chunks::<8>().0.iter().map(|word| u64::from_le_bytes(*word)).collect();
    let word = |at: usize| words.get(at).copied();
    let tag = word(TAG)?;
    let pending = match (tag & !0xff == MAGIC, tag & 0xff) {
        (true, KIND_CALL) => Pending::Call { index: word(INDEX)?, callers: word(CALLERS)? },
        (true, KIND_FORK) => Pending::Fork,
        _ => return None,
    };
    let mut cpu = Cpu::new(DYN_BASE);
    cpu.set_pc(word(PC)?);
    cpu.set_x(SP, word(STACK)?);
    cpu.set_nzcv(word(NZCV)?);
    cpu.set_fpcr(word(FPCR)?);
    cpu.set_fpsr(word(FPSR)?);
    cpu.set_tpidr(word(TPIDR)?);
    for reg in 0..31_u8 {
        cpu.set_x(reg, word(X.saturating_add(usize::from(reg)))?);
    }
    *cpu.vregs_mut() = Vregs::from_bytes(vector.try_into().ok()?);
    Some((cpu, pending))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// A hart with a different value in every register.
    fn hart() -> Cpu {
        let mut cpu = Cpu::new(DYN_BASE);
        for reg in 0..31_u8 {
            cpu.set_x(reg, 0x1111_0000_0000_0000 | u64::from(reg));
            cpu.vregs_mut().set(reg, (u128::from(reg) << 100) | 0x77);
        }
        cpu.vregs_mut().set(31, u128::MAX - 5);
        cpu.set_x(SP, 0x7_ff00);
        cpu.set_pc(DYN_BASE + 0x124);
        cpu.set_nzcv(0x6000_0000);
        cpu.set_fpcr(0x0040_0000);
        cpu.set_fpsr(0x0800_0011);
        cpu.set_tpidr(0x5_0000);
        cpu
    }

    #[test]
    fn a_record_gives_back_the_hart_and_what_was_pending() {
        let cpu = hart();
        for pending in [Pending::Call { index: 7, callers: 0x7_fff0 }, Pending::Fork] {
            let bytes = encode(&cpu, pending);
            assert_eq!(bytes.len(), BYTES);
            assert_eq!(bytes.len() % 16, 0, "the top of the frame buffer stays aligned");
            assert!(is_tag(u64::from_le_bytes(bytes[..8].try_into().unwrap_or([0; 8]))));
            assert_eq!(decode(&bytes), Some((cpu.clone(), pending)));
        }
    }

    #[test]
    fn bytes_that_are_not_a_record_are_refused() {
        let good = encode(&hart(), Pending::Fork);
        assert_eq!(decode(&good[..BYTES - 8]), None, "too short");
        assert_eq!(decode(&[good.as_slice(), &[0; 8]].concat()), None, "too long");
        assert_eq!(decode(&[0; BYTES]), None, "a frame buffer nothing was pushed on");
        for (at, value) in [(0, 0), (0, 3), (6, 0)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(decode(&bad), None, "byte {at} = {value}");
            assert!(!is_tag(u64::from_le_bytes(bad[..8].try_into().unwrap_or([0; 8]))));
        }
        // The record of RV64 code is not one of AArch64 code.
        assert!(!is_tag(u64::from_le_bytes(*b"\0rv64rec") | 1));
    }

    #[test]
    fn registers_keep_only_the_bits_they_have() {
        let mut bytes = encode(&hart(), Pending::Fork);
        for word in [NZCV, FPCR, FPSR] {
            bytes[word * 8..word * 8 + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        }
        let Some((cpu, _)) = decode(&bytes) else { panic!("not a record") };
        assert_eq!((cpu.nzcv(), cpu.fpcr(), cpu.fpsr()), (0xf000_0000, 0x07c0_0000, 0x0800_009f));
        assert_eq!(cpu.code_base(), DYN_BASE);
    }
}
