//! The record an interpreter frame leaves in the fork frame buffer (`docs/abi.md` §12.6,
//! `docs/arch.md` §8.7).
//!
//! A frame of the interpreter is a host frame, which `fork` cannot unwind as it unwinds an
//! instrumented WebAssembly function. All of its state is a hart and what the hart was
//! waiting for, so that is what the frame saves: one record of a fixed size, pushed on the
//! frame buffer between the frames of the WebAssembly functions below and above it. Nothing
//! here touches the engine or guest memory: a record is bytes.
//!
//! The layout is private to the kernel, as a frame's is to `postlink`. A record is written
//! and read back by the same kernel, in a parent and in the child it forked.

#![forbid(unsafe_code)]

use wasmos_abi::DYN_BASE;
use wasmos_rv64::vector::Vregs;
use wasmos_rv64::Cpu;

/// The size of a record: 70 words of scalar state, then the vector state
/// (`Vregs::to_bytes`). A multiple of 16, like every frame `postlink` writes, so the top of
/// the frame buffer stays aligned.
pub(super) const BYTES: usize = SCALAR_BYTES + Vregs::STATE_BYTES;
const SCALAR_BYTES: usize = WORDS * 8;
const WORDS: usize = 70;
const _: () = assert!(BYTES.is_multiple_of(16));

/// The first word of a record, less its low byte, which says what was pending. A gate
/// import entered while the thread rewinds must find a record at the top of the frame
/// buffer; anything else there means the frames went out of step.
const MAGIC: u64 = u64::from_le_bytes(*b"\0rv64rec");
const KIND_CALL: u64 = 1;
const KIND_FORK: u64 = 2;

// The words of a record. The registers follow: `x0` to `x31`, then `f0` to `f31`.
const TAG: usize = 0;
const INDEX: usize = 1;
const CALLERS: usize = 2;
const PC: usize = 3;
const FCSR: usize = 4;
const X: usize = 5;
const F: usize = X + 32;
// One word after the registers is reserved and zero.
const _: () = assert!(F + 32 < WORDS);

/// What RV64 code was in the middle of when its thread began to unwind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pending {
    /// A call of function-table entry `index`, which has not returned. `callers` is the
    /// `__stack_pointer` of the WebAssembly code that called the RV64 code: what the global
    /// goes back to when the entry does return.
    Call { index: u64, callers: u64 },
    /// An `ecall` that forked. The hart is past it, and `a0` waits for the result.
    Fork,
}

/// The record of `cpu`, stopped for `pending`: every register, the vector ones included.
///
/// The count of instructions and the reservation of an `lr` are not in it. Nothing the code
/// can observe depends on the first, and the second never outlives a return from the
/// interpreter (`docs/arch.md` §8.4).
pub(super) fn encode(cpu: &Cpu, pending: Pending) -> Vec<u8> {
    let (kind, index, callers) = match pending {
        Pending::Call { index, callers } => (KIND_CALL, index, callers),
        Pending::Fork => (KIND_FORK, 0, 0),
    };
    let head = [MAGIC | kind, index, callers, cpu.pc(), u64::from(cpu.fcsr())];
    let x = (0..32).map(|reg| cpu.x(reg));
    let f = (0..32).map(|reg| cpu.f(reg));
    let mut bytes: Vec<u8> = head.into_iter().chain(x).chain(f).flat_map(u64::to_le_bytes).collect();
    bytes.resize(SCALAR_BYTES, 0);
    bytes.extend_from_slice(&cpu.vregs().to_bytes());
    bytes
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
    cpu.set_fcsr(u32::try_from(word(FCSR)? & 0xffff_ffff).unwrap_or(0));
    for reg in 0..32_u8 {
        cpu.set_x(reg, word(X.saturating_add(usize::from(reg)))?);
        cpu.set_f(reg, word(F.saturating_add(usize::from(reg)))?);
    }
    *cpu.vregs_mut() = Vregs::from_bytes(vector.try_into().ok()?);
    Some((cpu, pending))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A hart with a different value in every register.
    fn hart() -> Cpu {
        let mut cpu = Cpu::new(DYN_BASE);
        for reg in 0..32_u8 {
            cpu.set_x(reg, 0x1111_0000_0000_0000 | u64::from(reg));
            cpu.set_f(reg, 0xffff_ffff_0000_0000 | u64::from(reg) << 8);
        }
        cpu.set_pc(DYN_BASE + 0x124);
        cpu.set_fcsr(0xe1);
        // Vector registers of distinct bytes; `vtype` e32 m1, `vl` 3, `vstart` 1, `vcsr` 5.
        let mut v = [0_u8; Vregs::STATE_BYTES];
        for (i, byte) in v.iter_mut().enumerate().take(512) {
            *byte = i as u8;
        }
        for (n, word) in [0x10_u64, 3, 1, 5].into_iter().enumerate() {
            v[512 + n * 8..520 + n * 8].copy_from_slice(&word.to_le_bytes());
        }
        *cpu.vregs_mut() = Vregs::from_bytes(&v);
        cpu
    }

    #[test]
    fn a_record_gives_back_the_hart_and_what_was_pending() {
        let cpu = hart();
        for pending in [Pending::Call { index: 7, callers: 0x7_fff0 }, Pending::Fork] {
            let bytes = encode(&cpu, pending);
            assert_eq!(bytes.len(), BYTES);
            assert_eq!(bytes.len() % 16, 0, "the top of the frame buffer stays aligned");
            assert_eq!(decode(&bytes), Some((cpu.clone(), pending)));
        }
    }

    #[test]
    fn x0_stays_zero_and_fcsr_keeps_only_the_bits_it_has() {
        let mut bytes = encode(&hart(), Pending::Fork);
        let set = |bytes: &mut [u8], word: usize, value: u64| {
            if let Some(slot) = bytes.get_mut(word * 8..word * 8 + 8) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        };
        set(&mut bytes, X, 99);
        set(&mut bytes, FCSR, 0xffff_ffff_ffff_ffff);
        let (cpu, _) = decode(&bytes).unwrap_or_else(|| (Cpu::new(0), Pending::Fork));
        assert_eq!(cpu.x(0), 0);
        assert_eq!(cpu.fcsr(), 0xff);
        assert_eq!(cpu.code_base(), DYN_BASE);
    }

    #[test]
    fn bytes_that_are_not_a_record_are_refused() {
        let good = encode(&hart(), Pending::Fork);
        assert_eq!(decode(&good[..BYTES - 8]), None, "too short");
        assert_eq!(decode(&[good.as_slice(), &[0; 8]].concat()), None, "too long");
        assert_eq!(decode(&[0; BYTES]), None, "a frame buffer nothing was pushed on");
        for (at, value) in [(0, 0), (0, 3), (7, 0)] {
            let mut bad = good.clone();
            if let Some(byte) = bad.get_mut(at) {
                *byte = value;
            }
            assert_eq!(decode(&bad), None, "byte {at} = {value}");
        }
        // The frame of an instrumented function starts with a call-site number.
        let mut frame = vec![0_u8; BYTES];
        if let Some(byte) = frame.first_mut() {
            *byte = 2;
        }
        assert_eq!(decode(&frame), None);
    }
}
