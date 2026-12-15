//! The bridge convention for AArch64 code: where the parameters and the result of a
//! WebAssembly signature are in its registers and on its stack (`docs/abi.md` §12.9).
//!
//! For scalar prototypes this is the procedure call standard of the architecture (AAPCS64)
//! as Linux uses it, so code from an unmodified arm64 code generator can be called, and can
//! call. Nothing here touches the engine or guest memory: a call is a [`Cpu`] and the bytes
//! of its stack parameters.
//!
//! The convention has two directions. [`Signature::enter`] and [`Signature::leave`] are a call
//! from WebAssembly into AArch64 code; [`Signature::arguments`] and [`Signature::set_result`]
//! are a call from AArch64 code to a WebAssembly function.

#![forbid(unsafe_code)]

use wasmos_aarch64::Cpu;
use wasmos_aarch64::decode::{LR, SP};
use wasmos_abi::{DYN_BASE, DYN_RETURN_SENTINEL};

use super::super::bridge::Scalar;

/// `x0` and `v0`: the first of the eight argument registers of each kind, and the result.
pub(super) const X0: u8 = 0;
/// `x8`: the number of a system call.
pub(super) const X8: u8 = 8;
const ARG_REGS: u8 = 8;

const fn is_float(scalar: Scalar) -> bool {
    matches!(scalar, Scalar::F32 | Scalar::F64)
}

/// The value's own bits from the 64 a register or a stack slot holds. Only the low half of a
/// 32-bit value is read: the standard leaves what is above it unspecified.
const fn narrow(scalar: Scalar, wide: u64) -> u64 {
    match scalar {
        Scalar::I32 | Scalar::F32 => wide & 0xffff_ffff,
        Scalar::I64 | Scalar::F64 => wide,
    }
}

/// Where a parameter is when the callee starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// General register `x<n>`.
    X(u8),
    /// The low bits of SIMD and floating-point register `v<n>`.
    V(u8),
    /// An 8-byte slot on the stack. Slots are taken in parameter order, the first at `sp`.
    Stack,
}

/// A signature the bridge carries: scalar parameters and at most one scalar result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signature {
    params: Vec<(Scalar, Place)>,
    result: Option<Scalar>,
}

impl Signature {
    /// Assigns each parameter its place: an integer takes the next of `x0` to `x7`, a float
    /// the next of `v0` to `v7`, and what finds no register of its own kind goes on the
    /// stack. A float never travels in a general register.
    pub(crate) fn new(params: &[Scalar], result: Option<Scalar>) -> Self {
        let (mut ints, mut floats) = (0_u8, 0_u8);
        let next = |used: &mut u8| {
            (*used < ARG_REGS).then(|| {
                let reg = *used;
                *used = used.saturating_add(1);
                reg
            })
        };
        let params = params
            .iter()
            .map(|&scalar| {
                let place = if is_float(scalar) {
                    next(&mut floats).map_or(Place::Stack, Place::V)
                } else {
                    next(&mut ints).map_or(Place::Stack, Place::X)
                };
                (scalar, place)
            })
            .collect();
        Self { params, result }
    }

    /// The types of the parameters, in order.
    pub(in crate::dyncall) fn params(&self) -> impl Iterator<Item = Scalar> + '_ {
        self.params.iter().map(|&(scalar, _)| scalar)
    }

    pub(in crate::dyncall) const fn result(&self) -> Option<Scalar> {
        self.result
    }

    /// The hart at the first instruction of `target`, called with `args` on a stack that ends
    /// at `sp`, and the bytes of the stack parameters, which belong at the hart's own `sp`.
    ///
    /// `args` holds one value per parameter: its bits, in the low end of the `u64`, which is
    /// how it travels: what is above a 32-bit value is zero, in a register of either kind and
    /// on the stack. The link register is the sentinel, and every register the convention
    /// does not name is zero.
    pub(super) fn enter(&self, args: &[u64], target: u64, sp: u64) -> (Cpu, Vec<u8>) {
        let mut cpu = Cpu::new(DYN_BASE);
        let mut stack = Vec::new();
        for (&(scalar, place), &raw) in self.params.iter().zip(args) {
            let value = narrow(scalar, raw);
            match place {
                Place::X(reg) => cpu.set_x(reg, value),
                Place::V(reg) => cpu.vregs_mut().set(reg, u128::from(value)),
                Place::Stack => stack.extend_from_slice(&value.to_le_bytes()),
            }
        }
        let size = u64::try_from(stack.len()).unwrap_or(u64::MAX);
        cpu.set_x(SP, sp.wrapping_sub(size) & !15);
        cpu.set_x(LR, DYN_RETURN_SENTINEL);
        cpu.set_pc(target);
        (cpu, stack)
    }

    /// The bits of the result AArch64 code left in `x0` or `v0`, if the signature has one.
    pub(super) fn leave(&self, cpu: &Cpu) -> Option<u64> {
        self.result.map(|scalar| Self::read(cpu, scalar, if is_float(scalar) { Place::V(0) } else { Place::X(X0) }, 0))
    }

    fn read(cpu: &Cpu, scalar: Scalar, place: Place, slot: u64) -> u64 {
        match place {
            Place::X(reg) => narrow(scalar, cpu.x(reg)),
            Place::V(reg) => narrow(scalar, u64::try_from(cpu.vregs().get(reg) & u128::from(u64::MAX)).unwrap_or(0)),
            Place::Stack => narrow(scalar, slot),
        }
    }

    /// How many bytes at `sp` hold parameters when AArch64 code calls a function of this
    /// signature: an 8-byte slot for each parameter that found no register.
    pub(super) fn stack_len(&self) -> usize {
        let slots = self.params.iter().filter(|(_, place)| *place == Place::Stack).count();
        slots.saturating_mul(8)
    }

    /// The arguments AArch64 code is passing to a function of this signature that it calls:
    /// one value per parameter, its bits in the low end of the `u64`. `stack` is the
    /// [`Self::stack_len`] bytes at the hart's `sp`; a slot it does not have reads as zero.
    pub(super) fn arguments(&self, cpu: &Cpu, stack: &[u8]) -> Vec<u64> {
        let mut slots = stack.as_chunks::<8>().0.iter().map(|slot| u64::from_le_bytes(*slot));
        self.params
            .iter()
            .map(|&(scalar, place)| {
                let slot = if place == Place::Stack { slots.next().unwrap_or(0) } else { 0 };
                Self::read(cpu, scalar, place, slot)
            })
            .collect()
    }

    /// Puts the result of a function AArch64 code called, given as its bits in the low end of
    /// `raw`, where the code expects it: `x0`, or `v0` with the rest of the register zero. A
    /// function without a result changes neither register.
    pub(super) fn set_result(&self, cpu: &mut Cpu, raw: u64) {
        match self.result {
            Some(scalar) if is_float(scalar) => cpu.vregs_mut().set(0, u128::from(narrow(scalar, raw))),
            Some(scalar) => cpu.set_x(X0, narrow(scalar, raw)),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const I32: Scalar = Scalar::I32;
    const I64: Scalar = Scalar::I64;
    const F32: Scalar = Scalar::F32;
    const F64: Scalar = Scalar::F64;

    fn places(params: &[Scalar]) -> Vec<Place> {
        Signature::new(params, None).params.iter().map(|&(_, place)| place).collect()
    }

    #[test]
    fn integers_and_floats_take_registers_of_their_own_kind_in_order() {
        use Place::{V, X};
        assert_eq!(places(&[I64, F64, I32, F32]), [X(0), V(0), X(1), V(1)]);
        assert_eq!(places(&[I64; 8]), [X(0), X(1), X(2), X(3), X(4), X(5), X(6), X(7)]);
    }

    #[test]
    fn what_finds_no_register_of_its_kind_goes_on_the_stack() {
        use Place::{Stack, V, X};
        let mut params = vec![F64; 9];
        params.push(I64);
        // The ninth float does not take a general register, which the integer after it does.
        assert_eq!(places(&params).get(7..), Some(&[V(7), Stack, X(0)][..]));
        let mut params = vec![I32; 9];
        params.push(F32);
        assert_eq!(places(&params).get(7..), Some(&[X(7), Stack, V(0)][..]));
    }

    #[test]
    fn a_call_starts_at_the_target_with_the_sentinel_in_the_link_register() {
        let sig = Signature::new(&[I64, F64, I32, F32], Some(I64));
        let bits = [0x1122_3344_5566_7788, 2.5_f64.to_bits(), 0xffff_ffff_8000_0001, u64::from(1.5_f32.to_bits())];
        let (cpu, stack) = sig.enter(&bits, DYN_BASE + 0x40, 0x8_0008);
        assert!(stack.is_empty());
        assert_eq!((cpu.pc(), cpu.x(LR), cpu.x(SP)), (DYN_BASE + 0x40, DYN_RETURN_SENTINEL, 0x8_0000));
        assert_eq!((cpu.x(0), cpu.x(1)), (0x1122_3344_5566_7788, 0x8000_0001), "a 32-bit value has zeros above");
        assert_eq!(cpu.vregs().get(0), u128::from(2.5_f64.to_bits()));
        assert_eq!(cpu.vregs().get(1), u128::from(1.5_f32.to_bits()));
        assert_eq!(cpu.code_base(), DYN_BASE);
        assert_eq!((2..30).map(|reg| cpu.x(reg)).max(), Some(0));
    }

    #[test]
    fn stack_parameters_are_slots_of_eight_bytes_below_an_aligned_sp() {
        let mut params = vec![I64; 8];
        params.extend([I32, F64, I64]);
        params.splice(0..0, [F64; 8]);
        let sig = Signature::new(&params, None);
        assert_eq!(sig.stack_len(), 24);
        let args: Vec<u64> = (0..19).map(|n| 0x100 + n).collect();
        let (cpu, stack) = sig.enter(&args, DYN_BASE, 0x9_0000);
        assert_eq!(cpu.x(SP), 0x9_0000 - 32, "24 bytes, rounded down to 16");
        let slots: Vec<u64> = stack.as_chunks::<8>().0.iter().map(|slot| u64::from_le_bytes(*slot)).collect();
        assert_eq!(slots, [0x110, 0x111, 0x112]);
        // The callee's view of the same call.
        assert_eq!(sig.arguments(&cpu, &stack), args);
        assert_eq!(sig.arguments(&cpu, &[]).get(16..), Some(&[0, 0, 0][..]), "a slot that is not there is zero");
    }

    #[test]
    fn a_result_is_read_from_and_written_to_the_register_of_its_kind() {
        let mut cpu = Cpu::new(DYN_BASE);
        cpu.set_x(0, 0xdead_beef_0000_0007);
        cpu.vregs_mut().set(0, (0x55_u128 << 64) | u128::from(3.5_f64.to_bits()));
        assert_eq!(Signature::new(&[], Some(I64)).leave(&cpu), Some(0xdead_beef_0000_0007));
        assert_eq!(Signature::new(&[], Some(I32)).leave(&cpu), Some(7), "only the low half");
        assert_eq!(Signature::new(&[], Some(F64)).leave(&cpu), Some(3.5_f64.to_bits()));
        assert_eq!(Signature::new(&[], None).leave(&cpu), None);

        Signature::new(&[], Some(F32)).set_result(&mut cpu, u64::from(0.5_f32.to_bits()));
        assert_eq!(cpu.vregs().get(0), u128::from(0.5_f32.to_bits()), "the rest of the register is zero");
        Signature::new(&[], Some(I32)).set_result(&mut cpu, 0xffff_ffff_ffff_fffe);
        assert_eq!(cpu.x(0), 0xffff_fffe);
        let before = cpu.clone();
        Signature::new(&[], None).set_result(&mut cpu, 99);
        assert_eq!(cpu, before);
    }
}
