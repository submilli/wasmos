//! The bridge convention: where the parameters and the result of a WebAssembly signature are
//! in the registers and on the stack of RV64 code (`docs/abi.md` §12.2).
//!
//! For scalar prototypes this is the LP64D calling convention, so code from an unmodified
//! riscv64 code generator can be called, and can call. Nothing here touches the engine or
//! guest memory: a call is a [`Cpu`] and the bytes of its stack parameters.
//!
//! The convention has two directions. [`Signature::enter`] and [`Signature::leave`] are a call
//! from WebAssembly into RV64 code; [`Signature::arguments`] and [`Signature::set_result`] are
//! a call from RV64 code to a WebAssembly function (`docs/abi.md` §12.3).

#![forbid(unsafe_code)]

use wasmos_abi::{DYN_BASE, DYN_RETURN_SENTINEL};
use wasmos_rv64::Cpu;

pub(crate) const RA: u8 = 1;
pub(crate) const SP: u8 = 2;
/// `a0` and `fa0`: the first of the eight argument registers of each kind, and the result.
pub(crate) const A0: u8 = 10;
/// `a7`: the last integer argument register, and the number of a system call.
pub(crate) const A7: u8 = 17;
const FA0: u8 = 10;
const ARG_REGS: u8 = 8;

/// The upper half of a 64-bit float register that holds a single-precision value.
const NAN_BOX: u64 = 0xffff_ffff_0000_0000;
const CANONICAL_NAN_F32: u64 = 0x7fc0_0000;

/// A value type the bridge can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scalar {
    I32,
    I64,
    F32,
    F64,
}

impl Scalar {
    const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    /// The 64 bits a value travels as, from its own bits in the low end of `raw`: a 32-bit
    /// integer is sign-extended and a single-precision float is NaN-boxed, in a register of
    /// either kind and on the stack.
    fn widen(self, raw: u64) -> u64 {
        match self {
            Self::I32 => i64::from((raw as u32).cast_signed()).cast_unsigned(),
            Self::F32 => (raw & 0xffff_ffff) | NAN_BOX,
            Self::I64 | Self::F64 => raw,
        }
    }

    /// The value's own bits from the 64 an integer register or a stack slot holds. Only the
    /// low half of a 32-bit value is read: LP64D leaves what is above a single there
    /// undefined, and a caller need not have extended an integer the way the callee would.
    const fn narrow(self, wide: u64) -> u64 {
        match self {
            Self::I32 | Self::F32 => wide & 0xffff_ffff,
            Self::I64 | Self::F64 => wide,
        }
    }

    /// The value's own bits from a float register. A single that is not NaN-boxed is the
    /// canonical NaN, which is what any RV64 instruction would read from that register.
    const fn unbox(self, bits: u64) -> u64 {
        match self {
            Self::F32 if bits & NAN_BOX == NAN_BOX => bits & 0xffff_ffff,
            Self::F32 => CANONICAL_NAN_F32,
            _ => bits,
        }
    }
}

/// Where a parameter is when the callee starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// Integer register `x<n>`.
    X(u8),
    /// Floating-point register `f<n>`.
    F(u8),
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
    /// Assigns each parameter its place, as LP64D does: an integer takes the next of `a0` to
    /// `a7`; a float takes the next of `fa0` to `fa7`, and once those are used, an integer
    /// register like an integer would; what finds no register goes on the stack.
    pub(crate) fn new(params: &[Scalar], result: Option<Scalar>) -> Self {
        let (mut ints, mut floats) = (0_u8, 0_u8);
        let next = |used: &mut u8, first: u8| {
            (*used < ARG_REGS).then(|| {
                let reg = first.saturating_add(*used);
                *used = used.saturating_add(1);
                reg
            })
        };
        let params = params
            .iter()
            .map(|&scalar| {
                let float = if scalar.is_float() { next(&mut floats, FA0) } else { None };
                let place = match float {
                    Some(reg) => Place::F(reg),
                    None => next(&mut ints, A0).map_or(Place::Stack, Place::X),
                };
                (scalar, place)
            })
            .collect();
        Self { params, result }
    }

    pub(crate) fn param_count(&self) -> usize {
        self.params.len()
    }

    /// The types of the parameters, in order.
    pub(crate) fn params(&self) -> impl Iterator<Item = Scalar> + '_ {
        self.params.iter().map(|&(scalar, _)| scalar)
    }

    pub(crate) const fn result(&self) -> Option<Scalar> {
        self.result
    }

    /// The hart at the first instruction of `target`, called with `args` on a stack that ends
    /// at `sp`, and the bytes of the stack parameters, which belong at the hart's own `sp`.
    ///
    /// `args` holds one value per parameter: its bits, in the low end of the `u64`. The return
    /// address is the sentinel, every register the convention does not name is zero, and so is
    /// `fcsr`. The low bit of `target` is dropped, as a `jalr` to it would.
    pub(crate) fn enter(&self, args: &[u64], target: u64, sp: u64) -> (Cpu, Vec<u8>) {
        let mut cpu = Cpu::new(DYN_BASE);
        let mut stack = Vec::new();
        for (&(scalar, place), &raw) in self.params.iter().zip(args) {
            let value = scalar.widen(raw);
            match place {
                Place::X(reg) => cpu.set_x(reg, value),
                Place::F(reg) => cpu.set_f(reg, value),
                Place::Stack => stack.extend_from_slice(&value.to_le_bytes()),
            }
        }
        let size = u64::try_from(stack.len()).unwrap_or(u64::MAX);
        cpu.set_x(SP, sp.wrapping_sub(size) & !15);
        cpu.set_x(RA, DYN_RETURN_SENTINEL);
        cpu.set_pc(target & !1);
        (cpu, stack)
    }

    /// The bits of the result RV64 code left in `a0` or `fa0`, if the signature has one. A
    /// single-precision result that is not NaN-boxed is the canonical NaN.
    pub(crate) fn leave(&self, cpu: &Cpu) -> Option<u64> {
        self.result.map(|scalar| {
            if scalar.is_float() { scalar.unbox(cpu.f(FA0)) } else { scalar.narrow(cpu.x(A0)) }
        })
    }

    /// How many bytes at `sp` hold parameters when RV64 code calls a function of this
    /// signature: an 8-byte slot for each parameter that found no register.
    pub(crate) fn stack_len(&self) -> usize {
        let slots = self.params.iter().filter(|(_, place)| *place == Place::Stack).count();
        slots.saturating_mul(8)
    }

    /// The arguments RV64 code is passing to a function of this signature that it calls: one
    /// value per parameter, its bits in the low end of the `u64`. `stack` is the
    /// [`Self::stack_len`] bytes at the hart's `sp`; a slot it does not have reads as zero.
    pub(crate) fn arguments(&self, cpu: &Cpu, stack: &[u8]) -> Vec<u64> {
        let mut slots = stack.as_chunks::<8>().0.iter().map(|slot| u64::from_le_bytes(*slot));
        self.params
            .iter()
            .map(|&(scalar, place)| match place {
                Place::X(reg) => scalar.narrow(cpu.x(reg)),
                Place::F(reg) => scalar.unbox(cpu.f(reg)),
                Place::Stack => scalar.narrow(slots.next().unwrap_or(0)),
            })
            .collect()
    }

    /// Puts the result of a function RV64 code called, given as its bits in the low end of
    /// `raw`, where the code expects it: `a0` or `fa0`, extended as [`Self::enter`] extends an
    /// argument. A function without a result changes neither register.
    pub(crate) fn set_result(&self, cpu: &mut Cpu, raw: u64) {
        match self.result {
            Some(scalar) if scalar.is_float() => cpu.set_f(FA0, scalar.widen(raw)),
            Some(scalar) => cpu.set_x(A0, scalar.widen(raw)),
            None => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::Scalar::{F32, F64, I32, I64};
    use super::*;

    fn places(params: &[Scalar]) -> Vec<Place> {
        Signature::new(params, None).params.iter().map(|&(_, place)| place).collect()
    }

    #[test]
    fn integers_and_floats_count_their_registers_separately() {
        assert_eq!(
            places(&[I32, F64, I64, F32]),
            [Place::X(10), Place::F(10), Place::X(11), Place::F(11)]
        );
    }

    #[test]
    fn a_ninth_integer_goes_on_the_stack() {
        let got = places(&[I64; 10]);
        let regs: Vec<Place> = (10..18).map(Place::X).collect();
        assert_eq!(got.get(..8), Some(regs.as_slice()));
        assert_eq!(got.get(8..), Some([Place::Stack, Place::Stack].as_slice()));
    }

    /// LP64D: with `fa0`..`fa7` used, a float is passed as an integer would be.
    #[test]
    fn a_ninth_float_takes_an_integer_register_and_then_the_stack() {
        let mut params = vec![I64; 6];
        params.extend([F64; 11]);
        let got = places(&params);
        let floats: Vec<Place> = (10..18).map(Place::F).collect();
        assert_eq!(got.get(6..14), Some(floats.as_slice()));
        assert_eq!(
            got.get(14..),
            Some([Place::X(16), Place::X(17), Place::Stack].as_slice())
        );
        // An integer after them finds no register either.
        params.push(I32);
        assert_eq!(places(&params).last(), Some(&Place::Stack));
    }

    #[test]
    fn a_call_starts_with_the_arguments_the_sentinel_and_nothing_else() {
        let sig = Signature::new(&[I32, F32, I64, F64], Some(I64));
        let args = [0xffff_fffe, 0x3fc0_0000, 7, 2.5_f64.to_bits()];
        let (cpu, stack) = sig.enter(&args, 0x0100_0041, 0x5_fff8);
        assert!(stack.is_empty());
        assert_eq!(cpu.pc(), 0x0100_0040, "the low bit of the target is dropped");
        assert_eq!(cpu.x(10), (-2_i64).cast_unsigned(), "an i32 is sign-extended");
        assert_eq!(cpu.f(10), 0xffff_ffff_3fc0_0000, "an f32 is NaN-boxed");
        assert_eq!(cpu.x(11), 7);
        assert_eq!(cpu.f(11), 2.5_f64.to_bits());
        assert_eq!(cpu.x(RA), 1);
        assert_eq!(cpu.x(SP), 0x5_fff0, "sp is 16-byte aligned");
        assert_eq!(cpu.fcsr(), 0);
        for reg in (0..32).filter(|reg| ![RA, SP, 10, 11].contains(reg)) {
            assert_eq!(cpu.x(reg), 0, "x{reg}");
        }
        for reg in (0..32).filter(|reg| ![10, 11].contains(reg)) {
            assert_eq!(cpu.f(reg), 0, "f{reg}");
        }
    }

    #[test]
    fn stack_parameters_are_in_order_from_sp_which_stays_aligned() {
        // Sixteen parameters use up the registers of both kinds.
        let mut params = vec![I64; 8];
        params.extend([F64; 8]);
        params.extend([I32, F32, I64]);
        let sig = Signature::new(&params, None);
        let mut args = vec![0_u64; 16];
        args.extend([0x8000_0000, 0x4000_0000, 0x1122_3344_5566_7788]);
        let (cpu, stack) = sig.enter(&args, DYN_BASE, 0x6_0000);
        // Three slots are 24 bytes; sp moves down by 32 to stay aligned.
        assert_eq!(cpu.x(SP), 0x6_0000 - 32);
        let words: Vec<u64> = stack
            .as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| u64::from_le_bytes(*chunk))
            .collect();
        assert_eq!(words, [0xffff_ffff_8000_0000, 0xffff_ffff_4000_0000, 0x1122_3344_5566_7788]);
    }

    #[test]
    fn a_stack_that_is_too_small_wraps_instead_of_panicking() {
        let sig = Signature::new(&[I64; 9], None);
        let (cpu, stack) = sig.enter(&[0; 9], DYN_BASE, 0);
        assert_eq!(stack.len(), 8);
        assert_eq!(cpu.x(SP), 0_u64.wrapping_sub(16));
    }

    #[test]
    fn the_result_is_read_from_a0_or_fa0_by_its_type() {
        let mut cpu = Cpu::new(DYN_BASE);
        cpu.set_x(10, 0xdead_beef_8000_0001);
        cpu.set_f(10, 0xffff_ffff_4049_0fdb);
        let leave = |cpu: &Cpu, result| Signature::new(&[], result).leave(cpu);
        assert_eq!(leave(&cpu, None), None);
        assert_eq!(leave(&cpu, Some(I32)), Some(0x8000_0001));
        assert_eq!(leave(&cpu, Some(I64)), Some(0xdead_beef_8000_0001));
        assert_eq!(leave(&cpu, Some(F64)), Some(0xffff_ffff_4049_0fdb));
        assert_eq!(leave(&cpu, Some(F32)), Some(0x4049_0fdb));
        // A single that is not boxed reads as the canonical NaN.
        cpu.set_f(10, 0x4049_0fdb);
        assert_eq!(leave(&cpu, Some(F32)), Some(0x7fc0_0000));
    }

    /// A hart as [`Signature::enter`] builds it, read back as a call out of the same
    /// signature: the two directions agree on where everything is.
    #[test]
    fn a_call_out_reads_its_arguments_from_where_a_call_in_puts_them() {
        // Every register of both kinds, then one parameter of each type on the stack.
        let mut params = vec![I32, F32, I64, F64, I64, I64, I64, I64, I64, I64];
        params.extend([F64; 6]);
        params.extend([F32, F64, I32, I64]);
        let sig = Signature::new(&params, None);
        let args: Vec<u64> = (0..20).map(|i| 0x8000_0001 + i).collect();
        let args: Vec<u64> = params
            .iter()
            .zip(&args)
            .map(|(scalar, &raw)| if matches!(scalar, I32 | F32) { raw } else { raw << 20 | raw })
            .collect();
        let (cpu, stack) = sig.enter(&args, DYN_BASE, 0x6_0000);
        assert_eq!(sig.stack_len(), stack.len());
        assert_eq!(stack.len(), 32, "every register is used, so the last four are in slots");
        assert_eq!(sig.arguments(&cpu, &stack), args);
    }

    #[test]
    fn a_call_out_takes_32_bit_arguments_as_any_callee_would() {
        let sig = Signature::new(&[I32, F32, F64, F64, F64, F64, F64, F64, F32, F32], None);
        let mut cpu = Cpu::new(DYN_BASE);
        // An integer that was not sign-extended, a single that is boxed and one that is not.
        cpu.set_x(10, 0x1234_5678_8000_0001);
        cpu.set_f(10, 0xffff_ffff_3f80_0000);
        cpu.set_f(17, 0x0000_0001_3f80_0000);
        // A single in an integer register: whatever is above it is not looked at.
        cpu.set_x(11, 0xdead_beef_4000_0000);
        let got = sig.arguments(&cpu, &[]);
        assert_eq!(got.first(), Some(&0x8000_0001));
        assert_eq!(got.get(1), Some(&0x3f80_0000));
        assert_eq!(got.get(8), Some(&0x7fc0_0000), "fa7 is not boxed");
        assert_eq!(got.get(9), Some(&0x4000_0000), "a1");
        // A stack that is shorter than the signature needs reads as zeros.
        let on_stack = Signature::new(&[I64; 10], None);
        assert_eq!(on_stack.stack_len(), 16);
        let got = on_stack.arguments(&cpu, &7_u64.to_le_bytes());
        assert_eq!(got.get(8..), Some([7, 0].as_slice()));
    }

    #[test]
    fn the_result_of_a_call_out_is_extended_like_an_argument() {
        let result = |scalar, raw| {
            let mut cpu = Cpu::new(DYN_BASE);
            cpu.set_x(10, 0x1111);
            cpu.set_f(10, 0x2222);
            Signature::new(&[], scalar).set_result(&mut cpu, raw);
            (cpu.x(10), cpu.f(10))
        };
        assert_eq!(result(None, 5), (0x1111, 0x2222), "no result leaves both alone");
        assert_eq!(result(Some(I32), 0x8000_0000), (0xffff_ffff_8000_0000, 0x2222));
        assert_eq!(result(Some(I64), 0x8000_0000), (0x8000_0000, 0x2222));
        assert_eq!(result(Some(F32), 0x3f80_0000), (0x1111, 0xffff_ffff_3f80_0000));
        assert_eq!(result(Some(F64), 0x3ff0_0000_0000_0000), (0x1111, 0x3ff0_0000_0000_0000));
    }
}
