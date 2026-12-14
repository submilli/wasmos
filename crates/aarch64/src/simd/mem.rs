//! Loads and stores of structures: `ld1`..`ld4`, `st1`..`st4`, their single-element forms,
//! and `ld1r`..`ld4r`.
//!
//! Memory holds the elements of the structures in order, so that element `e` of register
//! `s` of a group of `interleave` registers is at `(e * interleave + s)` elements from the
//! base. An instruction moves all its bytes in one access of the bus, which completes or
//! fails as a whole.

use super::lanes::{bit, build, field, get, set, Shape};
use super::{SimdFault, Vregs};
use crate::bus::Bus;

/// Which elements of each register an access moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Elements {
    /// The first `count`. A load clears the rest of the register.
    All { count: u8 },
    /// The one at `index`. A load keeps the rest of the register.
    One { index: u8 },
    /// One element from memory into `count` elements of the register.
    Replicate { count: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Access {
    /// The first register; the others follow it, and `v0` follows `v31`.
    pub rt: u8,
    /// Registers in all.
    pub registers: u8,
    /// Registers that share the elements in memory in turn: all of them, except for an
    /// `ld1` or `st1` of several registers, where each register comes whole after the last.
    pub interleave: u8,
    pub size: u8,
    pub elements: Elements,
}

/// The largest transfer: four registers of sixteen bytes.
const MAX_BYTES: usize = 64;

impl Access {
    /// Bit `r` for each register of the access.
    pub(super) fn registers(&self) -> u32 {
        let run = 1_u32.wrapping_shl(self.registers.into()).wrapping_sub(1);
        run.rotate_left(self.rt.into())
    }

    /// Whether a load depends on what its registers held.
    pub(super) const fn keeps(&self) -> bool {
        matches!(self.elements, Elements::One { .. })
    }

    const fn element_bytes(&self) -> u8 {
        1_u8.wrapping_shl(self.size as u32 & 3)
    }

    pub(super) const fn bytes(&self) -> u8 {
        let elements = match self.elements {
            Elements::All { count } => count,
            Elements::One { .. } | Elements::Replicate { .. } => 1,
        };
        self.registers.wrapping_mul(elements).wrapping_mul(self.element_bytes())
    }

    fn register(&self, number: u8) -> u8 {
        self.rt.wrapping_add(number) & 31
    }

    /// Where element `element` of register `number` is in the transfer, in bytes.
    fn offset(&self, number: u8, element: u8) -> usize {
        let count = match self.elements {
            Elements::All { count } => count,
            Elements::One { .. } | Elements::Replicate { .. } => 1,
        };
        // Registers that do not interleave follow one another whole.
        let group = number.checked_div(self.interleave).unwrap_or(0);
        let member = number.checked_rem(self.interleave).unwrap_or(0);
        let elements = usize::from(group)
            .wrapping_mul(count.into())
            .wrapping_add(usize::from(element))
            .wrapping_mul(self.interleave.into())
            .wrapping_add(member.into());
        elements.wrapping_mul(self.element_bytes().into())
    }

    pub(super) fn load<B: Bus + ?Sized>(&self, regs: &mut Vregs, addr: u64, bus: &mut B) -> Result<(), SimdFault> {
        let mut buffer = [0_u8; MAX_BYTES];
        let bytes = buffer.get_mut(..usize::from(self.bytes())).ok_or(SimdFault::Illegal)?;
        bus.load(addr, bytes).map_err(SimdFault::Load)?;
        let element = |at: usize| {
            let mut value = [0_u8; 8];
            let from = bytes.get(at..).unwrap_or(&[]);
            for (to, byte) in value.iter_mut().zip(from).take(self.element_bytes().into()) {
                *to = *byte;
            }
            u64::from_le_bytes(value)
        };
        // Nothing can fail from here on, so the registers change together.
        for number in 0..self.registers {
            let register = self.register(number);
            let value = match self.elements {
                Elements::All { count } => {
                    build(Shape { size: self.size, count }, |index| element(self.offset(number, index)))
                }
                Elements::One { index } => set(regs.get(register), self.size, index, element(self.offset(number, 0))),
                Elements::Replicate { count } => {
                    build(Shape { size: self.size, count }, |_| element(self.offset(number, 0)))
                }
            };
            regs.set(register, value);
        }
        Ok(())
    }

    pub(super) fn store<B: Bus + ?Sized>(&self, regs: &Vregs, addr: u64, bus: &mut B) -> Result<(), SimdFault> {
        let mut buffer = [0_u8; MAX_BYTES];
        let size = usize::from(self.element_bytes());
        for number in 0..self.registers {
            let register = regs.get(self.register(number));
            let (first, count) = match self.elements {
                Elements::All { count } => (0, count),
                Elements::One { index } => (index, 1),
                Elements::Replicate { .. } => return Err(SimdFault::Illegal),
            };
            for element in 0..count {
                let value = get(register, self.size, first.wrapping_add(element)).to_le_bytes();
                let at = self.offset(number, element);
                let to = buffer.get_mut(at..at.wrapping_add(size)).ok_or(SimdFault::Illegal)?;
                to.copy_from_slice(value.get(..size).ok_or(SimdFault::Illegal)?);
            }
        }
        let bytes = buffer.get(..usize::from(self.bytes())).ok_or(SimdFault::Illegal)?;
        bus.store(addr, bytes).map_err(SimdFault::Store)
    }
}

/// Decodes a load or store of structures. The second value says that it is a load.
pub(super) fn decode(word: u32) -> Option<(Access, bool)> {
    // `0 Q 0011 0 S`: bit 24 is clear for whole registers and set for one element.
    if bit(word, 31) || field(word, 25, 5) != 0b00110 {
        return None;
    }
    let (q, post, load) = (bit(word, 30), bit(word, 23), bit(word, 22));
    if !post && field(word, 16, 5) != 0 {
        return None;
    }
    let rt = field(word, 0, 5) as u8;
    let size = field(word, 10, 2) as u8;
    let opcode = field(word, 12, 4);
    if !bit(word, 24) {
        if bit(word, 21) {
            return None;
        }
        let (registers, interleave) = match opcode {
            0b0000 => (4, 4),
            0b0010 => (4, 1),
            0b0100 => (3, 3),
            0b0110 => (3, 1),
            0b0111 => (1, 1),
            0b1000 => (2, 2),
            0b1010 => (2, 1),
            _ => return None,
        };
        // One doubleword to a register is a form of `ld1` and `st1` only.
        if size == 3 && !q && interleave != 1 {
            return None;
        }
        let count = Shape::vector(size, q).count;
        return Some((Access { rt, registers, interleave, size, elements: Elements::All { count } }, load));
    }
    let registers = (field(word, 13, 1).wrapping_mul(2) | field(word, 21, 1)).wrapping_add(1) as u8;
    let s = field(word, 12, 1);
    // The index is `Q:S:size`, less the bits an element of the size takes up.
    let index = (u32::from(q) << 3) | (s << 2) | u32::from(size);
    let (size, elements) = match field(word, 14, 2) {
        0b00 => (0, Elements::One { index: index as u8 }),
        0b01 if size & 1 == 0 => (1, Elements::One { index: (index >> 1) as u8 }),
        0b10 if size == 0 => (2, Elements::One { index: (index >> 2) as u8 }),
        0b10 if size == 1 && s == 0 => (3, Elements::One { index: (index >> 3) as u8 }),
        0b11 if load && s == 0 => (size, Elements::Replicate { count: Shape::vector(size, q).count }),
        _ => return None,
    };
    Some((Access { rt, registers, interleave: registers, size, elements }, load))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The registers, the bytes and three offsets of the access `word` is.
    fn layout(word: u32, at: [(u8, u8); 3]) -> Option<(u32, u8, [usize; 3])> {
        let (access, _) = decode(word)?;
        Some((access.registers(), access.bytes(), at.map(|(number, element)| access.offset(number, element))))
    }

    #[test]
    fn elements_of_interleaved_registers_alternate_in_memory() {
        // `ld2 {v31.4s, v0.4s}, [x0]`.
        assert_eq!(layout(0x4c40_881f, [(0, 1), (1, 0), (1, 3)]), Some((0x8000_0001, 32, [8, 4, 28])));
    }

    #[test]
    fn registers_of_ld1_follow_one_another() {
        // `ld1 {v1.16b, v2.16b, v3.16b}, [x0]`.
        assert_eq!(layout(0x4c40_6001, [(0, 15), (1, 0), (2, 1)]), Some((0b1110, 48, [15, 16, 33])));
    }

    #[test]
    fn reserved_forms_are_refused() {
        // `ld2` of one doubleword per register, and a store that replicates.
        assert_eq!(decode(0x0c40_8c00), None);
        assert_eq!(decode(0x0d00_c000), None);
        // An index register without post-indexing.
        assert_eq!(decode(0x4c41_7000), None);
    }
}
