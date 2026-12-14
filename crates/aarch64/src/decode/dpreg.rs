//! Data processing with register operands.

use super::{bits, or_sp, or_zr, Inst, Mode, Op};

pub(super) fn decode(word: u32) -> Inst {
    if bits(word, 28, 1) == 0 {
        return if bits(word, 24, 1) == 0 { logical(word) } else { add_sub(word) };
    }
    if bits(word, 24, 1) == 1 {
        return multiply(word);
    }
    match bits(word, 21, 3) {
        0b000 => carry(word),
        0b010 => conditional_compare(word),
        0b100 => conditional_select(word),
        0b110 if bits(word, 30, 1) == 1 => one_source(word),
        0b110 => two_source(word),
        _ => Inst::illegal(word),
    }
}

fn fields(word: u32) -> (u8, u8, u8) {
    (or_zr(bits(word, 0, 5)), or_zr(bits(word, 5, 5)), or_zr(bits(word, 16, 5)))
}

fn logical(word: u32) -> Inst {
    let (rd, rn, rm) = fields(word);
    let amount = bits(word, 10, 6);
    if bits(word, 31, 1) == 0 && amount >= 32 {
        return Inst::illegal(word);
    }
    let op = match (bits(word, 29, 2), bits(word, 21, 1)) {
        (0, 0) => Op::And,
        (0, _) => Op::Bic,
        (1, 0) => Op::Orr,
        (1, _) => Op::Orn,
        (2, 0) => Op::Eor,
        (2, _) => Op::Eon,
        (_, 0) => Op::Ands,
        _ => Op::Bics,
    };
    Inst { rd, rn, rm, mode: Mode::Shifted, shift: bits(word, 22, 2) as u8, amount: amount as u8, ..Inst::new(op, word) }
}

fn add_sub(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    let (op, set_flags) = match bits(word, 29, 2) {
        0 => (Op::Add, false),
        1 => (Op::Adds, true),
        2 => (Op::Sub, false),
        _ => (Op::Subs, true),
    };
    let rm = or_zr(bits(word, 16, 5));
    if bits(word, 21, 1) == 0 {
        let (shift, amount) = (bits(word, 22, 2), bits(word, 10, 6));
        if shift == 3 || bits(word, 31, 1) == 0 && amount >= 32 {
            return ill;
        }
        let (rd, rn, _) = fields(word);
        return Inst { rd, rn, rm, mode: Mode::Shifted, shift: shift as u8, amount: amount as u8, ..Inst::new(op, word) };
    }
    // Extended register: `rn` may be the stack pointer, and `rd` too unless it sets flags.
    let amount = bits(word, 10, 3);
    if bits(word, 22, 2) != 0 || amount > 4 {
        return ill;
    }
    let rd = if set_flags { or_zr(bits(word, 0, 5)) } else { or_sp(bits(word, 0, 5)) };
    let rn = or_sp(bits(word, 5, 5));
    Inst { rd, rn, rm, mode: Mode::Extended, shift: bits(word, 13, 3) as u8, amount: amount as u8, ..Inst::new(op, word) }
}

fn carry(word: u32) -> Inst {
    if bits(word, 10, 6) != 0 {
        return Inst::illegal(word);
    }
    let (rd, rn, rm) = fields(word);
    let op = match bits(word, 29, 2) {
        0 => Op::Adc,
        1 => Op::Adcs,
        2 => Op::Sbc,
        _ => Op::Sbcs,
    };
    Inst { rd, rn, rm, ..Inst::new(op, word) }
}

fn conditional_compare(word: u32) -> Inst {
    if bits(word, 29, 1) == 0 || bits(word, 10, 1) != 0 || bits(word, 4, 1) != 0 {
        return Inst::illegal(word);
    }
    let op = if bits(word, 30, 1) == 1 { Op::Ccmp } else { Op::Ccmn };
    let base = Inst {
        rn: or_zr(bits(word, 5, 5)),
        cond: bits(word, 12, 4) as u8,
        flags: bits(word, 0, 4) as u8,
        ..Inst::new(op, word)
    };
    if bits(word, 11, 1) == 1 {
        Inst { imm: i64::from(bits(word, 16, 5)), mode: Mode::Imm, ..base }
    } else {
        Inst { rm: or_zr(bits(word, 16, 5)), mode: Mode::Shifted, ..base }
    }
}

fn conditional_select(word: u32) -> Inst {
    if bits(word, 29, 1) != 0 || bits(word, 11, 1) != 0 {
        return Inst::illegal(word);
    }
    let (rd, rn, rm) = fields(word);
    let op = match (bits(word, 30, 1), bits(word, 10, 1)) {
        (0, 0) => Op::Csel,
        (0, _) => Op::Csinc,
        (_, 0) => Op::Csinv,
        _ => Op::Csneg,
    };
    Inst { rd, rn, rm, cond: bits(word, 12, 4) as u8, ..Inst::new(op, word) }
}

fn two_source(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    if bits(word, 29, 1) != 0 {
        return ill;
    }
    let sf = bits(word, 31, 1) == 1;
    let (rd, rn, rm) = fields(word);
    let opcode = bits(word, 10, 6);
    let (op, size) = match opcode {
        0b000010 => (Op::Udiv, 0),
        0b000011 => (Op::Sdiv, 0),
        0b001000 => (Op::Lslv, 0),
        0b001001 => (Op::Lsrv, 0),
        0b001010 => (Op::Asrv, 0),
        0b001011 => (Op::Rorv, 0),
        // CRC32: the 64-bit form takes eight bytes, the others are 32-bit instructions.
        0b010000..=0b010111 => {
            let size = opcode & 3;
            if sf != (size == 3) {
                return ill;
            }
            (if opcode & 4 == 0 { Op::Crc32 } else { Op::Crc32c }, size as u8)
        }
        _ => return ill,
    };
    Inst { rd, rn, rm, size, ..Inst::new(op, word) }
}

fn one_source(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    if bits(word, 29, 1) != 0 {
        return ill;
    }
    let sf = bits(word, 31, 1) == 1;
    let (rd, rn, _) = fields(word);
    let op = match (bits(word, 16, 5), bits(word, 10, 6)) {
        (0, 0b000000) => Op::Rbit,
        (0, 0b000001) => Op::Rev16,
        (0, 0b000010) if sf => Op::Rev32,
        (0, 0b000010) => Op::Rev,
        (0, 0b000011) if sf => Op::Rev,
        (0, 0b000100) => Op::Clz,
        (0, 0b000101) => Op::Cls,
        // Pointer authentication (`pacia`, `autia`, `xpaci`, ...): no pointer is signed, so
        // signing, authenticating and stripping all leave `rd` as it is.
        (1, 0b000000..=0b010001) if sf => return Inst::new(Op::Nop, word),
        _ => return ill,
    };
    Inst { rd, rn, ..Inst::new(op, word) }
}

fn multiply(word: u32) -> Inst {
    let ill = Inst::illegal(word);
    if bits(word, 29, 2) != 0 {
        return ill;
    }
    let sf = bits(word, 31, 1) == 1;
    let (rd, rn, rm) = fields(word);
    let ra = or_zr(bits(word, 10, 5));
    let subtract = bits(word, 15, 1) == 1;
    let op = match (bits(word, 21, 3), subtract) {
        (0b000, false) => Op::Madd,
        (0b000, true) => Op::Msub,
        (0b001, false) if sf => Op::Smaddl,
        (0b001, true) if sf => Op::Smsubl,
        (0b010, false) if sf => Op::Smulh,
        (0b101, false) if sf => Op::Umaddl,
        (0b101, true) if sf => Op::Umsubl,
        (0b110, false) if sf => Op::Umulh,
        _ => return ill,
    };
    Inst { rd, rn, rm, ra, ..Inst::new(op, word) }
}
