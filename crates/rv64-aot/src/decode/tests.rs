use super::*;

fn d32(w: u32) -> Inst {
    decode(&w.to_le_bytes()).unwrap_or(Inst::illegal(4))
}

fn d16(c: u16) -> Inst {
    decode(&c.to_le_bytes()).unwrap_or(Inst::illegal(2))
}

#[test]
fn a_truncated_instruction_is_not_decoded() {
    assert_eq!(decode(&[]), None);
    assert_eq!(decode(&[0x13]), None);
    // The low two bits say 32-bit, and only two bytes are there.
    assert_eq!(decode(&[0x13, 0x05]), None);
    assert_eq!(decode(&[0x05, 0x45]).map(|i| i.len), Some(2));
}

#[test]
fn base_instructions() {
    // addi a0, a1, -1
    let i = d32(0xfff5_8513);
    assert_eq!((i.op, i.rd, i.rs1, i.imm, i.len), (Op::Addi, 10, 11, -1, 4));
    // sd ra, 8(sp)
    let i = d32(0x0011_3423);
    assert_eq!((i.op, i.rs1, i.rs2, i.imm), (Op::Sd, 2, 1, 8));
    // beq a0, a1, -4
    let i = d32(0xfeb5_0ee3);
    assert_eq!((i.op, i.rs1, i.rs2, i.imm), (Op::Beq, 10, 11, -4));
    // jal ra, 2048
    let i = d32(0x0010_00ef);
    assert_eq!((i.op, i.rd, i.imm), (Op::Jal, 1, 2048));
    // lui a0, 0xfffff
    let i = d32(0xffff_f537);
    assert_eq!((i.op, i.rd, i.imm), (Op::Lui, 10, -4096));
    assert_eq!(d32(0x0000_0073).op, Op::Ecall);
    // srai a0, a0, 63
    let i = d32(0x43f5_5513);
    assert_eq!((i.op, i.imm), (Op::Srai, 63));
}

#[test]
fn float_and_atomic_instructions() {
    // fadd.d fa0, fa1, fa2
    let i = d32(0x02c5_f553);
    assert_eq!((i.op, i.dbl, i.rd, i.rs1, i.rs2, i.rm), (Op::Fadd, true, 10, 11, 12, 7));
    // fcvt.w.d a0, fa0, rtz
    let i = d32(0xc205_1553);
    assert_eq!((i.op, i.dbl, i.rs2, i.rm), (Op::FcvtToInt, true, 0, 1));
    // fcvt.d.s fa0, fa1
    let i = d32(0x4205_8553);
    assert_eq!((i.op, i.dbl), (Op::FcvtFloat, true));
    // lr.d a0, (a1)
    let i = d32(0x1005_b52f);
    assert_eq!((i.op, i.dbl, i.rd, i.rs1), (Op::Lr, true, 10, 11));
    // amoadd.w a0, a2, (a1)
    let i = d32(0x00c5_a52f);
    assert_eq!((i.op, i.dbl, i.rs2), (Op::AmoAdd, false, 12));
}

#[test]
fn compressed_instructions() {
    // c.addi sp, -16 (addi16sp)
    let i = d16(0x7179);
    assert_eq!((i.op, i.rd, i.rs1, i.imm, i.len), (Op::Addi, 2, 2, -48, 2));
    // c.sdsp ra, 40(sp)
    let i = d16(0xf406);
    assert_eq!((i.op, i.rs1, i.rs2, i.imm), (Op::Sd, 2, 1, 40));
    // c.ldsp ra, 40(sp)
    let i = d16(0x70a2);
    assert_eq!((i.op, i.rd, i.rs1, i.imm), (Op::Ld, 1, 2, 40));
    // c.jr ra
    let i = d16(0x8082);
    assert_eq!((i.op, i.rd, i.rs1), (Op::Jalr, 0, 1));
    // c.mv a0, a1
    let i = d16(0x852e);
    assert_eq!((i.op, i.rd, i.rs1, i.rs2), (Op::Add, 10, 0, 11));
    // c.li a0, 1
    let i = d16(0x4505);
    assert_eq!((i.op, i.rd, i.rs1, i.imm), (Op::Addi, 10, 0, 1));
    // c.beqz a0, 8
    let i = d16(0xc501);
    assert_eq!((i.op, i.rs1, i.rs2, i.imm), (Op::Beq, 10, 0, 8));
    assert_eq!(d16(0).op, Op::Illegal);
}
