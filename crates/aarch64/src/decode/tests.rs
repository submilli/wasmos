use super::sysreg::SysReg;
use super::*;

fn op(word: u32) -> Op {
    decode_word(word).op
}

#[test]
fn register_31_is_the_stack_pointer_or_zero_by_instruction() {
    // add x29, sp, #0
    let mov = decode_word(0x9100_03fd);
    assert_eq!((mov.op, mov.rd, mov.rn, mov.imm, mov.sf), (Op::Add, 29, SP, 0, true));
    // subs xzr, x0, x1
    let cmp = decode_word(0xeb01_001f);
    assert_eq!((cmp.op, cmp.rd, cmp.rn, cmp.rm, cmp.mode), (Op::Subs, ZR, 0, 1, Mode::Shifted));
    // stp x29, x30, [sp, #-16]!
    let push = decode_word(0xa9bf_7bfd);
    assert_eq!((push.op, push.rd, push.ra, push.rn, push.imm, push.mode, push.size), (Op::Stp, 29, 30, SP, -16, Mode::Pre, 3));
    // add sp, sp, x0, uxtx
    let extended = decode_word(0x8b20_63ff);
    assert_eq!((extended.op, extended.rd, extended.rn, extended.rm, extended.mode), (Op::Add, SP, SP, 0, Mode::Extended));
    assert_eq!(Extend::of(extended.shift), Extend::Uxtx);
    // str xzr, [sp, #8]
    let clear = decode_word(0xf900_07ff);
    assert_eq!((clear.op, clear.rd, clear.rn, clear.imm), (Op::Str, ZR, SP, 8));
}

#[test]
fn common_instructions_decode() {
    assert_eq!(op(0xd503_201f), Op::Nop);
    let ret = decode_word(0xd65f_03c0);
    assert_eq!((ret.op, ret.rn), (Op::Ret, LR));
    let add = decode_word(0x9100_0420);
    assert_eq!((add.op, add.rd, add.rn, add.imm), (Op::Add, 0, 1, 1));
    let load = decode_word(0xf940_0020);
    assert_eq!((load.op, load.rd, load.rn, load.imm, load.size, load.mode), (Op::Ldr, 0, 1, 0, 3, Mode::Imm));
    let mov = decode_word(0xd280_0020);
    assert_eq!((mov.op, mov.rd, mov.imm), (Op::MovImm, 0, 1));
    // movn w0, #0 is mov w0, #-1: the value of a 32-bit register.
    assert_eq!(decode_word(0x1280_0000).imm, 0xffff_ffff);
    assert_eq!(op(0xd400_0001), Op::Svc);
    let call = decode_word(0x97ff_ffff);
    assert_eq!((call.op, call.imm), (Op::Bl, -4));
    let branch = decode_word(0x5400_0040);
    assert_eq!((branch.op, branch.cond, branch.imm), (Op::Bcond, 0, 8));
    let test = decode_word(0xb400_0040);
    assert_eq!((test.op, test.rd, test.imm, test.sf), (Op::Cbz, 0, 8, true));
    let mul = decode_word(0x9b01_7c00);
    assert_eq!((mul.op, mul.rd, mul.rn, mul.rm, mul.ra), (Op::Madd, 0, 0, 1, ZR));
    let fadd = decode_word(0x1e60_2820);
    assert_eq!((fadd.op, fadd.rd, fadd.rn, fadd.rm, fadd.size), (Op::Fadd, 0, 1, 0, 3));
    let post = decode_word(0x3cc1_0420);
    assert_eq!((post.op, post.rd, post.rn, post.imm, post.size, post.mode), (Op::LdrV, 0, 1, 16, 4, Mode::Post));
}

#[test]
fn logical_immediates_expand() {
    // and x0, x1, #0xff
    assert_eq!(decode_word(0x9240_1c20).imm, 0xff);
    // orr w0, wzr, #0x55555555
    assert_eq!(decode_word(0x3200_f3e0).imm, 0x5555_5555);
    // and x0, x0, #0xfffffffffffffff0
    assert_eq!(decode_word(0x927c_ec00).imm as u64, 0xffff_ffff_ffff_fff0);
    // N = 1 in a 32-bit instruction is reserved.
    assert_eq!(op(0x1240_1c20), Op::Illegal);
    assert_eq!(dpimm::bit_mask(0, 0b11_1100, 0, false), Some(0x5555_5555));
    assert_eq!(dpimm::bit_mask(0, 0b11_1111, 0, true), None);
}

#[test]
fn atomics_and_system_registers_decode() {
    let ldxr = decode_word(0xc85f_7c20);
    assert_eq!((ldxr.op, ldxr.rd, ldxr.rn, ldxr.size), (Op::Ldxr, 0, 1, 3));
    let stxr = decode_word(0xc802_7c20);
    assert_eq!((stxr.op, stxr.rd, stxr.rn, stxr.ra), (Op::Stxr, 0, 1, 2));
    // ldaxr and stlxr are the same instructions here.
    assert_eq!(op(0xc85f_fc20), Op::Ldxr);
    assert_eq!(op(0xc802_fc20), Op::Stxr);
    // ldadd x2, x0, [x1]
    let ldadd = decode_word(0xf822_0020);
    assert_eq!((ldadd.op, ldadd.ra, ldadd.rd, ldadd.rn, ldadd.size), (Op::Ldadd, 2, 0, 1, 3));
    // cas x2, x0, [x1]
    let cas = decode_word(0xc8a2_7c20);
    assert_eq!((cas.op, cas.ra, cas.rd, cas.rn), (Op::Cas, 2, 0, 1));
    let mrs = decode_word(0xd53b_d040);
    assert_eq!((mrs.op, mrs.rd, mrs.imm), (Op::Mrs, 0, SysReg::TPIDR_EL0));
    let msr = decode_word(0xd51b_d040);
    assert_eq!((msr.op, msr.rd, msr.imm), (Op::Msr, 0, SysReg::TPIDR_EL0));
    // msr ctr_el0, x0: read-only.
    assert_eq!(op(0xd51b_0020), Op::Illegal);
    // mrs x0, sctlr_el1: not for user code.
    assert_eq!(op(0xd538_1000), Op::Illegal);
    // dc zva, x0
    assert_eq!(op(0xd50b_7420), Op::DcZva);
    // dmb ish, dsb ish, isb, sb
    assert_eq!(op(0xd503_3bbf), Op::Dmb);
    assert_eq!(op(0xd503_3b9f), Op::Dsb);
    assert_eq!(op(0xd503_3fdf), Op::Nop);
    assert_eq!(op(0xd503_30ff), Op::Nop);
    // ldar x0, [x1]; ldlar w2, [sp]; ldapr x3, [x4]; stlr x5, [x6]; stllrb w7, [sp]
    let ldar = decode_word(0xc8df_fc20);
    assert_eq!((ldar.op, ldar.rd, ldar.rn, ldar.size, ldar.sf), (Op::Ldar, 0, 1, 3, true));
    assert_eq!(ldar.uses_defs(), (xbit(1), xbit(0)));
    let ldlar = decode_word(0x88df_7fe2);
    assert_eq!((ldlar.op, ldlar.rd, ldlar.rn, ldlar.size, ldlar.sf), (Op::Ldar, 2, SP, 2, false));
    assert_eq!(ldlar.uses_defs(), (xbit(SP), xbit(2)));
    let ldapr = decode_word(0xf8bf_c083);
    assert_eq!((ldapr.op, ldapr.rd, ldapr.rn, ldapr.size, ldapr.sf), (Op::Ldar, 3, 4, 3, true));
    assert_eq!(ldapr.uses_defs(), (xbit(4), xbit(3)));
    let stlr = decode_word(0xc89f_fcdf & !0x1f | 5);
    assert_eq!((stlr.op, stlr.rd, stlr.rn, stlr.size, stlr.sf), (Op::Stlr, 5, 6, 3, true));
    assert_eq!(stlr.uses_defs(), (xbit(6) | xbit(5), 0));
    let stllrb = decode_word(0x089f_7fe7);
    assert_eq!((stllrb.op, stllrb.rd, stllrb.rn, stllrb.size, stllrb.sf), (Op::Stlr, 7, SP, 0, false));
    assert_eq!(stllrb.uses_defs(), (xbit(SP) | xbit(7), 0));
}

#[test]
fn pointer_authentication_and_branch_targets_are_no_operations() {
    // paciasp, autiasp, bti c
    for word in [0xd503_233f, 0xd503_23bf, 0xd503_245f] {
        assert_eq!(op(word), Op::Nop);
    }
    // retaa
    let ret = decode_word(0xd65f_0bff);
    assert_eq!((ret.op, ret.rn), (Op::Ret, LR));
    // braaz x1
    let br = decode_word(0xd61f_083f);
    assert_eq!((br.op, br.rn), (Op::Br, 1));
}

#[test]
fn uses_and_defs_name_the_registers() {
    // adds x0, x1, x2
    assert_eq!(decode_word(0xab02_0020).uses_defs(), (xbit(1) | xbit(2), xbit(0) | FLAGS));
    // ldr x0, [sp], #16
    assert_eq!(decode_word(0xf841_07e0).uses_defs(), (xbit(SP), xbit(SP) | xbit(0)));
    // fadd d0, d1, d2
    assert_eq!(decode_word(0x1e62_2820).uses_defs(), (vbit(1) | vbit(2), vbit(0)));
    // csel x0, x1, x2, eq
    assert_eq!(decode_word(0x9a82_0020).uses_defs(), (xbit(1) | xbit(2) | FLAGS, xbit(0)));
    // The zero register is in no set.
    assert_eq!(decode_word(0xeb01_001f).uses_defs(), (xbit(0) | xbit(1), FLAGS));
    assert_eq!(decode_word(0xd400_0001).uses_defs(), (SVC_USES, SVC_DEFS));
}

#[test]
fn encodings_the_processor_refuses_are_illegal() {
    // ldpsw has no no-allocate form: 0x6840_0000 would be "ldnpsw x0, x0, [x0]".
    assert_eq!(op(0x6840_0420), Op::Illegal);
    assert_eq!(op(0x6940_0420), Op::Ldpsw);
    // prfm by register with an extension a load does not have (option 000).
    assert_eq!(op(0xf8a2_0820), Op::Illegal);
    assert_eq!(op(0xf8a2_6820), Op::Nop);
    // The unprivileged form (ldtr) of a vector register.
    assert_eq!(op(0x3c40_0820), Op::Illegal);
    assert_eq!(op(0x3840_0820), Op::Ldr);
    // sb is one encoding; the rest of its row is unallocated.
    assert_eq!(op(0xd503_30ff), Op::Nop);
    assert_eq!(op(0xd503_31ff), Op::Illegal);
}

#[test]
fn a_short_buffer_is_not_an_instruction() {
    assert_eq!(decode(&[0x1f, 0x20, 0x03]), None);
    assert_eq!(decode(&[0x1f, 0x20, 0x03, 0xd5]).map(|inst| inst.op), Some(Op::Nop));
}
