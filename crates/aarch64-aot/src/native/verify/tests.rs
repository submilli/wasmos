//! Small pieces of code, each right but for one thing.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use wasmos_aarch64::encode::asm;

use super::{verify, Owned, Why};
use crate::native::buffer::{Blob, Trap};
use crate::native::{header, slot, Host};

pub(super) const OWNED: Owned = Owned { mem: 23, stack: 22, base: None, t0: 26, t1: 28 };
pub(super) const HOST: Host = Host { address_bits: 38, lse: true };
const HOST_NO_LSE: Host = Host { address_bits: 38, lse: false };
pub(super) const SPACE: u64 = (1 << 38) - 1;
pub(super) const MEM: u8 = OWNED.mem;
pub(super) const STACK: u8 = OWNED.stack;
pub(super) const T0: u8 = OWNED.t0;
pub(super) const T1: u8 = OWNED.t1;

/// Where the words of a test are: after the header, a framed-jump stub, and where the code
/// is entered.
pub(super) const FIRST: u32 = header::WORDS + 4;

/// Words of a header whose unframed entries go to where the code is entered (which tells
/// the frame where the helpers' stubs are), and whose framed-jump entry pops its record
/// and returns.
pub(super) fn header() -> Vec<u32> {
    let entry = header::WORDS + 2;
    let framed = header::WORDS;
    let mut words: Vec<u32> = (0..header::WORDS)
        .map(|at| {
            let target = if at == header::FRAMED_JUMP / 4 { framed } else { entry };
            asm::b((target - at) as i32)
        })
        .collect();
    words.push(asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16));
    words.push(asm::RET);
    words.push(asm::adr(T1, header::HELPERS as i32 - entry as i32 * 4));
    words.push(asm::stur(T1, 29, slot::offset(slot::HELPERS)));
    words
}

/// What `verify` says of `words` after a header and followed by `table`, with a trap at
/// each word of `traps`; where it refuses counted from the first of `words`.
pub(super) fn read(words: &[u32], traps: &[(usize, Trap)], table: &[u32]) -> Result<(), (u32, Why)> {
    let first = FIRST;
    let code: Vec<u32> = header().into_iter().chain(words.iter().copied()).collect();
    read_all(&code, traps.iter().map(|&(at, trap)| (at + first as usize, trap)).collect(), table)
        .map_err(|(at, why)| (at.wrapping_sub(first), why))
}

/// What `verify` says of `code` followed by `table`.
pub(super) fn read_all(code: &[u32], traps: Vec<(usize, Trap)>, table: &[u32]) -> Result<(), (u32, Why)> {
    let blob = Blob {
        words: code.iter().chain(table).copied().collect(),
        code: code.len() as u32,
        traps: traps.iter().map(|&(at, trap)| (at as u32 * 4, trap)).collect(),
        safepoints: Vec::new(),
        calls: Vec::new(),
        pcs: Vec::new(),
        meta: Vec::new(),
    };
    verify(&blob, OWNED, HOST).map_err(|refused| (refused.at, refused.why))
}

pub(super) fn why(words: &[u32], traps: &[(usize, Trap)]) -> Option<Why> {
    read(words, traps, &[]).err().map(|(_, why)| why)
}

fn and(rd: u8, rn: u8, mask: u64) -> u32 {
    asm::and_imm(rd, rn, mask).unwrap_or(asm::UDF)
}

/// `x2 = [x1 + 8]`, as the code reads the memory.
fn load() -> Vec<u32> {
    vec![and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), asm::ldr(2, T0, 8), asm::RET]
}

#[test]
fn an_access_goes_through_an_address_of_the_memory() {
    let site = [(2, Trap::Memory)];
    assert_eq!(why(&load(), &site), None);
    // Through the guest's register itself.
    let mut raw = load();
    raw[2] = asm::ldr(2, 1, 8);
    assert_eq!(why(&raw, &site), Some(Why::Access));
    // Not cut to the address space: the two instructions are then not what makes an
    // address, and the second is one that names the memory's base.
    let mut wide = load();
    wide[0] = and(T0, 1, (1 << 40) - 1);
    assert_eq!(why(&wide, &site), Some(Why::Register));
    // Something else added to it.
    let mut other = load();
    other[1] = asm::add_reg(T0, 3, T0);
    assert_eq!(why(&other, &site), Some(Why::Access));
    // The address changed before it is used.
    let mut moved = load();
    moved.insert(2, asm::add_imm(T0, T0, 8, false));
    assert_eq!(why(&moved, &[(3, Trap::Memory)]), Some(Why::Access));
    // An index register beside it.
    let mut indexed = load();
    indexed[2] = 0xf862_6800 | u32::from(T0) << 5 | 2;
    assert_eq!(why(&indexed, &site), Some(Why::Access));
    // Written back to.
    let mut back = load();
    back[2] = asm::ldp(asm::Index::Post, 2, 3, T0, 16);
    assert_eq!(why(&back, &site), Some(Why::Access));
    // A fault there would not be a trap.
    assert_eq!(why(&load(), &[]), Some(Why::TrapSite));
    // A second access through the same address with a non-negative offset is as good as the first.
    let mut twice = load();
    twice.insert(3, asm::stur(4, T0, 16));
    assert_eq!(why(&twice, &[(2, Trap::Memory), (3, Trap::Memory)]), None);
    // A negative offset on `t0` could reach below `mem` (into the safepoint page) and is refused.
    let mut below = load();
    below.insert(3, asm::stur(4, T0, -8));
    assert_eq!(why(&below, &[(2, Trap::Memory), (3, Trap::Memory)]), Some(Why::Access));
    // Register-offset access `[mem, t0]` directly after `and t0, rn, #space`, reused and upgraded.
    let ldr_idx = wasmos_aarch64::encode::indexed(wasmos_aarch64::decode::Op::Ldr, 3, true, 2, MEM, T0).unwrap_or(asm::UDF);
    let str_idx = wasmos_aarch64::encode::indexed(wasmos_aarch64::decode::Op::Str, 3, true, 4, MEM, T0).unwrap_or(asm::UDF);
    assert_eq!(
        why(&[and(T0, 1, SPACE), ldr_idx, str_idx, asm::add_reg(T0, MEM, T0), asm::ldr(5, T0, 8), asm::RET], &[(1, Trap::Memory), (2, Trap::Memory), (4, Trap::Memory)]),
        None
    );
    // `[mem, t0]` without `and`, without `Trap::Memory`, with scaling (`lsl #3`), or with a host `rt`.
    assert_eq!(why(&[ldr_idx, asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));
    assert_eq!(why(&[and(T0, 1, SPACE), ldr_idx, asm::RET], &[]), Some(Why::TrapSite));
    assert_eq!(why(&[and(T0, 1, SPACE), asm::ldr_index(2, MEM, T0), asm::RET], &[(1, Trap::Memory)]), Some(Why::Access));
    let bad_rt = wasmos_aarch64::encode::indexed(wasmos_aarch64::decode::Op::Ldr, 3, true, 18, MEM, T0).unwrap_or(asm::UDF);
    assert_eq!(why(&[and(T0, 1, SPACE), bad_rt, asm::RET], &[(1, Trap::Memory)]), Some(Why::Register));
    // One-word OOB trap stub `ldur xzr, [mem, #0]` requires `Trap::Memory` and ends control flow.
    assert_eq!(why(&[asm::ldur(asm::ZR, MEM, 0)], &[(0, Trap::Memory)]), None);
    assert_eq!(why(&[asm::ldur(asm::ZR, MEM, 0), asm::RET], &[]), Some(Why::TrapSite));
    assert_eq!(why(&[asm::ldur(2, MEM, 0), asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));
    assert_eq!(why(&[asm::ldur(asm::ZR, MEM, 8), asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));
}

#[test]
fn what_a_branch_brings_is_what_all_of_them_bring() {
    let site = [(3, Trap::Memory)];
    // A branch over the two instructions that make the address.
    let jumped = [asm::b(3), and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), asm::ldr(2, T0, 0), asm::RET];
    assert_eq!(why(&jumped, &site), Some(Why::Access));
    // A branch back to the access, from where the register is anything.
    let back = [and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), asm::add_imm(2, 2, 1, false), asm::ldr(2, T0, 0), asm::b_cond(1, -1), asm::RET];
    assert_eq!(why(&back, &site), Some(Why::Access));
    // Into the middle of the two, which are then not read as one.
    let middle = [asm::b_cond(0, 2), and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), asm::ldr(2, T0, 0), asm::RET];
    assert_eq!(why(&middle, &site), Some(Why::Register));
    // Out of the code.
    assert_eq!(why(&[asm::b(5), asm::RET], &[]), Some(Why::Branch));
    assert_eq!(why(&[asm::b(-(FIRST as i32) - 1), asm::RET], &[]), Some(Why::Branch));
    // Off the end of it.
    assert_eq!(why(&[asm::add_imm(1, 1, 1, false)], &[]), Some(Why::Branch));
}

#[test]
fn the_hosts_registers_are_the_hosts() {
    let ends = |word: u32| why(&[word, asm::RET], &[]);
    assert_eq!(ends(asm::add_imm(1, 2, 3, false)), None);
    for host in [MEM, 29, 18, 30] {
        assert_eq!(ends(asm::add_imm(host, 2, 3, false)), Some(Why::Register), "x{host} written");
        assert_eq!(ends(asm::add_reg(1, 2, host)), Some(Why::Register), "x{host} read");
    }
    assert_eq!(ends(asm::add_imm(asm::SP, asm::SP, 16, false)), Some(Why::Register));
    assert_eq!(ends(asm::ldr(1, asm::SP, 0)), Some(Why::Register));
    // The record of a function, and nothing else of the host's stack.
    let record = [asm::stp(asm::Index::Pre, 30, 3, asm::SP, -16), asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16), asm::RET];
    assert_eq!(why(&record, &[]), None);
    assert_eq!(ends(asm::stp(asm::Index::Pre, 30, 3, asm::SP, -32)), Some(Why::Register));
    assert_eq!(ends(asm::ldp(asm::Index::Post, 30, 3, asm::SP, 16)), Some(Why::Register));
    // A return is by the link register.
    assert_eq!(why(&[0xd65f_0000 | 5 << 5], &[]), Some(Why::Indirect));
}

/// The way back to the function that entered the code, which drops every record: the host
/// stack where that function left it, and the place it left. Nothing less, and nothing else
/// that moves the host stack or reads that place.
#[test]
fn the_host_stack_goes_back_only_to_where_the_code_was_entered() {
    let frame = asm::sub_imm(asm::SP, 29, slot::FRAME, false);
    let back = asm::ldur(30, 29, slot::offset(slot::RETURN));
    assert_eq!(why(&[frame, back, asm::RET], &[]), None);
    // Anywhere else.
    assert_eq!(why(&[asm::sub_imm(asm::SP, 29, slot::FRAME - 16, false), back, asm::RET], &[]), Some(Why::Register));
    assert_eq!(why(&[asm::sub_imm(asm::SP, 29, slot::FRAME + 16, false), back, asm::RET], &[]), Some(Why::Register));
    // Not to there, or not at once.
    assert_eq!(why(&[frame, asm::ldur(30, 29, slot::offset(slot::ARG)), asm::RET], &[]), Some(Why::Stack));
    assert_eq!(why(&[frame, asm::ldur(T1, 29, slot::offset(slot::RETURN)), asm::RET], &[]), Some(Why::Stack));
    assert_eq!(why(&[frame, back, asm::br(T0)], &[]), Some(Why::Stack));
    assert_eq!(why(&[frame, asm::RET], &[]), Some(Why::Stack));
    // A branch into the middle of it.
    let into = [asm::cbz(true, true, 3, 2), frame, back, asm::RET];
    assert_eq!(why(&into, &[]), Some(Why::Stack));
    // The place is read only there, and written by no instruction of the code.
    let ends = |word: u32| why(&[word, asm::RET], &[]);
    assert_eq!(ends(back), Some(Why::Frame));
    assert_eq!(ends(asm::ldur(T1, 29, slot::offset(slot::RETURN))), Some(Why::Frame));
    assert_eq!(ends(asm::stur(3, 29, slot::offset(slot::RETURN))), Some(Why::Frame));
    // With the stack pointer moved and not tested: `RETURN` refuses it (`thunk::go_on`
    // may re-enter native code), while `BAIL` accepts it (always leaves own code).
    let drifted = [asm::sub_imm(STACK, STACK, 16, false), frame, back, asm::RET];
    assert_eq!(why(&drifted, &[]), Some(Why::Stack));
    let bail = asm::ldur(30, 29, slot::offset(slot::BAIL));
    assert_eq!(why(&[frame, bail, asm::RET], &[]), None);
    let drifted_bail = [asm::sub_imm(STACK, STACK, 16, false), frame, bail, asm::RET];
    assert_eq!(why(&drifted_bail, &[]), None);
    assert_eq!(why(&[frame, asm::ldur(T1, 29, slot::offset(slot::BAIL)), asm::RET], &[]), Some(Why::Stack));
    assert_eq!(ends(bail), Some(Why::Frame));
    assert_eq!(ends(asm::ldur(T1, 29, slot::offset(slot::BAIL))), Some(Why::Frame));
    assert_eq!(ends(asm::stur(3, 29, slot::offset(slot::BAIL))), Some(Why::Frame));
}

#[test]
fn only_the_listed_instructions() {
    let ends = |word: u32| why(&[word, asm::RET], &[]);
    // svc, brk, hints (nop, wfe, wfi), isb, sb, unallocated CRn=3 barriers, msr tpidr_el0, mrs fpcr, dc zva, dc cvau, ic ivau.
    for word in [
        0xd400_0001, 0xd420_0000, 0xd503_201f, 0xd503_205f, 0xd503_207f, 0xd503_3fdf, 0xd503_30ff,
        0xd503_31ff, 0xd503_3f7f, 0xd51b_d040, 0xd53b_4400, 0xd50b_7421_u32, 0xd50b_7b21, 0xd50b_7521,
    ] {
        assert_eq!(ends(word), Some(Why::Instruction), "{word:#x}");
    }
    // Data barriers (`dmb`, `dsb`) are accepted; ordered loads/stores (`ldar`, `stlr`) require a verified `MemAddr` + `Trap::Memory`.
    for barrier in [0xd503_3bbf_u32, 0xd503_3abf, 0xd503_39bf, 0xd503_3b9f, 0xd503_3f9f] {
        assert_eq!(ends(barrier), None, "{barrier:#010x}");
    }
    for ordered in [0xc8df_fc02 | u32::from(T0) << 5, 0xc89f_fc02 | u32::from(T0) << 5] {
        assert_eq!(why(&[and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), ordered, asm::RET], &[(2, Trap::Memory)]), None);
        assert_eq!(why(&[and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), ordered, asm::RET], &[]), Some(Why::TrapSite));
        assert_eq!(why(&[ordered, asm::RET], &[(0, Trap::Memory)]), Some(Why::Access));
    }
    assert_eq!(ends(asm::UDF), Some(Why::Instruction));
    assert_eq!(why(&[asm::UDF], &[(0, Trap::Unreachable)]), None);
    // The flags are the guest's.
    assert_eq!(ends(0xd53b_4200), None);
    assert_eq!(ends(0xd51b_4200), None);
    // An address of the code in a guest register.
    assert_eq!(ends(asm::adrp(3, 0)), Some(Why::Instruction));

    // All 11 Armv8.1 LSE atomic ops are accepted when `host.lse` is true and refused when false.
    let lse_words: [u32; 11] = [
        0xc8a1_7c02 | u32::from(T0) << 5, // cas x1, x2, [t0]
        0x4822_7c04 | u32::from(T0) << 5, // casp x2, x3, x4, x5, [t0]
        0xf821_8002 | u32::from(T0) << 5, // swp x1, x2, [t0]
        0xf821_0002 | u32::from(T0) << 5, // ldadd x1, x2, [t0]
        0xf821_1002 | u32::from(T0) << 5, // ldclr x1, x2, [t0]
        0xf821_2002 | u32::from(T0) << 5, // ldeor x1, x2, [t0]
        0xf821_3002 | u32::from(T0) << 5, // ldset x1, x2, [t0]
        0xf821_4002 | u32::from(T0) << 5, // ldsmax x1, x2, [t0]
        0xf821_5002 | u32::from(T0) << 5, // ldsmin x1, x2, [t0]
        0xf821_6002 | u32::from(T0) << 5, // ldumax x1, x2, [t0]
        0xf821_7002 | u32::from(T0) << 5, // ldumin x1, x2, [t0]
    ];
    for word in lse_words {
        let code: Vec<u32> = header()
            .into_iter()
            .chain([and(T0, 1, SPACE), asm::add_reg(T0, MEM, T0), word, asm::RET])
            .collect();
        let blob = Blob {
            words: code.clone(),
            code: code.len() as u32,
            traps: vec![((FIRST + 2) * 4, Trap::Memory)],
            safepoints: Vec::new(),
            calls: Vec::new(),
            pcs: Vec::new(),
            meta: Vec::new(),
        };
        assert_eq!(verify(&blob, OWNED, HOST), Ok(()), "with lse: {word:#010x}");
        assert_eq!(
            verify(&blob, OWNED, HOST_NO_LSE).map_err(|r| (r.at - FIRST, r.why)),
            Err((2, Why::Instruction)),
            "without lse: {word:#010x}"
        );
    }
}

#[test]
fn the_frame_has_slots_of_the_guests_and_of_the_engines() {
    let ends = |word: u32| why(&[word, asm::RET], &[]);
    assert_eq!(ends(asm::stur(3, 29, slot::offset(slot::GUEST))), None);
    assert_eq!(ends(asm::ldur(3, 29, slot::offset(slot::COUNT - 1))), None);
    assert_eq!(ends(asm::ldur(T1, 29, slot::offset(slot::LIMIT))), None);
    for engines in [slot::VMCTX, slot::GLOBALS, slot::THREAD, slot::LIMIT, slot::MEM, slot::HOST_FPCR] {
        assert_eq!(ends(asm::stur(3, 29, slot::offset(engines))), Some(Why::Frame), "slot {engines} written");
        assert_eq!(ends(asm::ldur(3, 29, slot::offset(engines))), Some(Why::Frame), "slot {engines} read");
    }
    assert_eq!(ends(asm::ldur(3, 29, slot::offset(slot::COUNT))), Some(Why::Frame));
    assert_eq!(ends(asm::ldur(3, 29, 8)), Some(Why::Frame));
    // Nor are the thread's context and its register file the code's through its scratch registers.
    for (engines, scratch) in [(slot::THREAD, T0), (slot::THREAD, T1), (slot::GLOBALS, T0), (slot::GLOBALS, T1)] {
        assert_eq!(ends(asm::ldur(scratch, 29, slot::offset(engines))), Some(Why::Frame), "slot {engines} read");
        assert_eq!(ends(asm::stur(scratch, 29, slot::offset(engines))), Some(Why::Frame), "slot {engines} written");
    }
}

#[test]
fn safepoint_polls_are_verified_and_mutations_are_refused() {
    let poll_inst = asm::ldur(asm::ZR, MEM, -256);
    let make = |words: &[u32], safepoints: &[(u32, u32)]| {
        let code: Vec<u32> = header().into_iter().chain(words.iter().copied()).collect();
        Blob {
            words: code.clone(),
            code: code.len() as u32,
            traps: Vec::new(),
            safepoints: safepoints.iter().map(|&(s, t)| ((FIRST + s) * 4, (FIRST + t) * 4)).collect(),
            calls: Vec::new(),
            pcs: Vec::new(),
            meta: Vec::new(),
        }
    };
    // Valid safepoint redirecting to an unframed stub that returns.
    let ok_blob = make(&[poll_inst, asm::RET, asm::RET], &[(0, 2)]);
    assert_eq!(verify(&ok_blob, OWNED, HOST), Ok(()));
    // Unregistered `ldur xzr, [mem, #-256]` is refused as a raw access through `mem`.
    assert_eq!(why(&[poll_inst, asm::RET], &[]), Some(Why::Access));
    // Wrong register, wrong offset, or wrong destination at a registered safepoint.
    for bad in [
        asm::ldur(T0, MEM, -256),
        asm::ldur(asm::ZR, MEM, -8),
        asm::ldur(asm::ZR, MEM, 8),
        asm::ldur(asm::ZR, 1, -256),
        asm::NOP,
    ] {
        assert_eq!(verify(&make(&[bad, asm::RET, asm::RET], &[(0, 2)]), OWNED, HOST).map_err(|r| r.why), Err(Why::Access));
    }
    // Drifted stack pointer before safepoint is refused.
    let drifted = make(&[asm::sub_imm(STACK, STACK, 16, false), poll_inst, asm::RET, asm::RET], &[(1, 3)]);
    assert_eq!(verify(&drifted, OWNED, HOST).map_err(|r| r.why), Err(Why::Stack));
    // Record mismatch at stub target is caught by flow verification.
    let mismatch = make(&[poll_inst, asm::RET, asm::ldp(asm::Index::Post, 30, T1, asm::SP, 16), asm::RET], &[(0, 2)]);
    assert_eq!(verify(&mismatch, OWNED, HOST).map_err(|r| r.why), Err(Why::Record));
    // Out-of-range, unaligned, and unsorted safepoints are refused.
    let mut bad = ok_blob.clone();
    bad.safepoints = vec![((FIRST) * 4, (FIRST + 10) * 4)];
    assert_eq!(verify(&bad, OWNED, HOST).map_err(|r| r.why), Err(Why::Branch));
    bad.safepoints = vec![((FIRST) * 4 + 2, (FIRST + 2) * 4)];
    assert_eq!(verify(&bad, OWNED, HOST).map_err(|r| r.why), Err(Why::Branch));
    let two = make(&[poll_inst, poll_inst, asm::RET, asm::RET], &[(1, 3), (0, 3)]);
    assert_eq!(verify(&two, OWNED, HOST).map_err(|r| r.why), Err(Why::Branch));
}

/// The stack pointer moved down, and the test of it before the code goes on.
fn moved(by: u16) -> Vec<u32> {
    vec![
        asm::sub_imm(STACK, STACK, by, false),
        asm::ldr(1, STACK, 16),
        asm::sub_reg(T1, STACK, MEM),
        asm::sub_imm(T1, T1, 0x10, true),
        asm::lsr(T1, T1, 38),
        asm::cbz(true, true, T1, 2),
        asm::RET,
        asm::UDF,
    ]
}

#[test]
fn the_stack_pointer_stays_an_address_of_the_memory() {
    let sites = [(1, Trap::Memory), (7, Trap::Unreachable)];
    assert_eq!(why(&moved(48), &sites), None);
    // Returned without the test.
    assert_eq!(why(&[asm::sub_imm(STACK, STACK, 48, false), asm::RET], &[]), Some(Why::Stack));
    // The test of something else.
    let mut other = moved(48);
    other[2] = asm::sub_reg(T1, 3, MEM);
    assert!(why(&other, &sites).is_some());
    // Moved further than the pages around the memory are sure to reach.
    let mut far = moved(4000);
    far.insert(0, asm::sub_imm(STACK, STACK, 4000, false));
    assert_eq!(why(&far, &[(2, Trap::Memory), (8, Trap::Unreachable)]), Some(Why::Stack));
    assert_eq!(why(&[asm::sub_imm(STACK, STACK, 16, true), asm::RET], &[]), Some(Why::Stack));
    // Set from a register: cut to the address space, or not at all.
    let set = [
        asm::sub_imm(STACK, 9, 0x10, true),
        and(STACK, STACK, SPACE),
        asm::add_reg(STACK, MEM, STACK),
        asm::add_imm(STACK, STACK, 0x10, true),
        asm::RET,
    ];
    assert_eq!(why(&set, &[]), None);
    for skipped in 1..4 {
        let mut short = set.to_vec();
        short.remove(skipped);
        assert!(why(&short, &[]).is_some(), "without step {skipped}");
    }
    assert_eq!(why(&[asm::mov_reg(STACK, 9), asm::RET], &[]), Some(Why::Register));
}

/// The start of the code as `table` makes it: an address in `t0`, less the first, is looked
/// up in a 4-entry base-relative data table (`(target - table) * 4` per slot) and jumped to.
fn dispatch(entries: [u32; 4]) -> (Vec<u32>, Vec<u32>) {
    let words = vec![
        and(T0, T0, 3 << 2),
        asm::adr(T1, (8 - 1) * 4),
        asm::ldrsw_index(T0, T1, T0),
        asm::add_reg(T0, T1, T0),
        asm::br(T0),
        asm::RET,
        asm::add_imm(1, 1, 1, false),
        asm::RET,
    ];
    (words, entries.to_vec())
}

/// The base-relative table entry targeting word `to` of [`dispatch`]'s code (table at word 8).
fn entry(to: i32) -> u32 {
    ((to - 8) * 4) as u32
}

#[test]
fn a_jump_through_a_register_is_through_the_table() {
    let (words, table) = dispatch([entry(6), entry(5), entry(5), entry(5)]);
    assert_eq!(read(&words, &[], &table), Ok(()));
    // Also accepted via `adrp + add` and via `adrp` alone when page-aligned.
    let mut adrp_add = vec![
        and(T0, T0, 3 << 2),
        asm::adrp(T1, 0),
        asm::add_imm(T1, T1, (FIRST as u16 + 9) * 4, false),
        asm::ldrsw_index(T0, T1, T0),
        asm::add_reg(T0, T1, T0),
        asm::br(T0),
        asm::RET,
        asm::add_imm(1, 1, 1, false),
        asm::RET,
    ];
    let t9 = [((7 - 9) * 4) as u32, ((6 - 9) * 4) as u32, ((6 - 9) * 4) as u32, ((6 - 9) * 4) as u32];
    assert_eq!(read(&adrp_add, &[], &t9), Ok(()));
    // Guest register directly as `and` source (base == 0 fast path).
    adrp_add[0] = and(T0, 1, 3 << 2);
    assert_eq!(read(&adrp_add, &[], &t9), Ok(()));
    // Page-aligned `adrp` alone (1 instruction, no `add :lo12:`).
    let mut page_code = header();
    page_code.extend([
        and(T0, 1, 3 << 2),
        asm::adrp(T1, 1),
        asm::ldrsw_index(T0, T1, T0),
        asm::add_reg(T0, T1, T0),
        asm::br(T0),
        asm::RET,
    ]);
    page_code.resize(1024, asm::UDF);
    let page_entry = (((FIRST as i32 + 5) - 1024) * 4) as u32;
    assert_eq!(read_all(&page_code, Vec::new(), &[page_entry; 4]), Ok(()));
    // An entry that leads past the code, a non-4-byte-aligned entry, a zero slot in a
    // reachable table, and an odd-length table are all refused with `Why::Table`.
    assert_eq!(read(&words, &[], &[entry(9), entry(5), entry(5), entry(5)]), Err((8, Why::Table)));
    assert_eq!(read(&words, &[], &[entry(6), entry(5) | 2, entry(5), entry(5)]), Err((9, Why::Table)));
    assert_eq!(read(&words, &[], &[entry(6), 0, entry(5), entry(5)]), Err((9, Why::Table)));
    assert_eq!(read(&words, &[], &[entry(6), entry(5), entry(5)]), Err((8, Why::Table)));
    // The index is not cut to the table.
    let mut wide = words.clone();
    wide[0] = and(T0, T0, 7 << 2);
    assert!(read(&wide, &[], &table).is_err());
    // Another table (pointing into code before `blob.code`).
    let mut elsewhere = words.clone();
    elsewhere[1] = asm::adr(T1, 0);
    assert!(read(&elsewhere, &[], &table).is_err());
    // The address is the guest's.
    let mut guests = words.clone();
    guests[3] = asm::add_reg(T0, 5, T0);
    assert_eq!(read(&guests, &[], &table), Err((4, Why::Indirect)));
    assert_eq!(why(&[asm::br(5)], &[]), Some(Why::Indirect));
    assert_eq!(why(&[asm::blr(T0), asm::RET], &[]), Some(Why::Indirect));
    // An entry of the table says where code is, so what is there is read as code that
    // anything may have come before.
    let (mut relies, _) = dispatch([entry(6), entry(5), entry(5), entry(5)]);
    relies[6] = asm::ldr(2, T0, 0);
    assert_eq!(read(&relies, &[(6, Trap::Memory)], &[entry(6), entry(5), entry(5), entry(5)]), Err((6, Why::Access)));
}

#[test]
fn multiple_tables_are_accepted_only_within_their_bounds() {
    // Two contiguous base-relative tables after `words`: 4 entries + 2 entries = 6 entries total.
    let (mut words, mut table) = dispatch([entry(6), entry(5), entry(5), entry(5)]);
    // Second table starts at word 12.
    table.extend([((6 - 12) * 4) as u32, ((5 - 12) * 4) as u32]);

    // Dispatch into the second table (2 entries -> mask `1 << 2`, 4 words further down).
    words[0] = and(T0, T0, 1 << 2);
    words[1] = asm::adr(T1, (12 - 1) * 4);
    assert_eq!(read(&words, &[], &table), Ok(()));

    // A mask that overruns past the end of the second table is refused.
    let mut overrun = words.clone();
    overrun[0] = and(T0, T0, 3 << 2);
    assert!(read(&overrun, &[], &table).is_err());

    // An unaligned table address is refused.
    let mut unaligned = words.clone();
    unaligned[1] = asm::adr(T1, (12 - 1) * 4 + 2);
    assert!(read(&unaligned, &[], &table).is_err());

    // A mask that does not align to 4-byte words is refused.
    let mut bad_mask = words.clone();
    bad_mask[0] = and(T0, T0, 3);
    assert!(read(&bad_mask, &[], &table).is_err());

    // Cutting two entries off the table so the lookup now overruns is refused.
    assert!(read(&words, &[], &table[..4]).is_err());
}
