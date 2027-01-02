//! The machine code built from an executable's own instructions (`docs/arch.md` section
//! 8.17), without an engine and on any host: the code is bytes, and so is what reads it.
//!
//! Running it is tested where there is an engine and an arm64 host to run it:
//! `crates/vm/tests/aarch64_native.rs`.

// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::path::PathBuf;

use wasmos_aarch64_aot::native::verify::{verify, Owned, Why};
use wasmos_aarch64_aot::native::{Host, Native, NotBuilt, Skip, Trap};
use wasmos_aarch64_aot::{native_code, native_report};

const FIXTURES: [&str; 12] =
    ["crash", "exceptions", "goruntime", "process", "records", "signals", "simd", "tables", "tablesfar", "threads", "torture", "traps"];
/// An address space of 256 GiB, as the kernel reserves for a process.
const HOST: Host = Host { address_bits: 38, lse: true };
const HOST_NO_LSE: Host = Host { address_bits: 38, lse: false };

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(format!("{name}.elf"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn built(name: &str) -> Native {
    native_code(&fixture(name), HOST).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn owned(native: &Native) -> Owned {
    Owned {
        mem: native.regs.mem,
        stack: native.regs.stack(),
        base: native.regs.base().map(|(_, host)| host),
        t0: native.regs.t0,
        t1: native.regs.t1,
    }
}

/// What is built for each fixture is code of nearly all of its blocks, and code the
/// verifier accepts: what it refuses is not there, and compiled code runs in its place.
#[test]
fn the_fixtures_become_code_that_is_accepted() {
    for name in FIXTURES {
        let native = built(name);
        let stats = native.stats;
        assert!(stats.functions > 0, "{name}: nothing was built");
        assert!(stats.skipped * 100 < stats.blocks, "{name}: {stats:?}");
        // And so compiled code has a part in few of its functions: the rest are not compiled.
        let compiled = native.compiled.as_ref().map_or(usize::MAX, |compiled| compiled.len());
        assert!(compiled * 3 < stats.functions as usize, "{name}: {compiled} of {} functions are compiled", stats.functions);
        assert_eq!(verify(&native.blob, owned(&native), HOST), Ok(()), "{name}");
        // Trap sites and calls are in the order of the code, which is how the engine
        // takes them, and each is an instruction.
        let code = native.blob.code * 4;
        assert!(native.blob.traps.windows(2).all(|pair| pair[0].0 < pair[1].0), "{name}");
        assert!(native.blob.calls.windows(2).all(|pair| pair[0].0 < pair[1].0), "{name}");
        assert!(native.blob.traps.iter().all(|&(at, _)| at < code && at % 4 == 0), "{name}");
        assert!(native.blob.calls.iter().all(|&(at, _)| at < code && at % 4 == 0), "{name}");
    }
}

/// The same file gives the same code: it is part of a module that is cached by the file.
#[test]
fn the_code_of_a_file_is_always_the_same() {
    for name in ["torture", "threads"] {
        assert_eq!(built(name), built(name), "{name}");
    }
}

/// Another address space is other code, and one the code cannot be for is no code: then
/// compiled code runs every function, and every function is compiled.
#[test]
fn the_code_is_for_one_size_of_address_space() {
    let elf = fixture("torture");
    let build = |address_bits| native_code(&elf, Host { address_bits, lse: true }).unwrap_or_else(|e| panic!("{address_bits}: {e}"));
    assert_ne!(build(36).blob, build(38).blob);
    assert!(!(0..121).all(|function| build(38).runs_compiled(function)));
    for bits in [0, 16, 48, 64] {
        let none = build(bits);
        assert_eq!(none.stats.functions, 0, "{bits} bits");
        assert_eq!(none.not_built(), Some(NotBuilt::AddressSpace { bits }), "{bits} bits");
        assert!((0..121).all(|function| none.runs_compiled(function)), "{bits} bits");
    }
}

/// A file the translator refuses has no code of this kind either.
#[test]
fn a_file_that_is_no_aarch64_executable_is_refused() {
    let mut elf = fixture("crash");
    assert!(native_code(&elf[..elf.len() / 2], HOST).is_err());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    assert!(native_code(&elf, HOST).is_err());
}

/// The verifier is what stands between a mistake of the emitter's and the host. Real code
/// with one thing changed, as such a mistake would change it, is refused where it was.
#[test]
fn code_that_was_changed_is_refused() {
    let native = built("torture");
    let owned = owned(&native);
    let refused = |blob| verify(&blob, owned, HOST).err().map(|refused| (refused.at, refused.why));
    // A guest register neither the code nor the host has a use for.
    let guest = (0..18).find(|reg| ![owned.mem, owned.stack, owned.t0, owned.t1].contains(reg)).unwrap_or_default();
    let sites: Vec<u32> = native.blob.traps.iter().filter(|&&(_, trap)| trap == Trap::Memory).map(|&(at, _)| at / 4).collect();
    assert!(sites.len() > 1000, "{} accesses", sites.len());

    for &site in sites.iter().step_by(sites.len() / 200) {
        let word = native.blob.words[site as usize];
        // The access goes through the guest's register as it is.
        let mut raw = native.blob.clone();
        raw.words[site as usize] = word & !(31 << 5) | u32::from(guest) << 5;
        assert_eq!(refused(raw), Some((site, Why::Access)), "word {site}: {word:#010x}");
        // A fault there is not known to the engine.
        let mut silent = native.blob.clone();
        silent.traps.retain(|&(at, _)| at != site * 4);
        assert_eq!(refused(silent), Some((site, Why::TrapSite)), "word {site}: {word:#010x}");
        // Something else is there: a system call, and a write to the frame pointer.
        for (other, why) in [(0xd400_0001_u32, Why::Instruction), (0x9100_43fd, Why::Register)] {
            let mut blob = native.blob.clone();
            blob.words[site as usize] = other;
            blob.traps.retain(|&(at, _)| at != site * 4);
            assert_eq!(refused(blob), Some((site, why)), "word {site}: {other:#010x}");
        }
    }

    // An entry of the table that leads out of the code.
    let table = native.blob.code as usize;
    let entry = native.blob.words[table..].iter().position(|&entry| entry != 0).unwrap_or_else(|| panic!("an empty table"));
    let mut blob = native.blob.clone();
    blob.words[table + entry] = 0x7fff_fff0;
    assert_eq!(refused(blob), Some(((table + entry) as u32, Why::Table)));
    // A table that is cut short.
    let mut blob = native.blob.clone();
    blob.words.pop();
    assert_eq!(refused(blob).map(|(_, why)| why), Some(Why::Table));

    // Mutating any reachable record push or pop, or flipping a table entry's framed bit, is
    // refused with `Why::Record`.
    let nop = 0x9100_0000_u32; // add x0, x0, #0
    let svc = 0xd400_0001_u32;
    let mut tested_push = 0_usize;
    let mut tested_pop = 0_usize;
    for (at, &word) in native.blob.words[..native.blob.code as usize].iter().enumerate() {
        let inst = wasmos_aarch64::decode::decode_word(word);
        let is_push = inst.op == wasmos_aarch64::decode::Op::Stp && inst.rn == wasmos_aarch64::decode::SP && inst.imm == -16;
        let is_pop = inst.op == wasmos_aarch64::decode::Op::Ldp && inst.rn == wasmos_aarch64::decode::SP && inst.imm == 16;
        if (!is_push || tested_push >= 20) && (!is_pop || tested_pop >= 20) {
            continue;
        }
        // Skip unreachable stubs (e.g. an unused `leave` label in a leaf function).
        let mut probe = native.blob.clone();
        probe.words[at] = svc;
        if refused(probe).is_none() {
            continue;
        }
        let mut blob = native.blob.clone();
        blob.words[at] = nop;
        let kind = if is_push { "push" } else { "pop" };
        assert_eq!(refused(blob).map(|(_, why)| why), Some(Why::Record), "removed {kind} at word {at}");
        if is_push {
            tested_push += 1;
        } else {
            tested_pop += 1;
        }
    }
    assert_eq!((tested_push, tested_pop), (20, 20), "expected reachable pushes/pops in torture.elf");
    // Flipping bit 0 of a table entry swaps its unframed/framed classification and is
    // refused with `Why::Record`.
    let mut flipped = native.blob.clone();
    flipped.words[table + entry] ^= 1;
    assert_eq!(refused(flipped).map(|(_, why)| why), Some(Why::Record));
}

/// A static executable of one segment that is `code`, which starts at its first word.
fn executable(code: &[u32]) -> Vec<u8> {
    const AT: u64 = 0x40_0000;
    const HEADERS: u64 = 64 + 56;
    let size = HEADERS + 4 * code.len() as u64;
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    // `ET_EXEC`, `EM_AARCH64`, version, entry, where the program headers and the sections are.
    for half in [2_u16, 183] {
        elf.extend(half.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes());
    for word in [AT + HEADERS, 64, 0] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend(0_u32.to_le_bytes());
    // Sizes: this header, a program header and how many, a section header and how many.
    for half in [64_u16, 56, 1, 64, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    // `PT_LOAD`, readable and executable, the whole file.
    for word in [1_u32, 5] {
        elf.extend(word.to_le_bytes());
    }
    for word in [0, AT, AT, size, size, 0x1_0000] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    elf
}

/// A function may be longer than a conditional branch reaches, which is 1 MiB: the Go
/// compiler has some. Everything in it that goes to the end of the function, where the
/// ways out of it are, has to get there.
#[test]
fn a_function_longer_than_a_branch_reaches_is_built() {
    const BODY: usize = 300_000;
    // loop: bl leaf; add x1, x1, #1 ...; cbnz x0, loop; ret; leaf: ret
    let back = (-(BODY as i32 + 1) as u32) & 0x7_ffff;
    let mut code = vec![0x9400_0000 | (BODY as u32 + 3)];
    code.extend(std::iter::repeat_n(0x9100_0421, BODY));
    code.extend([0xb500_0000 | back << 5, 0xd65f_03c0, 0xd65f_03c0]);
    let native = native_code(&executable(&code), HOST).unwrap_or_else(|e| panic!("translate: {e}"));
    assert!(native.is_built(), "no code was built");
    assert!(native.stats.blocks > 3 && native.stats.skipped == 0, "{:?}", native.stats);
    assert!(native.blob.code as usize > BODY, "{} words of code", native.blob.code);
    assert_eq!(verify(&native.blob, owned(&native), HOST), Ok(()));
}

/// Seven guest registers live in the frame, and the code has two registers of its own to
/// stand in for them, one where the other holds an address. An instruction that names
/// more of them than that is built all the same: a pair as two accesses, and a register
/// that is only written where one that is only read was. Here every pair and every three
/// of x1..x30 are named, so whichever live in the frame, the ones among them are.
#[test]
fn an_instruction_may_name_more_frame_registers_than_there_are_stand_ins() {
    let mut code = Vec::new();
    for first in 1..=30_u32 {
        for second in first + 1..=30 {
            // ldp xfirst, xsecond, [x0]; stp xfirst, xsecond, [x0, #16]
            code.extend([0xa940_0000 | second << 10 | first, 0xa901_0000 | second << 10 | first]);
            // lslv xfirst, xsecond, xthird
            code.extend((second + 1..=30).map(|third| 0x9ac0_2000 | third << 16 | second << 5 | first));
        }
    }
    code.push(0xd65f_03c0);
    let native = native_code(&executable(&code), HOST).unwrap_or_else(|e| panic!("translate: {e}"));
    assert!(native.is_built(), "no code was built");
    assert!(native.regs.framed(u128::MAX).filter(|&(reg, _)| reg != 0).count() >= 3, "{:?}", native.regs.framed(u128::MAX).collect::<Vec<_>>());
    assert_eq!(native.stats.skipped, 0, "{:?}", native.stats);
    assert_eq!(verify(&native.blob, owned(&native), HOST), Ok(()));
}

/// A dynamically linked executable gets code of its own instructions, and so does each
/// object it maps, built for the address it is mapped at; what is built is accepted.
#[test]
fn a_dynamically_linked_program_and_its_objects_are_built() {
    use wasmos_aarch64_aot::{native_object_code, translate_object_with, translate_with, Options};
    let has_native = |names: &[String]| names.iter().any(|name| name.starts_with("__a64_native"));
    let native = Options { native: true, ..Options::default() };
    for name in ["torture", "process", "dyn/dynamic", "alpine/busybox"] {
        let translation = translate_with(&fixture(name), native).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(has_native(&translation.names), "{name}");
    }
    let at = 0x7f00_0000_0000 >> 10;
    for name in ["dyn/dynamic", "alpine/busybox"] {
        let code = native_code(&fixture(name), HOST).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(code.stats.functions > 0 && code.stats.skipped * 100 < code.stats.blocks, "{name}: {:?}", code.stats);
    }
    for name in ["dyn/libgreet", "dyn/plugin", "alpine/ld-musl-aarch64"] {
        let translation = translate_object_with(&fixture(name), native, at).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(has_native(&translation.names), "{name}");
        let code = native_object_code(&fixture(name), at, HOST).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(code.stats.functions > 0 && code.stats.skipped * 100 < code.stats.blocks, "{name}: {:?}", code.stats);
        assert_eq!(verify(&code.blob, owned(&code), HOST), Ok(()), "{name}");
    }
    // Without an address, an object is compiled.
    let translation = translate_object_with(&fixture("dyn/libgreet"), Options::default(), at).unwrap_or_else(|e| panic!("{e}"));
    assert!(!has_native(&translation.names));
}

/// Real benchmark programs (`tests/bench/aarch64/`) must build own code and pass the verifier
/// on every host (`SUB-2739`).
#[test]
fn the_benchmark_programs_become_code_that_is_accepted() {
    let bench_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/bench/aarch64");
    for name in ["bench", "bench-novec", "extra", "jit"] {
        let path = bench_dir.join(format!("{name}.elf"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let native = native_code(&bytes, HOST).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(native.is_built(), "{name}: own code not built: {:?}", native.not_built());
        let stats = native.stats;
        assert!(stats.functions > 0, "{name}: no functions");
        assert_eq!(stats.skipped, 0, "{name}: expected zero skipped blocks: {stats:?}");
        assert!(stats.skip_reasons.is_empty(), "{name}: skip_reasons not empty: {stats:?}");
        assert_eq!(verify(&native.blob, owned(&native), HOST), Ok(()), "{name}");
    }
}

/// A static executable with one 4-byte `ret` segment at each address in `addrs`.
fn multi_segment_executable(addrs: &[u64]) -> Vec<u8> {
    let n = addrs.len() as u64;
    let headers = 64 + 56 * n;
    let seg_off = headers.next_multiple_of(0x1000);
    let mut elf = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for half in [2_u16, 183] {
        elf.extend(half.to_le_bytes());
    }
    elf.extend(1_u32.to_le_bytes());
    for word in [addrs[0], 64, 0] {
        elf.extend(word.to_le_bytes());
    }
    elf.extend(0_u32.to_le_bytes());
    for half in [64_u16, 56, n as u16, 64, 0, 0] {
        elf.extend(half.to_le_bytes());
    }
    for (i, &at) in addrs.iter().enumerate() {
        for word in [1_u32, 5] {
            elf.extend(word.to_le_bytes());
        }
        let off = seg_off + 4 * i as u64;
        for word in [off, at, at, 4, 4, 0x1_0000] {
            elf.extend(word.to_le_bytes());
        }
    }
    assert_eq!(elf.len() as u64, headers);
    elf.resize(seg_off as usize, 0);
    for _ in addrs {
        elf.extend(0xd65f_03c0_u32.to_le_bytes()); // ret
    }
    elf
}

/// A static executable with two executable segments at `at1` and `at2`.
fn two_segment_executable(at1: u64, at2: u64) -> Vec<u8> {
    multi_segment_executable(&[at1, at2])
}

/// Holes between executable segments cost nothing in the table (`SUB-2745`): `tablesfar.elf`
/// (64 MiB hole) produces a blob about the size of `tables.elf`, a 300 MiB hole still builds
/// own code, and a multi-span shared object exercises `multi_far_ways` and passes the verifier.
#[test]
fn holes_between_segments_cost_nothing_in_the_table() {
    let near = built("tables");
    let far = built("tablesfar");
    assert!(far.is_built(), "{:?}", far.not_built());
    assert_eq!(verify(&far.blob, owned(&far), HOST), Ok(()));
    assert!(
        far.blob.words.len() < near.blob.words.len() * 2,
        "tablesfar blob ({} words) should be near tables ({} words)",
        far.blob.words.len(),
        near.blob.words.len(),
    );

    // Code spanning > 256 MiB across a hole builds own code with a tiny table.
    let wide = two_segment_executable(0x40_0000, 0x40_0000 + (300 << 20));
    let built_wide = native_code(&wide, HOST).unwrap_or_else(|e| panic!("wide: {e}"));
    assert!(built_wide.is_built(), "{:?}", built_wide.not_built());
    assert_eq!(verify(&built_wide.blob, owned(&built_wide), HOST), Ok(()));
    let table_words = built_wide.blob.words.len() - built_wide.blob.code as usize;
    assert_eq!(table_words, 4, "expected 2 + 2 table entries for two 1-inst segments, got {table_words}");

    // A linked (`ET_DYN` object) binary with two far-apart segments containing indirect
    // calls (`blr x0`) and indirect jumps (`br x1`) builds `multi_far_ways` and passes the
    // verifier.
    let seg_off = 0x1000_u64;
    let body = [
        0xd63f_0000_u32, // blr x0
        0xd61f_0020_u32, // br x1
        0xd65f_03c0_u32, // ret
    ];
    let body_bytes = 4 * body.len() as u64;
    let mut dso = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for half in [3_u16, 183] {
        dso.extend(half.to_le_bytes()); // ET_DYN, EM_AARCH64
    }
    dso.extend(1_u32.to_le_bytes());
    for word in [0x1_0000_u64, 64, 0] {
        dso.extend(word.to_le_bytes());
    }
    dso.extend(0_u32.to_le_bytes());
    for half in [64_u16, 56, 2, 64, 0, 0] {
        dso.extend(half.to_le_bytes());
    }
    for (i, at) in [0x1_0000_u64, 0x501_0000_u64].into_iter().enumerate() {
        for word in [1_u32, 5] {
            dso.extend(word.to_le_bytes());
        }
        let off = seg_off + body_bytes * i as u64;
        for word in [off, at, at, body_bytes, body_bytes, 0x1_0000] {
            dso.extend(word.to_le_bytes());
        }
    }
    dso.resize(seg_off as usize, 0);
    for _ in 0..2 {
        dso.extend(body.iter().flat_map(|w| w.to_le_bytes()));
    }
    let dso_code = wasmos_aarch64_aot::native_object_code(&dso, 0x2000_0000, HOST)
        .unwrap_or_else(|e| panic!("dso: {e}"));
    assert!(dso_code.is_built(), "{:?}", dso_code.not_built());
    assert_eq!(verify(&dso_code.blob, owned(&dso_code), HOST), Ok(()));
}

/// When own code cannot be built, `Native::not_built` and `NativeReport` name the reason,
/// and per-reason `SkipCounts` track why individual blocks are left to compiled code.
#[test]
fn not_built_and_skip_reasons_are_reported() {
    // More than 32 disjoint executable segments -> `TooManySpans`.
    let addrs: Vec<u64> = (0..33_u64).map(|i| 0x40_0000 + i * 0x10_0000).collect();
    let fragmented = multi_segment_executable(&addrs);
    let report = native_report(&fragmented, HOST).unwrap_or_else(|e| panic!("fragmented: {e}"));
    assert!(!report.is_built());
    assert!(matches!(report.not_built(), Some(NotBuilt::TooManySpans { .. })), "{report:?}");
    assert_eq!(report.compiled_functions, report.functions);

    // Code extending past a 32-bit address space (with a small span) -> `OutsideAddressSpace`.
    let high = two_segment_executable(1_u64 << 32, (1_u64 << 32) + 0x1_0000);
    let report = native_report(&high, Host { address_bits: 32, lse: true }).unwrap_or_else(|e| panic!("high: {e}"));
    assert!(matches!(report.not_built(), Some(NotBuilt::OutsideAddressSpace { .. })), "{report:?}");

    // A block reading the monotonic counter (`mrs x0, cntvct_el0`) is left with `Skip::SysReg`.
    let counter = executable(&[0xd53b_e040, 0xd65f_03c0]);
    let report = native_report(&counter, HOST).unwrap_or_else(|e| panic!("counter: {e}"));
    assert!(report.is_built(), "{report:?}");
    assert_eq!(report.blocks_left, 1, "{report:?}");
    assert_eq!(report.skip_reasons.get(Skip::SysReg), 1, "{report:?}");
    assert_eq!(report.compiled_functions, 1, "{report:?}");
}

/// `ic ivau` runs via its helper in own code (outside exclusive windows), and exclusive
/// windows touching frame-resident registers borrow host registers across the window so
/// neither leaves blocks to compiled code (`SUB-2746`).
#[test]
fn ic_ivau_and_framed_exclusive_windows_are_built_in_own_code() {
    // `ic ivau` on host, frame, and zero registers in an unframed leaf function.
    let mut ic_words: Vec<u32> = (0..=31_u32).map(|r| 0xd50b_7520 | r).collect();
    ic_words.push(0xd65f_03c0);
    let ic = native_code(&executable(&ic_words), HOST).unwrap_or_else(|e| panic!("ic_ivau: {e}"));
    assert!(ic.is_built(), "{:?}", ic.not_built());
    assert_eq!(ic.stats.skipped, 0, "{:?}", ic.stats);
    assert_eq!(verify(&ic.blob, owned(&ic), HOST), Ok(()));

    // `ic ivau` between `ldxr` and `stxr` still spoils the reservation (`Skip::ExclusiveWindow`).
    let ic_in_win = executable(&[0xc85f_7c01, 0xd50b_7520, 0xc802_7c01, 0xd65f_03c0]);
    let report = native_report(&ic_in_win, HOST).unwrap_or_else(|e| panic!("ic_in_win: {e}"));
    assert!(report.is_built(), "{report:?}");
    assert_eq!(report.blocks_left, 1, "{report:?}");
    assert_eq!(report.skip_reasons.get(Skip::ExclusiveWindow), 1, "{report:?}");

    // Exclusive CAS loops where every register `x1..x29` is written by `ldxr` or read by
    // `stxr` (so every frame-resident register is exercised), plus a contended `bl` path.
    let mut cas_words: Vec<u32> = Vec::new();
    for reg in 1..=29_u32 {
        // ldxr xreg, [x0]; cbz xreg, +3; bl leaf; b -3; stxr w0, xreg, [x0]; cbnz w0, -5
        let callee_delta = (29 - reg) * 6 + 5;
        cas_words.extend([
            0xc85f_7c00 | reg,                                // ldxr xreg, [x0]
            0xb400_0060 | reg,                                // cbz xreg, +3
            0x9400_0000 | (callee_delta & 0x03ff_ffff),       // bl leaf
            0x17ff_fffd,                                      // b -3
            0xc800_7c00 | reg,                                // stxr w0, xreg, [x0]
            0x35ff_ff60,                                      // cbnz w0, -5
        ]);
    }
    cas_words.push(0xd65f_03c0); // ret
    cas_words.push(0xd65f_03c0); // leaf: ret
    let cas = native_code(&executable(&cas_words), HOST).unwrap_or_else(|e| panic!("cas: {e}"));
    assert!(cas.is_built(), "{:?}", cas.not_built());
    assert_eq!(cas.stats.skipped, 0, "{:?}", cas.stats);
    assert!(cas.stats.borrowing > 0, "expected window register borrowing: {:?}", cas.stats);
    assert_eq!(verify(&cas.blob, owned(&cas), HOST), Ok(()));
}

/// On an arm64 host without Armv8.1 LSE atomics (`Host { lse: false }`), programs without
/// LSE instructions build full own code, and programs containing LSE instructions still
/// build own code while leaving only the LSE blocks to compiled code (`SUB-2744`).
#[test]
fn arm64_host_without_lse_builds_own_code_and_skips_only_lse_blocks() {
    // 1. A program with no LSE instructions produces identical own code with and without LSE.
    let pure = executable(&[0x9100_0400, 0xd65f_03c0]); // add x0, x0, #1; ret
    let with_lse = native_code(&pure, HOST).unwrap_or_else(|e| panic!("pure+lse: {e}"));
    let without_lse = native_code(&pure, HOST_NO_LSE).unwrap_or_else(|e| panic!("pure-lse: {e}"));
    assert!(without_lse.is_built());
    assert_eq!(without_lse.stats.skipped, 0);
    assert_eq!(without_lse.blob, with_lse.blob);
    assert_eq!(verify(&without_lse.blob, owned(&without_lse), HOST_NO_LSE), Ok(()));

    // 2. A program mixing non-LSE blocks and an LSE block (`ldadd x1, x2, [x0]`).
    //    `cbz x3, +8; add x0, x0, #1; ret; ldadd x1, x2, [x0]; ret`
    let mixed = executable(&[0xb400_0063, 0x9100_0400, 0xd65f_03c0, 0xf821_0002, 0xd65f_03c0]);
    let mixed_lse = native_code(&mixed, HOST).unwrap_or_else(|e| panic!("mixed+lse: {e}"));
    let mixed_no_lse = native_code(&mixed, HOST_NO_LSE).unwrap_or_else(|e| panic!("mixed-lse: {e}"));
    assert!(mixed_lse.is_built() && mixed_lse.stats.skipped == 0, "{:?}", mixed_lse.stats);
    assert!(mixed_no_lse.is_built(), "{:?}", mixed_no_lse.not_built());
    assert_eq!(mixed_no_lse.stats.blocks, mixed_lse.stats.blocks, "{:?}", mixed_no_lse.stats);
    assert!(mixed_no_lse.stats.blocks >= 3, "{:?}", mixed_no_lse.stats);
    assert_eq!(mixed_no_lse.stats.skipped, 1, "{:?}", mixed_no_lse.stats);
    assert_eq!(mixed_no_lse.stats.skip_reasons.get(Skip::LseAtomics), 1, "{:?}", mixed_no_lse.stats);
    assert_eq!(verify(&mixed_no_lse.blob, owned(&mixed_no_lse), HOST_NO_LSE), Ok(()));
    // The LSE-enabled blob is refused by the verifier for a non-LSE host.
    assert_eq!(verify(&mixed_lse.blob, owned(&mixed_lse), HOST_NO_LSE).map_err(|r| r.why), Err(Why::Instruction));

    // 3. Every fixture builds own code and passes verification for a host without LSE.
    for name in FIXTURES {
        let elf = fixture(name);
        let native = native_code(&elf, HOST_NO_LSE).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(native.is_built(), "{name}: own code not built without LSE: {:?}", native.not_built());
        assert!(native.stats.blocks > native.stats.skipped, "{name}: {:?}", native.stats);
        assert_eq!(verify(&native.blob, owned(&native), HOST_NO_LSE), Ok(()), "{name}");
    }
    // `threads.elf` has `hammer_lse` (LSE blocks skipped without LSE, built with LSE).
    let threads_elf = fixture("threads");
    let threads_lse = native_code(&threads_elf, HOST).unwrap_or_else(|e| panic!("threads+lse: {e}"));
    let threads_no_lse = native_code(&threads_elf, HOST_NO_LSE).unwrap_or_else(|e| panic!("threads-lse: {e}"));
    assert_eq!(threads_lse.stats.skip_reasons.get(Skip::LseAtomics), 0);
    assert!(threads_no_lse.stats.skip_reasons.get(Skip::LseAtomics) > 0, "{:?}", threads_no_lse.stats);
    assert_eq!(verify(&threads_lse.blob, owned(&threads_lse), HOST_NO_LSE).map_err(|r| r.why), Err(Why::Instruction));
}

/// Pair loads split by `memory::halves` when one destination is `Home::Base` and the other is
/// frame-resident must run the `Home::Base` write last so `base_written` does not clobber `t0`
/// before the second half reads `[t0, #off]`.
#[test]
fn pair_load_into_base_and_frame_verifies() {
    let mut words: Vec<u32> = vec![0xf940_0b80; 512]; // ldr x0, [x28, #16] -> promotes x28 to Home::Base
    for r in 0_u32..27 {
        let add = 0x9100_0400 | (r << 5) | r; // add xr, xr, #1 -> keeps x0..x26 hotter than x27
        words.extend([add; 5]);
    }
    // Whole registers: one a narrower load is written to is never the base (`weigh.rs`).
    words.push(0xa941_ec1c); // ldp x28, x27, [x0, #24]  (low=Base, high=Frame)
    words.push(0xa941_f01b); // ldp x27, x28, [x0, #24]  (low=Frame, high=Base)
    words.push(0xb400_0061); // cbz x1, +12              (isolate conflicting pair in own block)
    words.push(0xa941_ef7c); // ldp x28, x27, [x27, #24] (low=Base, high=rn -> skipped cleanly)
    words.push(0xd65f_03c0); // ret
    words.push(0xd65f_03c0); // ret
    let built = native_code(&executable(&words), HOST).unwrap_or_else(|e| panic!("build: {e}"));
    assert!(built.is_built(), "{:?}", built.not_built());
    assert!(built.regs.base().is_some_and(|(reg, _)| reg == 28), "expected x28 as Home::Base");
    assert!(built.regs.host(27).is_none() && !built.regs.is_base(27), "expected x27 in frame");
    assert_eq!(built.stats.skipped, 1, "only the conflicting pair block skips: {:?}", built.stats);
    assert_eq!(verify(&built.blob, owned(&built), HOST), Ok(()));
}
