// A failed step in a test should stop it with a message.
#![allow(clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::*;
use crate::elf::Image;
use crate::program::Program;

fn funcs(bounds: &[(u64, u64)]) -> Vec<Function> {
    bounds.iter().map(|&(start, end)| Function { start, end, name: format!("sub_{start:x}") }).collect()
}

/// The function an address reaches: through its slot, then along the handoffs.
fn reach(tables: &Tables, functions: &[Function], addr: u64) -> Option<(usize, u32)> {
    let (table, slot) = tables.slot_of(addr)?;
    let held = contents(tables.spans[table], functions)
        .into_iter()
        .find_map(|(first, run)| run.get(usize::try_from(slot.checked_sub(first)?).ok()?).copied())?;
    let held = held as usize;
    let inside = |at: usize| addr >= functions[at].start && addr < functions[at].end;
    if inside(held) {
        return Some((held, 0));
    }
    // One step, to a function that has nothing to pass on itself.
    let to = handoffs(functions, held).into_iter().find(|hand| addr >= hand.from && addr < hand.until)?.to;
    assert!(inside(to), "{addr:#x} is handed to a function that does not contain it");
    Some((to, 1))
}

#[test]
fn one_piece_of_code_is_one_table_with_a_slot_for_every_sixteen_bytes() {
    let tables = Tables::plan(&[(0x1_0004, 0x1_0104)]).unwrap_or_else(|e| panic!("{e}"));
    // 0x10000..0x10110 is seventeen slots, and two more: the return address and the `svc`.
    assert_eq!(tables.spans, [TableSpan { base: 0x1_0000, slots: 19 }]);
    assert_eq!(tables.return_addr, 0x1_0110);
    assert_eq!(tables.svc_addr, 0x1_0120);
    assert_eq!(tables.slot_of(0x1_0004), Some((0, 0)));
    assert_eq!(tables.slot_of(0x1_0103), Some((0, 16)));
    assert_eq!(tables.slot_of(tables.return_addr), Some((0, 17)));
    assert_eq!(tables.slot_of(tables.svc_addr), Some((0, 18)));
    assert_eq!(tables.slot_of(0x1_0130), None);
    assert_eq!(tables.slot_of(0xffff), None);
}

#[test]
fn code_close_together_shares_a_table_and_code_far_apart_does_not() {
    let far = Tables::plan(&[(0x1_0000, 0x1_1000), (0x400_0000, 0x400_0020)]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(far.spans, [TableSpan { base: 0x1_0000, slots: 0x100 }, TableSpan { base: 0x400_0000, slots: 4 }]);
    assert_eq!(far.return_addr, 0x400_0020);
    assert_eq!(far.slot_of(0x400_0010), Some((1, 1)));
    assert_eq!(far.slot_of(0x200_0000), None);

    // The empty slots of a module come out of one allowance. A gap that takes all of it is
    // inside a table, and the next gap, however small, is between two.
    let gap = GAP_SLOTS * SLOT_BYTES;
    let second = (0x1_1000 + gap, 0x1_2000 + gap);
    let near = Tables::plan(&[(0x1_0000, 0x1_1000), second]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(near.spans, [TableSpan { base: 0x1_0000, slots: 0x200 + GAP_SLOTS + EXTRA_SLOTS }]);
    let third = (second.1 + 2 * SLOT_BYTES, second.1 + 4 * SLOT_BYTES);
    let spent = Tables::plan(&[(0x1_0000, 0x1_1000), second, third]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(spent.spans.len(), 2);
    assert_eq!(spent.spans[1], TableSpan { base: third.0, slots: 4 });
    // Code that meets inside a slot has no gap to pay for.
    let touching = Tables::plan(&[(0x1_0000, 0x1_1000), second, (second.1 + 4, second.1 + 0x100)]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(touching.spans.len(), 1);
}

/// However a file spreads its code, its tables have a slot per sixteen bytes of it and at
/// most a fixed number more.
#[test]
fn slots_are_bounded_by_the_code_whatever_its_layout() {
    for pitch in [0x20_u64, 0x1000, 0x1_0000, 0x10_0000, 0x40_0000] {
        for pieces in [1_u64, 2, 15, 16, 17, 200, 5000] {
            let ranges: Vec<(u64, u64)> = (0..pieces).map(|i| (0x1_0000 + i * pitch, 0x1_0002 + i * pitch)).collect();
            let Ok(tables) = Tables::plan(&ranges) else { continue };
            let slots: u64 = tables.spans.iter().map(|span| span.slots).sum();
            assert!(slots <= pieces + GAP_SLOTS + EXTRA_SLOTS, "{pieces} pieces {pitch:#x} apart: {slots} slots");
            assert!(tables.spans.len() <= MAX_TABLES);
        }
    }
}

#[test]
fn more_code_than_a_table_holds_is_cut_into_several() {
    let tables = Tables::plan_with(&[(0x1_0000, 0x1_0000 + 100 * SLOT_BYTES)], 40).unwrap_or_else(|e| panic!("{e}"));
    let slots: Vec<u64> = tables.spans.iter().map(|span| span.slots).collect();
    assert_eq!(slots, [40, 40, 22]);
    assert_eq!(tables.spans[1].base, tables.spans[0].end());
    assert_eq!(tables.slot_of(tables.return_addr), Some((2, 20)));
    assert_eq!(tables.slot_of(tables.svc_addr), Some((2, 21)));

    // A function that lies across the cut is in both tables.
    let functions = funcs(&[(0x1_0000, 0x1_0000 + 100 * SLOT_BYTES)]);
    for addr in [0x1_0000, 0x1_0000 + 40 * SLOT_BYTES - 2, 0x1_0000 + 40 * SLOT_BYTES, 0x1_0000 + 99 * SLOT_BYTES] {
        assert_eq!(reach(&tables, &functions, addr), Some((0, 0)), "{addr:#x}");
    }
}

#[test]
fn a_file_cannot_ask_for_more_tables_than_a_module_has() {
    let ranges: Vec<(u64, u64)> = (0..=MAX_TABLES as u64).map(|i| (0x1_0000 + (i << 22), 0x1_0010 + (i << 22))).collect();
    assert!(Tables::plan(&ranges[..MAX_TABLES]).is_ok());
    assert!(matches!(Tables::plan(&ranges), Err(Error::Unsupported(_))));
    assert!(matches!(Tables::plan(&[]), Err(Error::Malformed(_))));
}

#[test]
fn a_slot_holds_the_first_function_that_starts_in_it() {
    // Slot 0: `a` from its start. Slot 1: the end of `a`, then `b` and `c` start. Slot 2: the
    // end of `c`, then `d` starts. Slots 3 and 4: inside `d`.
    let functions = funcs(&[(0x1_0000, 0x1_0014), (0x1_0014, 0x1_0018), (0x1_0018, 0x1_0022), (0x1_0022, 0x1_0050)]);
    let tables = Tables::plan(&[(0x1_0000, 0x1_0050)]).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(contents(tables.spans[0], &functions), [(0, vec![0, 1, 3, 3, 3])]);

    // Every function's start but `c`'s is reached through its slot alone.
    assert_eq!(reach(&tables, &functions, 0x1_0000), Some((0, 0)));
    assert_eq!(reach(&tables, &functions, 0x1_0014), Some((1, 0)));
    assert_eq!(reach(&tables, &functions, 0x1_0018), Some((2, 1)));
    assert_eq!(reach(&tables, &functions, 0x1_0022), Some((3, 0)));
    // The end of a function in a slot another one holds is passed back to it.
    assert_eq!(reach(&tables, &functions, 0x1_0010), Some((0, 1)));
    assert_eq!(reach(&tables, &functions, 0x1_0020), Some((2, 1)));
    assert_eq!(reach(&tables, &functions, 0x1_004e), Some((3, 0)));

    assert_eq!(handoffs(&functions, 0), []);
    // `b` holds slot 1: `c`'s part of it, then `a`'s.
    assert_eq!(
        handoffs(&functions, 1),
        [Handoff { from: 0x1_0018, until: 0x1_0020, to: 2 }, Handoff { from: 0x1_0010, until: 0x1_0014, to: 0 }]
    );
    assert_eq!(handoffs(&functions, 2), []);
    assert_eq!(handoffs(&functions, 3), [Handoff { from: 0x1_0020, until: 0x1_0022, to: 2 }]);

    // Cut into element segments of any length, the slots hold the same.
    for max_run in 1..=6 {
        let runs = contents_with(tables.spans[0], &functions, max_run);
        assert!(runs.iter().all(|(_, run)| !run.is_empty() && run.len() <= max_run), "{runs:?}");
        let mut next = 0;
        let mut held = Vec::new();
        for (first, run) in runs {
            assert_eq!(first, next, "segments of {max_run}");
            next += run.len() as u64;
            held.extend(run);
        }
        assert_eq!(held, [0, 1, 3, 3, 3], "segments of {max_run}");
    }
}

#[test]
fn every_address_of_every_function_reaches_it_and_no_other_address_reaches_any() {
    // Functions of every size from 2 bytes up, at every alignment, in two pieces of code with
    // a gap inside a slot and a third piece far away.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut bounds = Vec::new();
    let mut ranges = Vec::new();
    for (range_start, range_end) in [(0x1_0006_u64, 0x1_0c0a_u64), (0x1_0c0e, 0x1_2000), (0x900_0002, 0x900_0400)] {
        ranges.push((range_start, range_end));
        let mut at = range_start;
        while at < range_end {
            let size = match next() % 4 {
                0 => 2,
                1 => 2 + 2 * (next() % 8),
                2 => 2 + 2 * (next() % 24),
                _ => 2 + 2 * (next() % 200),
            };
            let end = (at + size).min(range_end);
            bounds.push((at, end));
            at = end;
        }
    }
    let functions = funcs(&bounds);
    let whole = Tables::plan(&ranges).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(whole.spans.len(), 2);
    // The same with tables of 64 slots, so that functions of every size lie across a cut.
    let cut = Tables::plan_with(&ranges, 64).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cut.spans.len(), 10);

    for tables in [&whole, &cut] {
        let mut handed = 0;
        for (index, func) in functions.iter().enumerate() {
            for addr in (func.start..func.end).step_by(2) {
                let (reached, hops) = reach(tables, &functions, addr).unwrap_or_else(|| panic!("{addr:#x} reaches nothing"));
                assert_eq!(reached, index, "{addr:#x}");
                handed += hops;
            }
        }
        assert!(handed > 100, "{handed}");

        // Every other address a table stands for reaches nothing.
        let mut nothing = 0;
        for span in &tables.spans {
            for addr in (span.base..span.end()).step_by(2) {
                if !ranges.iter().any(|&(start, end)| addr >= start && addr < end) {
                    assert_eq!(reach(tables, &functions, addr), None, "{addr:#x}");
                    nothing += 1;
                }
            }
        }
        assert!(nothing > 8, "{nothing}");
        for addr in [0xfffe, 0x1_2020, 0x8ff_fffe, 0x900_0420] {
            assert_eq!(reach(tables, &functions, addr), None, "{addr:#x}");
        }
    }
}

fn fixture(name: &str) -> Program {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/aarch64").join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Program::new(Image::parse(&bytes, crate::elf::Kind::Executable).unwrap_or_else(|e| panic!("{name}: {e}"))).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The address of `code` in the program's executable segments.
fn find(program: &Program, code: &[u8]) -> u64 {
    program
        .image
        .segments
        .iter()
        .filter(|segment| segment.exec)
        .find_map(|segment| Some(segment.vaddr + segment.data.windows(code.len()).position(|window| window == code)? as u64))
        .unwrap_or_else(|| panic!("the fixture does not have the code {code:02x?}"))
}

/// `aarch64/tables.c` is laid out so that running it takes every path there is from a slot to
/// a function. If the compiler or the translator stopped producing that layout, the fixture
/// would still pass, having tested nothing.
#[test]
fn the_fixture_has_functions_that_share_slots() {
    for name in ["tables.elf", "tablesfar.elf"] {
        let program = fixture(name);
        let functions = &program.functions;
        let tables = Tables::plan(&program.image.exec_ranges).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tables.spans.len(), if name == "tables.elf" { 1 } else { 2 }, "{name}");

        // `tiny0`..`tiny3`: `b value0`..`b value3`, four functions in one slot.
        let jumps: Vec<u8> = (4..8_u32).flat_map(|words| (0x1400_0000 | words).to_le_bytes()).collect();
        let tiny = find(&program, &jumps);
        assert_eq!(tiny % SLOT_BYTES, 0, "{name}");
        let first = program.function_at(tiny).unwrap_or_else(|| panic!("{name}: tiny0 is no function"));
        for step in 0..4 {
            assert_eq!(functions[first + step].start, tiny + 4 * step as u64, "{name}");
            assert_eq!(reach(&tables, functions, tiny + 4 * step as u64), Some((first + step, step.min(1) as u32)), "{name}");
        }

        // `before` (24 bytes) and `after`: `mov w0, #20`, `ret`, two `nop`, `mov w0, #21`,
        // `ret`, `mov w0, #22`. `before_tail`, 16 bytes in, is in the slot `after` has.
        let words: [u32; 7] = [0x5280_0280, 0xd65f_03c0, 0xd503_201f, 0xd503_201f, 0x5280_02a0, 0xd65f_03c0, 0x5280_02c0];
        let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let before = find(&program, &code);
        assert_eq!(before % SLOT_BYTES, 0, "{name}");
        let index = program.function_at(before).unwrap_or_else(|| panic!("{name}: before is no function"));
        assert_eq!((functions[index].end, functions[index + 1].start), (before + 24, before + 24), "{name}");
        assert_eq!(reach(&tables, functions, before), Some((index, 0)), "{name}");
        assert_eq!(reach(&tables, functions, before + 16), Some((index, 1)), "{name}");
        assert_eq!(reach(&tables, functions, before + 24), Some((index + 1, 0)), "{name}");
        // The address is an entry point of `before`, which the program has only in data.
        assert!(program.blocks(index, false).iter().any(|block| block.start == before + 16), "{name}");
    }
}
