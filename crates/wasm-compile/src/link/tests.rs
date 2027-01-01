//! The linker with a reach of a few hundred bytes, so that a few small bodies are further
//! from each other than a call goes. The calls are followed by reading the text, which needs
//! no arm64 host; `crates/wasm-engine/tests/large_code.rs` runs such code.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use super::veneers::{DISTANCE, SIZE, VENEER};
use super::*;

const BL: u32 = 0x9400_0000;
const B: u32 = 0x1400_0000;
/// Fills a body: no branch and no part of a veneer.
const FILL: u32 = 0xd503_201f;

/// A body of `words` instructions with a call (instruction, callee) at each offset given.
fn body(words: usize, calls: &[(u32, u32, u32)]) -> Body {
    let mut code = vec![FILL; words];
    let mut relocs = Vec::new();
    for (offset, instruction, func) in calls {
        code[*offset as usize / 4] = *instruction;
        let target = Target::Func(*func);
        relocs.push(Relocation { offset: *offset, kind: Reloc::Arm64Call, target, addend: 0 });
    }
    let bytes = code.iter().flat_map(|word| word.to_le_bytes()).collect();
    Body { bytes, align: 16, relocs, ..Body::default() }
}

fn reach(bytes: u32) -> CallReach {
    CallReach { bytes, force_veneers: false }
}

fn link_all(bodies: &[Body], reach: CallReach) -> Result<Linked, CompileError> {
    link(bodies, |func| usize::try_from(func).ok(), reach)
}

fn word(text: &[u8], at: u32) -> u32 {
    let at = at as usize;
    u32::from_le_bytes(text[at..at + 4].try_into().unwrap())
}

/// Where the branch at `site` goes, and the veneer it goes through if it does.
fn follow(text: &[u8], site: u32, reach: u32) -> (i64, Option<u32>) {
    let field = (word(text, site) & 0x03ff_ffff) as i32;
    let delta = i64::from((field << 6) >> 4);
    assert!(delta >= -i64::from(reach) && delta < i64::from(reach), "{site}: {delta}");
    let to = i64::from(site) + delta;
    let at = u32::try_from(to).unwrap();
    if (0..4).any(|n| text.len() < at as usize + 20 || word(text, at + 4 * n) != VENEER[n as usize]) {
        return (to, None);
    }
    let distance = word(text, at + DISTANCE) as i32;
    (i64::from(at + DISTANCE) + i64::from(distance), Some(at))
}

/// Checks that every call of `bodies` arrives, that nothing else of a body changed and that
/// no body is where another or a veneer is. Returns the veneer of each call.
fn check(bodies: &[Body], linked: &Linked, reach: u32) -> Vec<Option<u32>> {
    let text = &linked.code.text;
    let mut through = Vec::new();
    let mut end = 0;
    for (body, start) in bodies.iter().zip(&linked.offsets) {
        assert!(*start >= end && start.is_multiple_of(body.align), "a body at {start}");
        end = start + body.bytes.len() as u32;
        let mut placed = text[*start as usize..end as usize].to_vec();
        for reloc in &body.relocs {
            let Target::Func(func) = reloc.target else { continue };
            let (to, veneer) = follow(text, start + reloc.offset, reach);
            assert_eq!(to, i64::from(linked.offsets[func as usize]) + reloc.addend);
            through.push(veneer);
            // The instruction is still the one it was, but for where it goes.
            let at = reloc.offset as usize;
            placed[at + 3] &= 0xfc;
            placed[at..at + 3].fill(0);
        }
        assert_eq!(placed, body.bytes);
    }
    for veneer in through.iter().flatten() {
        let inside = |(body, start): (&Body, &u32)| {
            *veneer < start + body.bytes.len() as u32 && veneer + SIZE > *start
        };
        assert!(!bodies.iter().zip(&linked.offsets).any(inside), "a veneer in a body");
    }
    through
}

#[test]
fn calls_that_are_too_far_go_through_veneers() {
    // Each body is 400 bytes, so with a reach of 480 only a neighbour's start is near.
    let calls = |a, b| [(8, BL, a), (200, B, b)];
    let bodies =
        [body(100, &calls(3, 2)), body(100, &calls(3, 3)), body(100, &calls(0, 0)), body(100, &calls(0, 1))];
    let linked = link_all(&bodies, reach(480)).unwrap();
    assert!(check(&bodies, &linked, 480).iter().all(Option::is_some));
    // The same bodies with the reach they have need none, and are laid out as they are.
    let near = link_all(&bodies, reach(CallReach::ARM64)).unwrap();
    assert!(check(&bodies, &near, CallReach::ARM64).iter().all(Option::is_none));
    assert_eq!((near.offsets, near.code.text.len()), (vec![0, 400, 800, 1200], 1600));
}

#[test]
fn a_veneer_is_shared_and_only_made_when_it_is_needed() {
    // Three calls of a distant body and two of near ones.
    let bodies = [
        body(20, &[]),
        body(50, &[(0, BL, 4), (4, BL, 4), (8, BL, 0), (12, B, 4), (16, BL, 2)]),
        body(50, &[]),
        body(130, &[]),
        body(10, &[(0, BL, 4)]),
    ];
    let linked = link_all(&bodies, reach(700)).unwrap();
    let through = check(&bodies, &linked, 700);
    assert!(through[0].is_some() && through[0] == through[1] && through[1] == through[3]);
    assert_eq!((through[2], through[4], through[5]), (None, None, None));
    // The one veneer is all that was added, but for what aligns the body after it.
    let plain = link_all(&bodies, reach(CallReach::ARM64)).unwrap();
    assert!(linked.code.text.len() - plain.code.text.len() <= SIZE as usize + 15);
}

#[test]
fn forced_veneers_are_used_by_every_call() {
    let bodies = [body(8, &[(0, BL, 1), (4, BL, 0)]), body(8, &[(0, B, 0)]), body(8, &[(28, BL, 1)])];
    let forced = CallReach { bytes: CallReach::ARM64, force_veneers: true };
    let linked = link_all(&bodies, forced).unwrap();
    assert!(check(&bodies, &linked, CallReach::ARM64).iter().all(Option::is_some));
}

#[test]
fn any_layout_links_the_same_every_time() {
    let mut state = 1u64;
    let mut random = |below: u32| {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        ((state >> 33) % u64::from(below)) as u32
    };
    let (mut direct, mut veneers) = (0, 0);
    for round in 0..400 {
        let count = 2 + random(40);
        let mut bodies = Vec::new();
        for _ in 0..count {
            // Two at least, so that the addend stays inside.
            let words = 2 + random(59);
            let mut calls = Vec::new();
            for n in 0..words {
                if random(6) == 0 {
                    calls.push((4 * n, [B, BL][random(2) as usize], random(count)));
                }
            }
            let mut body = body(words as usize, &calls);
            body.align = 4 << random(4);
            // An embedder's relocations come in any order, and with any addend.
            body.relocs.reverse();
            body.relocs.iter_mut().for_each(|reloc| reloc.addend = 4 * i64::from(random(2)));
            bodies.push(body);
        }
        // At the least, room for the longest body (240 bytes) and a veneer for each of two
        // places in every body before it.
        let bytes = 240 + 2 * SIZE * count + 64 + random(2000);
        let linked = link_all(&bodies, reach(bytes)).unwrap();
        let through = check(&bodies, &linked, bytes);
        direct += through.iter().filter(|veneer| veneer.is_none()).count();
        veneers += through.iter().flatten().count();
        let again = link_all(&bodies, reach(bytes)).unwrap();
        assert!(again.code == linked.code && again.offsets == linked.offsets, "round {round}");
    }
    assert!(direct > 1000 && veneers > 1000, "{direct} direct, {veneers} through a veneer");
}

#[test]
fn what_cannot_be_linked_is_an_error() {
    let too_large = |result: Result<Linked, CompileError>| {
        matches!(result, Err(CompileError::TooLarge("the module's code")))
    };
    // A body longer than the reach has no place for a veneer near its start. Near its end
    // it has one.
    let long = |offset| [body(200, &[(offset, BL, 1)]), body(200, &[])];
    assert!(too_large(link_all(&long(0), reach(400))));
    let bodies = [body(200, &[(700, BL, 2)]), body(200, &[]), body(1, &[])];
    check(&bodies, &link_all(&bodies, reach(400)).unwrap(), 400);

    let broken = |change: fn(&mut Relocation)| {
        let mut bodies = [body(4, &[(0, BL, 1)]), body(4, &[])];
        change(&mut bodies[0].relocs[0]);
        link_all(&bodies, reach(CallReach::ARM64)).map(|_| ())
    };
    assert!(broken(|_| ()).is_ok());
    // A target between two instructions, a field outside the body, and no such body.
    assert!(matches!(broken(|reloc| reloc.addend = 2), Err(CompileError::Body(_))));
    assert!(matches!(broken(|reloc| reloc.offset = 13), Err(CompileError::Body(_))));
    assert!(matches!(broken(|reloc| reloc.offset = u32::MAX), Err(CompileError::Body(_))));
    assert!(matches!(broken(|reloc| reloc.target = Target::Func(2)), Err(CompileError::Internal(_))));
    assert!(broken(|reloc| reloc.addend = i64::MAX).is_err());
}

#[test]
fn x86_64_calls_have_no_veneers() {
    let mut bodies = [body(100, &[(8, FILL, 1)]), body(100, &[(0, FILL, 0)])];
    for body in &mut bodies {
        body.relocs[0].kind = Reloc::X86CallPCRel4;
        body.relocs[0].addend = -4;
    }
    let linked = link_all(&bodies, CallReach { bytes: 64, force_veneers: true }).unwrap();
    assert_eq!((&linked.offsets, linked.code.text.len()), (&vec![0, 400], 800));
    // The displacement is from the end of the field.
    assert_eq!(word(&linked.code.text, 8) as i32, 400 - 12);
    assert_eq!(word(&linked.code.text, 400) as i32, -404);
}
