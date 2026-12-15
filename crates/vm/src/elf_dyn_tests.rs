//! Where generated code may be in a translated process: by address, not by slot of the
//! directory (`elf_dyn::CodeMap`).

#![allow(clippy::arithmetic_side_effects)]

use super::CodeMap;
use crate::elf_image::DIRECTORY_SHIFT;

const SLOT: u64 = 1 << DIRECTORY_SHIFT;

/// Executable pages made in `slots`, and modules with code at `modules`.
fn map(slots: &[u64], modules: &[(u64, u64)]) -> CodeMap {
    let mut map = CodeMap::default();
    map.slots.extend(slots.iter().copied());
    map.set_modules(modules.iter().copied());
    map
}

#[test]
fn a_slot_shared_with_a_module_holds_generated_code_after_the_module_s_code() {
    // A library's code ends 0x5abc in its slot; the program maps a page of its own at 0x6000.
    let base = 4 * SLOT;
    let map = map(&[4], &[(base + 0x1000, base + 0x5abc)]);
    assert!(!map.holds(base + 0x1000));
    assert!(!map.holds(base + 0x5ab8));
    assert!(map.holds(base + 0x5abc));
    assert!(map.holds(base + 0x6000));
    // Before the module's code, too.
    assert!(map.holds(base));
    // Another slot is not generated code's.
    assert!(!map.holds(5 * SLOT));
    assert!(map.in_module(base + 0x2000));
    assert!(!map.in_module(base + 0x6000));
}

#[test]
fn a_fetch_stops_at_a_module_s_code_or_at_a_slot_without_executable_pages() {
    let base = 4 * SLOT;
    let map = map(&[4, 5], &[(base + 0x1000, base + 0x2000)]);
    // From generated code up into the module's.
    assert_eq!(map.first_outside(base + 0xff8, 16), Some(base + 0x1000));
    // From inside the module's code.
    assert_eq!(map.first_outside(base + 0x1ffc, 4), Some(base + 0x1ffc));
    // After it, through the next slot, and into one without executable pages.
    assert_eq!(map.first_outside(base + 0x2000, 4), None);
    assert_eq!(map.first_outside(6 * SLOT - 8, 16), Some(6 * SLOT));
    assert_eq!(map.first_outside(base + 0x2000, 2 * SLOT), Some(6 * SLOT));
    // A length of zero asks about the address itself.
    assert_eq!(map.first_outside(base + 0x1000, 0), Some(base + 0x1000));
    assert_eq!(map.first_outside(base, 0), None);
}

#[test]
fn modules_that_overlap_or_touch_are_one_range_and_the_last_set_replaces_the_first() {
    let mut map = map(&[0, 1, 2], &[(0x3000, 0x4000), (0x1000, 0x2000), (0x2000, 0x2800), (0x1800, 0x1900)]);
    assert_eq!(map.modules.iter().map(|(&s, &e)| (s, e)).collect::<Vec<_>>(), [(0x1000, 0x2800), (0x3000, 0x4000)]);
    assert!(map.holds(0x2800));
    assert!(!map.holds(0x3fff));
    assert_eq!(map.first_outside(0x2800, 0x1000), Some(0x3000));
    // Empty ranges are no code.
    map.set_modules([(0x1000, 0x1000), (0x5000, 0x6000)]);
    assert!(map.holds(0x1000));
    assert!(map.holds(0x3000));
    assert!(!map.holds(0x5000));
}
