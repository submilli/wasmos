//! Upstream `riscv-tests` ISA conformance suite (`arch-plan.md` M4-05, `docs/arch.md` §8.10).
//!
//! Runs the committed user-mode RV64GC ELF binaries under `tests/riscv-tests/` through a
//! minimal `Bus` (`common::Ram`), both uncached (`run`) and through the decode cache
//! (`run_cached`). Each binary exits via Linux `SYS_exit` (93) with status 0 on pass or
//! `TESTNUM` on failure.

#![allow(clippy::panic, clippy::arithmetic_side_effects)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{Ram, A0, A7};
use wasmos_rv64::{run, run_cached, Cpu, DecodeCache, Event};

const SYS_EXIT: u64 = 93;
const PT_LOAD: u32 = 1;
const EM_RISCV: u16 = 243;
/// Generous per-test instruction budget so a broken branch cannot hang the runner.
const MAX_STEPS: u64 = 5_000_000;

struct LoadedElf {
    entry: u64,
    base: u64,
    ram: Ram,
}

fn read_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

fn read_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

/// Parses an ELF64 little-endian RISC-V executable and loads every `PT_LOAD` segment into one
/// contiguous `Ram` block.
fn load_elf(bytes: &[u8], name: &str) -> LoadedElf {
    if bytes.get(..4) != Some(b"\x7fELF") || bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
        panic!("{name}: not a 64-bit little-endian ELF");
    }
    let machine = read_u16(bytes, 18).unwrap_or_else(|| panic!("{name}: truncated ELF header"));
    assert_eq!(machine, EM_RISCV, "{name}: e_machine {machine} != EM_RISCV");
    let entry = read_u64(bytes, 24).unwrap_or_else(|| panic!("{name}: missing e_entry"));
    let phoff = read_u64(bytes, 32).unwrap_or_else(|| panic!("{name}: missing e_phoff"));
    let phentsize = read_u16(bytes, 54).unwrap_or_else(|| panic!("{name}: missing e_phentsize"));
    let phnum = read_u16(bytes, 56).unwrap_or_else(|| panic!("{name}: missing e_phnum"));
    assert!(phentsize >= 56, "{name}: phentsize {phentsize} < 56");

    let mut loads = Vec::new();
    for idx in 0..usize::from(phnum) {
        let off = usize::try_from(phoff)
            .ok()
            .and_then(|base| base.checked_add(idx.checked_mul(usize::from(phentsize))?))
            .unwrap_or_else(|| panic!("{name}: phdr offset overflow"));
        let p_type = read_u32(bytes, off).unwrap_or_else(|| panic!("{name}: truncated phdr {idx}"));
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64(bytes, off.saturating_add(8))
            .unwrap_or_else(|| panic!("{name}: missing p_offset"));
        let p_vaddr = read_u64(bytes, off.saturating_add(16))
            .unwrap_or_else(|| panic!("{name}: missing p_vaddr"));
        let p_filesz = read_u64(bytes, off.saturating_add(32))
            .unwrap_or_else(|| panic!("{name}: missing p_filesz"));
        let p_memsz = read_u64(bytes, off.saturating_add(40))
            .unwrap_or_else(|| panic!("{name}: missing p_memsz"));
        assert!(p_filesz <= p_memsz, "{name}: p_filesz > p_memsz");
        loads.push((p_offset, p_vaddr, p_filesz, p_memsz));
    }
    assert!(!loads.is_empty(), "{name}: no PT_LOAD segments");

    let base = loads.iter().map(|&(_, vaddr, _, _)| vaddr).min().unwrap_or(0);
    let end = loads
        .iter()
        .map(|&(_, vaddr, _, memsz)| {
            vaddr.checked_add(memsz).unwrap_or_else(|| panic!("{name}: segment end overflow"))
        })
        .max()
        .unwrap_or(base);
    let size = usize::try_from(end.saturating_sub(base))
        .unwrap_or_else(|_| panic!("{name}: image size does not fit usize"));
    let mut ram = Ram::new(base, size);

    for (p_offset, p_vaddr, p_filesz, _) in loads {
        let fstart = usize::try_from(p_offset).unwrap_or_else(|_| panic!("{name}: p_offset"));
        let flen = usize::try_from(p_filesz).unwrap_or_else(|_| panic!("{name}: p_filesz"));
        let fend = fstart.checked_add(flen).unwrap_or_else(|| panic!("{name}: file span overflow"));
        let seg = bytes
            .get(fstart..fend)
            .unwrap_or_else(|| panic!("{name}: segment outside file ({fstart}..{fend})"));
        ram.poke(p_vaddr, seg);
    }

    LoadedElf { entry, base, ram }
}

/// Runs one `riscv-tests` ELF through the interpreter and returns its `SYS_exit` status.
fn run_elf(bytes: &[u8], name: &str, cached: bool) -> u64 {
    let mut loaded = load_elf(bytes, name);
    let mut cpu = Cpu::new(loaded.base);
    cpu.set_pc(loaded.entry);
    let mode = if cached { "run_cached" } else { "run" };
    let event = if cached {
        let mut cache = DecodeCache::new();
        run_cached(&mut cpu, &mut loaded.ram, &mut cache, MAX_STEPS)
    } else {
        run(&mut cpu, &mut loaded.ram, MAX_STEPS)
    };
    match event {
        Event::Ecall if cpu.x(A7) == SYS_EXIT => cpu.x(A0),
        other => panic!(
            "{name} ({mode}): unexpected {other:?} at pc={:#x} after {} instructions (a7={}, a0={})",
            cpu.pc(),
            cpu.instret(),
            cpu.x(A7),
            cpu.x(A0),
        ),
    }
}

fn suite_binaries(suite: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/riscv-tests").join(suite);
    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path())
        .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("elf"))
        .collect();
    paths.sort();
    paths
}

fn run_suite(suite: &str, expected_count: usize) {
    let paths = suite_binaries(suite);
    assert_eq!(
        paths.len(),
        expected_count,
        "{suite}: expected {expected_count} binaries, found {}",
        paths.len()
    );
    let mut failures = Vec::new();
    for path in paths {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("?");
        let name = format!("{suite}/{stem}");
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
        for cached in [false, true] {
            let status = run_elf(&bytes, &name, cached);
            if status != 0 {
                let mode = if cached { "run_cached" } else { "run" };
                failures.push(format!("{name} ({mode}): failed at TESTNUM={status}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{suite}: {} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn rv64ui() {
    run_suite("rv64ui", 54);
}

#[test]
fn rv64um() {
    run_suite("rv64um", 13);
}

#[test]
fn rv64ua() {
    run_suite("rv64ua", 19);
}

#[test]
fn rv64uf() {
    run_suite("rv64uf", 11);
}

#[test]
fn rv64ud() {
    run_suite("rv64ud", 12);
}

#[test]
fn rv64uc() {
    run_suite("rv64uc", 1);
}

#[test]
fn runner_reports_failing_test_number() {
    // Take `rv64ui/simple.elf` (which runs `li a0, 0; li a7, 93; ecall`) and replace the exit
    // status immediate 0 with 7 (`addi a0, x0, 7` = 0x0070_0513) to prove the harness detects
    // non-zero `TESTNUM` exits in both uncached and cached modes.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/riscv-tests/rv64ui/simple.elf");
    let mut bytes = fs::read(&path).unwrap_or_else(|e| panic!("read simple.elf: {e}"));
    let needle = 0x0000_0513_u32.to_le_bytes(); // addi a0, x0, 0
    let pos = bytes
        .windows(4)
        .position(|w| w == needle)
        .unwrap_or_else(|| panic!("expected `li a0, 0` in simple.elf"));
    if let Some(slot) = bytes.get_mut(pos..pos.saturating_add(4)) {
        slot.copy_from_slice(&0x0070_0513_u32.to_le_bytes()); // addi a0, x0, 7
    }
    assert_eq!(run_elf(&bytes, "rv64ui/simple(mutated)", false), 7);
    assert_eq!(run_elf(&bytes, "rv64ui/simple(mutated)", true), 7);
}
