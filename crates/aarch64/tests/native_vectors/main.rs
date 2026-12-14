//! Replays the native test vectors in `tests/vectors/` through the executor.
//!
//! Each vector is an instruction word, or a short sequence, that ran once on an AArch64
//! processor from a state derived from a seed, and the registers, flags and memory bytes it
//! changed there (`tests/native/README.md`). The executor must change the same ones to the
//! same values. Two properties of `Inst::uses_defs` are checked on the way: whatever
//! changed is in the def set, and the result does not depend on a register outside the use
//! set.

#![allow(clippy::panic, clippy::arithmetic_side_effects, clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

mod format;
mod stategen;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use format::{Override, Vector};
use stategen::{State, WINDOW};
use wasmos_aarch64::decode::{decode_word, vbit, xbit, Op, RegSet, FLAGS, SP};
use wasmos_aarch64::{run, Bus, BusFault, Cpu, Event, Fault};

/// The page of test memory the runner maps, and the window in it a test may touch.
const PAGE_ADDR: u64 = 0x7_0000_4000;
const PAGE: u64 = 0x4000;
const WINDOW_ADDR: u64 = PAGE_ADDR + 0x2000;
/// Where the replay puts the words under test.
const CODE_ADDR: u64 = 0x1_0000_0000;
/// What the stack pointer holds: no test uses it, so it must still hold this afterwards.
const STACK: u64 = 0x5a5a_0000_0000_0010;
/// The registers the trampoline keeps for itself, which it loads as zero here.
const OWN: [usize; 5] = [16, 17, 18, 29, 30];
/// Failures shown for each operation of each file.
const SHOWN: usize = 4;

/// The code under test, and the test memory page: zero outside the window.
struct Machine {
    code: Vec<u8>,
    window: [u8; WINDOW],
    /// A store reached the page outside the window.
    stray: bool,
}

impl Machine {
    /// The offset in the page of an access that lies in it.
    fn in_page(addr: u64, len: usize) -> Result<usize, BusFault> {
        let end = addr.checked_add(len as u64).ok_or(BusFault { addr })?;
        if addr < PAGE_ADDR {
            return Err(BusFault { addr });
        }
        if end > PAGE_ADDR + PAGE {
            return Err(BusFault { addr: addr.max(PAGE_ADDR + PAGE) });
        }
        Ok((addr - PAGE_ADDR) as usize)
    }

    fn window_index(page_offset: usize) -> Option<usize> {
        let start = (WINDOW_ADDR - PAGE_ADDR) as usize;
        (start..start + WINDOW).contains(&page_offset).then(|| page_offset - start)
    }
}

impl Bus for Machine {
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let start = addr.checked_sub(CODE_ADDR).ok_or(BusFault { addr })? as usize;
        let code = self.code.get(start..start + buf.len()).ok_or(BusFault { addr })?;
        buf.copy_from_slice(code);
        Ok(())
    }

    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), BusFault> {
        let offset = Self::in_page(addr, buf.len())?;
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = Self::window_index(offset + i).map_or(0, |at| self.window[at]);
        }
        Ok(())
    }

    fn store(&mut self, addr: u64, bytes: &[u8]) -> Result<(), BusFault> {
        let offset = Self::in_page(addr, bytes.len())?;
        for (i, byte) in bytes.iter().enumerate() {
            match Self::window_index(offset + i) {
                Some(at) => self.window[at] = *byte,
                None => self.stray = true,
            }
        }
        Ok(())
    }

    fn compare_exchange(&mut self, addr: u64, old: &mut [u8], new: &[u8]) -> Result<bool, BusFault> {
        let mut found = vec![0_u8; old.len()];
        self.load(addr, &mut found)?;
        if found == old {
            self.store(addr, new)?;
            return Ok(true);
        }
        old.copy_from_slice(&found);
        Ok(false)
    }

    fn time(&mut self) -> u64 {
        0
    }
}

/// The state a vector starts from: its seed's, with the registers it sets itself.
fn initial(base_seed: u64, vector: &Vector) -> State {
    let mut state = stategen::generate(base_seed.wrapping_add(u64::from(vector.index)));
    for reg in OWN {
        state.x[reg] = 0;
    }
    for (reg, value) in &vector.overrides {
        state.x[usize::from(*reg)] = match value {
            Override::Value(value) => *value,
            Override::Memory(offset) => {
                let at = usize::from(*offset);
                u64::from_le_bytes(state.memory[at..at + 8].try_into().unwrap())
            }
        };
    }
    for (reg, value) in &vector.v_overrides {
        state.v[usize::from(*reg)] = *value;
    }
    state
}

/// The state the processor left.
fn recorded(start: &State, vector: &Vector) -> State {
    let mut after = start.clone();
    for (reg, value) in &vector.x {
        after.x[usize::from(*reg)] = *value;
    }
    if let Some(nzcv) = vector.nzcv {
        after.nzcv = nzcv;
    }
    for (reg, value) in &vector.v {
        after.v[usize::from(*reg)] = *value;
    }
    for (offset, bytes) in &vector.memory {
        let at = usize::from(*offset);
        after.memory[at..at + bytes.len()].copy_from_slice(bytes);
    }
    after
}

/// Runs `words` from `start` and returns the state the executor left.
fn execute(start: &State, words: &[u32]) -> Result<State, String> {
    let mut cpu = Cpu::new(0);
    for (reg, value) in start.x.iter().enumerate() {
        cpu.set_x(reg as u8, *value);
    }
    cpu.set_flags(start.nzcv);
    for (reg, value) in start.v.iter().enumerate() {
        cpu.vregs_mut().set(reg as u8, *value);
    }
    cpu.set_x(SP, STACK);
    cpu.set_pc(CODE_ADDR);
    let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut machine = Machine { code, window: start.memory, stray: false };

    let event = run(&mut cpu, &mut machine, words.len() as u64);
    let end = CODE_ADDR + 4 * words.len() as u64;
    if event != Event::Budget || cpu.pc() != end {
        return Err(format!("stopped with {event:x?} at pc {:#x}", cpu.pc()));
    }
    if machine.stray {
        return Err("stored outside the window".into());
    }
    if cpu.x(SP) != STACK {
        return Err(format!("changed the stack pointer to {:#x}", cpu.x(SP)));
    }
    let mut after = start.clone();
    for (reg, slot) in after.x.iter_mut().enumerate() {
        *slot = cpu.x(reg as u8);
    }
    after.nzcv = cpu.flags();
    for (reg, slot) in after.v.iter_mut().enumerate() {
        *slot = cpu.vregs().get(reg as u8);
    }
    after.memory = machine.window;
    Ok(after)
}

/// The first difference between two states, in words.
fn difference(got: &State, want: &State) -> Option<String> {
    for reg in 0..31 {
        if got.x[reg] != want.x[reg] {
            return Some(format!("x{reg} is {:#x}, hardware has {:#x}", got.x[reg], want.x[reg]));
        }
    }
    if got.nzcv != want.nzcv {
        return Some(format!("nzcv is {:04b}, hardware has {:04b}", got.nzcv, want.nzcv));
    }
    for reg in 0..32 {
        if got.v[reg] != want.v[reg] {
            return Some(format!("v{reg} is {:#034x}, hardware has {:#034x}", got.v[reg], want.v[reg]));
        }
    }
    (0..WINDOW).find(|at| got.memory[*at] != want.memory[*at]).map(|at| {
        let end = (at + 16).min(WINDOW);
        format!("memory at +{at} is {:02x?}, hardware has {:02x?}", &got.memory[at..end], &want.memory[at..end])
    })
}

/// What a sequence reads before writing it, and everything it writes.
fn uses_defs(words: &[u32]) -> (RegSet, RegSet) {
    let (mut uses, mut defs) = (0, 0);
    for word in words {
        let (reads, writes) = decode_word(*word).uses_defs();
        uses |= reads & !defs;
        defs |= writes;
    }
    (uses, defs)
}

/// Checks a word the processor refused: the decoder rejects it, and executing it is a fault
/// that changes nothing.
fn check_refused(start: &State, words: &[u32]) -> Result<(), String> {
    if let Some(word) = words.iter().find(|word| decode_word(**word).op != Op::Illegal) {
        return Err(format!("hardware refuses {word:08x}, the decoder takes it for {:?}", decode_word(*word).op));
    }
    let mut cpu = Cpu::new(0);
    for (reg, value) in start.x.iter().enumerate() {
        cpu.set_x(reg as u8, *value);
    }
    cpu.set_pc(CODE_ADDR);
    let before = cpu.clone();
    let code = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut machine = Machine { code, window: start.memory, stray: false };
    let event = run(&mut cpu, &mut machine, 1);
    if event != Event::Fault(Fault::Illegal) || cpu != before || machine.window != start.memory {
        return Err(format!("stopped with {event:x?}, or changed something"));
    }
    Ok(())
}

/// Checks one vector. `Err` says what is wrong.
fn check(base_seed: u64, vector: &Vector) -> Result<(), String> {
    let start = initial(base_seed, vector);
    if vector.refused {
        return check_refused(&start, &vector.words);
    }
    let want = recorded(&start, vector);
    let (uses, defs) = uses_defs(&vector.words);

    // What the processor changed is what the decoder says the instruction writes.
    for (reg, _) in &vector.x {
        if xbit(*reg) & defs == 0 {
            return Err(format!("hardware changed x{reg}, which is not in the def set"));
        }
    }
    if vector.nzcv.is_some() && defs & FLAGS == 0 {
        return Err("hardware changed the flags, which are not in the def set".into());
    }
    for (reg, _) in &vector.v {
        if vbit(*reg) & defs == 0 {
            return Err(format!("hardware changed v{reg}, which is not in the def set"));
        }
    }

    let got = execute(&start, &vector.words)?;
    if let Some(what) = difference(&got, &want) {
        return Err(what);
    }

    // Again, with other bits in every register the instruction is said not to read: what it
    // writes is the same, and the rest keeps those bits.
    let (mut poisoned, mut want) = (start.clone(), want);
    for reg in 0..31 {
        if xbit(reg as u8) & uses == 0 {
            poisoned.x[reg] = !start.x[reg];
            if xbit(reg as u8) & defs == 0 {
                want.x[reg] = poisoned.x[reg];
            }
        }
    }
    if uses & FLAGS == 0 {
        poisoned.nzcv = start.nzcv ^ 0xf;
        if defs & FLAGS == 0 {
            want.nzcv = poisoned.nzcv;
        }
    }
    for reg in 0..32 {
        if vbit(reg as u8) & uses == 0 {
            poisoned.v[reg] = !start.v[reg];
            if vbit(reg as u8) & defs == 0 {
                want.v[reg] = poisoned.v[reg];
            }
        }
    }
    let got = execute(&poisoned, &vector.words).map_err(|what| format!("{what} (registers outside the use set changed)"))?;
    match difference(&got, &want) {
        Some(what) => Err(format!("{what} once registers outside the use set hold other bits")),
        None => Ok(()),
    }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

#[test]
fn every_native_vector_replays() {
    let mut files: Vec<PathBuf> = fs::read_dir(vectors_dir())
        .unwrap_or_else(|e| panic!("read tests/vectors: {e}"))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "a64v"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no vector files in tests/vectors");
    // `A64_VECTORS=base_` replays only the files whose names start so, while working on one.
    if let Ok(prefix) = env::var("A64_VECTORS") {
        files.retain(|path| path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(&prefix)));
    }

    // Failures are reported by file and operation: the first few of each, and how many.
    let (mut total, mut failed) = (0_usize, 0_usize);
    let mut failures: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let file = format::parse(&fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}")));
        for vector in &file.vectors {
            total += 1;
            let Err(what) = check(file.base_seed, vector) else { continue };
            failed += 1;
            let ops: Vec<String> = vector.words.iter().map(|word| format!("{:?}", decode_word(*word).op)).collect();
            let words: Vec<String> = vector.words.iter().map(|word| format!("{word:08x}")).collect();
            failures.entry((name.clone(), ops.join("+"))).or_default().push(format!("#{} [{}]: {what}", vector.index, words.join(" ")));
        }
    }
    let mut report = String::new();
    for ((name, ops), list) in &failures {
        report += &format!("{name} {ops}: {} differ\n", list.len());
        for line in list.iter().take(SHOWN) {
            report += &format!("  {line}\n");
        }
    }
    assert!(failed == 0, "{failed} of {total} vectors differ:\n{report}");
}

#[test]
fn the_state_generator_is_the_runners() {
    let manifest = fs::read_to_string(vectors_dir().join("manifest.json")).unwrap_or_else(|e| panic!("read manifest.json: {e}"));
    let key = "\"state_generator_checksum\": \"";
    let at = manifest.find(key).unwrap_or_else(|| panic!("no state_generator_checksum in manifest.json")) + key.len();
    let recorded = &manifest[at..at + 16];
    assert_eq!(format!("{:016x}", stategen::selfcheck()), recorded, "stategen.rs and stategen.h differ");
}
