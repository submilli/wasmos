//! The vectors as cases: the state each starts from and the state the processor left, and
//! how a state a test produced is compared with it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use super::format::{self, Override, Vector};
use super::stategen::{self, State, WINDOW};

/// Failures shown for each operation of each file.
const SHOWN: usize = 4;

#[derive(Clone)]
pub struct Case {
    pub file: String,
    pub index: u32,
    pub words: Vec<u32>,
    pub start: State,
    /// What the processor left.
    pub want: State,
}

/// The state a vector starts from: its seed's, with the registers it sets itself. The
/// registers the runner keeps for itself are zero.
fn initial(base_seed: u64, vector: &Vector) -> State {
    let mut state = stategen::generate(base_seed.wrapping_add(u64::from(vector.index)));
    for reg in [16, 17, 18, 29, 30] {
        state.x[reg] = 0;
    }
    for (reg, value) in &vector.overrides {
        state.x[usize::from(*reg)] = match value {
            Override::Value(value) => *value,
            Override::Memory(offset) => {
                let at = usize::from(*offset);
                u64::from_le_bytes(state.memory[at..at + 8].try_into().unwrap_or_default())
            }
        };
    }
    for (reg, value) in &vector.v_overrides {
        state.v[usize::from(*reg)] = *value;
    }
    state
}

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

/// One vector in `stride` of every file, from the `phase`th on.
pub fn cases(stride: usize, phase: usize) -> Vec<Case> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../aarch64/tests/vectors");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap_or_else(|e| panic!("{e}")).path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "a64v"))
        .collect();
    files.sort();
    assert!(files.len() >= 8, "vector files in {}: {files:?}", dir.display());
    let mut cases = Vec::new();
    for path in files {
        let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let file = format::parse(&std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}: {e}")));
        // A word the processor refused has no state to compare.
        let run = file.vectors.iter().filter(|vector| !vector.refused);
        for vector in run.skip(phase % stride).step_by(stride) {
            let start = initial(file.base_seed, vector);
            let want = recorded(&start, vector);
            cases.push(Case { file: name.clone(), index: vector.index, words: vector.words.clone(), start, want });
        }
    }
    cases
}

/// The first difference between two states, in words.
pub fn difference(got: &State, want: &State) -> Option<String> {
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

/// The cases whose state in `got` is not the processor's, by file and operation.
#[derive(Default)]
pub struct Differences {
    failures: BTreeMap<(String, String), Vec<String>>,
    failed: usize,
    compared: usize,
}

impl Differences {
    /// Compares what each of `cases` left with what the processor did.
    pub fn add(&mut self, cases: &[Case], got: &[State]) {
        assert_eq!(cases.len(), got.len(), "a state for each case");
        for (case, got) in cases.iter().zip(got) {
            self.compared += 1;
            let Some(what) = difference(got, &case.want) else { continue };
            self.failed += 1;
            let ops: Vec<String> =
                case.words.iter().map(|word| format!("{:?}", wasmos_aarch64::decode::decode_word(*word).op)).collect();
            let words: Vec<String> = case.words.iter().map(|word| format!("{word:08x}")).collect();
            let line = format!("#{} [{}]: {what}", case.index, words.join(" "));
            self.failures.entry((case.file.clone(), ops.join("+"))).or_default().push(line);
        }
    }

    /// Fails with a report if any case differed. `how` says what ran the code.
    pub fn assert_none(&self, how: &str) {
        let mut report = String::new();
        for ((file, ops), list) in &self.failures {
            report += &format!("{file} {ops}: {} differ\n", list.len());
            for line in list.iter().take(SHOWN) {
                report += &format!("    {line}\n");
            }
        }
        assert!(self.failed == 0, "{} of {} vectors differ from hardware {how}:\n{report}", self.failed, self.compared);
    }
}
