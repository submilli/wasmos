//! What the elements of a table that is filled lazily will hold
//! (`docs/wasm-engine.md` §4.4).
//!
//! Such a table is one only an indirect call of its module's code reaches, and each of its
//! segments is a list of functions at a constant offset (`Extensions::lazy_tables`,
//! validated by the compile half). So what an element holds once every segment is applied
//! is known from the module alone, and instantiation applies none: an indirect call that
//! finds a null element asks for it here, and the instance writes it.

use std::collections::BTreeMap;

use wasmos_wasm_compile::{ElementItems, ModuleDesc};

/// Elements `first..end` of `table` are functions `skip..` of segment `segment`.
#[derive(Clone, Copy, Debug)]
struct Run {
    table: u32,
    first: u64,
    end: u64,
    segment: usize,
    skip: u64,
}

/// The runs of a module's lazy tables, by table and element, none over another.
#[derive(Debug, Default)]
pub(crate) struct Runs(Box<[Run]>);

impl Runs {
    /// The runs of `desc`. A later segment replaces what an earlier one said of an element,
    /// as it would have if both were applied.
    pub(crate) fn of(desc: &ModuleDesc) -> Self {
        // By table and first element, none over another at any time.
        let mut runs: BTreeMap<(u32, u64), Run> = BTreeMap::new();
        for (table, first, funcs, segment) in desc.lazy_segments() {
            let end = first.saturating_add(funcs.len() as u64);
            if first >= end {
                continue;
            }
            // What the new run can be over: the run that starts before it, and every run
            // that starts in it. Each is cut down to what the new one leaves of it.
            let before = runs.range(..(table, first)).next_back().map(|(key, _)| *key);
            let inside: Vec<(u32, u64)> = runs.range((table, first)..(table, end)).map(|(key, _)| *key).collect();
            for key in before.into_iter().chain(inside) {
                let Some(old) = runs.remove(&key) else { continue };
                if old.table != table || old.end <= first {
                    runs.insert(key, old);
                    continue;
                }
                if old.first < first {
                    runs.insert(key, Run { end: first, ..old });
                }
                if old.end > end {
                    let skip = old.skip.saturating_add(end.saturating_sub(old.first));
                    runs.insert((table, end), Run { first: end, skip, ..old });
                }
            }
            runs.insert((table, first), Run { table, first, end, segment, skip: 0 });
        }
        Self(runs.into_values().collect())
    }

    /// The function element `index` of `table` holds once the segments are applied, if
    /// one of them covers it.
    pub(crate) fn func(&self, desc: &ModuleDesc, table: u32, index: u64) -> Option<u32> {
        let after = self.0.partition_point(|run| (run.table, run.first) <= (table, index));
        let run = self.0.get(after.checked_sub(1)?)?;
        if run.table != table || index >= run.end {
            return None;
        }
        let ElementItems::Funcs(funcs) = &desc.elements.get(run.segment)?.items else { return None };
        let at = index.checked_sub(run.first)?.checked_add(run.skip)?;
        funcs.get(usize::try_from(at).ok()?).copied()
    }
}
