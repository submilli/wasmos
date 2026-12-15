//! A count of the instructions translated AArch64 code runs on the reference executor, for
//! finding the ones worth compiling (`docs/abi.md` §18.9).
//!
//! Off unless [`PROFILE_ENV`] names a file. Then every call of `submilli.__a64_exec` counts
//! its instruction word, and each process that ends, and each OS, writes the counts of all of
//! them so far to the file (`teardown`): one line a word, `<word in hex> <count>`, most
//! frequent first. A debugging aid: the counts are the host's, of every OS it runs.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock, PoisonError};

/// The environment variable that names the file the counts go to.
pub const PROFILE_ENV: &str = "WASMOS_A64_EXEC_PROFILE";

struct Profile {
    path: std::ffi::OsString,
    counts: Mutex<HashMap<u32, u64>>,
}

fn profile() -> Option<&'static Profile> {
    static PROFILE: OnceLock<Option<Profile>> = OnceLock::new();
    PROFILE
        .get_or_init(|| {
            let path = std::env::var_os(PROFILE_ENV).filter(|path| !path.is_empty())?;
            Some(Profile { path, counts: Mutex::new(HashMap::new()) })
        })
        .as_ref()
}

/// Counts one execution of `word`, if profiling is on.
pub(crate) fn record(word: u32) {
    if let Some(profile) = profile() {
        let mut counts = profile.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(word).or_insert(0);
        *count = count.saturating_add(1);
    }
}

/// Writes the counts so far, if profiling is on. Nothing in it panics: a file that cannot
/// be written is left as it is.
pub(crate) fn write() {
    let Some(profile) = profile() else { return };
    let mut sorted: Vec<(u32, u64)> = {
        let counts = profile.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.iter().map(|(&word, &count)| (word, count)).collect()
    };
    if sorted.is_empty() {
        return;
    }
    sorted.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut text = String::new();
    for (word, count) in sorted {
        let _ = writeln!(text, "{word:08x} {count}");
    }
    let _ = std::fs::write(&profile.path, text);
}
