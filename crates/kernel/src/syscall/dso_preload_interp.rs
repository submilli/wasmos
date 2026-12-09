//! Preloading the dynamic linker a `linux/riscv64` executable names (`PT_INTERP`,
//! `docs/abi.md` §16.10): the one file the kernel loads for such a program besides the
//! program itself. The linker reads the libraries.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use super::{ActiveDsoQuery, DsoPreloadState};

/// The directory a `PT_INTERP` path is resolved from: it is absolute in any real executable.
pub const INTERP_BASE: &str = "/";

impl DsoPreloadState {
    /// A preloader for the one file `interp`. It ends up in the cache under [`INTERP_BASE`]
    /// and the path as the executable spells it, found or not.
    pub(super) fn for_interp(cwd: &str, interp: &str) -> Self {
        Self {
            cwd: cwd.to_string(),
            ld_library_path: String::new(),
            loaded_dsos: Vec::new(),
            visited_paths: BTreeSet::new(),
            visited_sonames: BTreeSet::new(),
            stack: Vec::new(),
            active: Some(ActiveDsoQuery {
                requested: interp.to_string(),
                candidates: vec![(INTERP_BASE.to_string(), interp.to_string())],
                cand_idx: 0,
                read_bytes: true,
                is_dlopen_root: false,
            }),
            cache: BTreeMap::new(),
        }
    }
}
