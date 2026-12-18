//! The `linux.*` functions a translated module imports: one for each system call its
//! `svc`s make that has a typed import, and the few every module needs.

use std::collections::BTreeMap;

use wasmos_abi::syscalls::{self, SyscallSpec};

use crate::lower::SyscallImport;
use crate::program::Program;

/// `linux.SYS__syscall`: a syscall whose number is only known at run time (`docs/abi.md` §5.3).
const FALLBACK_IMPORT: &str = "SYS__syscall";
/// Registers an `svc` passes arguments in: `x0`..`x5`.
const MAX_SYSCALL_ARGS: usize = 6;
/// `linux.SYS_sigdeliver`: takes the next signal a handler is waiting for (`docs/abi.md` §10.3).
const SIGDELIVER_IMPORT: &str = "SYS_sigdeliver";
/// `linux.SYS_sigfault`: raises a fault for a handler (`docs/abi.md` §5.3).
const SIGFAULT_IMPORT: &str = "SYS_sigfault";
/// `linux.SYS_thread_clone`: makes a thread (`docs/abi.md` §7.1).
const THREAD_CLONE_IMPORT: &str = "SYS_thread_clone";

/// The `linux.*` function imports a program needs, in function-index order.
pub(super) struct SyscallImports {
    pub(super) specs: Vec<&'static SyscallSpec>,
    pub(super) typed_svcs: BTreeMap<u64, SyscallImport>,
    pub(super) fallback_func: Option<u32>,
    pub(super) mprotect: Option<SyscallImport>,
    pub(super) clock_gettime: Option<SyscallImport>,
    pub(super) sigdeliver: Option<u32>,
    pub(super) sigfault: Option<u32>,
    pub(super) rt_sigreturn: Option<SyscallImport>,
    pub(super) mmap: Option<SyscallImport>,
    pub(super) munmap: Option<SyscallImport>,
    pub(super) madvise: Option<SyscallImport>,
    pub(super) thread_clone: Option<u32>,
}

fn typed_spec(number: u32) -> Option<&'static SyscallSpec> {
    syscalls::lookup_by_nr(number).filter(|spec| spec.params.len() <= MAX_SYSCALL_ARGS)
}

pub(super) fn syscall_imports(program: &Program) -> SyscallImports {
    let sites = program.syscall_sites();
    // Function indices follow the syscall numbers, so the same program always gets the same
    // module. `_start` needs `mprotect` whatever the program calls, signal delivery its two
    // calls, a new thread a page for its registers, and the counter registers the clock.
    let always = [
        syscalls::nr::CLOCK_GETTIME,
        syscalls::nr::MPROTECT,
        syscalls::nr::RT_SIGRETURN,
        syscalls::nr::MMAP,
        syscalls::nr::MUNMAP,
        syscalls::nr::MADVISE,
    ];
    let mut numbers: Vec<u32> = sites.values().flatten().copied().chain(always).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut specs = Vec::new();
    let mut imports: BTreeMap<u32, SyscallImport> = BTreeMap::new();
    for number in numbers {
        if let Some(spec) = typed_spec(number) {
            let import =
                SyscallImport { number, func: specs.len() as u32, params: spec.params, may_fork: spec.is_process_fork };
            imports.insert(number, import);
            specs.push(spec);
        }
    }
    let typed_svcs: BTreeMap<u64, SyscallImport> = sites
        .iter()
        .filter_map(|(&pc, &number)| Some((pc, *imports.get(&number?)?)))
        .collect();
    // Every `svc` checks its number at run time and needs somewhere to go when it differs.
    let mut by_name = |name: &str| {
        syscalls::lookup_by_import_name(name).map(|spec| {
            specs.push(spec);
            (specs.len() as u32).saturating_sub(1)
        })
    };
    let fallback_func = by_name(FALLBACK_IMPORT);
    let sigdeliver = by_name(SIGDELIVER_IMPORT);
    let sigfault = by_name(SIGFAULT_IMPORT);
    let thread_clone = by_name(THREAD_CLONE_IMPORT);
    SyscallImports {
        specs,
        typed_svcs,
        fallback_func,
        mprotect: imports.get(&syscalls::nr::MPROTECT).copied(),
        clock_gettime: imports.get(&syscalls::nr::CLOCK_GETTIME).copied(),
        sigdeliver,
        sigfault,
        rt_sigreturn: imports.get(&syscalls::nr::RT_SIGRETURN).copied(),
        mmap: imports.get(&syscalls::nr::MMAP).copied(),
        munmap: imports.get(&syscalls::nr::MUNMAP).copied(),
        madvise: imports.get(&syscalls::nr::MADVISE).copied(),
        thread_clone,
    }
}
