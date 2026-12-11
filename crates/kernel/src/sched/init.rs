//! The built-in init (`wasmos run --init`; `docs/arch.md` §12.4), after Docker's `--init`
//! (tini): PID 1 is a process of the kernel's own, with no image and no threads, so it never
//! runs, never execs and never exits. The command runs as its child, PID 2
//! ([`MAIN_PID_UNDER_INIT`]), leading its own session and process group and owning the
//! controlling terminal. Init reaps each process it adopts as soon as it exits, as a process
//! whose `SIGCHLD` is `SIG_IGN` does, so orphans never pile up as zombies. A signal another
//! process sends to init is passed on to PID 2, as tini does; `SIGKILL` and `SIGSTOP` are
//! dropped, as Linux drops them for init from inside its namespace.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::RLIMIT_NPROC;
use wasmos_abi::signal::SIGSYS;

use crate::cputime::ProcessCpuTime;
use crate::dyncall_counts::DyncallCounts;
use crate::event::WaitQueue;
use crate::fork_policy::ProcessForkInfo;
use crate::mm::AddressSpace;
use crate::rlimit::Rlimits;
use crate::signal::{
    KSigAction, SIG_IGN, SIGABRT, SIGBUS, SIGCHLD, SIGFPE, SIGILL, SIGKILL, SIGSEGV, SIGSTOP,
    SIGTRAP, SIGTTIN, SIGTTOU, SigPending, SignalActions, user_siginfo,
};
use crate::state::{KernelState, ProcRunState, ProcessEntry};

/// PID 1: the process orphans go to when no ancestor is a subreaper.
pub const INIT_PID: i32 = 1;

/// The main process's PID when the built-in init is PID 1.
pub const MAIN_PID_UNDER_INIT: i32 = 2;

/// `argv[0]` and `/proc/1/exe` of the built-in init; no file of that name need exist. Its
/// command line is `/sbin/init -- <command...>` and its name (`comm`) `init`.
pub const BUILTIN_INIT_PATH: &str = "/sbin/init";

/// Whether init passes `sig` on to the main process. Like tini, it keeps `SIGCHLD` for itself
/// and leaves the synchronous signals and `SIGTTIN` / `SIGTTOU` at their default, which Linux
/// does not carry out for init; `SIGKILL` and `SIGSTOP` cannot be caught.
const fn forwards(sig: u8) -> bool {
    !matches!(
        sig,
        SIGKILL
            | SIGSTOP
            | SIGCHLD
            | SIGFPE
            | SIGILL
            | SIGSEGV
            | SIGBUS
            | SIGABRT
            | SIGTRAP
            | SIGSYS
            | SIGTTIN
            | SIGTTOU
    )
}

impl KernelState {
    /// Whether PID 1 is the built-in init rather than the command.
    #[must_use]
    pub const fn has_builtin_init(&self) -> bool {
        self.main_pid != INIT_PID
    }

    /// Whether `pid` is the built-in init.
    #[must_use]
    pub const fn is_builtin_init(&self, pid: i32) -> bool {
        pid == INIT_PID && self.has_builtin_init()
    }

    /// Makes PID 1 the built-in init running `cmd_argv`, and PID 2 the main process: the next
    /// process id handed out, the session and foreground process group of the controlling
    /// terminal, and the process whose crash the crash log keeps. The caller then creates PID 2
    /// as a child of PID 1. `EEXIST` if PID 1 or PID 2 already exists.
    pub fn install_builtin_init(&mut self, cmd_argv: &[String]) -> Result<(), Errno> {
        let main = MAIN_PID_UNDER_INIT;
        if self.has_builtin_init()
            || self.processes.contains_key(&INIT_PID)
            || self.processes.contains_key(&main)
        {
            return Err(Errno::Eexist);
        }
        let mut sig_actions = SignalActions::default();
        sig_actions.set(SIGCHLD, KSigAction { handler: SIG_IGN, ..KSigAction::default() })?;
        let argv = [BUILTIN_INIT_PATH, "--"].into_iter().map(str::to_string);
        let started = self.clock.monotonic_elapsed();
        self.processes.insert(
            INIT_PID,
            ProcessEntry {
                pid: INIT_PID,
                ppid: 0,
                pgid: INIT_PID,
                sid: INIT_PID,
                exe_path: BUILTIN_INIT_PATH.to_string(),
                argv: argv.chain(cmd_argv.iter().cloned()).collect(),
                env: Vec::new(),
                wasm_bytes: Arc::from(Vec::new()),
                wasm_budget: None, charge: None,
                is_dynamic: false,
                loaded_dsos: Vec::new(),
                fork_info: ProcessForkInfo::default_instrumented(BUILTIN_INIT_PATH),
                mem_id: 0,
                mm: AddressSpace::default(),
                fds: BTreeMap::new(),
                rlimits: Rlimits::DEFAULT.with(RLIMIT_NPROC, (self.pids_max, self.pids_max)),
                cwd: "/".to_string(),
                umask: 0o022,
                sig_actions,
                sig_pending: SigPending::default(),
                stopped: false,
                stop_report: None,
                continue_report: false,
                threads: Vec::new(),
                run_state: ProcRunState::Parked,
                runnable_threads: VecDeque::new(),
                child_wq: WaitQueue::new(),
                group_exit_status: None,
                child_subreaper: false,
                dyncall_counts: DyncallCounts::default(),
                cpu: ProcessCpuTime::started_at(started),
                oom_score_adj: 0,
            },
        );
        self.main_pid = main;
        self.next_pid = self.next_pid.max(main.saturating_add(1));
        self.current_pid = main;
        self.current_tid = main;
        self.tty.session_sid = main;
        self.tty.fg_pgid = main;
        self.crashes.set_main_pid(main);
        Ok(())
    }

    /// Takes a signal sent to the built-in init: passes it on to the main process, with init as
    /// its sender, or drops it. Returns whether a thread was woken.
    pub(super) fn deliver_to_builtin_init(&mut self, sig: u8) -> Result<bool, Errno> {
        if !forwards(sig) {
            return Ok(false);
        }
        let main = self.main_pid;
        self.deliver_to_pid(main, sig, user_siginfo(sig, INIT_PID, false), false)
    }
}
