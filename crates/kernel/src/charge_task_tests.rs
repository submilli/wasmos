//! What a process and a thread cost the OS, and that their end gives it back
//! (`docs/arch.md` §6.3; `docs/arch-plan.md` M7-07).

#![allow(clippy::panic)]

use wasmos_abi::Errno;

use super::{strs_bytes, PROCESS_BYTES, THREAD_BYTES};
use crate::state::ThreadEntry;
use crate::syscall::harness::SyscallHarness;

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn a_process_is_charged_for_its_entry_its_arguments_and_its_environment() {
    let h = SyscallHarness::new();
    let (argv, env) = (strings(&["/bin/prog", "--flag"]), strings(&["HOME=/root", "PATH=/bin"]));
    let charge = h.kernel.charge_process(&argv, &env);
    assert!(charge.is_ok());
    assert_eq!(h.kernel.budget.used(), PROCESS_BYTES + strs_bytes(&argv) + strs_bytes(&env));
    assert_eq!(strs_bytes(&argv), 9 + 6 + 2 * 24, "each string and the 24 bytes that hold it");

    // A fork's child is charged its own copy; both go when the processes do.
    let child = h.kernel.charge_process(&argv, &env);
    assert_eq!(h.kernel.budget.used(), 2 * (PROCESS_BYTES + strs_bytes(&argv) + strs_bytes(&env)));
    drop(child);
    drop(charge);
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn arguments_the_budget_cannot_hold_are_refused_before_anything_is_loaded() {
    let h = SyscallHarness::new();
    // An `execve` may carry megabytes of arguments; `pids.max` processes may each hold that.
    let big = vec!["x".repeat(1 << 20); 40];
    assert_eq!(h.kernel.charge_process(&big, &[]).err(), Some(Errno::Enomem));
    assert_eq!(h.kernel.budget.used(), 0);
    let fits = vec!["x".repeat(1 << 20); 8];
    let charge = h.kernel.charge_process(&fits, &[]);
    assert!(h.kernel.budget.used() > 8 << 20);
    drop(charge);
    assert_eq!(h.kernel.budget.used(), 0);
}

#[test]
fn a_thread_is_charged_from_the_moment_it_is_admitted_until_it_is_reaped() {
    let mut h = SyscallHarness::new();
    let charge = h.kernel.admit_task(h.pid);
    assert!(charge.is_ok());
    assert_eq!(h.kernel.budget.used(), THREAD_BYTES);

    let mut thread = ThreadEntry::new(7, h.pid, SyscallHarness::KB_ADDR);
    thread.charge = charge.ok();
    h.kernel.threads.insert(7, thread);
    if let Ok(p) = h.kernel.active_proc_mut() {
        p.threads.push(7);
    }
    assert_eq!(h.kernel.budget.used(), THREAD_BYTES);
    let dead = h.kernel.mark_thread_dead(7);
    assert!(dead.is_some());
    drop(dead);
    assert_eq!(h.kernel.budget.used(), 0, "the entry's charge goes with the entry");
}

#[test]
fn a_task_past_pids_max_or_the_budget_is_not_admitted_and_charges_nothing() {
    let mut h = SyscallHarness::new();
    let tasks = h.kernel.task_count();

    h.kernel.pids_max = tasks;
    assert_eq!(h.kernel.admit_task(h.pid).err(), Some(Errno::Eagain), "pids.max");
    assert_eq!(h.kernel.pids_max_events, 1);
    h.kernel.pids_max = tasks + 8;

    if let Ok(p) = h.kernel.active_proc_mut() {
        let hard = p.rlimits.nproc().1;
        let _ = p.rlimits.set(wasmos_abi::linux::RLIMIT_NPROC, (tasks, hard));
    }
    assert_eq!(h.kernel.admit_task(h.pid).err(), Some(Errno::Eagain), "RLIMIT_NPROC");
    if let Ok(p) = h.kernel.active_proc_mut() {
        let hard = p.rlimits.nproc().1;
        let _ = p.rlimits.set(wasmos_abi::linux::RLIMIT_NPROC, (hard, hard));
    }

    let free = h.kernel.budget.limit().saturating_sub(h.kernel.budget.used());
    let fill = h.kernel.budget.try_reserve(free.saturating_sub(THREAD_BYTES - 1));
    assert!(fill.is_ok());
    assert_eq!(h.kernel.admit_task(h.pid).err(), Some(Errno::Enomem), "the budget");
    drop(fill);
    assert_eq!(h.kernel.budget.used(), 0);
    assert!(h.kernel.admit_task(h.pid).is_ok());
}
