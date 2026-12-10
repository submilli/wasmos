//! The exit status and the stderr note of `wasmos run` for each OS outcome (`docs/arch.md`
//! §12.3; `docs/arch-plan.md` M7-02).

use wasmos_kernel::oom::OomDiagnosis;

use super::*;

fn oom() -> OsOutcome {
    OsOutcome::OomKilled(Box::new(OomDiagnosis {
        pid: 7,
        process_name: "/bin/hog".to_string(),
        operation: "mmap".to_string(),
        requested_bytes: 1 << 20,
        used_bytes: 63 << 20,
        limit_bytes: 64 << 20,
        largest_consumers: Vec::new(),
    }))
}

#[test]
fn exited_is_the_command_status() {
    assert_eq!(exit_status(&OsOutcome::Exited(0)), 0);
    assert_eq!(exit_status(&OsOutcome::Exited(3)), 3);
    assert_eq!(exit_status(&OsOutcome::Exited(255)), 255);
    assert_eq!(outcome_note(&OsOutcome::Exited(3)), None);
}

#[test]
fn signaled_is_128_plus_the_signal() {
    assert_eq!(exit_status(&OsOutcome::Signaled(9)), 137);
    assert_eq!(exit_status(&OsOutcome::Signaled(15)), 143);
    assert_eq!(exit_status(&OsOutcome::Signaled(64)), 192);
    assert_eq!(outcome_note(&OsOutcome::Signaled(9)), None);
}

#[test]
fn oom_killed_is_137_with_the_diagnosis() {
    assert_eq!(exit_status(&oom()), 137);
    let note = outcome_note(&oom()).unwrap_or_default();
    assert!(note.contains("pid 7 (/bin/hog)"), "{note}");
}

#[test]
fn deadlocked_is_125() {
    assert_eq!(exit_status(&OsOutcome::Deadlocked), 125);
    assert_eq!(outcome_note(&OsOutcome::Deadlocked).as_deref(), Some("OS deadlocked"));
}

#[test]
fn faulted_is_125_with_the_reason() {
    let faulted = OsOutcome::Faulted("host failure: entropy".to_string());
    assert_eq!(exit_status(&faulted), 125);
    assert_eq!(outcome_note(&faulted).as_deref(), Some("OS faulted: host failure: entropy"));
}

#[test]
fn shutdown_is_143() {
    assert_eq!(exit_status(&OsOutcome::Shutdown), 143);
    assert_eq!(outcome_note(&OsOutcome::Shutdown), None);
}

#[test]
fn a_code_outside_a_byte_is_a_failure() {
    assert_eq!(exit_status(&OsOutcome::Exited(256)), 1);
    assert_eq!(exit_status(&OsOutcome::Exited(-1)), 1);
}
