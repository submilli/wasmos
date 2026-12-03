//! Engine-free unit tests for ABI v2 §8.3 fork refusal rules across all fork entries
//! (`SYS_fork`, `SYS_clone`, `SYS__syscall(SYS_clone)`, and `SYS_clone3`) plus translated RISC-V
//! no-frame-buffer behavior (`docs/arch-plan.md` M3-08).

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use wasmos_abi::signal::SIGCHLD;
use wasmos_abi::syscalls::nr;
use wasmos_abi::{Errno, TargetHeader, kernel_block};

use super::SyscallHarness;
use super::seam::{SyscallControl, SyscallOutcome};
use crate::fork_policy::{
    ForkClass, ForkRefusalReason, LoadedModuleForkInfo, ProcessForkInfo,
};
use crate::mem::GuestMem;

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

/// Invokes a fork through all four kernel entry points: `SYS_fork`, `SYS_clone`,
/// `SYS__syscall(SYS_clone)`, and `SYS_clone3`.
fn call_all_fork_entries(h: &mut SyscallHarness) -> [(&'static str, SyscallOutcome); 4] {
    let sigchld = u64::from(SIGCHLD);
    let clone3_ptr = h.alloc(64);
    let mut clone3_buf = [0_u8; 64];
    if let Some(slot) = clone3_buf.get_mut(32..40) {
        slot.copy_from_slice(&sigchld.to_le_bytes());
    }
    let _ = h.mem.write_bytes(clone3_ptr, &clone3_buf);

    let r_fork = h.step_import("SYS_fork", None, &[]);
    let r_clone = h.step_import("SYS_clone", Some(nr::CLONE), &[sigchld, 0, 0, 0, 0]);
    let r_indirect = h.step_import(
        "SYS__syscall",
        None,
        &[u64::from(nr::CLONE), sigchld, 0, 0, 0, 0, 0],
    );
    let r_clone3 = h.step_import("SYS_clone3", Some(nr::CLONE3), &[clone3_ptr, 64]);
    [
        ("SYS_fork", r_fork),
        ("SYS_clone", r_clone),
        ("SYS__syscall(CLONE)", r_indirect),
        ("SYS_clone3", r_clone3),
    ]
}

fn assert_state_running_and_no_fb(h: &SyscallHarness) {
    assert_eq!(
        h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
        Ok(kernel_block::STATE_RUNNING),
        "refused fork must leave kernel block in STATE_RUNNING"
    );
    assert_eq!(
        h.kernel.threads.get(&h.tid).and_then(|t| t.frame_buf_addr),
        None,
        "refused fork must not allocate a frame buffer"
    );
}

#[test]
fn uninstrumented_process_refuses_all_fork_entries_and_logs_modules() {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.fork_info = ProcessForkInfo::static_module("/bin/no_fork".into(), 0, false);
    }

    for (entry, out) in call_all_fork_entries(&mut h) {
        assert_eq!(out, SyscallOutcome::err(Errno::Enosys), "{entry} must return ENOSYS");
        assert_state_running_and_no_fb(&h);
    }

    let logs = h.kernel.fork_refusals.records();
    assert_eq!(logs.len(), 4);
    for rec in logs {
        assert_eq!(rec.reason, ForkRefusalReason::NotForkInstrumented);
        assert_eq!(rec.fork_class, ForkClass::CannotFork);
        assert_eq!(rec.modules, vec!["/bin/no_fork".to_string()]);
    }
}

#[test]
fn signal_handler_refuses_all_fork_entries_and_logs_depth() {
    let mut h = SyscallHarness::new();
    let _ = h.mem.write_u32(
        SyscallHarness::KB_ADDR.saturating_add(kernel_block::SIG_DEPTH_OFFSET),
        2,
    );

    for (entry, out) in call_all_fork_entries(&mut h) {
        assert_eq!(out, SyscallOutcome::err(Errno::Enosys), "{entry} must return ENOSYS");
        assert_state_running_and_no_fb(&h);
    }

    let logs = h.kernel.fork_refusals.records();
    assert_eq!(logs.len(), 4);
    for rec in logs {
        assert_eq!(rec.reason, ForkRefusalReason::InSignalHandler { sig_depth: 2 });
        assert_eq!(rec.modules, vec!["/bin/test".to_string()]);
    }
}

#[test]
fn dyncall_frames_refuse_without_flag_logging_missing_module_and_still_when_all_flagged() {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.fork_info = ProcessForkInfo::from_modules(
            vec![
                LoadedModuleForkInfo {
                    path: "/bin/pie_app".into(),
                    soname: None,
                    flags: FI | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                },
                LoadedModuleForkInfo {
                    path: "/lib/libplugin.so".into(),
                    soname: Some("libplugin.so".into()),
                    flags: FI | FFT,
                    is_riscv_aot: false,
                    dylink_table_slots: vec!["do_fork".into()],
                },
            ],
            true,
        );
    }
    assert_eq!(h.kernel.enter_dyncall_frame(1), Ok(1));

    for (entry, out) in call_all_fork_entries(&mut h) {
        assert_eq!(out, SyscallOutcome::err(Errno::Enosys), "{entry} must return ENOSYS");
        assert_state_running_and_no_fb(&h);
    }

    let logs = h.kernel.fork_refusals.records();
    assert_eq!(logs.len(), 4);
    for rec in logs {
        assert_eq!(rec.reason, ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 1 });
        assert_eq!(rec.fork_class, ForkClass::ReachableNotInstrumented);
        assert_eq!(rec.modules, vec!["/lib/libplugin.so".to_string()]);
        assert_eq!(rec.fork_from_table_modules, vec!["/lib/libplugin.so".to_string()]);
    }

    // With `DYNCALL_MAY_FORK` on every module the Wasm frames could be unwound, but the RV64
    // frames between them are not saved before M4-10: the fork is refused for that reason.
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.fork_info = ProcessForkInfo::from_modules(
            vec![
                LoadedModuleForkInfo {
                    path: "/bin/pie_app".into(),
                    soname: None,
                    flags: FI | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: Vec::new(),
                },
                LoadedModuleForkInfo {
                    path: "/lib/libplugin.so".into(),
                    soname: Some("libplugin.so".into()),
                    flags: FI | FFT | DMF,
                    is_riscv_aot: false,
                    dylink_table_slots: vec!["do_fork".into()],
                },
            ],
            true,
        );
    }
    for (entry, out) in call_all_fork_entries(&mut h) {
        assert_eq!(out, SyscallOutcome::err(Errno::Enosys), "{entry} must return ENOSYS");
        assert_state_running_and_no_fb(&h);
    }
    let logs = h.kernel.fork_refusals.records();
    assert_eq!(logs.len(), 8);
    for rec in logs.get(4..).unwrap_or_default() {
        assert_eq!(rec.reason, ForkRefusalReason::DyncallFramesNotSaved { dyncall_depth: 1 });
        assert_eq!(rec.fork_class, ForkClass::ReachableInstrumented);
        assert!(rec.to_string().contains("not supported yet"), "{rec}");
    }

    // Without a frame the same process forks.
    assert_eq!(h.kernel.leave_dyncall_frame(1), Ok(0));
    for (entry, out) in call_all_fork_entries(&mut h) {
        assert!(
            matches!(out, SyscallOutcome::Control(SyscallControl::Fork(_))),
            "{entry} should fork with no RV64 frame on the stack, got {out:?}"
        );
    }
}

#[test]
fn translated_riscv_executable_forks_without_allocating_frame_buffer() {
    let mut h = SyscallHarness::new();
    if let Some(p) = h.kernel.processes.get_mut(&1) {
        p.fork_info = ProcessForkInfo::static_module("/bin/rv64_app".into(), FI, true);
    }
    for (entry, out) in call_all_fork_entries(&mut h) {
        assert!(
            matches!(out, SyscallOutcome::Control(SyscallControl::Fork(_))),
            "{entry} should succeed for translated RV64 executable, got {out:?}"
        );
        assert_eq!(
            h.kernel.threads.get(&1).and_then(|t| t.frame_buf_addr),
            None,
            "{entry} must not allocate a frame buffer for translated RV64 executable"
        );
        assert_eq!(
            h.mem.read_u32(SyscallHarness::KB_ADDR.saturating_add(kernel_block::STATE_OFFSET)),
            Ok(kernel_block::STATE_UNWINDING),
        );
    }
}
