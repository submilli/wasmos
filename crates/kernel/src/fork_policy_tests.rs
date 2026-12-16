//! Unit tests of the fork classes and refusal log (`fork_policy.rs`).

use super::*;

const FI: u32 = TargetHeader::FLAG_FORK_INSTRUMENTED;
const DMF: u32 = TargetHeader::FLAG_DYNCALL_MAY_FORK;
const FFT: u32 = TargetHeader::FLAG_FORK_FROM_TABLE;

#[test]
fn static_and_aarch64_aot_modules_classify_per_arch_8_7() {
    let cannot = ProcessForkInfo::static_module("/bin/true".into(), 0);
    assert_eq!(cannot.class, ForkClass::CannotFork);
    assert_eq!(cannot.class.as_str(), "cannot fork");
    assert!(!cannot.any_fork_instrumented);

    let not_reach = ProcessForkInfo::static_module("/bin/forker".into(), FI);
    assert_eq!(not_reach.class, ForkClass::NotReachableFromDynamic);
    assert_eq!(not_reach.class.as_str(), "fork not reachable from dynamic code");

    let a64 = ProcessForkInfo::static_module("/bin/a64_app".into(), FI).translated_from_aarch64(true);
    assert!(a64.is_aarch64_aot && a64.is_translated());
    assert_eq!(a64.class, ForkClass::NotReachableFromDynamic);
    assert!(a64.modules.first().is_some_and(|m| m.is_aarch64_aot));
    assert!(!ProcessForkInfo::static_module("/bin/app".into(), FI).is_translated());

    let reach_uninst = ProcessForkInfo::static_module("/bin/busybox".into(), FI | FFT);
    assert_eq!(reach_uninst.class, ForkClass::ReachableNotInstrumented);
    assert_eq!(reach_uninst.class.as_str(), "reachable, not instrumented");
    assert_eq!(reach_uninst.modules_without_dyncall_flag(), vec!["/bin/busybox"]);
    assert_eq!(reach_uninst.fork_from_table_modules(), vec!["/bin/busybox"]);

    let reach_inst =
        ProcessForkInfo::static_module("/bin/python".into(), FI | FFT | DMF);
    assert_eq!(reach_inst.class, ForkClass::ReachableInstrumented);
    assert_eq!(reach_inst.class.as_str(), "reachable, instrumented");
    assert!(reach_inst.modules_without_dyncall_flag().is_empty());
}

/// The program (`/bin/...`) or a library with `flags` and, for `slot`, one table slot the
/// dynamic linker gave a function of it.
fn module(path: &str, flags: u32, slot: Option<&str>) -> LoadedModuleForkInfo {
    LoadedModuleForkInfo {
        path: path.into(),
        soname: path.strip_prefix("/lib/").map(Into::into),
        flags,
        is_aarch64_aot: false,
        dylink_table_slots: slot.map(Into::into).into_iter().collect(),
    }
}

#[test]
fn dynamic_linker_table_slots_combine_with_fork_from_table_and_dyncall_flags() {
    // Non-forking library getting a table slot does not promote the process to reachable.
    let benign = ProcessForkInfo::from_modules(
        vec![
            module("/bin/app", FI, None),
            module("/lib/libmath.so", 0, Some("sin")),
        ],
        true,
    );
    assert_eq!(benign.class, ForkClass::NotReachableFromDynamic);
    assert!(benign.fork_from_table_modules().is_empty());

    // A `FORK_INSTRUMENTED` library with `FORK_FROM_TABLE == 0` that gets a dynamic-linker
    // table slot promotes the process to reachable.
    let promoted = ProcessForkInfo::from_modules(
        vec![
            module("/bin/app", FI | DMF, None),
            module("/lib/libc.so", FI, Some("fork")),
        ],
        true,
    );
    assert_eq!(promoted.class, ForkClass::ReachableNotInstrumented);
    assert_eq!(promoted.fork_from_table_modules(), vec!["/lib/libc.so"]);
    assert_eq!(promoted.modules_without_dyncall_flag(), vec!["/lib/libc.so"]);

    // Once every loaded module carries `DYNCALL_MAY_FORK`, it becomes `ReachableInstrumented`.
    let all_dmf = ProcessForkInfo::from_modules(
        vec![
            module("/bin/app", FI | DMF, None),
            module("/lib/libc.so", FI | DMF, Some("fork")),
        ],
        true,
    );
    assert_eq!(all_dmf.class, ForkClass::ReachableInstrumented);
    assert!(all_dmf.all_dyncall_may_fork);
}

#[test]
fn refusal_log_is_bounded_and_formats_module_names() {
    let mut log = ForkRefusalLog::new();
    for i in 0..MAX_FORK_REFUSALS_PER_OS.saturating_add(4) {
        log.push(ForkRefusalRecord {
            pid: i32::try_from(i.saturating_add(1)).unwrap_or(1),
            tid: 1,
            exe_path: "/bin/app".into(),
            reason: ForkRefusalReason::DyncallWithoutFlag { dyncall_depth: 2 },
            fork_class: ForkClass::ReachableNotInstrumented,
            modules: vec!["/lib/libfoo.so".into()],
            fork_from_table_modules: vec!["/lib/libc.so".into()],
        });
    }
    assert_eq!(log.records().len(), MAX_FORK_REFUSALS_PER_OS);
    assert_eq!(log.dropped(), 4);
    let rendered = log.records().first().map(ToString::to_string).unwrap_or_default();
    assert!(rendered.contains("fork refused (ENOSYS)"));
    assert!(rendered.contains("depth=2"));
    assert!(rendered.contains("/lib/libfoo.so"));
    assert!(rendered.contains("FORK_FROM_TABLE: /lib/libc.so"));
}
