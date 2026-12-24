//! Unit tests for AArch64 own-code reporting, sidecar metadata, and formatting.

use super::*;

#[test]
fn sidecar_round_trips_every_reason_and_skip_counts() {
    let mut skips = SkipCounts::default();
    skips.add(Skip::IcIvau, 2);
    skips.add(Skip::SysReg, 4);
    skips.add(Skip::ExclusiveWindow, 7);
    skips.add(Skip::LseAtomics, 3);

    let cases = [
        A64NativeInfo {
            reason: None,
            functions: 120,
            compiled_functions: 3,
            blocks_built: 1000,
            blocks_left: 16,
            skip_reasons: skips,
            framed: 80,
            borrowing: 5,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Host(A64HostReason::NotArm64)),
            functions: 12,
            compiled_functions: 12,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Host(A64HostReason::DisabledByEnv)),
            functions: 12,
            compiled_functions: 12,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::ObjectWithoutAddress),
            functions: 9,
            compiled_functions: 9,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::AddressSpace { bits: 48 })),
            functions: 5,
            compiled_functions: 5,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::NoCode)),
            functions: 0,
            compiled_functions: 0,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::TableTooLarge {
                bytes: 300 << 20,
            })),
            functions: 100,
            compiled_functions: 100,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::TooManySpans { count: 33 })),
            functions: 100,
            compiled_functions: 100,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::OutsideAddressSpace {
                end: 1 << 40,
                bits: 38,
            })),
            functions: 10,
            compiled_functions: 10,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::Emit(EmitError::Fixup))),
            functions: 40,
            compiled_functions: 40,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
        A64NativeInfo {
            reason: Some(A64CompiledReason::Translator(NotBuilt::Verifier(Refused {
                at: 42,
                why: Why::Access,
            }))),
            functions: 40,
            compiled_functions: 40,
            blocks_built: 0,
            blocks_left: 0,
            skip_reasons: SkipCounts::default(),
            framed: 0,
            borrowing: 0,
        },
    ];

    for info in cases {
        let encoded = encode_sidecar(&info);
        assert_eq!(decode_sidecar(&encoded), Some(info), "encoded: {encoded}");
    }
}

#[test]
fn formats_log_lines_and_verifier_warnings() {
    let mut skips = SkipCounts::default();
    skips.add(Skip::SysReg, 6);
    let own = A64NativeInfo {
        reason: None,
        functions: 2699,
        compiled_functions: 9,
        blocks_built: 80850,
        blocks_left: 5,
        skip_reasons: skips,
        framed: 1800,
        borrowing: 12,
    };
    assert_eq!(
        own.format_log_line("/usr/bin/go"),
        "wasmos: a64-native /usr/bin/go: own blocks=80850/80855 left=5 functions=2699 compiled=9 skips=sysreg=6"
    );
    assert_eq!(own.format_verifier_warning("/usr/bin/go"), None);

    let refused = A64NativeInfo {
        reason: Some(A64CompiledReason::Translator(NotBuilt::Verifier(Refused {
            at: 77,
            why: Why::Instruction,
        }))),
        functions: 10,
        compiled_functions: 10,
        blocks_built: 0,
        blocks_left: 0,
        skip_reasons: SkipCounts::default(),
        framed: 0,
        borrowing: 0,
    };
    assert_eq!(
        refused.format_log_line("/bin/bad"),
        "wasmos: a64-native /bin/bad: compiled reason=\"verifier refused at word 77 (instruction)\" functions=10 compiled=10"
    );
    let warning = refused.format_verifier_warning("/bin/bad");
    assert_eq!(
        warning.as_deref(),
        Some(
            "wasmos: warning: a64-native /bin/bad: verifier refused at word 77 (instruction); \
             falling back to compiled code (functions=10 compiled=10)"
        )
    );
}

#[test]
fn parse_log_target_handles_off_stderr_and_paths() {
    use std::ffi::OsStr;
    for off in [None, Some(""), Some("0"), Some("off"), Some("FALSE"), Some("  ")] {
        assert!(matches!(parse_log_target(off.map(OsStr::new)), LogTarget::Off), "{off:?}");
    }
    for err in ["1", "true", "YES", "stderr", " STDERR "] {
        assert!(matches!(parse_log_target(Some(OsStr::new(err))), LogTarget::Stderr), "{err:?}");
    }
    match parse_log_target(Some(OsStr::new("/tmp/a64.log"))) {
        LogTarget::File(path) => assert_eq!(path, PathBuf::from("/tmp/a64.log")),
        _ => panic!("expected LogTarget::File"),
    }
}

#[test]
fn current_host_reason_updates_cached_host_reason_only() {
    let base = A64NativeInfo {
        reason: Some(A64CompiledReason::Host(A64HostReason::NotArm64)),
        functions: 10,
        compiled_functions: 10,
        blocks_built: 0,
        blocks_left: 0,
        skip_reasons: SkipCounts::default(),
        framed: 0,
        borrowing: 0,
    };
    let updated = base.with_current_host_reason(Some(A64HostReason::DisabledByEnv));
    assert_eq!(updated.reason, Some(A64CompiledReason::Host(A64HostReason::DisabledByEnv)));

    let verifier = A64NativeInfo {
        reason: Some(A64CompiledReason::Translator(NotBuilt::Verifier(Refused {
            at: 5,
            why: Why::Access,
        }))),
        ..base
    };
    assert_eq!(verifier.with_current_host_reason(Some(A64HostReason::DisabledByEnv)), verifier);

    let own = A64NativeInfo { reason: None, ..base };
    assert_eq!(own.with_current_host_reason(Some(A64HostReason::DisabledByEnv)), own);
}
