//! Multi-vCPU AArch64 memory-ordering litmus tests through arm64 own-code executables
//! (`native/`) and arm64 own-code regions (`native/region*.rs`) (`WASMOS_A64_NATIVE=1`, `SUB-2926`).

#![allow(clippy::panic)]

mod a64_ordering;
mod support;

use std::sync::Once;

use a64_ordering::{
    BarrierKind, ExecPath, assert_ordered_alignment_on_path, make_parallel_host,
    message_passing_worker, run_litmus, store_buffering_worker,
};

fn host() -> std::sync::Arc<wasmos_vm::Host> {
    static ASKED: Once = Once::new();
    ASKED.call_once(|| std::env::set_var(wasmos_vm::A64_NATIVE_ENV, "1"));
    make_parallel_host()
}

#[test]
fn message_passing_holds_in_own_code_and_own_code_regions() {
    let h = host();
    for path in [ExecPath::Executable, ExecPath::Region] {
        for kind in [BarrierKind::AcqRel, BarrierKind::Ldapr, BarrierKind::Dmb, BarrierKind::Dsb] {
            let violations = run_litmus(&h, &message_passing_worker(200_000, kind), path);
            assert_eq!(violations, 0, "MP {kind:?} on {path:?} saw {violations} ordering violations");
        }
    }
}

#[test]
fn store_buffering_holds_in_own_code_and_own_code_regions() {
    let h = host();
    for path in [ExecPath::Executable, ExecPath::Region] {
        for kind in [BarrierKind::AcqRel, BarrierKind::Dmb, BarrierKind::Dsb] {
            let violations = run_litmus(&h, &store_buffering_worker(80_000, kind), path);
            assert_eq!(violations, 0, "SB {kind:?} on {path:?} saw {violations} ordering violations");
        }
    }
}

#[test]
fn misaligned_ordered_accesses_raise_sigbus_in_own_code_and_own_code_regions() {
    let h = host();
    for path in [ExecPath::Executable, ExecPath::Region] {
        assert_ordered_alignment_on_path(&h, path, true);
    }
}
