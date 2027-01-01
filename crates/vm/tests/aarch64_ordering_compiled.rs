//! Multi-vCPU AArch64 memory-ordering litmus tests through Cranelift-compiled executables,
//! the interpreter, and Cranelift-translated regions (`WASMOS_A64_NATIVE=0`, `SUB-2926`).

#![allow(clippy::panic)]

mod a64_ordering;
mod support;

use a64_ordering::{
    BarrierKind, ExecPath, assert_ordered_alignment_on_path, make_parallel_host,
    message_passing_worker, run_litmus, store_buffering_worker,
};

fn host() -> std::sync::Arc<wasmos_vm::Host> {
    support::a64_compiled();
    make_parallel_host()
}

#[test]
fn message_passing_holds_across_compiled_code_interpreter_and_cranelift_regions() {
    let h = host();
    for (path, iters) in [
        (ExecPath::Executable, 200_000),
        (ExecPath::Region, 200_000),
        (ExecPath::Interpreter, 25_000),
    ] {
        for kind in [BarrierKind::AcqRel, BarrierKind::Ldapr, BarrierKind::Dmb, BarrierKind::Dsb] {
            let violations = run_litmus(&h, &message_passing_worker(iters, kind), path);
            assert_eq!(violations, 0, "MP {kind:?} on {path:?} saw {violations} ordering violations");
        }
    }
}

#[test]
fn store_buffering_holds_across_compiled_code_interpreter_and_cranelift_regions() {
    let h = host();
    for (path, iters) in [
        (ExecPath::Executable, 80_000),
        (ExecPath::Region, 80_000),
        (ExecPath::Interpreter, 15_000),
    ] {
        for kind in [BarrierKind::AcqRel, BarrierKind::Dmb, BarrierKind::Dsb] {
            let violations = run_litmus(&h, &store_buffering_worker(iters, kind), path);
            assert_eq!(violations, 0, "SB {kind:?} on {path:?} saw {violations} ordering violations");
        }
    }
}

#[test]
fn misaligned_ordered_accesses_raise_sigbus_across_compiled_code_interpreter_and_cranelift_regions() {
    let h = host();
    for path in [ExecPath::Executable, ExecPath::Interpreter, ExecPath::Region] {
        assert_ordered_alignment_on_path(&h, path, false);
    }
}
