//! Calls from WebAssembly into AArch64 dynamic code: the kernel side of `submilli.dyncall_<sig>`
//! (`docs/abi.md` §12, `docs/arch.md` §8).

#![forbid(unsafe_code)]

mod a64;
mod a64_exec;
pub(crate) mod a64_profile;
mod bridge;
mod bus;
mod callout;
mod fork;
mod gate;
mod record;
mod signals;

use wasmtime::{Caller, FuncType, Val, ValType};

pub(crate) use self::a64::bind_elf as bind_a64_elf;
pub(crate) use self::a64::bind_resume as bind_a64_resume;
pub(crate) use self::a64_exec::bind as bind_a64_exec;
pub(crate) use self::gate::{GateModule, bind};

use self::bridge::Scalar;
pub(crate) use self::bus::GuestBus;
use crate::fault::HostTrap;
use crate::guest_mem::ProcMem;
use crate::os::Os;
use crate::state::StoreData;

/// Instructions the interpreter runs before this module looks at the time slice again. Small
/// enough that a slice ends on time, large enough that looking costs nothing.
const SLICE_BUDGET: u64 = 16_384;

/// What a call out or a system call takes from that budget. They cost far more time than an
/// instruction, and code that does nothing else must still come to the end of a budget: a
/// loop around an `svc` is preempted like any other (`docs/arch.md` §8.6).
const EXIT_COST: u64 = 256;

/// The thread a gate was called on. Its kernel block does not move while it lives.
#[derive(Clone, Copy)]
struct Task {
    pid: i32,
    tid: i32,
    /// The address of the kernel block, or 0 for a thread without one.
    kb: u64,
}

const fn scalar_of(ty: &ValType) -> Option<Scalar> {
    match ty {
        ValType::I32 => Some(Scalar::I32),
        ValType::I64 => Some(Scalar::I64),
        ValType::F32 => Some(Scalar::F32),
        ValType::F64 => Some(Scalar::F64),
        _ => None,
    }
}

/// The parameters and the result of a function of type `ty`, if the bridge can carry them:
/// scalars, and at most one result.
fn scalars(ty: &FuncType) -> Option<(Vec<Scalar>, Option<Scalar>)> {
    let params = ty.params().map(|p| scalar_of(&p)).collect::<Option<Vec<_>>>()?;
    let mut results = ty.results();
    let result = match (results.next(), results.next()) {
        (None, _) => None,
        (Some(only), None) => Some(scalar_of(&only)?),
        (Some(_), Some(_)) => return None,
    };
    Some((params, result))
}

/// The bits of a WebAssembly value, in the low end of a `u64`.
fn bits_of(val: &Val) -> u64 {
    match val {
        Val::I32(v) => u64::from(v.cast_unsigned()),
        Val::I64(v) => v.cast_unsigned(),
        Val::F32(bits) => u64::from(*bits),
        Val::F64(bits) => *bits,
        _ => 0,
    }
}

fn val_of(scalar: Scalar, bits: u64) -> Val {
    // The bridge leaves a 32-bit result in the low half and nothing above it.
    let low = u32::try_from(bits & 0xffff_ffff).unwrap_or(0);
    match scalar {
        Scalar::I32 => Val::I32(low.cast_signed()),
        Scalar::I64 => Val::I64(bits.cast_signed()),
        Scalar::F32 => Val::F32(low),
        Scalar::F64 => Val::F64(bits),
    }
}

fn proc_mem<'a>(
    caller: &'a mut Caller<'_, StoreData>,
    os: &Os,
    pid: i32,
) -> Result<ProcMem<'a>, HostTrap> {
    let mem = os
        .process_memory(pid)
        .ok_or_else(|| HostTrap::KernelBug(format!("missing active memory for pid {pid}")))?;
    ProcMem::for_caller(caller, mem)
}

#[cfg(test)]
mod tests {
    use wasmtime::Engine;

    use super::*;

    #[test]
    fn a_function_is_bridged_if_it_takes_scalars_and_returns_at_most_one() {
        use ValType::{F32, F64, I32, I64, V128};
        let ty = |params: &[ValType], results: &[ValType]| {
            FuncType::new(&Engine::default(), params.iter().cloned(), results.iter().cloned())
        };
        assert_eq!(scalars(&ty(&[], &[])), Some((Vec::new(), None)));
        assert_eq!(
            scalars(&ty(&[I32, F64, I64, F32], &[F32])),
            Some((vec![Scalar::I32, Scalar::F64, Scalar::I64, Scalar::F32], Some(Scalar::F32)))
        );
        assert_eq!(scalars(&ty(&[V128], &[])), None);
        assert_eq!(scalars(&ty(&[ValType::FUNCREF], &[])), None);
        assert_eq!(scalars(&ty(&[], &[I64, I64])), None);
    }
}
