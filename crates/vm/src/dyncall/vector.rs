//! The vector unit of a translated RISC-V executable (`docs/abi.md` §16.9).
//!
//! Translated code keeps the integer and floating-point registers in globals; the vector
//! registers it keeps in its memory, in the layout of [`Vregs::to_bytes`], at the address in
//! its `rv64.vstate` global. Each vector instruction, and each access of a vector CSR, is a
//! call of `submilli.__rv64_vector(state, word, x1, x2, f1)`: the state's address, the
//! instruction, and the scalar registers it may read. This executes it on the same vector
//! unit the interpreter has (`wasmos_rv64::vector`), over the process memory with its
//! permissions, and returns the scalar the instruction writes.
//!
//! The state is read and written through the permission table like any memory, and made
//! valid when read: the program can write anything there.

#![forbid(unsafe_code)]

use wasmos_kernel::mem::GuestMem;
use wasmos_kernel::signal::{SIGILL, SIGSEGV};
use wasmos_rv64::decode::{decode, Op};
use wasmos_rv64::vector::{Scalars, VFault, Vregs};
use wasmtime::{Caller, Func, Store};

use super::bus::GuestBus;
use super::{fault, proc_mem};
use crate::state::{StoreData, caller_task};

/// The function `submilli.__rv64_vector` is bound to in `store`.
pub(crate) fn bind(store: &mut Store<StoreData>) -> Func {
    Func::wrap(store, vector)
}

fn vector(
    mut caller: Caller<'_, StoreData>,
    state: i64,
    word: i32,
    x1: i64,
    x2: i64,
    f1: i64,
) -> wasmtime::Result<i64> {
    let (os, pid, _) = caller_task(&caller);
    let state = state.cast_unsigned();
    let refused = |verb: &str| fault(SIGSEGV, Some(state), format!("vector state at {state:#x}: {verb} refused"));
    let mut bytes = [0_u8; Vregs::STATE_BYTES];
    proc_mem(&mut caller, &os, pid)?.read_into(state, &mut bytes).map_err(|_| refused("load"))?;
    let mut vregs = Vregs::from_bytes(&bytes);

    let word = word.cast_unsigned();
    let illegal = || fault(SIGILL, None, format!("illegal vector instruction {word:#010x}"));
    let inst = decode(&word.to_le_bytes()).ok_or_else(illegal)?;
    let (x1, x2) = (x1.cast_unsigned(), x2.cast_unsigned());
    let out = match inst.op {
        Op::Csrrw | Op::Csrrs | Op::Csrrc | Op::Csrrwi | Op::Csrrsi | Op::Csrrci => {
            vregs.csr(inst.imm, inst.op, x1, inst.csr_writes()).ok_or_else(illegal)?
        }
        _ => {
            let scalars = Scalars { x1, x2, f1: f1.cast_unsigned() };
            let mut bus = GuestBus::new(proc_mem(&mut caller, &os, pid)?, &*os.clock);
            vregs.execute(&inst, scalars, &mut bus).map_err(|e| match e {
                VFault::Illegal => illegal(),
                VFault::Load { addr } => fault(SIGSEGV, Some(addr), format!("vector load at {addr:#x} refused")),
                VFault::Store { addr } => fault(SIGSEGV, Some(addr), format!("vector store at {addr:#x} refused")),
            })?
        }
    };
    proc_mem(&mut caller, &os, pid)?.write_bytes(state, &vregs.to_bytes()).map_err(|_| refused("store"))?;
    Ok(out.cast_signed())
}
