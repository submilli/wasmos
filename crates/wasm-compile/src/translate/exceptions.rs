//! `throw`, `throw_ref` and `try_table` (`docs/wasm-engine.md` §7.6).
//!
//! A `try_table` has one block that every exception raised inside it comes to, its
//! *landing*: a `throw` of this function jumps there, and a call inside the `try_table` is
//! a `try_call` whose handler it is ([`FuncEnv::landing`], `env/calls.rs`). The landing
//! goes through the clauses in order, each a comparison of the exception's tag with the
//! instance's, and what no clause takes goes on to the landing of the `try_table` around
//! this one, or out of the function. So matching is compiled code, and the runtime only
//! ever looks for the nearest call that has a handler.
//!
//! A reference to an exception cannot leave the function (`ModuleDesc::restriction`), so
//! what the function has of them is in its locals and on its stack. A clause that gives
//! the code a reference tells the runtime so, with the references the function still has,
//! and the runtime frees what the function held before and has no more.

use cranelift_codegen::ir::{InstBuilder, Value};
use wasmparser::{Catch, Operator, TryTable};

use super::Cx;
use crate::error::CompileError;
use crate::trap::TrapCode;

/// The most locals of a function that are listed where a clause takes a reference. With
/// more, what the function held before is kept until it returns.
const MAX_ROOTS: usize = 16;

/// One of the three instructions, in code that can be reached.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<(), CompileError> {
    match op {
        Operator::Throw { tag_index } => {
            let count = cx.env.tag_type(*tag_index)?.params().len();
            let values = cx.s.peekn(count)?.to_vec();
            let exn = cx.env.exception_new(&mut cx.b, *tag_index, &values)?;
            cx.s.popn(count)?;
            cx.env.raise(&mut cx.b, exn, cx.env.landing)?;
            cx.s.reachable = false;
        }
        Operator::ThrowRef => {
            let exn = cx.s.pop1()?;
            cx.b.ins().trapz(exn, TrapCode::NullException.to_ir());
            cx.env.raise(&mut cx.b, exn, cx.env.landing)?;
            cx.s.reachable = false;
        }
        Operator::TryTable { try_table } => open(cx, try_table)?,
        _ => return Err(CompileError::Internal("not an exception instruction")),
    }
    Ok(())
}

/// `try_table`: its landing first, which is code of the context around it, then its body
/// as a block.
fn open(cx: &mut Cx<'_, '_>, table: &TryTable) -> Result<(), CompileError> {
    let (params, results) = cx.env.block_type(table.ty)?;
    let outer = cx.env.landing;
    let landing = cx.b.create_block();
    cx.b.set_cold_block(landing);
    let exn = cx.b.append_block_param(landing, cx.env.ptr);
    // The code before ends here, so that the landing can be written now, while the
    // labels of its clauses are the ones on the control stack.
    let body = cx.b.create_block();
    cx.b.ins().jump(body, &[]);
    cx.b.seal_block(body);

    cx.b.switch_to_block(landing);
    clauses(cx, &table.catches, exn)?;

    cx.b.switch_to_block(body);
    let next = cx.block_with_params(&results);
    cx.s.push_try_table(next, params.len(), results.len(), landing, outer);
    cx.env.landing = Some(landing);
    Ok(())
}

/// The landing of a `try_table`: the exception at `exn` against each clause in order.
fn clauses(cx: &mut Cx<'_, '_>, catches: &[Catch], exn: Value) -> Result<(), CompileError> {
    for catch in catches {
        let (tag, label, by_reference) = match *catch {
            Catch::One { tag, label } => (Some(tag), label, false),
            Catch::OneRef { tag, label } => (Some(tag), label, true),
            Catch::All { label } => (None, label, false),
            Catch::AllRef { label } => (None, label, true),
        };
        let mut values = Vec::new();
        let miss = match tag {
            Some(tag) => {
                let same = cx.env.exception_is(&mut cx.b, exn, tag)?;
                let (hit, miss) = (cx.b.create_block(), cx.b.create_block());
                cx.b.ins().brif(same, hit, &[], miss, &[]);
                cx.b.seal_block(hit);
                cx.b.seal_block(miss);
                cx.b.switch_to_block(hit);
                values = cx.env.exception_values(&mut cx.b, exn, tag)?;
                Some(miss)
            }
            None => None,
        };
        if by_reference {
            hold(cx, exn, label)?;
            values.push(exn);
        }
        let frame = cx.s.frame_mut(label)?;
        frame.set_branched_to_exit();
        let destination = frame.br_destination();
        cx.set_block_params(destination, &values)?;
        cx.b.ins().jump(destination, &[]);
        match miss {
            Some(miss) => cx.b.switch_to_block(miss),
            // It takes every exception: no clause after it is ever tried.
            None => return Ok(()),
        }
    }
    cx.env.raise(&mut cx.b, exn, cx.env.landing)
}

/// A clause is about to give the code at `label` a reference to the exception at `exn`.
///
/// What the function has of such references after the branch is its locals of that type
/// and what the stack holds below the label. The locals are listed for the runtime. The
/// stack is not: a word there is not known to be a reference or a number, so if it has
/// one of that size the runtime is told nothing, and frees nothing of this frame's.
fn hold(cx: &mut Cx<'_, '_>, exn: Value, label: u32) -> Result<(), CompileError> {
    let below = cx.s.frame_mut(label)?.base();
    let kept = cx.s.values.get(..below).unwrap_or(&cx.s.values);
    let ptr = cx.env.ptr;
    let unknown = kept.iter().any(|value| cx.b.func.dfg.value_type(*value) == ptr);
    if unknown || cx.exn_locals.len() > MAX_ROOTS {
        return cx.env.exception_hold(&mut cx.b, exn, None);
    }
    let roots: Vec<Value> = cx.exn_locals.iter().map(|local| cx.b.use_var(*local)).collect();
    cx.env.exception_hold(&mut cx.b, exn, Some(&roots))
}
