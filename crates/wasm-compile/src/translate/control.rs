//! Control instructions: blocks, loops, conditionals and branches.
//!
//! Ported from upstream's `code_translator.rs`. A construct that opens pushes a frame with the
//! block its end will be; `end` pops the frame and continues there. Values cross between
//! blocks in variables, which Cranelift turns into block parameters where they are needed.
//! Code after an instruction that does not continue is not translated at all: only the frames
//! are kept in step, by [`unreachable_operator`].

use std::collections::HashMap;

use cranelift_codegen::ir::{self, InstBuilder, JumpTableData};
use cranelift_codegen::packed_option::ReservedValue;
use wasmparser::{BrTable, Operator};

use super::stack::{ElseData, Frame};
use super::Cx;
use crate::error::CompileError;
use crate::trap::TrapCode;

/// The most targets a `br_table` may have. Upstream's limit; a table costs a block a target.
const MAX_BR_TABLE_TARGETS: u32 = 65_520;

const NOT_AN_IF: CompileError = CompileError::Internal("an `else` outside an `if`");

/// One control instruction, in code that can be reached.
pub(super) fn operator(cx: &mut Cx<'_, '_>, op: &Operator<'_>) -> Result<(), CompileError> {
    match op {
        Operator::Unreachable => {
            cx.b.ins().trap(TrapCode::Unreachable.to_ir());
            cx.s.reachable = false;
        }
        Operator::Block { blockty } => {
            let (params, results) = cx.env.block_type(*blockty)?;
            let next = cx.block_with_params(&results);
            cx.s.push_block(next, params.len(), results.len());
        }
        Operator::Loop { blockty } => {
            let (params, results) = cx.env.block_type(*blockty)?;
            let body = cx.block_with_params(&params);
            let next = cx.block_with_params(&results);
            cx.jump_with_top(body, params.len())?;
            cx.s.push_loop(body, next, params.len(), results.len());
            cx.s.popn(params.len())?;
            cx.b.switch_to_block(body);
            cx.push_block_params(body);
            cx.env.safepoint(&mut cx.b, cx.poll)?;
        }
        Operator::If { blockty } => open_if(cx, *blockty)?,
        Operator::Else => else_(cx)?,
        Operator::End => end(cx)?,
        Operator::Br { relative_depth } => {
            let frame = cx.s.frame_mut(*relative_depth)?;
            frame.set_branched_to_exit();
            let (arity, destination) = (frame.br_arity(), frame.br_destination());
            cx.jump_with_top(destination, arity)?;
            cx.s.popn(arity)?;
            cx.s.reachable = false;
        }
        Operator::BrIf { relative_depth } => {
            let cond = cx.s.pop1()?;
            let frame = cx.s.frame_mut(*relative_depth)?;
            // The values the branch carries stay on the stack for the code that follows.
            frame.set_branched_to_exit();
            let (arity, destination) = (frame.br_arity(), frame.br_destination());
            let values = cx.s.peekn(arity)?.to_vec();
            let next = cx.b.create_block();
            cx.brif(cond, destination, &values, next, &[])?;
            cx.b.seal_block(next);
            cx.b.switch_to_block(next);
        }
        Operator::BrTable { targets } => br_table(cx, targets)?,
        Operator::Return => {
            let results = cx.s.function_frame()?.results();
            let values = cx.s.peekn(results)?.to_vec();
            cx.env.emit_return(&mut cx.b, &values)?;
            cx.s.popn(results)?;
            cx.s.reachable = false;
        }
        _ => return Err(CompileError::Internal("not a control instruction")),
    }
    Ok(())
}

fn open_if(cx: &mut Cx<'_, '_>, block_type: wasmparser::BlockType) -> Result<(), CompileError> {
    let cond = cx.s.pop1()?;
    let consequent = cx.b.create_block();
    let (params, results) = cx.env.block_type(block_type)?;
    let destination = cx.block_with_params(&results);
    let else_data = if params == results {
        // It may have no `else`. Then the false edge goes straight to the end, carrying the
        // parameters as the results. An `else`, if one turns up, redirects the edge.
        let values = cx.s.peekn(params.len())?.to_vec();
        let branch = cx.brif(cond, consequent, &[], destination, &values)?;
        ElseData::NoElse { branch, placeholder: destination }
    } else {
        // It must have an `else`; there is no other way to make the results.
        let block = cx.b.create_block();
        cx.brif(cond, consequent, &[], block, &[])?;
        cx.b.seal_block(block);
        ElseData::WithElse { block }
    };
    cx.b.seal_block(consequent);
    cx.b.switch_to_block(consequent);
    cx.s.push_if(destination, else_data, params.len(), results.len(), block_type)
}

/// `else`, whether the consequent's end can be reached or not.
fn else_(cx: &mut Cx<'_, '_>) -> Result<(), CompileError> {
    let consequent_reachable = cx.s.reachable;
    let frame = cx.s.top_mut()?;
    let Frame::If {
        else_data,
        head_is_reachable,
        consequent_ends_reachable,
        results,
        block_type,
        destination,
        ..
    } = frame
    else {
        return Err(NOT_AN_IF);
    };
    *consequent_ends_reachable = Some(consequent_reachable);
    let (else_data, head_is_reachable, results, block_type, destination) =
        (*else_data, *head_is_reachable, *results, *block_type, *destination);
    let else_stack_size = frame.else_stack_size();
    if !head_is_reachable {
        // The whole `if` cannot be reached; neither can its `else`.
        return Ok(());
    }

    // The consequent hands its results to the end, if its own end can be reached.
    if consequent_reachable {
        cx.jump_with_top(destination, results)?;
    }
    // The `else` starts from the parameters, which `push_if` kept a copy of.
    cx.s.values.truncate(else_stack_size);

    let block = match else_data {
        ElseData::NoElse { branch, placeholder } => {
            let (params, _) = cx.env.block_type(block_type)?;
            if params.len() != results {
                return Err(CompileError::Internal("an `if` without `else` of unequal types"));
            }
            let block = cx.b.create_block();
            cx.b.change_jump_destination(branch, placeholder, block);
            cx.b.seal_block(block);
            block
        }
        ElseData::WithElse { block } => block,
        ElseData::Unreachable => return Err(NOT_AN_IF),
    };
    cx.b.switch_to_block(block);
    cx.s.reachable = true;
    Ok(())
}

/// The frame that was just closed may have been a `try_table`: nothing more comes to its
/// landing, and the code after it is in what was around it.
fn close_try_table(cx: &mut Cx<'_, '_>) {
    if let Some(landing) = cx.s.pop_landing() {
        cx.b.seal_block(landing.block);
        cx.env.landing = landing.outer;
    }
}

/// `end` in code that can be reached.
fn end(cx: &mut Cx<'_, '_>) -> Result<(), CompileError> {
    let frame = cx.s.pop_frame()?;
    close_try_table(cx);
    let next = frame.following_code();
    cx.jump_with_top(next, frame.results())?;
    cx.b.switch_to_block(next);
    cx.b.seal_block(next);
    if let Frame::Loop { header, .. } = frame {
        cx.b.seal_block(header);
    }
    cx.s.values.truncate(frame.end_stack_size());
    cx.push_block_params(next);
    Ok(())
}

fn br_table(cx: &mut Cx<'_, '_>, targets: &BrTable<'_>) -> Result<(), CompileError> {
    if targets.len() > MAX_BR_TABLE_TARGETS {
        return Err(CompileError::TooLarge("a `br_table`"));
    }
    let default = targets.default();
    let mut depths = Vec::new();
    for depth in targets.targets() {
        depths.push(depth.map_err(|e| CompileError::malformed(&e))?);
    }
    // Validation made every target take the same number of values.
    let arity = cx.s.frame_mut(default)?.br_arity();
    let index = cx.s.pop1()?;

    let destination = |cx: &mut Cx<'_, '_>, depth: u32| -> Result<ir::Block, CompileError> {
        let frame = cx.s.frame_mut(depth)?;
        frame.set_branched_to_exit();
        Ok(frame.br_destination())
    };

    if arity == 0 {
        let mut calls = Vec::with_capacity(depths.len());
        for depth in &depths {
            let block = destination(cx, *depth)?;
            calls.push(cx.b.func.dfg.block_call(block, &[]));
        }
        let block = destination(cx, default)?;
        let default = cx.b.func.dfg.block_call(block, &[]);
        let table = cx.b.create_jump_table(JumpTableData::new(default, &calls));
        cx.b.ins().br_table(index, table);
    } else {
        // A jump table's entries carry no values, so each distinct target gets a block of
        // its own that hands the values over and jumps on.
        let mut stubs: Vec<(u32, ir::Block)> = Vec::new();
        let mut by_depth: HashMap<u32, ir::Block> = HashMap::new();
        let mut stub = |cx: &mut Cx<'_, '_>, depth: u32| -> ir::Block {
            *by_depth.entry(depth).or_insert_with(|| {
                let block = cx.b.create_block();
                stubs.push((depth, block));
                block
            })
        };
        let mut calls = Vec::with_capacity(depths.len());
        for depth in &depths {
            let block = stub(cx, *depth);
            calls.push(cx.b.func.dfg.block_call(block, &[]));
        }
        let block = stub(cx, default);
        let default = cx.b.func.dfg.block_call(block, &[]);
        let table = cx.b.create_jump_table(JumpTableData::new(default, &calls));
        cx.b.ins().br_table(index, table);
        for (depth, block) in stubs {
            cx.b.switch_to_block(block);
            cx.b.seal_block(block);
            let real = destination(cx, depth)?;
            cx.jump_with_top(real, arity)?;
        }
        cx.s.popn(arity)?;
    }
    cx.s.reachable = false;
    Ok(())
}

/// An instruction in code that cannot be reached. Nothing is emitted; the control stack
/// follows the nesting, and a construct's end becomes reachable again if something branched
/// to it.
pub(super) fn unreachable_operator(
    cx: &mut Cx<'_, '_>,
    op: &Operator<'_>,
) -> Result<(), CompileError> {
    match op {
        Operator::If { blockty } => {
            // No blocks exist for it; the frame only counts the nesting.
            cx.s.push_if(ir::Block::reserved_value(), ElseData::Unreachable, 0, 0, *blockty)?;
        }
        Operator::Loop { .. } | Operator::Block { .. } | Operator::TryTable { .. } => {
            cx.s.push_block(ir::Block::reserved_value(), 0, 0);
        }
        Operator::Else => else_(cx)?,
        Operator::End => {
            let frame = cx.s.pop_frame()?;
            close_try_table(cx);
            cx.s.values.truncate(frame.end_stack_size());
            let reachable_anyway = match frame {
                Frame::Loop { header, .. } => {
                    // The loop was opened in reachable code, so its header is a real block.
                    cx.b.seal_block(header);
                    false
                }
                // No `else`: the false edge of the `if` reaches the end.
                Frame::If { head_is_reachable, consequent_ends_reachable: None, .. } => {
                    head_is_reachable
                }
                // This is the end of the `else`, which cannot be reached; the end of the
                // consequent may have been.
                Frame::If {
                    head_is_reachable,
                    consequent_ends_reachable: Some(consequent),
                    ..
                } => head_is_reachable && consequent,
                Frame::Block { .. } => false,
            };
            if frame.exit_is_branched_to() || reachable_anyway {
                let next = frame.following_code();
                cx.b.switch_to_block(next);
                cx.b.seal_block(next);
                cx.push_block_params(next);
                cx.s.reachable = true;
            }
        }
        _ => {}
    }
    Ok(())
}
