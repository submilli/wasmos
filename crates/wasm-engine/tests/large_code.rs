//! A module with more code than an arm64 call reaches (128 MiB either way): compiled,
//! linked, published and run (`docs/wasm-engine.md` §5.2, §5.3). Most of it is never run.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use wasmos_wasm_engine::cranelift_codegen::ir::InstBuilder;
use wasmos_wasm_engine::{
    BodyCx, CompileError, Config, Engine, FuncType, FunctionSource, Instance, MachineCode,
    MachineCx, Module, Store, Thread, Val, ValType,
};

/// The size of the largest module we know of: 448 MiB, in bodies of 8 MiB.
const FILLERS: u32 = 56;
const FILLER: usize = 8 << 20;

const FIRST: u32 = 0;
const SECOND: u32 = 1;
const MIDDLE: u32 = 2 + FILLERS / 2;
const LAST: u32 = 3 + FILLERS;

/// Four small functions at the start, in the middle and at the end, and between them bodies
/// of instructions that trap.
struct Large;

impl FunctionSource for Large {
    fn machine_code(&self, func: u32, _: &MachineCx<'_>) -> Result<Option<MachineCode>, CompileError> {
        if [FIRST, SECOND, MIDDLE, LAST].contains(&func) {
            return Ok(None);
        }
        // `brk #0` or `int3`.
        let trap: &[u8] = if cfg!(target_arch = "aarch64") { &[0, 0, 0x20, 0xd4] } else { &[0xcc; 4] };
        Ok(Some(MachineCode { bytes: trap.repeat(FILLER / 4), ..MachineCode::default() }))
    }

    fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        let p = cx.params().to_vec();
        match func {
            // From the first function to the last and to the middle, and back.
            FIRST => {
                let last = cx.call(LAST, &p)?;
                let middle = cx.call(MIDDLE, &last)?;
                cx.return_(&middle)
            }
            SECOND => {
                let more = cx.builder.ins().iadd_imm_s(p[0], 5);
                cx.return_(&[more])
            }
            MIDDLE => {
                let twice = cx.builder.ins().iadd(p[0], p[0]);
                cx.return_(&[twice])
            }
            // From the last to the second, as a call and as a tail call.
            _ => {
                let more = cx.call(SECOND, &p)?;
                let tripled = cx.builder.ins().imul_imm_s(more[0], 3);
                cx.return_call(SECOND, &[tripled])
            }
        }
    }
}

#[test]
fn calls_cross_more_code_than_an_instruction_reaches() {
    let engine = Engine::new(&Config::default()).unwrap();
    let ty = FuncType::new([ValType::I32], [ValType::I32]);
    let names: Vec<String> = (0..=LAST).map(|func| format!("f{func}")).collect();
    let funcs: Vec<(&str, u32)> = names.iter().map(|name| (name.as_str(), 0)).collect();
    let module = Module::from_desc(&engine, common::desc(vec![ty], &funcs), &Large).unwrap();

    let store = Store::new(&engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    let mut call = |func: u32, arg: i32| {
        let func = instance.func(&store, &format!("f{func}")).unwrap().unwrap();
        thread.call(func, &[Val::I32(arg)]).unwrap()
    };
    assert_eq!(call(LAST, 7), vec![Val::I32((7 + 5) * 3 + 5)]);
    assert_eq!(call(FIRST, 7), vec![Val::I32(((7 + 5) * 3 + 5) * 2)]);
}
