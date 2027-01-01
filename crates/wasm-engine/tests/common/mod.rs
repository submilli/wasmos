//! What the tests of custom bodies share: a module described by hand, and an assembler for
//! bodies of machine code, which is Cranelift used by the test as an embedder would use a
//! code generator of its own.

#![allow(dead_code, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use wasmos_wasm_engine::cranelift_codegen::control::ControlPlane;
use wasmos_wasm_engine::cranelift_codegen::ir::{self, ExternalName, UserExternalName, Value};
use wasmos_wasm_engine::cranelift_codegen::{binemit::Reloc, isa, settings, Context};
use wasmos_wasm_engine::cranelift_codegen::{settings::Configurable, FinalizedRelocTarget};
use wasmos_wasm_engine::cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};
use wasmos_wasm_engine::{
    Export, ExternKind, FuncType, Location, MachineCode, MachineCx, MachineReloc, ModuleDesc,
    Redirect, RelocKind, TrapCode, TrapSite,
};

/// The trap code of the instruction a redirection is from, and the source location of the
/// instruction it goes to. Neither reaches the engine: they are how the assembler finds
/// the two offsets.
pub const FROM: u8 = 200;
pub const TO: u32 = 0xffff_0001;

pub fn from_mark() -> ir::TrapCode {
    ir::TrapCode::user(FROM).unwrap()
}

/// A module of functions that are all exported under `names`, with types `types` and the
/// type index of each in `funcs`.
pub fn desc(types: Vec<FuncType>, funcs: &[(&str, u32)]) -> ModuleDesc {
    let mut desc = ModuleDesc { types, ..ModuleDesc::default() };
    for (index, (name, ty)) in funcs.iter().enumerate() {
        desc.funcs.push(*ty);
        let export = Export { name: name.to_string(), kind: ExternKind::Func, index: index as u32 };
        desc.exports.push(export);
    }
    desc
}

/// A reference to function `func` of the module for a direct call in a body of machine
/// code: the assembler turns the call into a relocation.
pub fn callee(b: &mut FunctionBuilder<'_>, cx: &MachineCx<'_>, func: u32) -> ir::FuncRef {
    let signature = b.import_signature(cx.signature(func).unwrap());
    let name = b.func.declare_imported_user_function(UserExternalName::new(0, func));
    b.import_function(ir::ExtFuncData {
        name: ExternalName::user(name),
        signature,
        colocated: true,
        patchable: false,
    })
}

/// Compiles a function of the module's convention without optimization, so that the code
/// is the instructions that were asked for in their order, and describes it as a body of
/// machine code. `build` is given the builder in the entry block and the parameters: the
/// instance context, the thread context, then the function's own.
pub fn assemble(
    cx: &MachineCx<'_>,
    func: u32,
    build: impl FnOnce(&mut FunctionBuilder<'_>, &[Value]),
) -> MachineCode {
    let mut flags = settings::builder();
    flags.set("opt_level", "none").unwrap();
    flags.set("preserve_frame_pointers", "true").unwrap();
    flags.set("unwind_info", "false").unwrap();
    flags.set("is_pic", "false").unwrap();
    let isa = isa::lookup(cx.isa().triple().clone()).unwrap();
    let isa = isa.finish(settings::Flags::new(flags)).unwrap();

    let mut ctx = Context::new();
    ctx.func.signature = cx.signature(func).unwrap();
    let mut builder_ctx = FunctionBuilderContext::new();
    let mut b = FunctionBuilder::new(&mut ctx.func, &mut builder_ctx);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    b.switch_to_block(entry);
    let params = b.block_params(entry).to_vec();
    build(&mut b, &params);
    b.seal_all_blocks();
    b.finalize(isa.frontend_config());

    ctx.compile(&*isa, &mut ControlPlane::default()).unwrap();
    let names = ctx.func.params.user_named_funcs().clone();
    let buffer = &ctx.compiled_code().unwrap().buffer;
    let mut code = MachineCode { bytes: buffer.data().to_vec(), ..MachineCode::default() };
    let (mut from, mut to) = (None, None);
    for trap in buffer.traps() {
        if trap.code == from_mark() {
            from = Some(trap.offset);
        } else {
            let code_of = TrapCode::from_ir(trap.code).unwrap();
            code.traps.push(TrapSite { offset: trap.offset, code: code_of });
        }
    }
    for range in buffer.get_srclocs_sorted() {
        if range.loc.bits() == TO {
            to = to.or(Some(range.start));
        } else if !range.loc.is_default() {
            let loc = range.loc.bits();
            code.locations.push(Location { start: range.start, end: range.end, loc });
        }
    }
    if let (Some(from), Some(to)) = (from, to) {
        code.redirects.push(Redirect { from, to });
    }
    for reloc in buffer.relocs() {
        let FinalizedRelocTarget::ExternalName(ExternalName::User(name)) = &reloc.target else {
            panic!("a relocation to {:?}", reloc.target)
        };
        let kind = match reloc.kind {
            Reloc::X86CallPCRel4 => RelocKind::X86PcRel4,
            Reloc::Arm64Call => RelocKind::Arm64Branch26,
            other => panic!("a relocation of kind {other:?}"),
        };
        let func = names[*name].index;
        code.relocs.push(MachineReloc { offset: reloc.offset, kind, func, addend: reloc.addend });
    }
    code
}
