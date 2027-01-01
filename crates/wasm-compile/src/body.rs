//! Function bodies that are not WebAssembly (`docs/wasm-engine.md` §5.5).
//!
//! A module can be given as a [`ModuleDesc`] with a [`FunctionSource`] for the bodies of
//! its functions. The source is asked for each function twice at most: first for finished
//! machine code ([`FunctionSource::machine_code`]), and if it has none, to build the body
//! as Cranelift IR through a [`BodyCx`], which gives it everything a Wasm body can do
//! without telling it where anything is.

use cranelift_codegen::ir::{self, InstBuilder, MemFlagsData, Value};
use cranelift_codegen::isa::TargetIsa;
use cranelift_frontend::FunctionBuilder;

use crate::artifact::{Location, Redirect, TrapSite};
use crate::error::CompileError;
use crate::layout::{InstanceLayout, MemoryPlan};
use crate::module::ModuleDesc;
use crate::translate::{guest, wasm_signature, FuncEnv, Poll};
use crate::trap::TrapCode;

/// Who writes the bodies of the functions a module defines. Functions are named by their
/// index in the module, so the first is [`ModuleDesc::imported_funcs`].
///
/// Bodies are compiled on several threads at once.
pub trait FunctionSource: Sync {
    /// The body of `func` as machine code for the target of `cx`, or `None` to have
    /// [`body`](Self::body) build it.
    ///
    /// **The engine does not check such a body; that it is safe is the embedder's to
    /// say.** It has to do by itself everything a compiled function does for the engine:
    /// take and return its values in the convention of [`MachineCx::signature`], keep the
    /// chain of frame pointers, give every instruction that can fault a trap site, stay
    /// above the thread's stack limit, reach a safepoint in every loop, and touch guest
    /// memory only inside a memory's reservation and guard.
    fn machine_code(
        &self,
        func: u32,
        cx: &MachineCx<'_>,
    ) -> Result<Option<MachineCode>, CompileError> {
        let _ = (func, cx);
        Ok(None)
    }

    /// Whether `func` runs the poll itself: its safepoints then go to blocks of its own
    /// ([`BodyCx::entry_poll`], [`BodyCx::loop_header_with_poll`]) and never call the
    /// module's poll function.
    fn takes_poll(&self, func: u32) -> bool {
        let _ = func;
        false
    }

    /// Builds the body of `func` as Cranelift IR. When it is called the builder is in the
    /// function's first block, after the engine's safepoint of the entry; every block has
    /// to end by the time it returns.
    fn body(&self, func: u32, cx: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError>;
}

/// How a place in machine code refers to a function of the module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// x86-64: a 32-bit displacement from the field to the target, as `call` and `jmp`
    /// take it. The addend is usually -4.
    X86PcRel4,
    /// arm64: the 26-bit displacement in instructions of `bl` and `b`. If the target is
    /// further than that reaches, the linker sends the branch through a veneer, which
    /// changes `x16` and `x17`: a body must not expect either to keep its value across such
    /// a branch, nor pass anything to the target in them.
    Arm64Branch26,
}

/// A place in a [`MachineCode`] that wants the address of a function the module defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineReloc {
    /// The offset of the field in the body.
    pub offset: u32,
    /// How the field holds the address.
    pub kind: RelocKind,
    /// The function, by its index in the module. It has to be one the module defines.
    pub func: u32,
    /// Added to the function's address.
    pub addend: i64,
}

/// A function body as finished machine code.
#[derive(Clone, Debug, Default)]
pub struct MachineCode {
    /// The code.
    pub bytes: Vec<u8>,
    /// The alignment the body needs, a power of two; at least the target's for a function
    /// is used.
    pub align: u32,
    /// The instructions that can fault, and the trap each fault stands for. A fault at any
    /// other instruction is not a trap: it ends the process.
    pub traps: Vec<TrapSite>,
    /// The places that refer to other functions of the module.
    pub relocs: Vec<MachineReloc>,
    /// Faults that are not traps: a fault at `from` continues at `to`, both offsets in
    /// this body (`docs/wasm-engine.md` §7.5).
    pub redirects: Vec<Redirect>,
    /// The source location of ranges of the body, for a backtrace. Offsets in this body.
    pub locations: Vec<Location>,
}

/// What a source is told when it is asked for machine code: the target, the settings
/// compiled code is made with, and where the two contexts keep what a function reads. The
/// offsets in a thread's context are the constants of [`crate::layout::thread`].
pub struct MachineCx<'a> {
    pub(crate) isa: &'a dyn TargetIsa,
    pub(crate) desc: &'a ModuleDesc,
    pub(crate) layout: &'a InstanceLayout,
    pub(crate) memory: MemoryPlan,
    pub(crate) safepoints: bool,
}

impl<'a> MachineCx<'a> {
    /// The target the code is for, with its settings.
    pub fn isa(&self) -> &'a dyn TargetIsa {
        self.isa
    }

    /// The module.
    pub fn desc(&self) -> &'a ModuleDesc {
        self.desc
    }

    /// Where the instance context keeps the module's globals, memories, tables and
    /// imported functions.
    pub fn layout(&self) -> &'a InstanceLayout {
        self.layout
    }

    /// What may be assumed of a memory: its reservation and the guard after it.
    pub fn memory_plan(&self) -> MemoryPlan {
        self.memory
    }

    /// Whether compiled code checks safepoints. If so the body has to as well.
    pub fn safepoints(&self) -> bool {
        self.safepoints
    }

    /// The signature a function of the module is called with: the instance context, the
    /// thread context, its parameters, and a pointer to where its results go if it has
    /// more than one.
    pub fn signature(&self, func: u32) -> Option<ir::Signature> {
        let ty = self.desc.func_type(func)?;
        Some(wasm_signature(self.isa.pointer_type(), ty))
    }
}

/// The function a [`FunctionSource`] is building: the IR builder, and what the engine does
/// for a body.
pub struct BodyCx<'a, 'f, 'm> {
    /// The builder, positioned where the body goes on.
    pub builder: &'a mut FunctionBuilder<'f>,
    pub(crate) env: FuncEnv<'m>,
    pub(crate) params: Vec<Value>,
    pub(crate) entry_poll: Option<ir::Block>,
    /// What [`Self::loop_header`] does for a poll.
    pub(crate) poll: Poll,
}

impl BodyCx<'_, '_, '_> {
    /// The function's parameters, in order.
    pub fn params(&self) -> &[Value] {
        &self.params
    }

    /// The block the safepoint of the function's entry goes to when a poll was asked for.
    /// `Some` exactly when the source [takes the poll](FunctionSource::takes_poll) for
    /// this function. It has no parameters, and the source fills it.
    pub fn entry_poll(&self) -> Option<ir::Block> {
        self.entry_poll
    }

    /// Sets the source location of the instructions built from here on. A frame of a
    /// backtrace reports the one of its instruction.
    pub fn set_srcloc(&mut self, loc: u32) {
        self.builder.set_srcloc(ir::SourceLoc::new(loc));
    }

    /// The host address of an access of `size` bytes at `index + offset` in a memory, and
    /// the flags a load or store of it has to carry. It is bounds-checked as a Wasm access
    /// is: by the same function. `index` is of the memory's index type.
    pub fn heap_addr(
        &mut self,
        memory: u32,
        index: Value,
        offset: u64,
        size: u8,
    ) -> Result<(Value, MemFlagsData), CompileError> {
        let address = self.env.address(self.builder, memory, index, offset, size)?;
        Ok((address, guest()))
    }

    /// Reads a global.
    pub fn global_get(&mut self, global: u32) -> Result<Value, CompileError> {
        self.env.global_get(self.builder, global)
    }

    /// Writes a global.
    pub fn global_set(&mut self, global: u32, value: Value) -> Result<(), CompileError> {
        self.env.global_set(self.builder, global, value)
    }

    fn arity(&self, params: usize, args: &[Value]) -> Result<(), CompileError> {
        if params != args.len() {
            return Err(CompileError::Body("a call with the wrong number of arguments".to_string()));
        }
        Ok(())
    }

    fn callee(&self, func: u32) -> Result<usize, CompileError> {
        let ty = self.env.desc.func_type(func);
        let ty = ty.ok_or_else(|| CompileError::Body(format!("a call of unknown function {func}")))?;
        Ok(ty.params().len())
    }

    /// Calls a function of the module, imported or defined, and gives its results.
    pub fn call(&mut self, func: u32, args: &[Value]) -> Result<Vec<Value>, CompileError> {
        self.arity(self.callee(func)?, args)?;
        self.env.call(self.builder, func, args)
    }

    /// Calls a function of the module in place of this one. Ends the block. The callee's
    /// results have to be this function's.
    pub fn return_call(&mut self, func: u32, args: &[Value]) -> Result<(), CompileError> {
        self.arity(self.callee(func)?, args)?;
        self.env.return_call(self.builder, func, args)
    }

    /// Calls the function in element `index` of a table, which has to be of the module's
    /// type `ty`: the three checks of `call_indirect`.
    pub fn call_indirect(
        &mut self,
        table: u32,
        ty: u32,
        index: Value,
        args: &[Value],
    ) -> Result<Vec<Value>, CompileError> {
        self.arity(self.env.func_type(ty)?.params().len(), args)?;
        self.env.call_indirect(self.builder, table, ty, index, args)
    }

    /// As [`Self::call_indirect`], in place of this function. Ends the block.
    pub fn return_call_indirect(
        &mut self,
        table: u32,
        ty: u32,
        index: Value,
        args: &[Value],
    ) -> Result<(), CompileError> {
        self.arity(self.env.func_type(ty)?.params().len(), args)?;
        self.env.return_call_indirect(self.builder, table, ty, index, args)
    }

    /// The safepoint of a loop: call it in the target block of every backward branch, or
    /// the loop cannot be preempted. The builder is in a new block afterwards.
    pub fn loop_header(&mut self) -> Result<(), CompileError> {
        self.env.safepoint(self.builder, self.poll)
    }

    /// As [`Self::loop_header`] for a function that takes the poll itself: when one was
    /// asked for, control goes to `on_poll`, a block of the source's without parameters.
    pub fn loop_header_with_poll(&mut self, on_poll: ir::Block) -> Result<(), CompileError> {
        self.env.safepoint(self.builder, Poll::Block(on_poll))
    }

    /// `memory.init`: copies `len` bytes at `src` of a passive data segment to `dst` of a
    /// memory.
    pub fn memory_init(
        &mut self,
        memory: u32,
        segment: u32,
        dst: Value,
        src: Value,
        len: Value,
    ) -> Result<(), CompileError> {
        if usize::try_from(segment).ok().and_then(|at| self.env.desc.data.get(at)).is_none() {
            return Err(CompileError::Body(format!("unknown data segment {segment}")));
        }
        self.env.memory_init(self.builder, memory, segment, dst, src, len)
    }

    /// The `unreachable` trap. Ends the block.
    pub fn trap_unreachable(&mut self) {
        self.builder.ins().trap(TrapCode::Unreachable.to_ir());
    }

    /// The thread's stack limit, which the function's prologue has checked: the stack
    /// pointer stays above it.
    pub fn stack_limit(&mut self) -> Value {
        self.env.stack_limit(self.builder)
    }

    /// Returns `values` from the function. Ends the block.
    pub fn return_(&mut self, values: &[Value]) -> Result<(), CompileError> {
        self.env.emit_return(self.builder, values)
    }
}
