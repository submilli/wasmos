//! What a trap says of its fault, and faults that are not traps
//! (`docs/wasm-engine.md` §7.4, §7.5).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use wasmos_wasm_engine::cranelift_codegen::ir::condcodes::IntCC;
use wasmos_wasm_engine::cranelift_codegen::ir::{self, types, InstBuilder, MemFlagsData};
use wasmos_wasm_engine::cranelift_codegen::ir::{AbiParam, Signature, SourceLoc, StackSlotData};
use wasmos_wasm_engine::layout::{builtin, instance, safepoint, thread};
use wasmos_wasm_engine::{
    AddrType, BodyCx, Capture, CompileError, Config, Engine, Error, Export, Extern, ExternKind,
    Func, FuncType, FunctionSource, Instance, Limits, MachineCode, MachineCx, MemoryType, Module,
    Progress, Store, Thread, Trap, TrapCode, Val, ValType,
};

const I64: u64 = 0x1122_3344_5566_7788;
const F64: f64 = 1234.5;

/// `inner` keeps an `i64` and an `f64` alive across the load that faults.
const GUEST: &str = r#"(module
  (import "host" "fail" (func $fail))
  (memory 1)
  (global $kept (mut i64) (i64.const 0))
  (func $inner (param i64 f64 i32) (result f64)
    (local.set 1 (f64.add (local.get 1) (f64.load (local.get 2))))
    (global.set $kept (local.get 0))
    (local.get 1))
  (func $mid (param i32) (result f64)
    (f64.add (call $inner (i64.const 0x1122334455667788) (f64.const 1234.5) (local.get 0))
             (f64.const 1)))
  (func (export "outer") (param i32) (result f64)
    (f64.add (call $mid (local.get 0)) (f64.const 1)))
  (func (export "host-fails") (call $fail))
  (func (export "divide") (param i32) (result i32) (i32.div_u (i32.const 1) (local.get 0))))"#;

struct Fixture {
    wasm: Vec<u8>,
    module: Module,
    store: Store,
    instance: Instance,
    thread: Thread,
}

fn fixture(config: &Config) -> Fixture {
    let engine = Engine::new(config).unwrap();
    let store = Store::new(&engine);
    let wasm = wat::parse_str(GUEST).unwrap();
    let module = Module::new(&engine, &wasm).unwrap();
    let fail = Func::new(&store, FuncType::new([], []), |_, _, _| {
        Err(Error::Trap(Trap::new(TrapCode::Unreachable)))
    })
    .unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[Extern::Func(fail)], &mut thread).unwrap();
    Fixture { wasm, module, store, instance, thread }
}

impl Fixture {
    fn trap(&mut self, name: &str, arg: Option<i32>) -> Trap {
        let func = self.instance.func(&self.store, name).unwrap().unwrap();
        let args: Vec<Val> = arg.into_iter().map(Val::I32).collect();
        self.thread.call(func, &args).unwrap_err().as_trap().unwrap().clone()
    }
}

#[test]
fn a_trap_has_its_address_and_its_program_counter_and_no_more_unless_asked() {
    let mut f = fixture(&Config::default());
    let trap = f.trap("outer", Some(70000));
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::MemoryOutOfBounds, Some(70000)));
    assert!(trap.pc().is_some_and(|pc| pc != 0));
    assert!(trap.registers().is_none() && trap.frames().is_empty());
    let trap = f.trap("divide", Some(0));
    assert_eq!((trap.code(), trap.fault_address()), (TrapCode::IntegerDivideByZero, None));
    assert!(trap.pc().is_some());
}

#[test]
fn a_trap_carries_the_registers_and_the_frames_that_were_asked_for() {
    let capture = Capture { registers: true, frames: 8, stack_words: 256, top_words: 0 };
    let mut f = fixture(&Config { capture, locations: true, ..Config::default() });
    let trap = f.trap("outer", Some(70000));

    let registers = trap.registers().unwrap();
    assert_eq!(Some(registers.pc), trap.pc());
    assert!(registers.gprs.contains(&I64), "{registers:x?}");
    assert!(registers.vectors.iter().any(|v| *v as u64 == F64.to_bits()), "{registers:x?}");

    // The frames of compiled code, innermost first, and none of the engine's own.
    let frames = trap.frames();
    let imported = 1;
    let funcs: Vec<_> = frames.iter().map(|frame| (frame.module, frame.func)).collect();
    let id = Some(f.module.id());
    assert_eq!(funcs, [(id, Some(imported)), (id, Some(imported + 1)), (id, Some(imported + 2))]);
    assert_eq!((frames[0].pc, frames[0].sp), (registers.pc, registers.sp));
    assert!(frames.iter().all(|frame| frame.offset.is_some()));
    // With locations on, a frame names the instruction it was at: its offset in the
    // binary. The innermost was at the load, the others at their calls.
    let opcode = |frame: usize| f.wasm[frames[frame].location.unwrap() as usize];
    assert_eq!((opcode(0), opcode(1), opcode(2)), (0x2b, 0x10, 0x10));
    // The words of each frame reach up to what its prologue pushed: the caller's frame
    // pointer and the return address, which are the next frame's.
    for (frame, caller) in frames.iter().zip(&frames[1..]) {
        let saved = ((frame.fp - frame.sp) / 8) as usize;
        assert_eq!(frame.words.len(), saved + 2);
        assert_eq!((frame.words[saved], frame.words[saved + 1]), (caller.fp, caller.pc));
        assert_eq!(caller.sp, frame.fp + 16);
    }

    // A trap a host function raises is where the code that called it was.
    let trap = f.trap("host-fails", None);
    assert_eq!(trap.code(), TrapCode::Unreachable);
    assert!(trap.frames().iter().any(|frame| frame.func == Some(imported + 3)), "{:?}", trap.frames());
    // The next trap has its own.
    let trap = f.trap("divide", Some(0));
    assert_eq!(trap.frames().len(), 1);
    assert_eq!(trap.frames()[0].func, Some(imported + 4));
}

#[test]
fn what_is_kept_is_what_there_is_room_for() {
    let capture = Capture { registers: false, frames: 2, stack_words: 3, top_words: 0 };
    let mut f = fixture(&Config { capture, ..Config::default() });
    let trap = f.trap("outer", Some(70000));
    assert!(trap.registers().is_none());
    assert_eq!(trap.frames().len(), 2);
    assert_eq!(trap.frames().iter().map(|frame| frame.words.len()).sum::<usize>(), 3);
    // Without locations a frame has none.
    assert!(trap.frames().iter().all(|frame| frame.location.is_none() && frame.func.is_some()));
}

// A module of three functions of machine code: `peek` reads memory and is redirected when
// the read faults; `page` reads the thread's safepoint page and goes to its stub; `keep`
// puts two words in its frame and reads memory, which is a trap when the read faults.
const PEEK: u32 = 0;
const PAGE: u32 = 1;
const KEEP: u32 = 2;
const KEPT: [u64; 2] = [0x1111_2222_3333_4444, 0x5555_6666_7777_0008];

struct Redirected;

impl FunctionSource for Redirected {
    fn machine_code(&self, func: u32, cx: &MachineCx<'_>) -> Result<Option<MachineCode>, CompileError> {
        let pointer = cx.isa().pointer_type();
        let fixed = MemFlagsData::trusted();
        let faults = MemFlagsData::new().with_trap_code(Some(common::from_mark()));
        Ok(Some(common::assemble(cx, func, |b, p| {
            if func == KEEP {
                for value in KEPT {
                    let slot = b.create_sized_stack_slot(StackSlotData::new(ir::StackSlotKind::ExplicitSlot, 8, 3));
                    let value = b.ins().iconst(types::I64, value as i64);
                    b.ins().stack_store(pointer, value, slot, 0);
                }
                let traps = MemFlagsData::new().with_trap_code(Some(TrapCode::MemoryOutOfBounds.to_ir()));
                let base = b.ins().load(pointer, fixed, p[0], cx.layout().memory(0).unwrap());
                let index = b.ins().uextend(pointer, p[2]);
                let address = b.ins().iadd(base, index);
                let read = b.ins().load(types::I32, traps, address, 0);
                b.ins().return_(&[read]);
                return;
            }
            // A stub has to be reachable to be compiled: a negative argument goes there.
            let (fast, stub) = (b.create_block(), b.create_block());
            // What the stub needs it finds in the frame, where a fault leaves it.
            let slots = [(); 2].map(|()| b.create_sized_stack_slot(StackSlotData::new(
                ir::StackSlotKind::ExplicitSlot, 8, 3)));
            b.ins().stack_store(pointer, p[0], slots[0], 0);
            b.ins().stack_store(pointer, p[1], slots[1], 0);
            let negative = b.ins().icmp_imm_s(IntCC::SignedLessThan, p[2], 0);
            b.ins().brif(negative, stub, &[], fast, &[]);

            b.switch_to_block(fast);
            let address = if func == PEEK {
                let base = b.ins().load(pointer, fixed, p[0], cx.layout().memory(0).unwrap());
                let index = b.ins().uextend(pointer, p[2]);
                b.ins().iadd(base, index)
            } else {
                b.ins().load(pointer, fixed, p[1], thread::SAFEPOINT_PAGE)
            };
            b.ins().load(types::I32, faults, address, 0);
            let one = b.ins().iconst(types::I32, 1);
            b.ins().return_(&[one]);

            b.switch_to_block(stub);
            b.set_srcloc(SourceLoc::new(common::TO));
            if func != PAGE {
                let two = b.ins().iconst(types::I32, 2);
                b.ins().return_(&[two]);
                return;
            }
            // The slow half of a safepoint, as compiled code calls it.
            let vmctx = b.ins().stack_load(pointer, pointer, slots[0], 0);
            let thread = b.ins().stack_load(pointer, pointer, slots[1], 0);
            let mut sig = Signature::new(cx.isa().default_call_conv());
            sig.params.extend([pointer, pointer, types::I32].map(AbiParam::new));
            sig.returns.push(AbiParam::new(types::I32));
            let sig = b.import_signature(sig);
            let builtins = b.ins().load(pointer, fixed, vmctx, instance::BUILTINS);
            let target = b.ins().load(pointer, fixed, builtins, (builtin::SAFEPOINT * 8) as i32);
            let can_poll = b.ins().iconst(types::I32, 1);
            let call = b.ins().call_indirect(sig, target, &[vmctx, thread, can_poll]);
            let status = b.inst_results(call)[0];
            let stop = b.ins().icmp_imm_s(IntCC::Equal, status, i64::from(safepoint::TRAP));
            b.ins().trapnz(stop, TrapCode::Host.to_ir());
            let answer = b.ins().iadd_imm_s(status, 100);
            b.ins().return_(&[answer]);
        })))
    }

    fn body(&self, func: u32, _: &mut BodyCx<'_, '_, '_>) -> Result<(), CompileError> {
        Err(CompileError::Body(format!("function {func} is machine code")))
    }
}

fn redirected(config: &Config) -> (Store, Instance, Thread) {
    let engine = Engine::new(config).unwrap();
    let store = Store::new(&engine);
    let unary = FuncType::new([ValType::I32], [ValType::I32]);
    let mut desc = common::desc(vec![unary], &[("peek", 0), ("page", 0), ("keep", 0)]);
    let limits = Limits { min: 1, max: Some(1) };
    desc.memories.push(MemoryType { limits, addr: AddrType::I32 });
    desc.exports.push(Export { name: "memory".into(), kind: ExternKind::Memory, index: 0 });
    let module = Module::from_desc(&engine, desc, &Redirected).unwrap();
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, &module, &[], &mut thread).unwrap();
    (store, instance, thread)
}

fn call(thread: &mut Thread, store: &Store, instance: &Instance, name: &str, arg: i32) -> Result<Val, Error> {
    let func = instance.func(store, name).unwrap().unwrap();
    Ok(thread.call(func, &[Val::I32(arg)])?[0])
}

#[test]
fn a_fault_at_a_registered_address_continues_at_its_stub_with_nothing_unwound() {
    let (store, instance, mut thread) = redirected(&Config::default());
    assert_eq!(call(&mut thread, &store, &instance, "peek", 8).unwrap(), Val::I32(1));
    assert_eq!(call(&mut thread, &store, &instance, "peek", -1).unwrap(), Val::I32(2));
    // Past the memory the read faults, and the fault is not a trap: the function goes on
    // in its stub and returns.
    for _ in 0..3 {
        assert_eq!(call(&mut thread, &store, &instance, "peek", 65536).unwrap(), Val::I32(2));
        assert_eq!(call(&mut thread, &store, &instance, "peek", 65532).unwrap(), Val::I32(1));
    }
}

#[test]
fn machine_code_reaches_a_safepoint_by_reading_the_threads_page() {
    let config = Config { safepoint_page: true, ..Config::default() };
    let (store, instance, mut thread) = redirected(&config);
    let page = |thread: &mut Thread| call(thread, &store, &instance, "page", 0);
    // Nothing is asked: the page can be read.
    assert_eq!(page(&mut thread).unwrap(), Val::I32(1));
    // A poll is asked for: the read faults, the stub runs the safepoint, which says so.
    thread.handle().request_poll();
    assert_eq!(page(&mut thread).unwrap(), Val::I32(100 + safepoint::POLL));
    // And the page can be read again.
    assert_eq!(page(&mut thread).unwrap(), Val::I32(1));
    // A trap that is asked for is raised by the stub as compiled code raises it.
    thread.handle().request_trap();
    let error = page(&mut thread).unwrap_err();
    assert_eq!(error.as_trap().unwrap().code(), TrapCode::Interrupted);
    assert_eq!(page(&mut thread).unwrap(), Val::I32(1));
    // A yield suspends the thread inside the safepoint, and it goes on from there.
    thread.handle().request_yield();
    let func = instance.func(&store, "page").unwrap().unwrap();
    assert_eq!(thread.start(func, &[Val::I32(0)]).unwrap(), Progress::Yielded);
    let resumed = std::thread::spawn(move || thread.resume().unwrap()).join().unwrap();
    assert_eq!(resumed, Progress::Returned(vec![Val::I32(100 + safepoint::CONTINUE)]));
}

#[test]
fn a_trap_carries_the_top_of_the_frame_that_faulted() {
    let capture = Capture { registers: false, frames: 1, stack_words: 0, top_words: 8 };
    let (store, instance, mut thread) = redirected(&Config { capture, ..Config::default() });
    assert_eq!(call(&mut thread, &store, &instance, "keep", 8).unwrap(), Val::I32(0));
    let Err(Error::Trap(trap)) = call(&mut thread, &store, &instance, "keep", 65536) else {
        panic!("a read past the memory is a trap");
    };
    assert_eq!(trap.code(), TrapCode::MemoryOutOfBounds);
    // What the function keeps just below its frame pointer, nearest first, and no more
    // than the frame has: nothing the stack pointer is above.
    let top = trap.frame_top();
    assert!(KEPT.iter().all(|kept| top.contains(kept)), "{top:x?}");
    let frame = &trap.frames()[0];
    assert!(top.len() <= 8 && top.len() as u64 <= (frame.fp - frame.sp) / 8, "{top:x?}");

    // Nobody asked: nothing is kept.
    let (store, instance, mut thread) = redirected(&Config::default());
    let Err(Error::Trap(trap)) = call(&mut thread, &store, &instance, "keep", 65536) else {
        panic!("a read past the memory is a trap");
    };
    assert!(trap.frame_top().is_empty());
}

#[test]
fn without_a_page_a_thread_has_none() {
    let (store, instance, mut thread) = redirected(&Config::default());
    // The word of the thread context is zero, so the read is of address 0: it faults and
    // is redirected, and the safepoint has nothing to do.
    let answer = call(&mut thread, &store, &instance, "page", 0).unwrap();
    assert_eq!(answer, Val::I32(100 + safepoint::CONTINUE));
}
