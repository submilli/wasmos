//! A compiled module in a file: written, and loaded again without compiling
//! (`docs/wasm-engine.md` §5.4). The engine's trampolines likewise.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects)]

use std::path::PathBuf;

use wasmos_wasm_engine::{
    Capture, Config, Engine, Error, Extern, Func, FuncType, Instance, Module, ModuleOptions, Store,
    Thread, TrapCode, Val, ValType,
};

/// Everything a loaded module has to bring with it: code that traps, a libcall on an old
/// processor (`f64.nearest`), segments, one of them for `memory.init`, a table of
/// functions, a start function, exports, a tag, and a call with a handler.
const GUEST: &str = r#"(module
  (type $binary (func (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 8) "cached")
  (data $late "stored")
  (table 2 funcref)
  (elem (i32.const 0) $add $sub)
  (global $started (export "started") (mut i32) (i32.const 0))
  (global $sp (export "sp") (mut i32) (i32.const 64))
  (start $start)
  (func $start (global.set $started (i32.const 1)))
  (func $add (type $binary) (i32.add (local.get 0) (local.get 1)))
  (func $sub (type $binary) (i32.sub (local.get 0) (local.get 1)))
  (func (export "apply") (param i32 i32 i32) (result i32)
    (call_indirect (type $binary) (local.get 1) (local.get 2) (local.get 0)))
  (func (export "load") (param i32) (result i32) (i32.load8_u (local.get 0)))
  (func (export "late") (param i32) (result i32)
    (memory.init $late (i32.const 32) (i32.const 0) (i32.const 6))
    (i32.load8_u (local.get 0)))
  (func (export "nearest") (param f64) (result f64) (f64.nearest (local.get 0)))
  (tag $over (param i32))
  (func $checked (param i32) (result i32)
    (if (i32.gt_s (local.get 0) (i32.const 9)) (then (throw $over (local.get 0))))
    (local.get 0))
  (func (export "clamped") (param i32) (result i32)
    (block $h (result i32)
      (try_table (result i32) (catch $over $h) (call $checked (local.get 0)))
      (return))
    (drop)
    (i32.const 9))
  (func (export "get-sp") (result i32) (global.get $sp))
  (func (export "set-sp") (param i32) (global.set $sp (local.get 0))))"#;

/// A file of the test's own, removed when the test ends.
struct File(PathBuf);

impl File {
    fn new(name: &str) -> Self {
        let name = format!("wasmos-wasm-engine-{}-{name}.cache", std::process::id());
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn check(engine: &Engine, module: &Module) {
    let store = Store::new(engine);
    let mut thread = Thread::new(&store).unwrap();
    let instance = Instance::new(&store, module, &[], &mut thread).unwrap();
    let mut call = |name: &str, args: &[Val]| {
        thread.call(instance.func(&store, name).unwrap().unwrap(), args)
    };
    let i32s = |args: &[i32]| args.iter().map(|arg| Val::I32(*arg)).collect::<Vec<_>>();
    assert_eq!(call("apply", &i32s(&[0, 40, 2])).unwrap(), vec![Val::I32(42)]);
    assert_eq!(call("apply", &i32s(&[1, 40, 2])).unwrap(), vec![Val::I32(38)]);
    assert_eq!(call("load", &i32s(&[8])).unwrap(), vec![Val::I32(i32::from(b'c'))]);
    // A segment that is not applied when the module is instantiated is there when asked for.
    assert_eq!(call("load", &i32s(&[33])).unwrap(), vec![Val::I32(0)]);
    assert_eq!(call("late", &i32s(&[33])).unwrap(), vec![Val::I32(i32::from(b't'))]);
    assert_eq!(call("nearest", &[Val::F64(2.5f64.to_bits())]).unwrap(), vec![Val::F64(2.0f64.to_bits())]);
    assert_eq!(call("clamped", &i32s(&[7])).unwrap(), vec![Val::I32(7)]);
    assert_eq!(call("clamped", &i32s(&[70])).unwrap(), vec![Val::I32(9)]);
    let code = |error: Error| error.as_trap().unwrap().code();
    assert_eq!(code(call("apply", &i32s(&[2, 0, 0])).unwrap_err()), TrapCode::UndefinedElement);
    assert_eq!(code(call("load", &i32s(&[-1])).unwrap_err()), TrapCode::MemoryOutOfBounds);
    let Some(Extern::Global(started)) = instance.export(&store, "started").unwrap() else { panic!() };
    assert_eq!(started.get(&store).unwrap(), Val::I32(1));
}

#[test]
fn a_module_is_written_and_loaded_and_runs_as_it_did() {
    for baseline in [false, true] {
        let engine = Engine::new(&Config { baseline, ..Config::default() }).unwrap();
        let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
        check(&engine, &module);
        let file = File::new(if baseline { "baseline" } else { "host" });
        module.save_to(&file.0).unwrap();
        // The module that wrote it can go: the loaded one has everything.
        drop(module);
        let loaded = Module::load(&engine, &file.0).unwrap().unwrap();
        check(&engine, &loaded);
        // It can be loaded any number of times, and saved again to the same bytes.
        let again = Module::load(&engine, &file.0).unwrap().unwrap();
        check(&engine, &again);
        let mut bytes = Vec::new();
        again.save(&mut bytes).unwrap();
        assert_eq!(bytes, std::fs::read(&file.0).unwrap());
        assert_ne!(again.id(), loaded.id());
    }
}

#[test]
fn a_file_of_another_build_or_other_settings_is_a_miss() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let file = File::new("settings");
    module.save_to(&file.0).unwrap();

    // Every setting that changes what compiled code is changes the fingerprint.
    let capture = Capture { registers: true, frames: 4, stack_words: 16, top_words: 0 };
    let others = [
        Config { safepoints: true, ..Config::default() },
        Config { memory_guard: 65536, ..Config::default() },
        Config { memory64_reservation: 1 << 30, ..Config::default() },
        Config { baseline: true, ..Config::default() },
        Config { locations: true, ..Config::default() },
        Config { force_veneers: true, ..Config::default() },
    ];
    for config in others {
        let other = Engine::new(&config).unwrap();
        assert_ne!(other.fingerprint(), engine.fingerprint(), "{config:?}");
        assert!(Module::load(&other, &file.0).unwrap().is_none(), "{config:?}");
    }
    // One that changes only the runtime does not.
    let same = Engine::new(&Config { capture, stack_size: 1 << 21, ..Config::default() }).unwrap();
    assert_eq!(same.fingerprint(), engine.fingerprint());
    check(&same, &Module::load(&same, &file.0).unwrap().unwrap());

    // The fingerprint is in the file: one that differs there is a miss as well.
    let mut bytes = std::fs::read(&file.0).unwrap();
    bytes[8] ^= 1;
    std::fs::write(&file.0, &bytes).unwrap();
    assert!(Module::load(&engine, &file.0).unwrap().is_none());
}

#[test]
fn what_is_not_a_stored_module_is_a_miss_and_a_damaged_one_an_error() {
    let engine = Engine::new(&Config::default()).unwrap();
    let file = File::new("damaged");
    for not_one in [&b""[..], b"short", &[0u8; 4096]] {
        std::fs::write(&file.0, not_one).unwrap();
        assert!(Module::load(&engine, &file.0).unwrap().is_none());
    }
    assert!(matches!(Module::load(&engine, &File::new("missing").0), Err(Error::Resource(_))));

    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let mut whole = Vec::new();
    module.save(&mut whole).unwrap();
    // Cut short anywhere after the header, or with a byte of its description changed.
    for len in [80, 100, whole.len() - 1] {
        std::fs::write(&file.0, &whole[..len]).unwrap();
        assert!(Module::load(&engine, &file.0).is_err(), "cut to {len}");
    }
    let mut damaged = whole.clone();
    damaged[96] ^= 0x40;
    std::fs::write(&file.0, &damaged).unwrap();
    assert!(Module::load(&engine, &file.0).is_err());
    std::fs::write(&file.0, &whole).unwrap();
    check(&engine, &Module::load(&engine, &file.0).unwrap().unwrap());
}

#[test]
fn the_text_is_at_a_page_of_the_host_and_a_file_of_other_pages_is_a_miss() {
    let engine = Engine::new(&Config::default()).unwrap();
    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    let mut whole = Vec::new();
    module.save(&mut whole).unwrap();
    let word = |bytes: &[u8], n: usize| u64::from_le_bytes(bytes[n * 8..n * 8 + 8].try_into().unwrap());
    let (meta, text, text_len, tail) = (word(&whole, 2), word(&whole, 3), word(&whole, 4), word(&whole, 6));
    // No more zeros than a page of any host before the text or after it: a small module's
    // file is not mostly those.
    assert!(text.is_multiple_of(4096) && tail.is_multiple_of(4096), "text at {text}, the rest at {tail}");
    assert!(text < 80 + meta + 65536 && tail < text + text_len + 65536, "text at {text}, the rest at {tail}");
    // The same file with its text eight bytes further on, as no host of any page size
    // writes it: well formed, and nothing of it can be mapped.
    let mut moved = whole[..text as usize].to_vec();
    moved.extend_from_slice(&[0; 8]);
    moved.extend_from_slice(&whole[text as usize..]);
    moved[24..32].copy_from_slice(&(text + 8).to_le_bytes());
    moved[48..56].copy_from_slice(&(tail + 8).to_le_bytes());
    let file = File::new("other-pages");
    std::fs::write(&file.0, &moved).unwrap();
    assert!(Module::load(&engine, &file.0).unwrap().is_none());
    std::fs::write(&file.0, &whole).unwrap();
    check(&engine, &Module::load(&engine, &file.0).unwrap().unwrap());
}

#[test]
fn what_a_module_was_compiled_with_is_in_the_file() {
    // Thread-scoped globals are a property of the compiled module: a loaded one has them.
    let engine = Engine::new(&Config::default()).unwrap();
    let options = ModuleOptions { thread_globals: true, ..ModuleOptions::default() };
    let wasm = wat::parse_str(GUEST).unwrap();
    let file = File::new("options");
    Module::with_options(&engine, &wasm, &options).unwrap().save_to(&file.0).unwrap();
    let module = Module::load(&engine, &file.0).unwrap().unwrap();

    let store = Store::new(&engine);
    let (mut a, mut b) = (Thread::new(&store).unwrap(), Thread::new(&store).unwrap());
    let instance = Instance::new(&store, &module, &[], &mut a).unwrap();
    let set = instance.func(&store, "set-sp").unwrap().unwrap();
    let get = instance.func(&store, "get-sp").unwrap().unwrap();
    a.call(set, &[Val::I32(1)]).unwrap();
    assert_eq!(b.call(get, &[]).unwrap(), vec![Val::I32(64)]);
    assert_eq!(a.call(get, &[]).unwrap(), vec![Val::I32(1)]);
}

#[test]
fn a_loaded_module_finds_its_source_locations_in_its_file() {
    let capture = Capture { registers: false, frames: 4, stack_words: 0, top_words: 0 };
    let engine = Engine::new(&Config { locations: true, capture, ..Config::default() }).unwrap();
    let wasm = wat::parse_str(GUEST).unwrap();
    // Where each frame of a trap was: at the load, and at the call through the table.
    let located = |module: &Module| {
        let store = Store::new(&engine);
        let mut thread = Thread::new(&store).unwrap();
        let instance = Instance::new(&store, module, &[], &mut thread).unwrap();
        let traps = [("load", [-1, 0, 0]), ("apply", [2, 0, 0])];
        let mut at = Vec::new();
        for (name, args) in traps {
            let func = instance.func(&store, name).unwrap().unwrap();
            let args: Vec<Val> = args.into_iter().take(func.ty(&store).unwrap().params().len()).map(Val::I32).collect();
            let error = thread.call(func, &args).unwrap_err();
            let frames = error.as_trap().unwrap().frames();
            at.push(frames.iter().map(|frame| frame.location.unwrap()).collect::<Vec<_>>());
        }
        at
    };
    let module = Module::new(&engine, &wasm).unwrap();
    let compiled = located(&module);
    // `i32.load8_u`, and `call_indirect` of an element that is not there.
    assert_eq!(compiled.len(), 2);
    assert_eq!((wasm[compiled[0][0] as usize], wasm[compiled[1][0] as usize]), (0x2d, 0x11));

    let file = File::new("locations");
    module.save_to(&file.0).unwrap();
    drop(module);
    let loaded = Module::load(&engine, &file.0).unwrap().unwrap();
    assert_eq!(located(&loaded), compiled);
    check(&engine, &loaded);
    // It is saved again with them, to the same bytes.
    let mut bytes = Vec::new();
    loaded.save(&mut bytes).unwrap();
    assert_eq!(bytes, std::fs::read(&file.0).unwrap());
    // A file that ends inside them was cut short.
    std::fs::write(&file.0, &bytes[..bytes.len() - 1]).unwrap();
    assert!(Module::load(&engine, &file.0).is_err());
}

/// Goes through every trampoline an engine has: a call in, a call out to a host function,
/// a trap between the two, and with safepoints the look at the first one.
fn through_trampolines(engine: &Engine) -> i64 {
    const USER: &str = r#"(module
      (import "host" "twice" (func $twice (param i64) (result i64)))
      (func (export "run") (param i64 f64) (result i64)
        (i64.add (call $twice (local.get 0)) (i64.trunc_f64_s (local.get 1))))
      (func (export "trap") (result f32) unreachable))"#;
    let store = Store::new(engine);
    let mut thread = Thread::new(&store).unwrap();
    let module = Module::new(engine, &wat::parse_str(USER).unwrap()).unwrap();
    let ty = FuncType::new([ValType::I64], [ValType::I64]);
    let twice = Func::new(&store, ty, |_, args, results| {
        let Val::I64(value) = args[0] else { panic!() };
        results[0] = Val::I64(value * 2);
        Ok(())
    });
    let instance = Instance::new(&store, &module, &[Extern::Func(twice.unwrap())], &mut thread).unwrap();
    let trap = thread.call(instance.func(&store, "trap").unwrap().unwrap(), &[]).unwrap_err();
    assert_eq!(trap.as_trap().unwrap().code(), TrapCode::Unreachable);
    let run = instance.func(&store, "run").unwrap().unwrap();
    let Val::I64(result) = thread.call(run, &[Val::I64(20), Val::F64(2.0f64.to_bits())]).unwrap()[0] else {
        panic!()
    };
    result
}

#[test]
fn an_engine_that_loads_the_trampolines_of_another_compiles_none() {
    for safepoints in [false, true] {
        let config = Config { safepoints, ..Config::default() };
        let first = Engine::new(&config).unwrap();
        assert_eq!(first.trampolines(), 0);
        assert_eq!(through_trampolines(&first), 42);
        // One into each of the two types that were called, one of the host function's
        // type, and the one of safepoints.
        let count = first.trampolines();
        assert_eq!(count, 3 + usize::from(safepoints));
        let file = File::new(if safepoints { "trampolines-safepoints" } else { "trampolines" });
        let mut bytes = Vec::new();
        first.save_trampolines(&mut bytes).unwrap();
        std::fs::write(&file.0, &bytes).unwrap();

        let second = Engine::new(&config).unwrap();
        assert!(second.load_trampolines(&file.0).unwrap());
        assert_eq!(second.trampolines(), count);
        assert_eq!(through_trampolines(&second), 42);
        assert_eq!(second.trampolines(), count, "one was compiled though it was loaded");
        // What it has is what it loaded: it writes the same file.
        let mut again = Vec::new();
        second.save_trampolines(&mut again).unwrap();
        assert_eq!(again, bytes);

        // An engine keeps a trampoline it has, and takes the ones it has not.
        let third = Engine::new(&config).unwrap();
        let store = Store::new(&third);
        Func::new(&store, FuncType::new([ValType::I64], [ValType::I64]), |_, _, _| Ok(())).unwrap();
        assert_eq!(third.trampolines(), 1);
        assert!(third.load_trampolines(&file.0).unwrap());
        assert_eq!(third.trampolines(), count);
        assert_eq!(through_trampolines(&third), 42);
        assert_eq!(third.trampolines(), count);
    }
}

#[test]
fn trampolines_of_other_settings_are_a_miss_and_damaged_ones_an_error() {
    let engine = Engine::new(&Config::default()).unwrap();
    assert_eq!(through_trampolines(&engine), 42);
    let mut whole = Vec::new();
    engine.save_trampolines(&mut whole).unwrap();
    let file = File::new("trampolines-damaged");
    std::fs::write(&file.0, &whole).unwrap();

    let other = Engine::new(&Config { safepoints: true, ..Config::default() }).unwrap();
    assert!(!other.load_trampolines(&file.0).unwrap());
    // A stored module is not a file of trampolines, nor is anything else.
    let module = Module::new(&engine, &wat::parse_str(GUEST).unwrap()).unwrap();
    module.save_to(&file.0).unwrap();
    let fresh = || Engine::new(&Config::default()).unwrap();
    assert!(!fresh().load_trampolines(&file.0).unwrap());
    for not_one in [&b""[..], b"short", &[0u8; 4096]] {
        std::fs::write(&file.0, not_one).unwrap();
        assert!(!fresh().load_trampolines(&file.0).unwrap());
    }
    assert!(matches!(fresh().load_trampolines(&File::new("none").0), Err(Error::Resource(_))));

    // Cut short, longer than it says, or with a byte changed: an error, and nothing taken.
    let mut longer = whole.clone();
    longer.push(0);
    let mut damaged = whole.clone();
    damaged[whole.len() / 2] ^= 0x40;
    for bad in [&whole[..32], &whole[..whole.len() - 1], &longer[..], &damaged[..]] {
        std::fs::write(&file.0, bad).unwrap();
        let engine = fresh();
        assert!(engine.load_trampolines(&file.0).is_err());
        assert_eq!(engine.trampolines(), 0);
        assert_eq!(through_trampolines(&engine), 42);
    }
}
