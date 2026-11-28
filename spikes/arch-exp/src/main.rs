//! Throwaway experiments backing docs/arch.md. Run: `arch-exp <test> [args]`.
//!
//!   e1            atomics on an unshared memory64 (wasm_threads on, shared_memory off)
//!   e2 <variant>  host page protection inside a linear memory (run in a child process)
//!   e5            patched task fibers: suspend, move the Store to another thread, resume
//!   e6 <mode> <n> <busybox.wasm>   Store-per-process cost and reclamation
//!   e7            compile-time Send/Sync facts

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::executor::block_on;
use wasmtime::*;

mod e9;

fn kernel_like_config() -> Config {
    let mut cfg = Config::new();
    cfg.wasm_memory64(true);
    cfg.wasm_exceptions(true);
    cfg.wasm_function_references(true);
    cfg.wasm_gc(true);
    cfg.wasm_tail_call(true);
    cfg.wasm_extended_const(true);
    cfg.wasm_bulk_memory(true);
    cfg.wasm_multi_value(true);
    cfg.wasm_reference_types(true);
    cfg.wasm_simd(true);
    cfg.epoch_interruption(true);
    cfg.max_wasm_stack(8 << 20);
    cfg.async_stack_size(16 << 20);
    cfg.memory_reservation(512 << 20);
    cfg.memory_may_move(false);
    cfg
}

fn mem64(pages: u64) -> Result<MemoryType> {
    MemoryTypeBuilder::new().memory64(true).min(pages).build()
}

fn rss_kib() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok();
    out.and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------- e1
fn e1() -> Result<()> {
    let wat = r#"(module
      (import "env" "memory" (memory i64 1))
      (func (export "cas") (param i64 i32 i32) (result i32)
        (i32.atomic.rmw.cmpxchg (local.get 0) (local.get 1) (local.get 2)))
      (func (export "aload") (param i64) (result i32) (i32.atomic.load (local.get 0)))
      (func (export "add") (param i64 i32) (result i32)
        (i32.atomic.rmw.add (local.get 0) (local.get 1)))
      (func (export "notify") (param i64) (result i32)
        (memory.atomic.notify (local.get 0) (i32.const 1)))
      (func (export "wait") (param i64) (result i32)
        (memory.atomic.wait32 (local.get 0) (i32.const 0) (i64.const 1000000))))"#;

    // Without wasm_threads the module must not validate.
    let cfg_off = kernel_like_config();
    let eng_off = Engine::new(&cfg_off)?;
    let off = Module::new(&eng_off, wat);
    println!("e1 wasm_threads=off: Module::new -> {}", if off.is_ok() { "OK (unexpected)".into() } else { format!("rejected: {}", first_line(&format!("{:#}", off.err().unwrap()))) });

    let mut cfg = kernel_like_config();
    cfg.wasm_threads(true); // note: shared_memory stays off
    let engine = Engine::new(&cfg)?;
    let module = Module::new(&engine, wat)?;
    println!("e1 wasm_threads=on, shared_memory=off: module with atomics validates and compiles");

    let mut store = Store::new(&engine, ());
    store.set_epoch_deadline(u64::MAX / 2);
    let mem = block_on(Memory::new_async(&mut store, mem64(1)?))?;
    let inst = block_on(Instance::new_async(&mut store, &module, &[mem.into()]))?;
    let cas = inst.get_typed_func::<(i64, i32, i32), i32>(&mut store, "cas")?;
    let aload = inst.get_typed_func::<i64, i32>(&mut store, "aload")?;
    let add = inst.get_typed_func::<(i64, i32), i32>(&mut store, "add")?;
    let notify = inst.get_typed_func::<i64, i32>(&mut store, "notify")?;
    let wait = inst.get_typed_func::<i64, i32>(&mut store, "wait")?;

    let old = block_on(cas.call_async(&mut store, (64, 0, 7)))?;
    let now = block_on(aload.call_async(&mut store, 64))?;
    let prev = block_on(add.call_async(&mut store, (64, 5)))?;
    let now2 = block_on(aload.call_async(&mut store, 64))?;
    println!("e1 cmpxchg(0->7) returned {old}, load={now}; rmw.add(5) returned {prev}, load={now2}");
    let unaligned = block_on(cas.call_async(&mut store, (65, 0, 1)));
    println!("e1 cmpxchg at unaligned address 65 -> {}", res_str(&unaligned));
    let n = block_on(notify.call_async(&mut store, 64));
    println!("e1 memory.atomic.notify on unshared memory -> {}", res_str(&n));
    let w = block_on(wait.call_async(&mut store, 64));
    println!("e1 memory.atomic.wait32 on unshared memory -> {}", res_str(&w));
    Ok(())
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").to_string()
}

fn res_str<T: std::fmt::Debug>(r: &Result<T>) -> String {
    match r {
        Ok(v) => format!("Ok({v:?})"),
        Err(e) => {
            let t = e.downcast_ref::<Trap>();
            format!("Err(trap={t:?}; {})", first_line(&format!("{e:#}")))
        }
    }
}

// ---------------------------------------------------------------- e2
fn e2_child(variant: &str) -> Result<()> {
    let engine = Engine::new(&kernel_like_config())?;
    let wat = r#"(module
      (import "env" "memory" (memory i64 1))
      (func (export "load8") (param i64) (result i32) (i32.load8_u (local.get 0)))
      (func (export "store8") (param i64 i32) (i32.store8 (local.get 0) (local.get 1)))
      (data $seg "passive-segment-bytes")
      (func (export "fill") (param i64 i64) (memory.fill (local.get 0) (i32.const 7) (local.get 1)))
      (func (export "copy") (param i64 i64 i64) (memory.copy (local.get 0) (local.get 1) (local.get 2)))
      (func (export "init") (param i64) (memory.init $seg (local.get 0) (i32.const 0) (i32.const 8))))"#;
    let module = Module::new(&engine, wat)?;
    let mut store = Store::new(&engine, ());
    store.set_epoch_deadline(u64::MAX / 2);
    let mem = block_on(Memory::new_async(&mut store, mem64(64)?))?; // 4 MiB accessible
    let inst = block_on(Instance::new_async(&mut store, &module, &[mem.into()]))?;
    let load8 = inst.get_typed_func::<i64, i32>(&mut store, "load8")?;
    let store8 = inst.get_typed_func::<(i64, i32), ()>(&mut store, "store8")?;

    // SAFETY: experiment only. Range is inside the accessible part of a live linear memory.
    let host_page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    let off: usize = 1 << 20;
    let base = mem.data_ptr(&store);
    let page = unsafe { base.add(off) } as *mut libc::c_void;
    println!("e2[{variant}] host page = {host_page} bytes; target guest addr = {off:#x}");

    block_on(store8.call_async(&mut store, (off as i64, 0x5a)))?;
    match variant {
        "none-load" | "none-store" | "host-read" | "fill-across" | "copy-into" | "copy-from" | "init-into" => {
            let rc = unsafe { libc::mprotect(page, host_page, libc::PROT_NONE) };
            println!("e2[{variant}] mprotect(PROT_NONE) rc={rc}");
        }
        "ro-load" | "ro-store" => {
            let rc = unsafe { libc::mprotect(page, host_page, libc::PROT_READ) };
            println!("e2[{variant}] mprotect(PROT_READ) rc={rc}");
        }
        "hole-load" => {
            let p = unsafe {
                libc::mmap(page, host_page, libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED, -1, 0)
            };
            println!("e2[{variant}] mmap(PROT_NONE, MAP_FIXED) ok={}", p != libc::MAP_FAILED);
        }
        _ => bail!("unknown variant"),
    }
    use std::io::Write;
    std::io::stdout().flush().ok();

    match variant {
        "none-load" | "ro-load" | "hole-load" => {
            let r = block_on(load8.call_async(&mut store, off as i64));
            println!("e2[{variant}] guest load -> {}", res_str(&r));
        }
        "none-store" | "ro-store" => {
            let r = block_on(store8.call_async(&mut store, (off as i64, 1)));
            println!("e2[{variant}] guest store -> {}", res_str(&r));
        }
        "fill-across" => {
            let fill = inst.get_typed_func::<(i64, i64), ()>(&mut store, "fill")?;
            let r = block_on(fill.call_async(&mut store, (off as i64 - 64, 128)));
            println!("e2[{variant}] guest memory.fill spanning the protected page -> {}", res_str(&r));
        }
        "copy-into" => {
            let copy = inst.get_typed_func::<(i64, i64, i64), ()>(&mut store, "copy")?;
            let r = block_on(copy.call_async(&mut store, (off as i64, 0, 64)));
            println!("e2[{variant}] guest memory.copy with protected destination -> {}", res_str(&r));
        }
        "copy-from" => {
            let copy = inst.get_typed_func::<(i64, i64, i64), ()>(&mut store, "copy")?;
            let r = block_on(copy.call_async(&mut store, (0, off as i64, 64)));
            println!("e2[{variant}] guest memory.copy with protected source -> {}", res_str(&r));
        }
        "init-into" => {
            let init = inst.get_typed_func::<i64, ()>(&mut store, "init")?;
            let r = block_on(init.call_async(&mut store, off as i64));
            println!("e2[{variant}] guest memory.init into the protected page -> {}", res_str(&r));
        }
        "host-read" => {
            let mut b = [0u8; 1];
            let r = mem.read(&store, off, &mut b);
            println!("e2[{variant}] host Memory::read -> {r:?} {b:?}");
        }
        _ => {}
    }
    // The Store must still be usable after a trap on a protected page.
    let r = block_on(load8.call_async(&mut store, 0));
    println!("e2[{variant}] subsequent guest load at 0 -> {}", res_str(&r));
    Ok(())
}

fn e2_parent() -> Result<()> {
    let exe = std::env::current_exe()?;
    let all = ["none-load", "none-store", "ro-load", "ro-store", "hole-load", "host-read", "fill-across", "copy-into", "copy-from", "init-into"];
    let only = std::env::var("E2_ONLY").ok();
    for v in all.into_iter().filter(|v| only.as_deref().map_or(true, |o| o.split(',').any(|x| x == *v))) {
        let out = std::process::Command::new(&exe).args(["e2", v]).output()?;
        print!("{}", String::from_utf8_lossy(&out.stdout));
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.trim().is_empty() {
            println!("e2[{v}] stderr: {}", first_line(err.trim()));
        }
        use std::os::unix::process::ExitStatusExt;
        println!(
            "e2[{v}] child exit: code={:?} signal={:?}\n",
            out.status.code(),
            out.status.signal()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- e5
struct Seen(Vec<String>);

fn e5() -> Result<()> {
    let engine = Engine::new(&kernel_like_config())?;
    let wat = r#"(module
      (import "env" "tid" (func $tid))
      (import "env" "block" (func $block))
      (global $n (mut i64) (i64.const 0))
      (func (export "run") (call $tid) (call $block) (call $tid) (call $block) (call $tid))
      (func (export "spin") (param $iters i64)
        (loop $l
          (global.set $n (i64.add (global.get $n) (i64.const 1)))
          (br_if $l (i64.lt_u (global.get $n) (local.get $iters))))
        (call $tid)))"#;
    let module = Module::new(&engine, wat)?;
    let mut linker: Linker<Seen> = Linker::new(&engine);
    linker.func_new("env", "tid", FuncType::new(&engine, [], []), |mut c, _a, _r| {
        c.data_mut().0.push(format!("{:?}", std::thread::current().id()));
        Ok(())
    })?;
    linker.func_new("env", "block", FuncType::new(&engine, [], []), |mut c, _a, _r| {
        c.suspend_fiber()?;
        Ok(())
    })?;

    // (a) explicit suspend in a host import, resumed on other host threads.
    let mut store = Store::new(&engine, Seen(Vec::new()));
    store.set_epoch_deadline(u64::MAX / 2);
    let inst = block_on(linker.instantiate_async(&mut store, &module))?;
    let run = inst.get_typed_func::<(), ()>(&mut store, "run")?;
    let fid = store.spawn_task_fiber(run, ())?;
    let mut steps = Vec::new();
    let mut st = store;
    for _ in 0..4 {
        let (s2, step) = std::thread::spawn(move || {
            let mut s = st;
            let r = block_on(s.step_task_fiber(fid));
            (s, r)
        })
        .join()
        .map_err(|_| format_err!("vcpu thread panicked"))?;
        st = s2;
        let step = step?;
        steps.push(format!("{step:?}"));
        if step == FiberStep::Completed {
            break;
        }
    }
    println!("e5a steps: {steps:?}");
    println!("e5a host threads seen by the guest: {:?}", st.data().0);

    // (b) epoch preemption: the fiber releases the Store at the deadline; each slice runs
    //     on a fresh host thread.
    let mut store = Store::new(&engine, Seen(Vec::new()));
    store.set_epoch_deadline(1);
    store.epoch_deadline_release_task_fiber(1);
    let inst = block_on(linker.instantiate_async(&mut store, &module))?;
    let spin = inst.get_typed_func::<i64, ()>(&mut store, "spin")?;
    let fid = store.spawn_task_fiber(spin, 3_000_000_000)?;
    let stop = Arc::new(AtomicBool::new(false));
    let ticker = {
        let (e, stop) = (engine.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(2));
                e.increment_epoch();
            }
        })
    };
    let mut slices = 0u32;
    let mut threads = std::collections::BTreeSet::new();
    let mut st = store;
    let t0 = Instant::now();
    let done = loop {
        let (s2, step, tid) = std::thread::spawn(move || {
            let mut s = st;
            s.set_epoch_deadline(1);
            let r = block_on(s.step_task_fiber(fid));
            (s, r, format!("{:?}", std::thread::current().id()))
        })
        .join()
        .map_err(|_| format_err!("vcpu thread panicked"))?;
        st = s2;
        threads.insert(tid);
        slices += 1;
        match step? {
            FiberStep::Completed => break true,
            FiberStep::Suspended if slices >= 5000 => break false,
            FiberStep::Suspended => {}
        }
    };
    stop.store(true, Ordering::Relaxed);
    let _ = ticker.join();
    println!(
        "e5b epoch-preempted loop: completed={done} after {slices} slices on {} distinct host threads in {:?}",
        threads.len(),
        t0.elapsed()
    );
    if !done {
        st.abort_task_fiber(fid);
        println!("e5b aborted the still-suspended fiber cleanly");
    }
    Ok(())
}

// ---------------------------------------------------------------- e6
struct Proc {
    limits: StoreLimits,
}

fn imported_memory_min(module: &Module) -> u64 {
    module
        .imports()
        .find_map(|i| match i.ty() {
            ExternType::Memory(m) => Some(m.minimum()),
            _ => None,
        })
        .unwrap_or(1)
}

fn build_imports(linker: &Linker<Proc>, store: &mut Store<Proc>, module: &Module, mem: Memory) -> Result<Vec<Extern>> {
    let mut v = Vec::new();
    for imp in module.imports() {
        match imp.ty() {
            ExternType::Memory(_) => v.push(Extern::Memory(mem)),
            _ => v.push(linker.get(&mut *store, imp.module(), imp.name())?),
        }
    }
    Ok(v)
}

fn e6(mode: &str, n: usize, path: &str) -> Result<()> {
    let engine = Engine::new(&kernel_like_config())?;
    let bytes = std::fs::read(path)?;
    let t = Instant::now();
    let module = Module::new(&engine, &bytes)?;
    println!("e6 compiled {} ({} KiB) in {:?}", path.rsplit('/').next().unwrap_or(path), bytes.len() >> 10, t.elapsed());
    let n_imports = module.imports().len();
    let table_min: u64 = module
        .exports()
        .chain(std::iter::empty())
        .filter_map(|e| match e.ty() {
            ExternType::Table(t) => Some(t.minimum()),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    println!("e6 module: {n_imports} imports, exported table min = {table_min}");
    let mut linker: Linker<Proc> = Linker::new(&engine);
    linker.define_unknown_imports_as_traps(&module)?;
    let linker = linker; // immutable from here on, shared by every "process"
    let pages = imported_memory_min(&module) + 9;
    let limits = || StoreLimitsBuilder::new().instances(1_000_000).memories(1_000_000).tables(1_000_000).build();

    let rss0 = rss_kib();
    let t0 = Instant::now();
    match mode {
        // One Store per process: create, instantiate, drop.
        "per-process" => {
            for _ in 0..n {
                let mut store = Store::new(&engine, Proc { limits: limits() });
                store.limiter(|p| &mut p.limits);
                store.set_epoch_deadline(u64::MAX / 2);
                let mem = block_on(Memory::new_async(&mut store, mem64(pages)?))?;
                let imports = build_imports(&linker, &mut store, &module, mem)?;
                let _inst = block_on(Instance::new_async(&mut store, &module, &imports))?;
                drop(store);
            }
        }
        // Today's model: every process image is instantiated into the same Store.
        "one-store" => {
            let mut store = Store::new(&engine, Proc { limits: limits() });
            store.limiter(|p| &mut p.limits);
            store.set_epoch_deadline(u64::MAX / 2);
            let mem = block_on(Memory::new_async(&mut store, mem64(pages)?))?;
            for _ in 0..n {
                let imports = build_imports(&linker, &mut store, &module, mem)?;
                let _inst = block_on(Instance::new_async(&mut store, &module, &imports))?;
            }
            let rss_live = rss_kib();
            println!("e6[{mode}] RSS with the Store still alive: {} MiB", rss_live >> 10);
            drop(store);
        }
        _ => bail!("unknown mode"),
    }
    let dt = t0.elapsed();
    let rss1 = rss_kib();
    println!(
        "e6[{mode}] n={n}: {:.1} us per instantiate; RSS before={} MiB after={} MiB (delta {} KiB, {:.2} KiB per iteration)",
        dt.as_secs_f64() * 1e6 / n as f64,
        rss0 >> 10,
        rss1 >> 10,
        rss1 as i64 - rss0 as i64,
        (rss1 as f64 - rss0 as f64) / n as f64
    );
    Ok(())
}

// ---------------------------------------------------------------- e7
fn assert_send<T: Send>() {}
fn assert_sync<T: Sync>() {}
fn e7() {
    assert_send::<Store<Proc>>();
    assert_send::<Engine>();
    assert_sync::<Engine>();
    assert_send::<Module>();
    assert_sync::<Module>();
    assert_send::<Linker<Proc>>();
    assert_sync::<Linker<Proc>>();
    assert_send::<Memory>();
    assert_send::<Instance>();
    println!("e7 compiles: Store<T: Send> is Send; Engine, Module and Linker<T> are Send + Sync");
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("e1") => e1(),
        Some("e2") => match args.get(2) {
            Some(v) => e2_child(v),
            None => e2_parent(),
        },
        Some("e5") => e5(),
        Some("e9") => match args.get(2).and_then(|s| s.parse::<i32>().ok()) {
            Some(k) => e9::child(kernel_like_config(), k),
            None => e9::parent(),
        },
        Some("e6") => e6(
            args.get(2).map(String::as_str).unwrap_or("per-process"),
            args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000),
            args.get(4).map(String::as_str).unwrap_or(""),
        ),
        Some("e7") => {
            e7();
            Ok(())
        }
        _ => bail!("usage: arch-exp e1|e2|e5|e6|e7"),
    }
}
