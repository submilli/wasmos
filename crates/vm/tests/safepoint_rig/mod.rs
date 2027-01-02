//! What the `engine_safepoint_*` tests share: a module compiled as a `Host` compiles a
//! program, and a call of it run one time slice at a time on a store of the Host's engine,
//! as a vCPU steps a thread (`docs/arch.md` §4.5, §10.1; `docs/wasm-engine.md` §3.7).

#![allow(dead_code, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use wasmos_vm::{Host, HostConfig};
use wasmos_wasm_engine::{
    Engine, Error, Extern, Func, Global, Instance, Module, Progress, Store, Thread, Val,
};

use crate::wasm_builders::{TestError, TestResult};

pub fn host() -> Result<Host, TestError> {
    Host::new(HostConfig::default()).map_err(|e| format!("{e:?}").into())
}

/// Compiles `wasm` as the `Host` compiles a program: on its engine, whose code has
/// safepoints, and with the names of the ABI, so that `__submilli_signal_poll` is what a
/// requested poll calls and `__submilli_thread_start` runs none at its entry. Every mutable
/// global the module defines is thread-scoped, as in a process.
pub fn compile(host: &Host, wasm: &[u8]) -> Result<Module, TestError> {
    Ok(host.compile(wasm).map_err(|e| format!("{e:?}"))?.0)
}

pub fn func(store: &Store, instance: Instance, name: &str) -> Result<Func, TestError> {
    instance.func(store, name)?.ok_or_else(|| format!("missing function {name}").into())
}

pub fn global(store: &Store, instance: Instance, name: &str) -> Result<Global, TestError> {
    match instance.export(store, name)? {
        Some(Extern::Global(global)) => Ok(global),
        _ => Err(format!("missing global {name}").into()),
    }
}

/// Advances the engine's epoch every millisecond until it is dropped.
pub struct Ticker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Ticker {
    pub fn new(engine: &Engine) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (engine, stopped) = (engine.clone(), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
                engine.increment_epoch();
            }
        });
        Self { stop, thread: Some(thread) }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A call on a thread of its own that runs one time slice at a time.
pub struct Sliced {
    pub thread: Thread,
    store: Store,
    call: Option<(Func, Vec<Val>)>,
}

impl Sliced {
    /// A thread of `store` that will call `func`, with a deadline one tick from now.
    pub fn new(store: &Store, func: Func, args: &[Val]) -> Result<Self, Error> {
        let thread = Thread::new(store)?;
        thread.yield_after(Some(1));
        Ok(Self { thread, store: store.clone(), call: Some((func, args.to_vec())) })
    }

    /// Runs the call until it returns or yields at a safepoint because its deadline passed,
    /// and then gives it the next deadline, one tick on.
    pub fn step(&mut self) -> Result<Progress, Error> {
        let progress = match self.call.take() {
            Some((func, args)) => self.thread.start(func, &args)?,
            None => self.thread.resume()?,
        };
        if progress == Progress::Yielded {
            self.thread.yield_after(Some(1));
        }
        Ok(progress)
    }

    /// Asks the thread to run the poll function at its next safepoint.
    pub fn request_poll(&self) {
        self.thread.handle().request_poll();
    }

    /// The value `global` has for this thread.
    pub fn global(&self, global: Global) -> Result<Val, Error> {
        if global.is_thread_scoped(&self.store)? { self.thread.global(global) } else { global.get(&self.store) }
    }

    /// Steps, while the epoch advances every millisecond, until `flag` is `expected`. Each of
    /// those steps has to end in a yield.
    pub fn step_until_global_eq(&mut self, flag: Global, expected: i32) -> TestResult {
        let _ticker = Ticker::new(self.store.engine());
        loop {
            let step = self.step()?;
            assert_eq!(step, Progress::Yielded);
            if self.global(flag)?.i32() == Some(expected) {
                return Ok(());
            }
        }
    }

    /// Steps until the call returns, and says how often it yielded on the way.
    pub fn finish(&mut self) -> Result<u32, Error> {
        let mut yields = 0_u32;
        loop {
            match self.step()? {
                Progress::Returned(_) => return Ok(yields),
                Progress::Yielded => yields = yields.saturating_add(1),
                Progress::Suspended => panic!("nothing here suspends a thread"),
            }
        }
    }
}
