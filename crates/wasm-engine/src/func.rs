//! Functions: what a handle to one is, and host functions
//! (`docs/wasm-engine.md` §3.3, §4.5).

use std::mem::offset_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_compile::layout::{func_ref, host};
use wasmos_wasm_compile::{CompileError, FuncType, TrampolineKind, ValType};

use crate::caller::Caller;
use crate::engine::{Engine, TypeInfo};
use crate::entry;
use crate::error::Error;
use crate::store::{Handle, Store};
use crate::thread_state::ThreadState;
use crate::val::{Few, RawVal, Slot, Val};

/// A function of a store, compiled or the host's: what is needed to call it and to put it
/// into a table or an import.
pub(crate) struct FuncData {
    /// The engine's record of its type.
    pub(crate) ty: Arc<TypeInfo>,
    /// The address of its code, in the convention of compiled code.
    pub(crate) code: usize,
    /// The context its code is called with.
    pub(crate) context: usize,
    /// The address of its function record: what a table element that refers to it holds.
    pub(crate) record: usize,
    /// For a host function, what `context` and `record` point into.
    _host: Option<Arc<HostFunc>>,
}

impl FuncData {
    /// A function an instance defines. Its code, context and record are the instance's,
    /// which the store keeps.
    pub(crate) fn compiled(ty: Arc<TypeInfo>, code: usize, context: usize, record: usize) -> Self {
        Self { ty, code, context, record, _host: None }
    }
}

/// What a host function is called with: the calling thread, the arguments, and the results
/// to fill in, which start as zeros of the result types.
pub type HostFn = dyn Fn(&mut Caller<'_>, &[Val], &mut [Val]) -> Result<(), Error> + Send + Sync;

/// What a raw host function is called with: the calling thread, and the values of the call
/// as compiled code passes them. The arguments are the first of them, in order; the
/// function leaves its results in the same places, the first result where the first
/// argument was. There is always at least one value.
pub type RawHostFn = dyn Fn(&mut Caller<'_>, &mut [RawVal]) -> Result<(), Error> + Send + Sync;

enum HostCall {
    Typed(Box<HostFn>),
    Raw(Box<RawHostFn>),
}

/// A host function. Its address is the context of its record, so its first word is what
/// the host trampoline loads and calls (`layout::host::SHIM`).
#[repr(C)]
pub(crate) struct HostFunc {
    shim: usize,
    /// Its function record: code, context, type identifier, and a spare word.
    record: [AtomicU64; 4],
    ty: FuncType,
    call: HostCall,
}

const _: () = assert!(offset_of!(HostFunc, shim) == host::SHIM as usize);
const _: () = assert!(size_of::<[AtomicU64; 4]>() == func_ref::SIZE as usize);

impl HostFunc {
    /// How many values the array the host trampoline passes has.
    pub(crate) fn slots(&self) -> usize {
        self.ty.params().len().max(self.ty.results().len()).max(1)
    }

    /// Runs the function with the arguments in `slots` and leaves the results there. `fp`
    /// is the frame pointer of the trampoline that called.
    pub(crate) fn invoke(&self, thread: &ThreadState, slots: &mut [Slot], fp: usize) -> Result<(), Error> {
        if thread.cancelled() {
            return Err(Error::Cancelled);
        }
        let mut caller = Caller::new(thread, fp);
        let call = match &self.call {
            HostCall::Raw(call) => return call(&mut caller, slots),
            HostCall::Typed(call) => call,
        };
        let store = thread.store();
        let (params, returned) = (self.ty.params(), self.ty.results());
        let mut args = Few::of(params.len(), Val::I32(0));
        for ((ty, slot), arg) in params.iter().zip(slots.iter()).zip(args.as_mut_slice()) {
            *arg = slot.get_in(store, *ty)?;
        }
        let mut results = Few::of(returned.len(), Val::I32(0));
        for (ty, result) in returned.iter().zip(results.as_mut_slice()) {
            *result = Val::zero(*ty);
        }
        call(&mut caller, args.as_slice(), results.as_mut_slice())?;
        for ((ty, value), slot) in returned.iter().zip(results.as_slice()).zip(slots.iter_mut()) {
            if value.ty() != *ty {
                let why = format!("a host function returned a {} for a {ty}", value.ty());
                return Err(Error::Arguments(why));
            }
            *slot = Slot::of_in(store, value)?;
        }
        Ok(())
    }
}

/// A host function that is in no store yet: made once for an engine, and put into every
/// store that uses it ([`SharedFunc::in_store`]), which costs that store nothing but a
/// handle. Cheap to clone.
#[derive(Clone)]
pub struct SharedFunc {
    engine: Engine,
    data: Arc<FuncData>,
}

impl SharedFunc {
    fn make(engine: &Engine, ty: FuncType, call: HostCall) -> Result<Self, Error> {
        if ty.has_exception() {
            let place = "a host function's parameters or results";
            return Err(Error::Compile(CompileError::ExceptionEscapes(place)));
        }
        let info = engine.type_info(&ty);
        let code = engine.trampoline(&info, TrampolineKind::Host)?;
        let host = Arc::new(HostFunc {
            shim: entry::host_shim_address(),
            record: Default::default(),
            ty,
            call,
        });
        let context = Arc::as_ptr(&host) as usize;
        let [record_code, record_context, record_type, _] = &host.record;
        record_code.store(code as u64, Ordering::Release);
        record_context.store(context as u64, Ordering::Release);
        record_type.store(info.id, Ordering::Release);
        let record = host.record.as_ptr() as usize;
        let data = FuncData { ty: info, code, context, record, _host: Some(host) };
        Ok(Self { engine: engine.clone(), data: Arc::new(data) })
    }

    /// A host function of type `ty`, as [`Func::new`] makes one.
    pub fn new<F>(engine: &Engine, ty: FuncType, func: F) -> Result<Self, Error>
    where
        F: Fn(&mut Caller<'_>, &[Val], &mut [Val]) -> Result<(), Error> + Send + Sync + 'static,
    {
        Self::make(engine, ty, HostCall::Typed(Box::new(func)))
    }

    /// A raw host function of type `ty`, as [`Func::new_raw`] makes one.
    pub fn new_raw<F>(engine: &Engine, ty: FuncType, func: F) -> Result<Self, Error>
    where
        F: Fn(&mut Caller<'_>, &mut [RawVal]) -> Result<(), Error> + Send + Sync + 'static,
    {
        let numeric = |ty: &ValType| !matches!(ty, ValType::FuncRef | ValType::ExternRef | ValType::ExnRef);
        if !ty.params().iter().chain(ty.results()).all(numeric) {
            let why = "a raw host function takes and returns numbers only";
            return Err(Error::Arguments(why.to_string()));
        }
        Self::make(engine, ty, HostCall::Raw(Box::new(func)))
    }

    /// The type of the function.
    pub fn ty(&self) -> &FuncType {
        &self.data.ty.ty
    }

    /// The function as a function of `store`, which has to be a store of the engine the
    /// function was made for. Asked again for the same store, it gives the same handle.
    pub fn in_store(&self, store: &Store) -> Result<Func, Error> {
        if !store.engine().same(&self.engine) {
            return Err(Error::WrongStore);
        }
        store.add_func(Arc::clone(&self.data)).map(Func)
    }
}

/// A handle to a function of a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Func(pub(crate) Handle);

impl Func {
    /// A host function of type `ty`.
    ///
    /// The function is given the thread that called it. It returns an error to stop the
    /// code that called it: an [`Error::Trap`] to raise a trap, anything else to give the
    /// embedder that error. A panic in it goes on through the compiled code to whoever
    /// resumed the thread.
    ///
    /// The function is kept until the store is dropped, so one that holds the store keeps
    /// it for ever; it has the store through [`Caller::store`].
    ///
    /// An [`Error::Exception`] it returns is thrown where it was called: the code that
    /// called it can catch it. That is also how an exception of code the function called
    /// ([`Caller::call`]) goes on past the function, if the function returns the error it
    /// was given.
    pub fn new<F>(store: &Store, ty: FuncType, func: F) -> Result<Self, Error>
    where
        F: Fn(&mut Caller<'_>, &[Val], &mut [Val]) -> Result<(), Error> + Send + Sync + 'static,
    {
        SharedFunc::new(store.engine(), ty, func)?.in_store(store)
    }

    /// A host function of type `ty` that takes its values as compiled code passes them,
    /// with nothing converted or allocated for the call ([`RawHostFn`]). Its type may name
    /// numbers only: a reference is refused, because a raw value that is taken for one
    /// would be an address the engine follows.
    ///
    /// What it writes for a result is taken as a value of the result's type, whatever it
    /// is; everything else is as for [`Func::new`].
    pub fn new_raw<F>(store: &Store, ty: FuncType, func: F) -> Result<Self, Error>
    where
        F: Fn(&mut Caller<'_>, &mut [RawVal]) -> Result<(), Error> + Send + Sync + 'static,
    {
        SharedFunc::new_raw(store.engine(), ty, func)?.in_store(store)
    }

    /// The type of the function.
    pub fn ty(&self, store: &Store) -> Result<FuncType, Error> {
        Ok(store.func(self.0)?.ty.ty.clone())
    }
}
