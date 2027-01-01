//! Functions: what a handle to one is, and host functions
//! (`docs/wasm-engine.md` §3.3, §4.5).

use std::mem::offset_of;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use wasmos_wasm_compile::layout::{func_ref, host};
use wasmos_wasm_compile::{CompileError, FuncType};

use crate::caller::Caller;
use crate::engine::TypeInfo;
use crate::entry;
use crate::error::Error;
use crate::store::{Handle, Store};
use crate::thread_state::ThreadState;
use crate::val::{Slot, Val};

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

/// A host function. Its address is the context of its record, so its first word is what
/// the host trampoline loads and calls (`layout::host::SHIM`).
#[repr(C)]
pub(crate) struct HostFunc {
    shim: usize,
    /// Its function record: code, context, type identifier, and a spare word.
    record: [AtomicU64; 4],
    ty: FuncType,
    call: Box<HostFn>,
}

const _: () = assert!(offset_of!(HostFunc, shim) == host::SHIM as usize);
const _: () = assert!(size_of::<[AtomicU64; 4]>() == func_ref::SIZE as usize);

impl HostFunc {
    /// How many values the array the host trampoline passes has.
    pub(crate) fn slots(&self) -> usize {
        self.ty.params().len().max(self.ty.results().len()).max(1)
    }

    /// Runs the function with the arguments in `slots` and leaves the results there.
    pub(crate) fn invoke(&self, thread: &ThreadState, slots: &mut [Slot]) -> Result<(), Error> {
        if thread.cancelled() {
            return Err(Error::Cancelled);
        }
        let store = thread.store();
        let args = self
            .ty
            .params()
            .iter()
            .zip(slots.iter())
            .map(|(ty, slot)| slot.get_in(store, *ty))
            .collect::<Result<Vec<_>, _>>()?;
        let mut results: Vec<Val> = self.ty.results().iter().map(|ty| Val::zero(*ty)).collect();
        (self.call)(&mut Caller::new(thread), &args, &mut results)?;
        for ((ty, value), slot) in self.ty.results().iter().zip(&results).zip(slots.iter_mut()) {
            if value.ty() != *ty {
                let why = format!("a host function returned a {} for a {ty}", value.ty());
                return Err(Error::Arguments(why));
            }
            *slot = Slot::of_in(store, value)?;
        }
        Ok(())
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
        if ty.has_exception() {
            let place = "a host function's parameters or results";
            return Err(Error::Compile(CompileError::ExceptionEscapes(place)));
        }
        let info = store.engine().type_info(&ty);
        let code = store.engine().trampolines(&info)?.host;
        let host = Arc::new(HostFunc {
            shim: entry::host_shim_address(),
            record: Default::default(),
            ty,
            call: Box::new(func),
        });
        let context = Arc::as_ptr(&host) as usize;
        let [record_code, record_context, record_type, _] = &host.record;
        record_code.store(code as u64, Ordering::Release);
        record_context.store(context as u64, Ordering::Release);
        record_type.store(info.id, Ordering::Release);
        let record = host.record.as_ptr() as usize;
        let data = FuncData { ty: info, code, context, record, _host: Some(host) };
        store.add_func(Arc::new(data)).map(Self)
    }

    /// The type of the function.
    pub fn ty(&self, store: &Store) -> Result<FuncType, Error> {
        Ok(store.func(self.0)?.ty.ty.clone())
    }
}
