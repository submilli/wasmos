//! The state of a thread, which starts with the thread context compiled code is given
//! (`docs/wasm-engine.md` §3.2, §6).

use std::any::Any;
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use wasmos_wasm_compile::layout::thread as ctx;
use wasmos_wasm_compile::TrapCode;

use crate::capture::{Buffers, Details, Machine};
use crate::cells::Cells;
use crate::error::Error;
use crate::exception::Exceptions;
use crate::global::{Global, ThreadCell};
use crate::safepoint::{Safepoint, ThreadHandle};
use crate::stack::Suspender;
use crate::store::Store;
use crate::trap::Trap;
use crate::traphandler::Registers;
use crate::val::Val;

/// What a host function raised, on its way past the compiled code that called it.
pub(crate) enum Pending {
    Error(Error),
    Panic(Box<dyn Any + Send>),
}

/// The state of a thread. It starts with the thread context, so its address is what
/// compiled code is given (`layout::thread`).
#[repr(C)]
pub(crate) struct ThreadState {
    /// The thread context: the stack limit, a word for fuel, where the innermost entry
    /// from the host continues after a trap, the epoch's address and the deadline, and
    /// the addresses of the thread's globals and of its safepoint page.
    context: [AtomicU64; ctx::WORDS],
    /// The trap the fault handler recorded: a `TrapCode`, or 0.
    pub(crate) trap: AtomicU8,
    /// Whether that trap has a fault address, and the address.
    fault_known: AtomicBool,
    fault_address: AtomicU64,
    /// The program counter of that trap.
    fault_pc: AtomicU64,
    /// Set when the thread is being dropped.
    cancelled: AtomicBool,
    pending: Mutex<Option<Pending>>,
    /// The exceptions the thread's code has thrown and may still have a reference to.
    exceptions: Mutex<Exceptions>,
    /// The way off the thread's stack, known once the stack exists.
    pub(crate) suspender: OnceLock<Suspender>,
    store: Store,
    /// The thread's values of the store's thread-scoped globals.
    cells: Arc<Cells>,
    /// What is asked of the thread at its next safepoint.
    pub(crate) safepoint: Safepoint,
    /// Room for what a fault captures, if the engine captures anything.
    capture: Option<Buffers>,
    /// How many entries from the host into compiled code are inside one another.
    depth: AtomicU32,
    /// The `Arc` this state is in, for a handle to the thread.
    me: OnceLock<Weak<ThreadState>>,
    /// What the embedder gave the thread.
    data: Option<Arc<dyn Any + Send + Sync>>,
}

impl ThreadState {
    pub(crate) fn new(store: &Store, data: Option<Arc<dyn Any + Send + Sync>>) -> Result<Self, Error> {
        let config = *store.engine().config();
        let cells = store.new_cells()?;
        let safepoint = Safepoint::new(config.safepoint_page)?;
        let capture = Buffers::new(config.capture)?;
        let state = Self {
            context: Default::default(),
            trap: AtomicU8::new(0),
            fault_known: AtomicBool::new(false),
            fault_address: AtomicU64::new(0),
            fault_pc: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            pending: Mutex::new(None),
            exceptions: Mutex::default(),
            suspender: OnceLock::new(),
            store: store.clone(),
            cells,
            safepoint,
            capture,
            depth: AtomicU32::new(0),
            me: OnceLock::new(),
            data,
        };
        state.set(ctx::EPOCH, store.engine().clock_address() as u64);
        // Zero: the thread looks at its first safepoint.
        state.set(ctx::DEADLINE, 0);
        state.set(ctx::GLOBALS, state.cells.address() as u64);
        state.set(ctx::SAFEPOINT_PAGE, state.safepoint.page_address() as u64);
        if config.safepoints {
            state.set(ctx::SAFEPOINT_CALL, store.engine().safepoint_call()? as u64);
        }
        Ok(state)
    }

    fn word(&self, offset: i32) -> Option<&AtomicU64> {
        self.context.get(usize::try_from(offset).ok()? / 8)
    }

    fn load(&self, offset: i32) -> u64 {
        self.word(offset).map_or(0, |word| word.load(Ordering::Acquire))
    }

    pub(crate) fn set(&self, offset: i32, value: u64) {
        if let Some(word) = self.word(offset) {
            word.store(value, Ordering::Release);
        }
    }

    /// The address of the thread context.
    pub(crate) fn address(&self) -> usize {
        self.context.as_ptr() as usize
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn data(&self) -> Option<&(dyn Any + Send + Sync)> {
        self.data.as_deref()
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Whether the thread's stack is the one that is running.
    pub(crate) fn running(&self) -> bool {
        self.suspender.get().is_some_and(Suspender::running)
    }

    /// Where the innermost entry continues after a trap: stack pointer, frame pointer,
    /// program counter.
    pub(crate) fn entry(&self) -> [u64; 3] {
        [self.load(ctx::ENTRY_SP), self.load(ctx::ENTRY_FP), self.load(ctx::ENTRY_PC)]
    }

    pub(crate) fn set_entry(&self, [sp, fp, pc]: [u64; 3]) {
        self.set(ctx::ENTRY_SP, sp);
        self.set(ctx::ENTRY_FP, fp);
        self.set(ctx::ENTRY_PC, pc);
    }

    /// Counts an entry from the host into compiled code, which is one more inside the
    /// others on this thread. Refused past the engine's limit (`docs/wasm-engine.md` §6.6).
    pub(crate) fn enter(&self) -> Result<(), Error> {
        let limit = self.store.engine().config().entry_depth;
        let mut depth = self.depth.load(Ordering::Acquire);
        while depth < limit {
            let next = depth.saturating_add(1);
            match self.depth.compare_exchange_weak(depth, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(()),
                Err(now) => depth = now,
            }
        }
        Err(Error::Trap(Trap::new(TrapCode::StackExhausted)))
    }

    /// Ends what [`enter`](Self::enter) counted.
    pub(crate) fn leave(&self) {
        let mut depth = self.depth.load(Ordering::Acquire);
        while let Some(next) = depth.checked_sub(1) {
            match self.depth.compare_exchange_weak(depth, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(now) => depth = now,
            }
        }
    }

    /// Records a trap and returns where the thread continues. Called by the fault handler,
    /// so it touches nothing but atomics.
    pub(crate) fn trapped(
        &self,
        code: TrapCode,
        fault_address: Option<u64>,
        machine: &dyn Machine,
    ) -> Option<Registers> {
        let [sp, fp, pc] = self.entry();
        if pc == 0 {
            return None;
        }
        let to = Registers {
            pc: usize::try_from(pc).ok()?,
            sp: usize::try_from(sp).ok()?,
            fp: usize::try_from(fp).ok()?,
        };
        if let Some(buffers) = &self.capture {
            let peek = |address: usize| self.suspender.get()?.peek(address);
            buffers.record(machine, to.fp, &peek);
        }
        let [fault_pc, ..] = machine.position();
        self.fault_pc.store(fault_pc as u64, Ordering::Release);
        self.fault_address.store(fault_address.unwrap_or(0), Ordering::Release);
        self.fault_known.store(fault_address.is_some(), Ordering::Release);
        self.trap.store(code as u8, Ordering::Release);
        Some(to)
    }

    /// The thread's exceptions. Held only to look at them, never while code of the thread
    /// runs or a frame is left.
    pub(crate) fn exceptions(&self) -> MutexGuard<'_, Exceptions> {
        self.exceptions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps what a host function raised until the entry trampoline has returned.
    pub(crate) fn fail(&self, pending: Pending) {
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(pending);
    }

    /// What ended the call an entry trampoline just reported as trapped. A panic of a host
    /// function continues from here.
    pub(crate) fn take_trap(&self) -> Error {
        let code = TrapCode::from_u8(self.trap.swap(0, Ordering::AcqRel));
        let fault = self.fault_known.swap(false, Ordering::AcqRel);
        let address = self.fault_address.load(Ordering::Acquire);
        let (registers, frames, top) = self.capture.as_ref().map(Buffers::take).unwrap_or_default();
        let pc = Some(self.fault_pc.load(Ordering::Acquire));
        let details = Details { pc, registers, frames, top };
        match code {
            Some(TrapCode::Host) => {
                let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner).take();
                match pending {
                    // A trap a host function or a safepoint raised happened where the
                    // compiled code that called it was.
                    Some(Pending::Error(Error::Trap(trap))) => Error::Trap(trap.with(details)),
                    Some(Pending::Error(error)) => error,
                    Some(Pending::Panic(panic)) => resume_unwind(panic),
                    None => Error::Internal("a host function failed and left no error"),
                }
            }
            Some(code) => Error::Trap(Trap::at(code, fault.then_some(address)).with(details)),
            None => Error::Internal("a trap the fault handler did not record"),
        }
    }

    /// Switches off the thread's stack, and returns when the thread is resumed.
    pub(crate) fn switch_away(&self) -> Result<(), Error> {
        if self.cancelled() {
            return Err(Error::Cancelled);
        }
        let suspender = self.suspender.get().ok_or(Error::Internal("a thread without a stack"))?;
        suspender.suspend();
        // From here on the host thread may be another one.
        if self.cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    /// See [`Caller::suspend`](crate::Caller::suspend).
    pub(crate) fn suspend(&self) -> Result<(), Error> {
        self.switch_away()
    }

    /// A way to ask something of this thread from another host thread.
    pub(crate) fn handle(&self) -> ThreadHandle {
        ThreadHandle::new(self.me.get().cloned().unwrap_or_default())
    }

    /// Tells the state which `Arc` it is in, once.
    pub(crate) fn shared(self: &Arc<Self>) {
        let _ = self.me.set(Arc::downgrade(self));
    }

    fn slot_of(&self, global: Global) -> Result<(u32, wasmos_wasm_compile::GlobalType), Error> {
        let data = self.store.global(global.0)?;
        let not_scoped = || Error::Arguments("the global is not thread-scoped".to_string());
        Ok((data.slot().ok_or_else(not_scoped)?, data.ty()))
    }

    /// This thread's value of a thread-scoped global.
    pub(crate) fn global(&self, global: Global) -> Result<Val, Error> {
        let (slot, ty) = self.slot_of(global)?;
        let cell = self.cells.get(slot).ok_or(Error::Internal("a global outside a thread's block"))?;
        Val::from_cell_in(&self.store, ty.content, cell)
    }

    /// Changes this thread's value of a thread-scoped global.
    pub(crate) fn set_global(&self, global: Global, value: Val) -> Result<(), Error> {
        let (slot, ty) = self.slot_of(global)?;
        if value.ty() != ty.content {
            return Err(Error::Arguments(format!("a {} for a global of {}", value.ty(), ty.content)));
        }
        let cell = value.to_cell_in(&self.store)?;
        self.cells.set(slot, cell).ok_or(Error::Internal("a global outside a thread's block"))
    }

    fn cell_of(&self, cell: ThreadCell) -> Result<u32, Error> {
        if cell.store == self.store.id() { Ok(cell.slot) } else { Err(Error::WrongStore) }
    }

    /// This thread's value of the global of `cell`, as it is kept.
    pub(crate) fn cell(&self, cell: ThreadCell) -> Result<[u64; 2], Error> {
        self.cells.get(self.cell_of(cell)?).ok_or(Error::Internal("a global outside a thread's block"))
    }

    /// Changes this thread's value of the global of `cell`.
    pub(crate) fn set_cell(&self, cell: ThreadCell, value: [u64; 2]) -> Result<(), Error> {
        let slot = self.cell_of(cell)?;
        self.cells.set(slot, value).ok_or(Error::Internal("a global outside a thread's block"))
    }

    /// Gives this thread the value `other` has of every thread-scoped global.
    pub(crate) fn copy_globals_from(&self, other: &ThreadState) -> Result<(), Error> {
        if !self.store.same(&other.store) {
            return Err(Error::WrongStore);
        }
        for slot in 0..self.store.scoped_count() {
            let cell = other.cells.get(slot).ok_or(Error::Internal("a global outside a thread's block"))?;
            self.cells.set(slot, cell).ok_or(Error::Internal("a global outside a thread's block"))?;
        }
        Ok(())
    }
}
