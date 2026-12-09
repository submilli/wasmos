//! Repair of a host fault on a page of a host file that is no longer there (`docs/arch.md` I10,
//! §11.5).
//!
//! A shared object made from a host file ([`crate::SharedObject::from_file`]) is not ours: the
//! host, or the guest through the kernel, can truncate the file under a mapping of it, and a
//! touch past the end of a mapped file raises `SIGBUS`. Guest code that touches such a page
//! traps like any other fault. Host code must not die of it, so the crate's own data accesses
//! are covered here: a process-wide `SIGBUS` handler puts a page of zeros under the fault and
//! the access goes on. The reservation maps the file again afterwards
//! ([`crate::Reservation`]'s `heal`), so nothing of a repair stays.
//!
//! The handler acts only when all of these hold, and passes the signal on to the handler
//! installed before it otherwise:
//!
//! 1. the faulting thread is inside one of this crate's data accesses ([`AccessScope`]);
//! 2. the address is in the data range of a mapping registered here ([`FaultSlot`]);
//! 3. the permission table records that page as a readable page of a host file.
//!
//! Everything the handler reads is an atomic in static memory or in a registered table, and
//! the only call it makes is `mmap`: no lock, no allocation.

use std::cell::Cell;
use std::io;
use std::marker::PhantomData;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::access::{PERM_FILE, PERM_READ, PERM_WRITE};

/// Mappings that can hold pages of host files at one time: one per process memory that maps
/// one. Past it a mapping of a host file is refused, and the kernel copies the file instead.
const SLOTS: usize = 4096;

/// One registered mapping. `seq` is odd while the other fields are being written; a reader
/// that sees it odd, or changed, has no consistent view and skips the slot.
struct Slot {
    seq: AtomicUsize,
    /// Address of the first data byte; `0` while the slot is free.
    start: AtomicUsize,
    /// One past the last data byte.
    end: AtomicUsize,
    /// Address of the permission table: one entry per page of `[start, end)`.
    table: AtomicUsize,
    /// `log2` of the page size the table counts in.
    shift: AtomicUsize,
    /// Host pages repaired since the mapping was last healed.
    repairs: AtomicUsize,
}

impl Slot {
    const fn new() -> Self {
        Self {
            seq: AtomicUsize::new(0),
            start: AtomicUsize::new(0),
            end: AtomicUsize::new(0),
            table: AtomicUsize::new(0),
            shift: AtomicUsize::new(0),
            repairs: AtomicUsize::new(0),
        }
    }

    fn write(&self, start: usize, end: usize, table: usize, shift: usize) {
        self.seq.fetch_add(1, Ordering::AcqRel);
        self.start.store(start, Ordering::Release);
        self.end.store(end, Ordering::Release);
        self.table.store(table, Ordering::Release);
        self.shift.store(shift, Ordering::Release);
        self.repairs.store(0, Ordering::Release);
        self.seq.fetch_add(1, Ordering::AcqRel);
    }

    /// `(start, end, table, shift)` of a registered slot, read consistently.
    fn read(&self) -> Option<(usize, usize, usize, usize)> {
        let seq = self.seq.load(Ordering::Acquire);
        if seq & 1 != 0 {
            return None;
        }
        let view = (
            self.start.load(Ordering::Acquire),
            self.end.load(Ordering::Acquire),
            self.table.load(Ordering::Acquire),
            self.shift.load(Ordering::Acquire),
        );
        (self.seq.load(Ordering::Acquire) == seq && view.0 != 0).then_some(view)
    }
}

static TABLE: [Slot; SLOTS] = [const { Slot::new() }; SLOTS];
/// Serialises the writers of [`TABLE`]. The handler never takes it.
static WRITERS: Mutex<()> = Mutex::new(());
/// The `SIGBUS` action that was installed before ours, or the error that kept ours out.
static PREVIOUS: OnceLock<Result<libc::sigaction, i32>> = OnceLock::new();
static HOST_PAGE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// How many data accesses of this crate the thread is inside. Constant-initialised and
    /// without a destructor, so the handler reads it without allocating.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    /// How many faults of this thread the handler has repaired.
    static REPAIRED: Cell<usize> = const { Cell::new(0) };
}

/// Marks the calling thread as inside a data access of this crate until dropped. Only then
/// does the handler repair a fault the thread takes.
#[derive(Debug)]
pub(crate) struct AccessScope(PhantomData<*const ()>);

impl AccessScope {
    pub(crate) fn enter() -> Self {
        let _ = DEPTH.try_with(|d| d.set(d.get().saturating_add(1)));
        Self(PhantomData)
    }

    /// How many faults of the calling thread have been repaired so far. A caller that reads
    /// it before and after touching a page learns whether the page was there.
    pub(crate) fn repaired() -> usize {
        REPAIRED.try_with(Cell::get).unwrap_or(0)
    }
}

impl Drop for AccessScope {
    fn drop(&mut self) {
        let _ = DEPTH.try_with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// The registration of one mapping with the handler, removed on drop.
#[derive(Debug)]
pub(crate) struct FaultSlot {
    index: usize,
}

impl FaultSlot {
    /// Registers the data range `[start, start + (table_len << shift))`, whose pages
    /// `table` describes, and installs the handler if this is the first registration.
    ///
    /// # Safety
    ///
    /// Until the returned slot is dropped, `table` must point to `table_len` readable bytes
    /// that are only ever accessed as atomics, and the data range must stay a mapping the
    /// caller owns, so that mapping a page inside it replaces nothing of anyone else's.
    pub(super) unsafe fn register(
        start: NonNull<u8>,
        table: NonNull<u8>,
        table_len: usize,
        shift: usize,
    ) -> io::Result<Self> {
        let overflow = || io::Error::new(io::ErrorKind::InvalidInput, "fault range overflows");
        let page = u32::try_from(shift).ok().and_then(|s| 1_usize.checked_shl(s));
        let end = page
            .and_then(|page| table_len.checked_mul(page))
            .and_then(|len| start.addr().get().checked_add(len))
            .ok_or_else(overflow)?;
        install()?;
        let _writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        let free = TABLE
            .iter()
            .position(|slot| slot.start.load(Ordering::Acquire) == 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "no free fault slot"))?;
        if let Some(slot) = TABLE.get(free) {
            slot.write(start.addr().get(), end, table.expose_provenance().get(), shift);
        }
        Ok(Self { index: free })
    }

    /// Host pages the handler repaired in this mapping since the last call; the count is reset.
    pub(crate) fn take_repairs(&self) -> usize {
        TABLE
            .get(self.index)
            .map_or(0, |slot| slot.repairs.swap(0, Ordering::AcqRel))
    }

    /// Whether the handler repaired a page of this mapping since [`Self::take_repairs`].
    pub(crate) fn has_repairs(&self) -> bool {
        TABLE
            .get(self.index)
            .is_some_and(|slot| slot.repairs.load(Ordering::Acquire) != 0)
    }
}

impl Drop for FaultSlot {
    fn drop(&mut self) {
        let _writers = WRITERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = TABLE.get(self.index) {
            slot.write(0, 0, 0, 0);
        }
    }
}

/// Installs the handler once. Later calls return what the first one did.
fn install() -> io::Result<()> {
    let outcome = PREVIOUS.get_or_init(|| {
        HOST_PAGE.store(super::host_page_size(), Ordering::Release);
        // SAFETY: `sigaction` is a plain C struct of integers and function addresses, for
        // which all-zero is a valid value.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: with a null new action, `sigaction` only writes the current one to
        // `previous`, which is a valid place for it.
        let rc = unsafe { libc::sigaction(libc::SIGBUS, ptr::null(), &raw mut previous) };
        if rc != 0 {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL));
        }
        Ok(previous)
    });
    if let Err(code) = outcome {
        return Err(io::Error::from_raw_os_error(*code));
    }
    static ARMED: OnceLock<Result<(), i32>> = OnceLock::new();
    let armed = ARMED.get_or_init(|| {
        // SAFETY: as above, all-zero is a valid `sigaction`.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_fault as *const () as usize;
        // The handler may run on a guest fiber's small stack and must be able to fault again
        // inside a handler it passes the signal to.
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_NODEFER;
        // SAFETY: `action` is fully initialised, `on_fault` has the `SA_SIGINFO` signature,
        // and [`PREVIOUS`] already holds the action this one replaces.
        let rc = unsafe { libc::sigaction(libc::SIGBUS, &raw const action, ptr::null_mut()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL))
        }
    });
    armed.map_err(io::Error::from_raw_os_error)
}

extern "C" fn on_fault(signum: libc::c_int, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    // SAFETY: the kernel calls an `SA_SIGINFO` handler with a valid `siginfo_t`.
    let info_ref = unsafe { &*info };
    // SAFETY: `SIGBUS` is a fault signal, for which `si_addr` is the member in use.
    let addr = unsafe { info_ref.si_addr() }.addr();
    let inside = DEPTH.try_with(Cell::get).unwrap_or(0) != 0;
    if inside && repair(addr) {
        let _ = REPAIRED.try_with(|r| r.set(r.get().wrapping_add(1)));
        return;
    }
    pass_on(signum, info, context);
}

/// Puts a page of zeros under `addr` if it is a readable page of a host file in a registered
/// mapping. `false` if the fault is not ours to repair.
fn repair(addr: usize) -> bool {
    let host_page = HOST_PAGE.load(Ordering::Acquire);
    for slot in &TABLE {
        let Some((start, end, table, shift)) = slot.read() else {
            continue;
        };
        if addr < start || addr >= end || host_page == 0 {
            continue;
        }
        let page = addr.saturating_sub(start).checked_shr(u32::try_from(shift).unwrap_or(u32::MAX));
        let Some(page) = page else { return false };
        let entries = ptr::with_exposed_provenance_mut::<u8>(table);
        // SAFETY: `page` indexes the table of a registered slot, which `FaultSlot::register`'s
        // caller keeps readable; `addr < end` puts it below the table's length.
        let entry_ptr = unsafe { entries.add(page) };
        // SAFETY: the entry is a live byte only ever accessed as an atomic, and `AtomicU8` has
        // the layout of `u8`.
        let entry = unsafe { AtomicU8::from_ptr(entry_ptr) }.load(Ordering::Relaxed);
        if entry & (PERM_FILE | PERM_READ) != (PERM_FILE | PERM_READ) {
            return false;
        }
        let write = if entry & PERM_WRITE != 0 { libc::PROT_WRITE } else { 0 };
        let at = ptr::with_exposed_provenance_mut::<libc::c_void>(addr & !host_page.saturating_sub(1));
        let flags = libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED;
        // SAFETY: the host page at `at` lies inside the registered data range (a multiple of
        // the host page size that starts on one), which the slot's owner keeps as its own
        // mapping, so `MAP_FIXED` replaces only that owner's page. The table grants the access
        // given here.
        let got = unsafe { libc::mmap(at, host_page, libc::PROT_READ | write, flags, -1, 0) };
        if got != at {
            return false;
        }
        slot.repairs.fetch_add(1, Ordering::AcqRel);
        return true;
    }
    false
}

/// Hands the signal to the action that was installed before ours. With none, the default
/// action is restored: the instruction faults again and the process ends as it would have.
fn pass_on(signum: libc::c_int, info: *mut libc::siginfo_t, context: *mut libc::c_void) {
    let previous = PREVIOUS.get().and_then(|p| p.as_ref().ok());
    let handler = previous.map_or(libc::SIG_DFL, |p| p.sa_sigaction);
    if handler == libc::SIG_DFL || handler == libc::SIG_IGN {
        // SAFETY: resetting a signal's disposition to the default has no preconditions.
        let _ = unsafe { libc::signal(signum, libc::SIG_DFL) };
        return;
    }
    if previous.is_some_and(|p| p.sa_flags & libc::SA_SIGINFO != 0) {
        // SAFETY: the previous action was installed with `SA_SIGINFO`, so its address is a
        // function of this signature.
        let f = unsafe {
            std::mem::transmute::<usize, extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void)>(handler)
        };
        f(signum, info, context);
    } else {
        // SAFETY: without `SA_SIGINFO` the previous action is a one-argument handler.
        let f = unsafe { std::mem::transmute::<usize, extern "C" fn(libc::c_int)>(handler) };
        f(signum);
    }
}
