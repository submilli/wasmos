//! Loading for a dynamically linked `linux/riscv64` or `linux/aarch64` process: the one file the kernel loads
//! for it, its dynamic linker, and the code of each file that linker maps.

#![forbid(unsafe_code)]

use std::sync::Arc;

use wasmos_abi::linux::{AT_BASE, AT_PAGESZ, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};
use wasmos_kernel::dylink::PreloadedDsoCache;
use wasmos_kernel::mem::{GuestMem, PagePerm};
use wasmos_kernel::mm::{AddressSpace, MmapBackingReq, MmapRequest, SMALL_PAGE_SIZE, small_pages_in};
use wasmos_kernel::syscall::dso_preload::INTERP_BASE;
use wasmos_wasm_engine::{Global, Instance, Memory, Module};
use crate::proc_store::Store;

use super::{BoundObject, ElfLink};
use crate::dylink::read_file_off_lock;
use crate::elf_image::{ElfArch, ElfLayout};
use crate::error::{GuestFault, KernelBug};
use crate::fault::{VmError, VmResult};
use crate::guest_mem::ProcMem;
use crate::memory::WASM_PAGE_SIZE;
use crate::os::Os;
use crate::process_vm::ProcessVm;

/// Entries of the auxiliary vector: a type and its value.
type AuxEntries = Vec<(u64, u64)>;

/// A dynamic linker, read and laid out.
struct Linker {
    path: String,
    bytes: Arc<[u8]>,
    layout: ElfLayout,
}

/// What a new image of a dynamically linked executable is started with.
pub(crate) struct Interp {
    /// The linker the executable names. `None` if the executable is a dynamic linker itself,
    /// run as a command: it is loaded like any executable, and maps the program it is given.
    linker: Option<Linker>,
    arch: ElfArch,
    /// Where the executable's own code is.
    exe_code: Vec<(u64, u64)>,
}

fn page_down(addr: u64) -> u64 {
    addr & !WASM_PAGE_SIZE.saturating_sub(1)
}

fn page_up(addr: u64) -> u64 {
    page_down(addr.saturating_add(WASM_PAGE_SIZE.saturating_sub(1)))
}

fn not_loadable(what: &str) -> VmError {
    GuestFault::enoexec(format!("the dynamic linker {what}")).into()
}

/// The module of an object of `arch` whose address 0 is loaded at `base`, and what its
/// `bias` global is to hold: nothing, for one built for that address.
fn object_module(
    os: &Os,
    arch: ElfArch,
    bytes: &[u8],
    layout: &ElfLayout,
    base: u64,
    path: &str,
) -> VmResult<(Module, u64)> {
    if arch.objects_at_address() {
        return Ok((os.host.compile_object_cached(bytes, Some(base), Some(path))?, 0));
    }
    Ok((os.host.compile_object_cached(bytes, None, Some(path))?, layout.bias(base)))
}

/// The code ranges of `layout` for a file whose address 0 is loaded at `base`.
fn code_at(layout: &ElfLayout, base: u64) -> Vec<(u64, u64)> {
    let bias = layout.bias(base);
    layout.code.iter().map(|&(start, end)| (start.wrapping_add(bias), end.wrapping_add(bias))).collect()
}

impl Interp {
    /// Reads the dynamic linker `exe` names (`PT_INTERP`), or `None` for a statically linked
    /// executable. A linker that is missing fails the `exec`, as on Linux.
    pub(crate) async fn read(
        os: &Os,
        pid: i32,
        arch: Option<ElfArch>,
        exe: &[u8],
        preloaded: &PreloadedDsoCache,
    ) -> VmResult<Option<Self>> {
        let Some(arch) = arch else { return Ok(None) };
        // An executable whose layout cannot be read has been refused already.
        let Ok(exe_layout) = arch.layout(exe, false) else { return Ok(None) };
        let exe_code = code_at(&exe_layout, exe_layout.base);
        let Some(path) = exe_layout.interp.as_deref() else {
            return Ok(exe_layout.linker.then_some(Self { linker: None, arch, exe_code }));
        };
        let (path, bytes) = match read_file_off_lock(os, pid, INTERP_BASE, path, preloaded).await? {
            Ok(found) => found,
            Err(errno) => {
                return Err(GuestFault::invalid_binary(errno, format!("dynamic linker `{path}`")).into());
            }
        };
        // A linker for another instruction set is no linker for this program.
        let layout = match ElfArch::of(&bytes) == Some(arch) {
            true => arch.layout(&bytes, true).map_err(GuestFault::enoexec)?,
            false => return Err(GuestFault::enoexec(format!("dynamic linker `{path}` is not {arch:?} code")).into()),
        };
        Ok(Some(Self { linker: Some(Linker { path, bytes, layout }), arch, exe_code }))
    }

    /// Gives `mm`, a new image's address space, the 4 KiB pages its program was linked for,
    /// and maps the linker into it. Returns where the linker's address 0 is, with `self`.
    ///
    /// The segments of the file meet inside kernel pages, so each kernel page gets the access
    /// of every segment that touches it.
    pub(crate) fn map(self, mm: &mut AddressSpace) -> VmResult<(u64, Self)> {
        mm.use_small_pages();
        let Some(linker) = &self.linker else { return Ok((0, self)) };
        let (low, high) = linker.layout.span();
        let (start, end) = (page_down(low), page_up(high));
        let request = MmapRequest {
            addr: 0,
            len: end.saturating_sub(start),
            prot: PROT_READ | PROT_WRITE,
            flags: MAP_PRIVATE,
            backing: MmapBackingReq::File {
                ino: None,
                path: linker.path.clone(),
                offset: 0,
                file_writable: false,
                host: None,
            },
        };
        let at = mm.mmap(request).map_err(|_| not_loadable("does not fit the address space"))?;
        let base = at.wrapping_sub(start);
        let mut page = at;
        while page < at.saturating_add(end.saturating_sub(start)) {
            let page_end = page.saturating_add(WASM_PAGE_SIZE);
            let mut prot = 0;
            for load in &linker.layout.loads {
                let from = base.wrapping_add(load.vaddr);
                if from < page_end && page < from.saturating_add(load.mem_size) {
                    prot |= PROT_READ | if load.write { PROT_WRITE } else { 0 } | if load.exec { PROT_EXEC } else { 0 };
                }
            }
            mm.mprotect(page, WASM_PAGE_SIZE, prot).map_err(|_| not_loadable("cannot be mapped"))?;
            page = page_end;
        }
        for page in [at, page_down(base.wrapping_add(high).saturating_sub(1))] {
            mm.set_small_in_use(page, small_pages_in(page, base.wrapping_add(low), base.wrapping_add(high)));
        }
        Ok((base, self))
    }

    /// Makes `exe`, the new image's instance of the executable, the start of a linked
    /// process: loads the linker where [`Self::map`] put it (`interp` is what that returned),
    /// binds its code, and leaves the address the process starts at where the executable's
    /// `_start` takes it from. Returns the linking state and what the auxiliary vector says
    /// about it; neither for a statically linked executable.
    pub(crate) fn start(
        interp: Option<(u64, Self)>,
        os: &Os,
        store: &mut Store,
        memory: Memory,
        (exe, kernel_block): (Instance, Option<Global>),
    ) -> VmResult<(Option<ElfLink>, AuxEntries)> {
        let Some((base, interp)) = interp else { return Ok((None, Vec::new())) };
        let mut linked = ElfLink::new(store, interp.arch, exe, kernel_block, interp.exe_code)?;
        let mut described = vec![(AT_PAGESZ, SMALL_PAGE_SIZE)];
        if let Some(linker) = interp.linker {
            linker.write(store, memory, base)?;
            let (module, bias) = object_module(os, interp.arch, &linker.bytes, &linker.layout, base, &linker.path)?;
            let code = code_at(&linker.layout, base);
            let object = BoundObject { path: linker.path, module, bias, base_pc: None, code };
            linked.bind(os.linker(), store, memory, object)?;
            linked.set_pc(store, base.wrapping_add(linker.layout.entry))?;
            described.push((AT_BASE, base));
        }
        Ok((Some(linked), described))
    }
}

impl Linker {
    /// Writes the linker's segments to where [`Interp::map`] put them. For an image that is
    /// still being laid out: protection comes after.
    fn write(&self, store: &mut Store, memory: Memory, base: u64) -> VmResult<()> {
        let (low, high) = self.layout.span();
        let (start, end) = (page_down(base.wrapping_add(low)), page_up(base.wrapping_add(high)));
        let mut guest = ProcMem::new(store, memory)?;
        let cannot = |_| not_loadable("cannot be loaded");
        guest.protect_pages(start, end.saturating_sub(start), PagePerm::RW).map_err(cannot)?;
        for load in &self.layout.loads {
            let from = usize::try_from(load.offset).unwrap_or(usize::MAX);
            let until = from.saturating_add(usize::try_from(load.file_size).unwrap_or(usize::MAX));
            let content = self.bytes.get(from..until).ok_or_else(|| not_loadable("is cut short"))?;
            guest.copy_out(base.wrapping_add(load.vaddr), content).map_err(cannot)?;
        }
        Ok(())
    }
}

/// The process's dynamic linker has mapped the bytes at `offset` of the file `path` at
/// `addr`, as code (`SyscallControl::MapCode`). If the file is an object of the process's
/// instruction set, its translated code is bound to where the file is loaded.
///
/// A file that cannot be read or translated is left as the linker mapped it, without code:
/// a call into it ends the process with `SIGSEGV`, which is what the linker's caller sees of
/// any library that does not work.
pub(crate) async fn map_code(
    os: &Os,
    proc_vm: &mut ProcessVm,
    addr: u64,
    offset: u64,
    path: &str,
) -> Result<(), KernelBug> {
    let Some(arch) = proc_vm.elf.as_ref().map(ElfLink::arch) else { return Ok(()) };
    let pid = proc_vm.pid;
    let Ok((path, bytes)) = read_file_off_lock(os, pid, INTERP_BASE, path, &PreloadedDsoCache::new()).await? else {
        return Ok(());
    };
    if ElfArch::of(&bytes) != Some(arch) {
        return Ok(());
    }
    let Ok(layout) = arch.layout(&bytes, true) else { return Ok(()) };
    let Some(base) = layout.load_base(addr, offset) else { return Ok(()) };
    let bound = || -> VmResult<()> {
        let (module, bias) = object_module(os, arch, &bytes, &layout, base, &path)?;
        let ProcessVm { store, memory, elf, .. } = proc_vm;
        let Some(linked) = elf.as_mut() else { return Ok(()) };
        if linked.has(&module, bias) {
            return Ok(());
        }
        let object = BoundObject { path, module, bias, base_pc: None, code: code_at(&layout, base) };
        linked.bind(os.linker(), store, *memory, object)
    };
    match bound() {
        Err(VmError::Bug(bug)) => Err(bug),
        Err(VmError::OomKill(diagnosis)) => {
            os.trigger_oom_kill(*diagnosis);
            Ok(())
        }
        Ok(()) | Err(VmError::Guest(_)) => {
            proc_vm.sync_modules_to_os();
            Ok(())
        }
    }
}
