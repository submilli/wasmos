//! What `fork` reads from the parent before it builds the child (`docs/arch.md` §3.7): the
//! calling thread's globals, the address space as the child gets it, and the process state
//! the child inherits.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wasmos_abi::signal::StackT;
use wasmos_kernel::fd::FdEntry;
use wasmos_kernel::fork_policy::ProcessForkInfo;
use wasmos_kernel::mm::{
    AddressSpace, ForkCopyVma, ForkSharedObjectVma, ForkZeroVma, KernelVmaKind, VmaBacking,
};
use wasmos_kernel::signal::SignalActions;
use wasmos_wasm_engine::{Module, Thread};

use super::{SavedGlobalVal, snapshot_mutable_globals};
use crate::dylink::fork::{ParentDynSnapshot, snapshot_parent_dyn_state};
use crate::elf_dyn::CodeMap;
use crate::error::KernelBug;
use crate::memory::FORK_FRAME_BUF_BYTES;
use crate::os::Os;
use crate::process_vm::ProcessVm;
use crate::elf_link::ElfLinkSnapshot;
use crate::thread_ctx::ThreadContext;

/// What a `fork` takes from the parent under the kernel lock, to build the child from.
pub(super) struct ParentForkSnapshot {
    pub(super) wasm_bytes: Arc<[u8]>,
    pub(super) wasm_budget: Option<wasmos_kernel::budget::SharedBudgetGuard>,
    pub(super) module: Module,
    pub(super) sp_i64: i64,
    pub(super) tls_i64: Option<i64>,
    pub(super) extra_globals: Vec<(String, SavedGlobalVal)>,
    pub(super) kb_addr: u64,
    pub(super) dso_tls_bases: Vec<i64>,
    pub(super) tls_vmas: Vec<(u64, u64)>,
    pub(super) entry_boot_ptr: Option<i64>,
    pub(super) frame_buf_addr: Option<u64>,
    pub(super) child_mm: AddressSpace,
    pub(super) copy_vmas: Vec<ForkCopyVma>,
    pub(super) zero_vmas: Vec<ForkZeroVma>,
    pub(super) shared_objects: Vec<ForkSharedObjectVma>,
    pub(super) fds: BTreeMap<i32, FdEntry>,
    pub(super) rlimits: wasmos_kernel::rlimit::Rlimits,
    pub(super) pgid: i32,
    pub(super) sid: i32,
    pub(super) cwd: String,
    pub(super) umask: u32,
    pub(super) sig_actions: SignalActions,
    pub(super) sig_blocked: u64,
    pub(super) alt_stack: Option<StackT>,
    pub(super) exe_path: String,
    pub(super) argv: Vec<String>,
    pub(super) env: Vec<String>,
    pub(super) is_dynamic: bool,
    pub(super) loaded_dsos: Vec<(String, String)>,
    pub(super) fork_info: ProcessForkInfo,
    pub(super) dyn_snap: Option<ParentDynSnapshot>,
    pub(super) elf: Option<ElfLinkSnapshot>,
    /// Where a statically linked translated executable may have generated code (`elf_dyn`).
    pub(super) generated: Option<Arc<CodeMap>>,
}

/// `thread` is the engine's thread of `calling_tid`, whose call has ended: what a thread has
/// of its own (its stack pointer, its registers) is read from it.
pub(super) fn snapshot_parent_for_fork(
    os: &Os,
    parent_vm: &ProcessVm,
    calling_tid: i32,
    thread: &Thread,
) -> Result<ParentForkSnapshot, KernelBug> {
    let parent_pid = parent_vm.pid;
    let (sp_i64, tls_i64, extra_globals, dso_tls_bases, entry_boot_ptr, is_dynamic) = {
        let ProcessVm {
            store,
            module,
            threads,
            dyn_state,
            ..
        } = parent_vm;
        let tv = threads
            .get(&calling_tid)
            .ok_or(KernelBug::Invariant("missing calling thread VM on fork"))?;
        match &tv.ctx {
            ThreadContext::Static(sctx) => {
                let sp = sctx.read_sp(thread);
                let tls = sctx.read_tls_base(thread);
                let extra = snapshot_mutable_globals(store, thread, module, &sctx.instance);
                (sp, Some(tls), extra, Vec::new(), tv.entry_boot_ptr, false)
            }
            ThreadContext::Dynamic(dctx) => (
                tv.ctx.current_sp(thread, dyn_state.as_ref()),
                None,
                Vec::new(),
                dctx.dso_tls_bases.clone(),
                tv.entry_boot_ptr,
                true,
            ),
        }
    };
    let dyn_snap = if is_dynamic {
        Some(snapshot_parent_dyn_state(parent_vm, thread)?)
    } else {
        None
    };
    let elf = parent_vm.elf.as_ref().map(|linked| linked.snapshot(&parent_vm.store));
    let generated = crate::elf_dyn::static_snapshot(&parent_vm.store);

    let k = os.lock_kernel()?;
    let p = k
        .processes
        .get(&parent_pid)
        .ok_or(KernelBug::Invariant("missing parent process on fork"))?;
    let t = k
        .threads
        .get(&calling_tid)
        .ok_or(KernelBug::Invariant("missing calling thread on fork"))?;

    let calling_kb_addr = t.kb_addr;
    let mut dead_sibling_regions = Vec::new();
    for &sib_tid in &p.threads {
        if sib_tid == calling_tid {
            continue;
        }
        if let Some(sib) = k.threads.get(&sib_tid) {
            if sib.kb_addr != 0 && sib.kb_addr != calling_kb_addr {
                if let Some(kb_vma) = p.mm.vma_at(sib.kb_addr) {
                    if kb_vma.backing == VmaBacking::Kernel(KernelVmaKind::KernelBlock)
                        && (calling_kb_addr < kb_vma.start || calling_kb_addr >= kb_vma.end())
                    {
                        dead_sibling_regions.push((kb_vma.start, kb_vma.len));
                    }
                }
            }
            if let Some(fb_addr) = sib.frame_buf_addr {
                dead_sibling_regions.push((fb_addr, FORK_FRAME_BUF_BYTES));
            }
            for &(vma_addr, vma_len) in &sib.tls_vmas {
                dead_sibling_regions.push((vma_addr, vma_len));
            }
        }
    }
    let fork_mm = p.mm.clone_for_fork(&dead_sibling_regions);

    Ok(ParentForkSnapshot {
        wasm_bytes: Arc::clone(&p.wasm_bytes),
        wasm_budget: p.wasm_budget.clone(),
        module: parent_vm.module.clone(),
        sp_i64,
        tls_i64,
        extra_globals,
        kb_addr: calling_kb_addr,
        dso_tls_bases,
        tls_vmas: t.tls_vmas.clone(),
        entry_boot_ptr,
        frame_buf_addr: t.frame_buf_addr,
        child_mm: fork_mm.child_mm,
        copy_vmas: fork_mm.copy_vmas,
        zero_vmas: fork_mm.zero_vmas,
        shared_objects: fork_mm.shared_objects,
        fds: k.thread_fds(calling_tid).cloned().unwrap_or_default(),
        rlimits: p.rlimits,
        pgid: p.pgid,
        sid: p.sid,
        cwd: p.cwd.clone(),
        umask: p.umask,
        sig_actions: p.sig_actions.clone(),
        sig_blocked: t.sig_blocked,
        alt_stack: k.sig2.alt_stacks.get(&calling_tid).copied(),
        exe_path: p.exe_path.clone(),
        argv: p.argv.clone(),
        env: p.env.clone(),
        is_dynamic,
        loaded_dsos: p.loaded_dsos.clone(),
        fork_info: p.fork_info.clone(),
        dyn_snap,
        elf,
        generated,
    })
}
