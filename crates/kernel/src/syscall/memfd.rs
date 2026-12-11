//! `memfd_create(2)` (`SYS_memfd_create`, nr = 279) and `fcntl(2)` file-sealing handlers
//! (`F_ADD_SEALS`, `F_GET_SEALS`) (`docs/arch.md` §11.1, §11.4, §11.5; `docs/arch-plan.md` M6-06).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    F_SEAL_ALL, F_SEAL_EXEC, F_SEAL_SEAL, F_SEAL_WRITE, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC,
    MFD_NOEXEC_SEAL, O_ACCMODE, O_PATH, O_RDWR, O_WRONLY,
};

use super::seam::{SyscallCtx, SyscallOutcome};
use crate::fd::{FdEntry, OpenFileKind, VfsFileTarget};
use crate::mm::VmaBacking;
use crate::state::KernelState;

/// Maximum length of the `name` argument to `memfd_create(2)` (`NAME_MAX - strlen("memfd:")`),
/// matching Linux's `MFD_NAME_MAX_LEN`.
const MFD_NAME_MAX_LEN: usize = 249;

/// Supported `memfd_create(2)` flags (hugepages `MFD_HUGETLB` are not supported -> `EINVAL`).
const SUPPORTED_MFD_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;

/// Returns `true` if any live process holds a writable (`VM_MAYWRITE`) `MAP_SHARED` mapping of
/// shared object `object_id`, which blocks adding `F_SEAL_WRITE` with `EBUSY`.
fn has_writable_shared_mapping(kernel: &KernelState, object_id: u64) -> bool {
    kernel.processes.values().any(|p| {
        p.mm.iter_vmas().any(|vma| {
            matches!(
                &vma.backing,
                VmaBacking::SharedObject { object, writable: true, .. } if object.id() == object_id
            )
        })
    })
}

/// `SYS_memfd_create` (`nr = 279`).
pub fn sys_memfd_create(ctx: &mut SyscallCtx<'_>, name_ptr: u64, flags: u32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !SUPPORTED_MFD_FLAGS) != 0 {
            return Err(Errno::Einval);
        }
        if (flags & MFD_NOEXEC_SEAL) != 0 && (flags & MFD_EXEC) != 0 {
            return Err(Errno::Einval);
        }
        let name = match ctx.mem.read_cstr(name_ptr) {
            Ok(s) => s,
            Err(Errno::Enametoolong) => return Err(Errno::Einval),
            Err(e) => return Err(e),
        };
        if name.len() > MFD_NAME_MAX_LEN {
            return Err(Errno::Einval);
        }
        // Check descriptor-table capacity before allocating the anonymous inode.
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let noexec = (flags & MFD_NOEXEC_SEAL) != 0;
        let mode = if noexec { 0o666 } else { 0o777 };
        let mut initial_seals = if (flags & MFD_ALLOW_SEALING) == 0 {
            F_SEAL_SEAL
        } else {
            0
        };
        if noexec {
            initial_seals |= F_SEAL_EXEC;
        }
        let (ino, dentry) = ctx.kernel.vfs.create_memfd(&name, mode, initial_seals)?;
        let cloexec = (flags & MFD_CLOEXEC) != 0;
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::vfs_inode(ino, dentry), O_RDWR)?;
        ctx.kernel
            .active_proc_mut()?
            .fds
            .insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

/// `fcntl(fd, F_GET_SEALS)`.
pub fn fcntl_get_seals(ctx: &SyscallCtx<'_>, fd: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        if (ofd.status_flags & O_PATH) != 0 {
            return Err(Errno::Ebadf);
        }
        let OpenFileKind::VfsFile {
            target: VfsFileTarget::Inode { ino, .. },
            ..
        } = &ofd.kind
        else {
            return Err(Errno::Einval);
        };
        let seals = ctx.kernel.vfs.get_inode_seals(*ino)?;
        Ok(i64::from(seals))
    })();
    res.into()
}

/// `fcntl(fd, F_ADD_SEALS, arg)`.
pub fn fcntl_add_seals(ctx: &mut SyscallCtx<'_>, fd: i32, arg: u64) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let ofd_id = ctx.kernel.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let (ino, status_flags) = {
            let ofd = ctx.kernel.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
            if (ofd.status_flags & O_PATH) != 0 {
                return Err(Errno::Ebadf);
            }
            let OpenFileKind::VfsFile {
                target: VfsFileTarget::Inode { ino, .. },
                ..
            } = &ofd.kind
            else {
                return Err(Errno::Einval);
            };
            (*ino, ofd.status_flags)
        };
        let acc = status_flags & O_ACCMODE;
        if acc != O_WRONLY && acc != O_RDWR {
            return Err(Errno::Eperm);
        }
        let Ok(seals) = u32::try_from(arg & 0xffff_ffff) else {
            return Err(Errno::Einval);
        };
        if (seals & !F_SEAL_ALL) != 0 {
            return Err(Errno::Einval);
        }
        let cur = ctx.kernel.vfs.get_inode_seals(ino)?;
        if (cur & F_SEAL_SEAL) != 0 {
            return Err(Errno::Eperm);
        }
        if (seals & F_SEAL_WRITE) != 0 && (cur & F_SEAL_WRITE) == 0 {
            if let Some(obj_id) = ctx.kernel.vfs.inode_shared_object_id(ino) {
                if has_writable_shared_mapping(ctx.kernel, obj_id) {
                    return Err(Errno::Ebusy);
                }
            }
        }
        ctx.kernel.vfs.add_inode_seals(ino, seals)?;
        Ok(0)
    })();
    res.into()
}
