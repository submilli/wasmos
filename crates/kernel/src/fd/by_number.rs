//! Readiness and `fstat` of a descriptor or an open file description, by number: the lookups
//! in front of [`FdOps`].

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{POLLERR, POLLHUP, POLLNVAL};
use wasmos_abi::wire::KStat;

use super::ops::FdOps;
use crate::state::KernelState;

/// Computes current readiness mask (`POLL*` / `EPOLL*`) for `ofd_id`.
#[allow(dead_code)]
pub fn poll_ofd_events(kernel: &KernelState, ofd_id: u64) -> u32 {
    kernel
        .open_files
        .get(&ofd_id)
        .map_or(POLLNVAL, |ofd| ofd.kind.poll_events(kernel))
}

/// Computes `pollfd.revents` for `fd` on the active process without arming background notifiers.
#[allow(dead_code)]
pub fn poll_fd_revents(kernel: &KernelState, fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    let Ok(p) = kernel.active_proc() else {
        return i16::try_from(POLLNVAL).unwrap_or(0);
    };
    let Some(entry) = p.fds.get(&fd) else {
        return i16::try_from(POLLNVAL).unwrap_or(0);
    };
    let req_u32 = u32::from(u16::from_ne_bytes(events.to_ne_bytes()));
    let avail = poll_ofd_events(kernel, entry.ofd_id);
    let masked = (avail & (req_u32 | POLLERR | POLLHUP | POLLNVAL)) & 0xffff;
    u16::try_from(masked).map_or(0, |bits| i16::from_ne_bytes(bits.to_ne_bytes()))
}

/// Synthesizes or queries [`KStat`] metadata for open file description `ofd_id`.
#[allow(dead_code)]
pub fn fstat_ofd(kernel: &KernelState, ofd_id: u64) -> Result<KStat, Errno> {
    let kind = kernel
        .open_files
        .get(&ofd_id)
        .ok_or(Errno::Ebadf)?
        .kind
        .clone();
    kind.fstat(kernel)
}

/// Synthesizes or queries [`KStat`] metadata for descriptor `fd` of the active process.
#[allow(dead_code)]
pub fn fstat_fd(kernel: &KernelState, fd: i32) -> Result<KStat, Errno> {
    let ofd_id = kernel
        .active_proc()?
        .fds
        .get(&fd)
        .ok_or(Errno::Ebadf)?
        .ofd_id;
    fstat_ofd(kernel, ofd_id)
}
