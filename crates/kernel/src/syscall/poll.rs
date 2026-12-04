//! Readiness multiplexing (`ppoll`, `pselect6`, `epoll_*`) and `eventfd2` syscalls.
//!
//! All handlers are synchronous functions over [`SyscallCtx`] returning [`SyscallOutcome`],
//! caching relative deadlines and optional swapped signal masks in [`SyscallBlockState::PollWait`]
//! across wakeups.

#![forbid(unsafe_code)]

#[path = "poll_mask.rs"]
mod poll_mask;

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    EFD_SEMAPHORE, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD, EPOLLET, EPOLLONESHOT,
    EPOLLRDNORM, O_CLOEXEC, O_NONBLOCK, O_RDWR, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI,
};
use wasmos_abi::wire::{EpollEvent, PollFd};

pub use self::poll_mask::EpollTimeout;
use self::poll_mask::{
    PollSigMask, enter_poll_wait, fd_wait_info, read_epoll_deadline, read_opt_timespec_deadline,
    unsatisfied_socket_mask,
};
use super::seam::{SyscallCtx, SyscallOutcome};
use crate::event::EpollReg;
use crate::fd::{
    FdEntry, MAX_FD_TABLE_SIZE, OpenFileKind, poll_fd_revents, poll_ofd_events,
};

pub fn sys_ppoll(
    ctx: &mut SyscallCtx<'_>,
    fds_ptr: u64,
    nfds: u64,
    tmo_ptr: u64,
    sigmask_ptr: u64,
    sigsetsize: u64,
) -> SyscallOutcome {
    // As on Linux, `nfds` may not exceed the caller's `RLIMIT_NOFILE`, which bounds what is read here.
    let limit = ctx.kernel.active_proc().map_or(0, |p| p.fd_limit());
    if nfds > u64::try_from(limit.min(MAX_FD_TABLE_SIZE)).unwrap_or(0) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let guard = match enter_poll_wait(
        ctx,
        PollSigMask::Direct { ptr: sigmask_ptr, size: sigsetsize },
        |c| read_opt_timespec_deadline(c, tmo_ptr),
    ) {
        Ok(g) => g,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Some(sig_out) = guard.check_signals(ctx) {
        return sig_out;
    }

    let count_usize = usize::try_from(nfds).unwrap_or(0);
    let mut watched_wqs = Vec::with_capacity(count_usize);
    let mut watched_sockets = Vec::new();
    let scan = (|| -> Result<Option<i64>, Errno> {
        let stride = u64::try_from(PollFd::BYTES).unwrap_or(8);
        let mut pfds = Vec::with_capacity(count_usize);
        let mut ready_count = 0_i64;
        for idx in 0..count_usize {
            let addr = fds_ptr
                .checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(stride))
                .ok_or(Errno::Efault)?;
            let mut pfd = ctx.read_struct::<PollFd>(addr)?;
            pfd.revents = poll_fd_revents(ctx.kernel, pfd.fd, pfd.events);
            if pfd.revents != 0 {
                ready_count = ready_count.saturating_add(1);
            } else if let Some((wq, sock_id)) = fd_wait_info(ctx.kernel, pfd.fd) {
                let req_u32 = u32::from(u16::from_ne_bytes(pfd.events.to_ne_bytes()));
                watched_wqs.push((wq, req_u32));
                if let Some(sid) = sock_id {
                    watched_sockets.push((sid, req_u32));
                }
            }
            pfds.push((addr, pfd));
        }

        if ready_count > 0 || guard.is_expired(ctx) {
            for (addr, pfd) in pfds {
                ctx.write_struct(addr, &pfd)?;
            }
            return Ok(Some(ready_count));
        }
        Ok(None)
    })();

    match scan {
        Ok(Some(ready_count)) => guard.finish_result(ctx, Ok(ready_count)),
        Err(e) => guard.finish_result(ctx, Err(e)),
        Ok(None) => {
            let out = ctx.block_on_wqs(&watched_wqs, guard.deadline);
            for &(sid, mask) in &watched_sockets {
                ctx.kernel.net.arm_socket_interest(sid, mask);
            }
            out
        }
    }
}

pub fn sys_pselect6(
    ctx: &mut SyscallCtx<'_>,
    nfds: i32,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    tmo_ptr: u64,
    sigmask_data_ptr: u64,
) -> SyscallOutcome {
    if !(0..=MAX_FD_TABLE_SIZE).contains(&nfds) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let guard = match enter_poll_wait(
        ctx,
        PollSigMask::PselectStruct { data_ptr: sigmask_data_ptr },
        |c| read_opt_timespec_deadline(c, tmo_ptr),
    ) {
        Ok(g) => g,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Some(sig_out) = guard.check_signals(ctx) {
        return sig_out;
    }

    let mut watched_wqs = Vec::new();
    let mut watched_sockets = Vec::new();
    let scan = (|| -> Result<Option<i64>, Errno> {
        let n_usize = usize::try_from(nfds).unwrap_or(0);
        let set_bytes = (n_usize.saturating_add(63) >> 6).saturating_mul(8);
        let set_u64 = u64::try_from(set_bytes).unwrap_or(0);
        let orig_r = if readfds_ptr != 0 && set_u64 > 0 {
            ctx.mem.read_bytes(readfds_ptr, set_u64)?
        } else {
            Vec::new()
        };
        let orig_w = if writefds_ptr != 0 && set_u64 > 0 {
            ctx.mem.read_bytes(writefds_ptr, set_u64)?
        } else {
            Vec::new()
        };
        let orig_e = if exceptfds_ptr != 0 && set_u64 > 0 {
            ctx.mem.read_bytes(exceptfds_ptr, set_u64)?
        } else {
            Vec::new()
        };

        let pollin_i16 = i16::try_from(POLLIN).unwrap_or(1);
        let pollout_i16 = i16::try_from(POLLOUT).unwrap_or(4);
        let mut out_r = vec![0_u8; set_bytes];
        let mut out_w = vec![0_u8; set_bytes];
        let out_e = vec![0_u8; set_bytes];
        let mut ready = 0_i64;

        for fd in 0..nfds {
            let fd_u = usize::try_from(fd).unwrap_or(0);
            let byte_idx = fd_u >> 3;
            let bit_mask = 1_u8.wrapping_shl(u32::try_from(fd_u & 7).unwrap_or(0));
            let want_r = orig_r.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0);
            let want_w = orig_w.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0);
            let want_e = orig_e.get(byte_idx).is_some_and(|&b| (b & bit_mask) != 0);
            if want_r && poll_fd_revents(ctx.kernel, fd, pollin_i16) != 0 {
                if let Some(dst) = out_r.get_mut(byte_idx) {
                    *dst |= bit_mask;
                }
                ready = ready.saturating_add(1);
            }
            if want_w && poll_fd_revents(ctx.kernel, fd, pollout_i16) != 0 {
                if let Some(dst) = out_w.get_mut(byte_idx) {
                    *dst |= bit_mask;
                }
                ready = ready.saturating_add(1);
            }
            if (want_r || want_w || want_e) && ready == 0 {
                if let Some((wq, sock_id)) = fd_wait_info(ctx.kernel, fd) {
                    let mut mask = 0_u32;
                    if want_r {
                        mask |= POLLIN;
                    }
                    if want_w {
                        mask |= POLLOUT;
                    }
                    if want_e {
                        mask |= POLLPRI;
                    }
                    watched_wqs.push((wq, mask));
                    if let Some(sid) = sock_id {
                        watched_sockets.push((sid, mask));
                    }
                }
            }
        }

        if ready > 0 || guard.is_expired(ctx) {
            if readfds_ptr != 0 && !out_r.is_empty() {
                ctx.mem.copy_out(readfds_ptr, &out_r)?;
            }
            if writefds_ptr != 0 && !out_w.is_empty() {
                ctx.mem.copy_out(writefds_ptr, &out_w)?;
            }
            if exceptfds_ptr != 0 && !out_e.is_empty() {
                ctx.mem.copy_out(exceptfds_ptr, &out_e)?;
            }
            return Ok(Some(ready));
        }
        Ok(None)
    })();

    match scan {
        Ok(Some(ready)) => guard.finish_result(ctx, Ok(ready)),
        Err(e) => guard.finish_result(ctx, Err(e)),
        Ok(None) => {
            let out = ctx.block_on_wqs(&watched_wqs, guard.deadline);
            for &(sid, mask) in &watched_sockets {
                ctx.kernel.net.arm_socket_interest(sid, mask);
            }
            out
        }
    }
}

pub fn sys_eventfd2(ctx: &mut SyscallCtx<'_>, initval: i32, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        let init_u32 = u32::try_from(initval.max(0)).unwrap_or(0);
        let cloexec = (flags & O_CLOEXEC) != 0;
        let status = if (flags & O_NONBLOCK) != 0 { O_RDWR | O_NONBLOCK } else { O_RDWR };
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let efd_id = ctx.kernel.net.create_eventfd(init_u32, (flags & EFD_SEMAPHORE) != 0);
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::EventFd(efd_id), status);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

pub fn sys_epoll_create1(ctx: &mut SyscallCtx<'_>, flags: i32) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::Einval);
        }
        let cloexec = (flags & O_CLOEXEC) != 0;
        let fd = ctx.kernel.alloc_proc_fd(0)?;
        let ep_id = ctx.kernel.net.create_epoll();
        let ofd_id = ctx.kernel.alloc_ofd(OpenFileKind::Epoll(ep_id), O_RDWR);
        ctx.kernel.active_proc_mut()?.fds.insert(fd, FdEntry { ofd_id, cloexec });
        Ok(i64::from(fd))
    })();
    res.into()
}

pub fn sys_epoll_ctl(
    ctx: &mut SyscallCtx<'_>,
    epfd: i32,
    op: i32,
    fd: i32,
    event_ptr: u64,
) -> SyscallOutcome {
    let res = (|| -> Result<i64, Errno> {
        if epfd == fd {
            return Err(Errno::Einval);
        }
        let (ep_id, target_ofd_id, target_wq, target_kind) = {
            let p = ctx.kernel.active_proc()?;
            let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
            let ep_ofd = ctx.kernel.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
            let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
                return Err(Errno::Einval);
            };
            let t_entry = p.fds.get(&fd).ok_or(Errno::Ebadf)?;
            let t_ofd = ctx.kernel.open_files.get(&t_entry.ofd_id).ok_or(Errno::Ebadf)?;
            if matches!(t_ofd.kind, OpenFileKind::VfsFile { .. }) {
                return Err(Errno::Eperm);
            }
            (ep_id, t_entry.ofd_id, t_ofd.wq.clone(), t_ofd.kind.clone())
        };

        let key = (fd, target_ofd_id);
        if op == EPOLL_CTL_DEL {
            let ep = ctx.kernel.net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
            let removed = ep.regs.remove(&key).ok_or(Errno::Enoent)?;
            removed.wait_queue.unsubscribe(ep_id, key);
            return Ok(0);
        }
        if op != EPOLL_CTL_ADD && op != EPOLL_CTL_MOD {
            return Err(Errno::Einval);
        }
        let ev = ctx.read_struct::<EpollEvent>(event_ptr)?;
        let interest_mask = ev.events & !(EPOLLET | EPOLLONESHOT);
        let ep_wq = {
            let ep = ctx.kernel.net.epolls.get_mut(&ep_id).ok_or(Errno::Ebadf)?;
            if op == EPOLL_CTL_ADD && ep.regs.contains_key(&key) {
                return Err(Errno::Eexist);
            }
            if op == EPOLL_CTL_MOD && !ep.regs.contains_key(&key) {
                return Err(Errno::Enoent);
            }
            let reg = EpollReg {
                events: interest_mask,
                data: ev.data,
                edge_triggered: (ev.events & EPOLLET) != 0,
                oneshot: (ev.events & EPOLLONESHOT) != 0,
                disabled: false,
                wait_queue: target_wq.clone(),
            };
            target_wq.subscribe_epoll(
                ep_id,
                key,
                reg.events,
                Arc::clone(&ep.ready_state),
                ep.wq.clone(),
            );
            ep.regs.insert(key, reg);
            ep.enqueue_key(key);
            ep.wq.clone()
        };
        let live_ev = poll_ofd_events(ctx.kernel, target_ofd_id);
        if (live_ev & (interest_mask | POLLERR | POLLHUP)) != 0 {
            let _ = ctx.kernel.notify_wq(&ep_wq, POLLIN | EPOLLRDNORM);
        }
        if let OpenFileKind::Socket(sid) = target_kind {
            if let Some(arm_mask) = unsatisfied_socket_mask(interest_mask, live_ev) {
                ctx.kernel.net.arm_socket_interest(sid, arm_mask);
            }
        }
        Ok(0)
    })();
    res.into()
}

pub fn sys_epoll_pwait(
    ctx: &mut SyscallCtx<'_>,
    epfd: i32,
    events_ptr: u64,
    maxevents: i32,
    timeout: EpollTimeout,
    sigmask_ptr: u64,
    sigsetsize: u64,
) -> SyscallOutcome {
    if maxevents <= 0 || maxevents > (1 << 20) {
        return SyscallOutcome::err(Errno::Einval);
    }
    let max_usize = usize::try_from(maxevents).unwrap_or(0);
    let ep_id = match (|| -> Result<u64, Errno> {
        let p = ctx.kernel.active_proc()?;
        let ep_entry = p.fds.get(&epfd).ok_or(Errno::Ebadf)?;
        let ep_ofd = ctx.kernel.open_files.get(&ep_entry.ofd_id).ok_or(Errno::Ebadf)?;
        let OpenFileKind::Epoll(ep_id) = ep_ofd.kind else {
            return Err(Errno::Einval);
        };
        Ok(ep_id)
    })() {
        Ok(id) => id,
        Err(e) => return SyscallOutcome::err(e),
    };

    let guard = match enter_poll_wait(
        ctx,
        PollSigMask::Direct { ptr: sigmask_ptr, size: sigsetsize },
        |c| read_epoll_deadline(c, timeout),
    ) {
        Ok(g) => g,
        Err(e) => return SyscallOutcome::err(e),
    };
    if let Some(sig_out) = guard.check_signals(ctx) {
        return sig_out;
    }

    let mut wait_wq = None;
    let scan = (|| -> Result<Option<i64>, Errno> {
        let (ready_state_arc, ep_wq) = ctx
            .kernel
            .net
            .epolls
            .get(&ep_id)
            .map(|ep| (Arc::clone(&ep.ready_state), ep.wq.clone()))
            .ok_or(Errno::Ebadf)?;
        let batch_keys: Vec<(i32, u64)> = {
            let mut rs = ready_state_arc.lock().map_err(|_| Errno::Eio)?;
            let n = rs.queue.len();
            let mut popped = Vec::with_capacity(n);
            for _ in 0..n {
                if let Some(k) = rs.queue.pop_front() {
                    rs.queued_set.insert(k, false);
                    popped.push(k);
                }
            }
            popped
        };

        let mut out_events = Vec::new();
        let mut requeue_keys = Vec::new();
        for (idx, &key) in batch_keys.iter().enumerate() {
            if out_events.len() >= max_usize {
                if let Some(rest) = batch_keys.get(idx..) {
                    requeue_keys.extend_from_slice(rest);
                }
                break;
            }
            let live_ev = poll_ofd_events(ctx.kernel, key.1);
            let mut rearm_interest = None;
            if let Some(ep) = ctx.kernel.net.epolls.get_mut(&ep_id) {
                if let Some(reg) = ep.regs.get_mut(&key) {
                    if reg.disabled {
                        continue;
                    }
                    let rev = live_ev & (reg.events | POLLERR | POLLHUP);
                    if rev != 0 {
                        out_events.push(EpollEvent { events: rev, data: reg.data });
                        if reg.oneshot {
                            reg.disabled = true;
                        } else if !reg.edge_triggered {
                            requeue_keys.push(key);
                        }
                    } else {
                        rearm_interest = Some(reg.events);
                    }
                }
            }
            if let Some(interest) = rearm_interest {
                if let Some(OpenFileKind::Socket(sid)) =
                    ctx.kernel.open_files.get(&key.1).map(|o| &o.kind)
                {
                    if let Some(arm_mask) = unsatisfied_socket_mask(interest, live_ev) {
                        ctx.kernel.net.arm_socket_interest(*sid, arm_mask);
                    }
                }
            }
        }

        if !requeue_keys.is_empty() {
            if let Ok(mut rs) = ready_state_arc.lock() {
                for k in requeue_keys {
                    if !rs.queued_set.get(&k).copied().unwrap_or(false) {
                        rs.queued_set.insert(k, true);
                        rs.queue.push_back(k);
                    }
                }
            }
        }

        if !out_events.is_empty() || guard.is_expired(ctx) {
            let stride = u64::try_from(EpollEvent::BYTES).unwrap_or(16);
            for (idx, ev) in out_events.iter().enumerate() {
                let addr = events_ptr
                    .checked_add(u64::try_from(idx).unwrap_or(0).saturating_mul(stride))
                    .ok_or(Errno::Efault)?;
                ctx.write_struct(addr, ev)?;
            }
            return Ok(Some(i64::try_from(out_events.len()).unwrap_or(0)));
        }
        wait_wq = Some(ep_wq);
        Ok(None)
    })();

    match scan {
        Ok(Some(count)) => guard.finish_result(ctx, Ok(count)),
        Err(e) => guard.finish_result(ctx, Err(e)),
        Ok(None) => match wait_wq {
            Some(ep_wq) => ctx.block_on_wqs(&[(ep_wq, POLLIN | EPOLLRDNORM)], guard.deadline),
            None => guard.finish_result(ctx, Err(Errno::Ebadf)),
        },
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "poll_tests.rs"]
mod tests;

#[cfg(test)]
#[allow(clippy::panic)]
#[path = "poll_sigmask_tests.rs"]
mod sigmask_tests;
