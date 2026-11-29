//! Descriptor-table control (`dup*`, `fcntl`, `close*`) and device/socket `ioctl` handlers.

use std::sync::Arc;

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    AF_INET, CLOSE_RANGE_CLOEXEC, F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    FD_CLOEXEC, FIONBIO, FIONREAD, O_ACCMODE, O_APPEND, O_CLOEXEC, O_NONBLOCK, O_WRONLY,
    SIOCGIFADDR, SIOCGIFCONF, SIOCGIFFLAGS, SIOCGIFINDEX, SIOCGIFNETMASK, TCGETS, TCSETS, TCSETSF,
    TCSETSW, TIOCGPGRP, TIOCGSID, TIOCGWINSZ, TIOCOUTQ, TIOCSCTTY, TIOCSPGRP, TIOCSWINSZ,
};
use wasmos_abi::wire::{Termios, WinSize};

use crate::fd::{
    FdEntry, FdOps, MAX_FD_TABLE_SIZE, OpenFileKind, PIPE_CAPACITY_BYTES, PipeChannel,
    alloc_lowest_fd,
};
use crate::syscall::SyscallEnv;
use crate::vfs::CharDevice;

pub fn sys_dup(env: &mut dyn SyscallEnv, oldfd: i32, min_fd: i32, cloexec: bool) -> Result<i64, Errno> {
    if !(0..MAX_FD_TABLE_SIZE).contains(&min_fd) {
        return Err(Errno::Einval);
    }
    let kernel = env.kernel_mut();
    let (ofd_id, newfd) = {
        let p = kernel.active_proc()?;
        let ofd_id = p.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
        (ofd_id, alloc_lowest_fd(&p.fds, min_fd)?)
    };
    kernel.retain_ofd(ofd_id);
    kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

pub fn sys_dup3(env: &mut dyn SyscallEnv, oldfd: i32, newfd: i32, flags: i32) -> Result<i64, Errno> {
    if !(0..MAX_FD_TABLE_SIZE).contains(&newfd) {
        return Err(Errno::Ebadf);
    }
    if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
        return Err(Errno::Einval);
    }
    let kernel = env.kernel_mut();
    let ofd_id = kernel.active_proc()?.fds.get(&oldfd).ok_or(Errno::Ebadf)?.ofd_id;
    kernel.retain_ofd(ofd_id);
    if let Some(prev) = kernel.active_proc_mut()?.fds.remove(&newfd) {
        kernel.release_ofd(prev.ofd_id);
    }
    let cloexec = (flags & O_CLOEXEC) != 0;
    kernel.active_proc_mut()?.fds.insert(newfd, FdEntry { ofd_id, cloexec });
    Ok(i64::from(newfd))
}

pub fn sys_fcntl(env: &mut dyn SyscallEnv, fd: i32, cmd: i32, arg: i32) -> Result<i64, Errno> {
    match cmd {
        F_DUPFD => sys_dup(env, fd, arg, false),
        F_DUPFD_CLOEXEC => sys_dup(env, fd, arg, true),
        F_GETFD => {
            let entry = env.kernel().active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?;
            Ok(i64::from(entry.cloexec))
        }
        F_SETFD => {
            let entry = env.kernel_mut().active_proc_mut()?.fds.get_mut(&fd).ok_or(Errno::Ebadf)?;
            entry.cloexec = (arg & FD_CLOEXEC) != 0;
            Ok(0)
        }
        F_GETFL => {
            let k = env.kernel();
            let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            Ok(i64::from(k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?.status_flags))
        }
        F_SETFL => {
            let k = env.kernel_mut();
            let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
            let ofd = k.open_files.get_mut(&ofd_id).ok_or(Errno::Ebadf)?;
            ofd.status_flags = (ofd.status_flags & O_ACCMODE) | (arg & (O_APPEND | O_NONBLOCK));
            Ok(0)
        }
        _ => Ok(0),
    }
}

pub fn sys_close(env: &mut dyn SyscallEnv, fd: i32) -> Result<i64, Errno> {
    let kernel = env.kernel_mut();
    let entry = kernel.active_proc_mut()?.fds.remove(&fd).ok_or(Errno::Ebadf)?;
    kernel.release_ofd(entry.ofd_id);
    Ok(0)
}

pub fn sys_close_range(env: &mut dyn SyscallEnv, first: i32, last: i32, flags: i32) -> Result<i64, Errno> {
    if first < 0 || (last >= 0 && last < first) {
        return Err(Errno::Einval);
    }
    let upper = if last < 0 { i32::MAX } else { last };
    let kernel = env.kernel_mut();
    if (flags & CLOSE_RANGE_CLOEXEC) != 0 {
        for (&fd, entry) in &mut kernel.active_proc_mut()?.fds {
            if fd >= first && fd <= upper {
                entry.cloexec = true;
            }
        }
        return Ok(0);
    }
    let to_close: Vec<(i32, u64)> = kernel
        .active_proc()?
        .fds
        .iter()
        .filter(|(&fd, _)| fd >= first && fd <= upper)
        .map(|(&fd, e)| (fd, e.ofd_id))
        .collect();
    for (fd, ofd_id) in to_close {
        if let Ok(p) = kernel.active_proc_mut() {
            p.fds.remove(&fd);
        }
        kernel.release_ofd(ofd_id);
    }
    Ok(0)
}

pub fn sys_pipe2(env: &mut dyn SyscallEnv, fds_ptr: u64, flags: i32) -> Result<i64, Errno> {
    let cloexec = (flags & O_CLOEXEC) != 0;
    let nonblock = flags & O_NONBLOCK;
    let _ = env.validate_range(fds_ptr, 8)?;
    let (rfd, wfd) = {
        let kernel = env.kernel_mut();
        let (rfd, wfd) = {
            let p = kernel.active_proc()?;
            let rfd = alloc_lowest_fd(&p.fds, 3)?;
            (rfd, alloc_lowest_fd(&p.fds, rfd.saturating_add(1))?)
        };
        let chan = PipeChannel::new(&Arc::clone(&kernel.budget), PIPE_CAPACITY_BYTES)?;
        let pipe_id = kernel.next_pipe_id;
        kernel.next_pipe_id = kernel.next_pipe_id.saturating_add(1);
        kernel.pipes.insert(pipe_id, chan);
        let r_ofd = kernel.alloc_ofd(OpenFileKind::PipeRead(pipe_id), nonblock);
        let w_ofd = kernel.alloc_ofd(OpenFileKind::PipeWrite(pipe_id), O_WRONLY | nonblock);
        let p = kernel.active_proc_mut()?;
        p.fds.insert(rfd, FdEntry { ofd_id: r_ofd, cloexec });
        p.fds.insert(wfd, FdEntry { ofd_id: w_ofd, cloexec });
        (rfd, wfd)
    };
    let mut pair = [0_u8; 8];
    if let Some(s) = pair.get_mut(..4) {
        s.copy_from_slice(&rfd.to_le_bytes());
    }
    if let Some(s) = pair.get_mut(4..) {
        s.copy_from_slice(&wfd.to_le_bytes());
    }
    env.write_bytes(fds_ptr, &pair)?;
    Ok(0)
}

pub fn sys_lseek(env: &mut dyn SyscallEnv, fd: i32, off_u64: u64, whence: i32) -> Result<i64, Errno> {
    let off = i64::from_ne_bytes(off_u64.to_ne_bytes());
    let (ofd_id, path, cur_off) = {
        let k = env.kernel();
        let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        match &ofd.kind {
            OpenFileKind::VfsFile { path, offset, .. } => (ofd_id, path.clone(), *offset),
            OpenFileKind::CharDev(_) => return Ok(0),
            _ => return Err(Errno::Espipe),
        }
    };
    let view = env.kernel().build_proc_view();
    let st = env.kernel().vfs.stat(&path, &view)?;
    let base_i64 = match whence {
        0 => 0_i64,
        1 => i64::try_from(cur_off).unwrap_or(0),
        2 => st.size,
        _ => return Err(Errno::Einval),
    };
    let next_i64 = base_i64.checked_add(off).ok_or(Errno::Einval)?;
    if next_i64 < 0 {
        return Err(Errno::Einval);
    }
    let next_u64 = u64::try_from(next_i64).unwrap_or(0);
    if let Some(ofd) = env.kernel_mut().open_files.get_mut(&ofd_id) {
        if let OpenFileKind::VfsFile { offset, dir_index, .. } = &mut ofd.kind {
            *offset = next_u64;
            if next_u64 == 0 {
                *dir_index = 0;
            }
        }
    }
    Ok(next_i64)
}

fn ioctl_socket(env: &mut dyn SyscallEnv, req: u64, arg_ptr: u64) -> Result<i64, Errno> {
    match req {
        SIOCGIFCONF => {
            let mut hdr = [0_u8; 16];
            env.read_into(arg_ptr, &mut hdr)?;
            let max_len = hdr.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, i32::from_le_bytes);
            let buf_ptr = hdr.get(8..16).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes);
            let mut recs = [0_u8; 80];
            for (n_off, name, f_off, ip_off, ip) in [
                (0_usize, &b"lo"[..], 16_usize, 20_usize, [127, 0, 0, 1]),
                (40_usize, &b"eth0"[..], 56_usize, 60_usize, [10, 0, 2, 15]),
            ] {
                if let Some(s) = recs.get_mut(n_off..n_off.saturating_add(name.len())) {
                    s.copy_from_slice(name);
                }
                if let Some(s) = recs.get_mut(f_off..f_off.saturating_add(2)) {
                    s.copy_from_slice(&AF_INET.to_le_bytes());
                }
                if let Some(s) = recs.get_mut(ip_off..ip_off.saturating_add(4)) {
                    s.copy_from_slice(&ip);
                }
            }
            if buf_ptr == 0 {
                env.write_i32(arg_ptr, 80)?;
            } else {
                let cap = usize::try_from(max_len.max(0)).unwrap_or(0).min(80);
                let take = (cap / 40).saturating_mul(40);
                if let Some(slice) = recs.get(..take) {
                    env.write_bytes(buf_ptr, slice)?;
                }
                env.write_i32(arg_ptr, i32::try_from(take).unwrap_or(0))?;
            }
            Ok(0)
        }
        SIOCGIFFLAGS => {
            let mut ifr = [0_u8; 40];
            env.read_into(arg_ptr, &mut ifr)?;
            let flags: u16 = if ifr.starts_with(b"lo\0") { 0x49 } else { 0x41 };
            if let Some(s) = ifr.get_mut(16..18) {
                s.copy_from_slice(&flags.to_le_bytes());
            }
            env.write_bytes(arg_ptr, &ifr)?;
            Ok(0)
        }
        SIOCGIFADDR | SIOCGIFNETMASK => {
            let mut ifr = [0_u8; 40];
            env.read_into(arg_ptr, &mut ifr)?;
            let is_lo = ifr.starts_with(b"lo\0");
            if let Some(s) = ifr.get_mut(16..18) {
                s.copy_from_slice(&AF_INET.to_le_bytes());
            }
            let ip = match (req == SIOCGIFNETMASK, is_lo) {
                (false, true) => [127, 0, 0, 1],
                (false, false) => [10, 0, 2, 15],
                (true, true) => [255, 0, 0, 0],
                (true, false) => [255, 255, 255, 0],
            };
            if let Some(s) = ifr.get_mut(20..24) {
                s.copy_from_slice(&ip);
            }
            env.write_bytes(arg_ptr, &ifr)?;
            Ok(0)
        }
        SIOCGIFINDEX => {
            let mut ifr = [0_u8; 40];
            env.read_into(arg_ptr, &mut ifr)?;
            let idx: i32 = if ifr.starts_with(b"lo\0") { 1 } else { 2 };
            if let Some(s) = ifr.get_mut(16..20) {
                s.copy_from_slice(&idx.to_le_bytes());
            }
            env.write_bytes(arg_ptr, &ifr)?;
            Ok(0)
        }
        _ => Err(Errno::Enotty),
    }
}

pub fn sys_ioctl(env: &mut dyn SyscallEnv, fd: i32, req: u64, arg_ptr: u64) -> Result<i64, Errno> {
    let (ofd_id, kind) = {
        let k = env.kernel();
        let ofd_id = k.active_proc()?.fds.get(&fd).ok_or(Errno::Ebadf)?.ofd_id;
        let ofd = k.open_files.get(&ofd_id).ok_or(Errno::Ebadf)?;
        (ofd_id, ofd.kind.clone())
    };

    if req == FIONBIO {
        let nb = env.read_i32(arg_ptr)? != 0;
        if let Some(ofd) = env.kernel_mut().open_files.get_mut(&ofd_id) {
            if nb {
                ofd.status_flags |= O_NONBLOCK;
            } else {
                ofd.status_flags &= !O_NONBLOCK;
            }
        }
        return Ok(0);
    }
    if req == FIONREAD {
        let avail = kind.readable_bytes(env.kernel()).unwrap_or(0);
        env.write_i32(arg_ptr, i32::try_from(avail).unwrap_or(i32::MAX))?;
        return Ok(0);
    }
    if matches!(kind, OpenFileKind::Socket(_)) {
        return ioctl_socket(env, req, arg_ptr);
    }
    if !matches!(kind, OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty))
        || !env.kernel().tty.enabled
    {
        return Err(Errno::Enotty);
    }

    match req {
        TCGETS => {
            let encoded = env.kernel().tty.termios.encode_ktermios();
            env.write_bytes(arg_ptr, &encoded)?;
            Ok(0)
        }
        TCSETS | TCSETSW | TCSETSF => {
            let mut raw = [0_u8; Termios::BYTES];
            env.read_into(arg_ptr, &mut raw)?;
            let next = Termios::decode_ktermios(&raw)?;
            env.kernel_mut().tty.apply_termios(next, req == TCSETSF);
            Ok(0)
        }
        TIOCGWINSZ => {
            let encoded = env.kernel().tty.winsize.encode();
            env.write_bytes(arg_ptr, &encoded)?;
            Ok(0)
        }
        TIOCSWINSZ => {
            let mut raw = [0_u8; WinSize::BYTES];
            env.read_into(arg_ptr, &mut raw)?;
            let ws = WinSize::decode(&raw)?;
            env.kernel_mut().apply_tty_resize(ws);
            Ok(0)
        }
        TIOCGPGRP => {
            env.write_i32(arg_ptr, env.kernel().tty.fg_pgid)?;
            Ok(0)
        }
        TIOCSPGRP => {
            let pgid = env.read_i32(arg_ptr)?;
            if pgid <= 0 {
                return Err(Errno::Einval);
            }
            env.kernel_mut().tty.fg_pgid = pgid;
            Ok(0)
        }
        TIOCGSID => {
            env.write_i32(arg_ptr, env.kernel().tty.session_sid)?;
            Ok(0)
        }
        TIOCSCTTY => {
            let (sid, pgid) = {
                let p = env.kernel().active_proc()?;
                (p.sid, p.pgid)
            };
            let tty = &mut env.kernel_mut().tty;
            tty.session_sid = sid;
            tty.fg_pgid = pgid;
            Ok(0)
        }
        TIOCOUTQ => {
            env.write_i32(arg_ptr, 0)?;
            Ok(0)
        }
        _ => Err(Errno::Enotty),
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use wasmos_abi::linux::SOCK_DGRAM;

    use super::*;
    use crate::mem::GuestMemory;
    use crate::signal::{KSigAction, SIGWINCH, sig_bit};
    use crate::syscall::TestSyscallEnv;
    use crate::syscall::io::{sys_pipe2, sys_write};

    #[test]
    fn ioctl_fionbio_fionread_tty_and_socket_ifconf_work() {
        let mut env = TestSyscallEnv::new();
        assert_eq!(sys_pipe2(&mut env, 0x2000, 0), Ok(0));
        let rfd = env.read_i32(0x2000).unwrap_or(-1);
        let wfd = env.read_i32(0x2004).unwrap_or(-1);

        assert_eq!(env.write_bytes(0x2100, b"abcdef"), Ok(()));
        assert_eq!(sys_write(&mut env, wfd, 0x2100, 6), Ok(Ok(6)));
        assert_eq!(sys_ioctl(&mut env, rfd, FIONREAD, 0x2200), Ok(0));
        assert_eq!(env.read_i32(0x2200), Ok(6));

        assert_eq!(env.write_i32(0x2204, 1), Ok(()));
        assert_eq!(sys_ioctl(&mut env, rfd, FIONBIO, 0x2204), Ok(0));
        assert_eq!(sys_ioctl(&mut env, 1, TCGETS, 0x2300), Err(Errno::Enotty));

        env.kernel.tty.enabled = true;
        let tty_ofd = env.kernel.alloc_ofd(OpenFileKind::Tty, 0);
        if let Ok(p) = env.kernel.active_proc_mut() {
            p.fds.insert(10, FdEntry { ofd_id: tty_ofd, cloexec: false });
            let _ = p.sig_actions.set(SIGWINCH, KSigAction { handler: 4, ..KSigAction::default() });
        }
        assert_eq!(sys_ioctl(&mut env, 10, TCGETS, 0x2300), Ok(0));
        let ws = WinSize { rows: 40, cols: 120, xpixel: 0, ypixel: 0 };
        assert_eq!(env.write_bytes(0x2400, &ws.encode()), Ok(()));
        assert_eq!(sys_ioctl(&mut env, 10, TIOCSWINSZ, 0x2400), Ok(0));
        assert_eq!(sys_ioctl(&mut env, 10, TIOCGWINSZ, 0x2410), Ok(0));
        let mut ws_out = [0_u8; WinSize::BYTES];
        assert_eq!(env.read_into(0x2410, &mut ws_out), Ok(()));
        assert_eq!(WinSize::decode(&ws_out), Ok(ws));
        let pending = env.kernel.active_proc().map(|p| p.sig_pending).unwrap_or(0);
        assert_ne!(pending & sig_bit(SIGWINCH), 0);

        let Ok((sid, _, _)) = env.kernel.net.create_socket(i32::from(AF_INET), SOCK_DGRAM, 0) else {
            panic!("create_socket failed");
        };
        let sock_ofd = env.kernel.alloc_ofd(OpenFileKind::Socket(sid), 0);
        if let Ok(p) = env.kernel.active_proc_mut() {
            p.fds.insert(11, FdEntry { ofd_id: sock_ofd, cloexec: false });
        }
        assert_eq!(env.write_i32(0x2500, 80), Ok(()));
        assert_eq!(env.write_u64(0x2508, 0x2600), Ok(()));
        assert_eq!(sys_ioctl(&mut env, 11, SIOCGIFCONF, 0x2500), Ok(0));
        assert_eq!(env.read_i32(0x2500), Ok(80));
        assert_eq!(env.mem.put_cstr(0x2700, "lo"), Ok(()));
        assert_eq!(sys_ioctl(&mut env, 11, SIOCGIFADDR, 0x2700), Ok(0));
        assert_eq!(env.read_bytes(0x2714, 4), Ok(vec![127, 0, 0, 1]));
    }
}
