//! Character-device paths of `read` and `write`: `/dev/zero` reads, both sides of a
//! pseudo-terminal pair (`tty/pty.rs`), and writes to the console (`console/`).

#![forbid(unsafe_code)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{EPOLLWRNORM, POLLOUT};

use crate::console::CONSOLE_STREAM_CAPACITY;
use crate::event::WaitQueue;
use crate::fd::OpenFileKind;
use crate::syscall::seam::{SyscallCtx, SyscallOutcome};
use crate::tty::pty::PTY_OUTPUT_CAP;
use crate::vfs::CharDevice;

/// Fills `max_len` bytes at `buf` with zeros (`/dev/zero`, `/dev/full`).
pub(super) fn read_zeros(ctx: &mut SyscallCtx<'_>, buf: u64, max_len: usize) -> SyscallOutcome {
    if let Err(e) = ctx.mem.validate_range(buf, u64::try_from(max_len).unwrap_or(0)) {
        return SyscallOutcome::err(e);
    }
    static ZERO_CHUNK: [u8; 65_536] = [0_u8; 65_536];
    let mut off = 0_usize;
    while off < max_len {
        let step = max_len.saturating_sub(off).min(ZERO_CHUNK.len());
        let Some(dst) = buf.checked_add(u64::try_from(off).unwrap_or(0)) else {
            return SyscallOutcome::err(Errno::Efault);
        };
        if let Err(e) = ctx.mem.copy_out(dst, ZERO_CHUNK.get(..step).unwrap_or(&[])) {
            return SyscallOutcome::err(e);
        }
        off = off.saturating_add(step);
    }
    SyscallOutcome::ok(i64::try_from(max_len).unwrap_or(0))
}

fn done(written: usize) -> (SyscallOutcome, usize) {
    (SyscallOutcome::ok(i64::try_from(written).unwrap_or(0)), written)
}

/// One step of a `write` to a pty side (`master` or slave of pair `idx`). Like a pipe, a
/// blocking write waits until every byte is taken; a signal ends it with the count so far.
pub(super) fn write_pty_step(
    ctx: &mut SyscallCtx<'_>,
    idx: u32,
    master: bool,
    buf: u64,
    count: u64,
    nonblock: bool,
    mut written: usize,
) -> (SyscallOutcome, usize) {
    if let Err(e) = ctx.mem.validate_range(buf, count) {
        return (SyscallOutcome::err(e), written);
    }
    let Ok(total) = usize::try_from(count) else {
        return (SyscallOutcome::err(Errno::Efbig), written);
    };
    loop {
        if written >= total {
            return done(written);
        }
        let len = total.saturating_sub(written).min(PTY_OUTPUT_CAP);
        let Some(src) = buf.checked_add(u64::try_from(written).unwrap_or(u64::MAX)) else {
            return (SyscallOutcome::err(Errno::Efault), written);
        };
        let chunk = match ctx.mem.read_bytes(src, u64::try_from(len).unwrap_or(0)) {
            Ok(b) => b,
            Err(e) => return (SyscallOutcome::err(e), written),
        };
        match ctx.kernel.pty_write(idx, master, &chunk) {
            Ok(0) => break,
            Ok(n) => written = written.saturating_add(n),
            Err(_) if written > 0 => return done(written),
            Err(e) => return (SyscallOutcome::err(e), written),
        }
    }
    if nonblock {
        return if written > 0 { done(written) } else { (SyscallOutcome::err(Errno::Eagain), written) };
    }
    // As on Linux, a pending signal ends a write only when it has to wait.
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return if written > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
            done(written)
        } else {
            (sig_out, written)
        };
    }
    let Some(wq) = ctx
        .kernel
        .ptys
        .get(idx)
        .map(|p| if master { p.master_wq.clone() } else { p.slave_wq.clone() })
    else {
        return (SyscallOutcome::err(Errno::Ebadf), written);
    };
    (ctx.block_on_wq(&wq, POLLOUT | EPOLLWRNORM), written)
}

/// One step of a `write` to the console: standard output or error, or the terminal
/// (`console/`). Like a pipe, a blocking write waits until every byte is taken while the
/// embedder reads slower than the guest writes; a signal ends the wait with the count so far.
pub(super) fn write_console_step(
    ctx: &mut SyscallCtx<'_>,
    kind: &OpenFileKind,
    wq: &WaitQueue,
    (buf, count): (u64, u64),
    nonblock: bool,
    mut written: usize,
) -> (SyscallOutcome, usize) {
    if let Err(e) = ctx.mem.validate_range(buf, count) {
        return (SyscallOutcome::err(e), written);
    }
    let Ok(total) = usize::try_from(count) else {
        return (SyscallOutcome::err(Errno::Efbig), written);
    };
    let stderr = matches!(kind, OpenFileKind::StderrCapture);
    let through_tty = matches!(kind, OpenFileKind::Tty | OpenFileKind::CharDev(CharDevice::Tty));
    loop {
        if written >= total {
            return done(written);
        }
        let room = ctx.kernel.console.output_room(stderr);
        if room == 0 {
            break;
        }
        let len = total.saturating_sub(written).min(room).min(CONSOLE_STREAM_CAPACITY);
        let Some(src) = buf.checked_add(u64::try_from(written).unwrap_or(u64::MAX)) else {
            return (SyscallOutcome::err(Errno::Efault), written);
        };
        let chunk = match ctx.mem.read_bytes(src, u64::try_from(len).unwrap_or(0)) {
            Ok(b) => b,
            Err(e) => return (SyscallOutcome::err(e), written),
        };
        match ctx.kernel.console_write(stderr, through_tty, &chunk) {
            Ok(0) => break,
            Ok(n) => written = written.saturating_add(n),
            Err(_) if written > 0 => return done(written),
            Err(e) => return (SyscallOutcome::err(e), written),
        }
    }
    if nonblock {
        return if written > 0 { done(written) } else { (SyscallOutcome::err(Errno::Eagain), written) };
    }
    // As on Linux, a pending signal ends a write only when it has to wait.
    if let Some(sig_out) = ctx.check_signals_for_wait(true) {
        return if written > 0 && matches!(sig_out, SyscallOutcome::Done(_)) {
            done(written)
        } else {
            (sig_out, written)
        };
    }
    (ctx.block_on_wq(wq, POLLOUT | EPOLLWRNORM), written)
}
