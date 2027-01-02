//! The console through the syscalls a guest makes: a writer faster than the embedder's reader
//! waits and holds no more than a stream's capacity, `EAGAIN` and `poll` follow the room,
//! standard output and error are separate, and input comes from the embedder's writer
//! (`docs/arch.md` §5.5; `docs/arch-plan.md` M7-06).

#![allow(clippy::panic)]

use wasmos_abi::Errno;
use wasmos_abi::linux::{
    ICANON, O_NONBLOCK, O_RDWR, POLLHUP, POLLIN, POLLOUT,
};
use wasmos_abi::syscalls::nr;
use wasmos_abi::wire::IoVec;

use crate::console::{
    CONSOLE_STREAM_CAPACITY, ConsoleReader, ConsoleState, ConsoleStreams, ConsoleWriter,
    console_input, console_output,
};
use crate::fd::{FdEntry, OpenFileKind, poll_fd_revents};
use crate::mem::{GuestMem, GuestMemExt};
use crate::syscall::SyscallHarness;
use crate::syscall::seam::SyscallOutcome;
use crate::tty::pty::PTY_INPUT_CAP;

/// Gives the harness a console of `streams`; with `tty`, descriptors 0, 1 and 2 are the
/// terminal, as `init_root_fds` makes them for `Console::tty`.
fn install(h: &mut SyscallHarness, streams: ConsoleStreams, tty: bool) {
    let k = &mut h.kernel;
    let wakes = k.net.wake_queue().clone();
    if tty {
        k.tty = crate::tty::Tty::new(true, true);
        k.tty.input_limit = PTY_INPUT_CAP;
    }
    let tty_wq = tty.then(|| k.tty_wq.clone());
    k.console = ConsoleState::new(&k.budget, streams, &wakes, tty_wq.as_ref())
        .unwrap_or_else(|e| panic!("console: {e:?}"));
    let kinds = if tty {
        [OpenFileKind::Tty, OpenFileKind::Tty, OpenFileKind::Tty]
    } else {
        [OpenFileKind::StdinPipe, OpenFileKind::StdoutCapture, OpenFileKind::StderrCapture]
    };
    for (fd, kind) in (0..3).zip(kinds) {
        let ofd = k.alloc_ofd(kind, O_RDWR).unwrap_or_default();
        if let Some(fds) = k.proc_fds_mut(1) {
            fds.insert(fd, FdEntry { ofd_id: ofd, cloexec: false });
        }
    }
}

fn set_nonblock(h: &mut SyscallHarness, fd: i32) {
    let ofd = h.kernel.proc_fds(1).and_then(|fds| fds.get(&fd)).map(|e| e.ofd_id);
    if let Some(o) = ofd.and_then(|id| h.kernel.open_files.get_mut(&id)) {
        o.status_flags |= O_NONBLOCK;
    }
}

fn revents(h: &SyscallHarness, fd: i32) -> u32 {
    let bits = poll_fd_revents(&h.kernel, fd, i16::try_from(POLLIN | POLLOUT).unwrap_or(0));
    u32::from(u16::from_ne_bytes(bits.to_ne_bytes()))
}

fn write(h: &mut SyscallHarness, fd: i32, data: &[u8]) -> SyscallOutcome {
    let buf = h.alloc(u64::try_from(data.len()).unwrap_or(0));
    assert_eq!(h.mem.write_bytes(buf, data), Ok(()));
    h.begin();
    h.step_nr(nr::WRITE, &[u64::try_from(fd).unwrap_or(0), buf, u64::try_from(data.len()).unwrap_or(0)])
}

fn read(h: &mut SyscallHarness, fd: i32, max: u64) -> Result<Vec<u8>, SyscallOutcome> {
    let buf = h.alloc(max);
    h.begin();
    match h.step_nr(nr::READ, &[u64::try_from(fd).unwrap_or(0), buf, max]) {
        SyscallOutcome::Done(n) if n >= 0 => {
            Ok(h.mem.read_bytes(buf, u64::try_from(n).unwrap_or(0)).unwrap_or_default())
        }
        other => Err(other),
    }
}

fn streamed_stdout(h: &mut SyscallHarness) -> (ConsoleReader, ConsoleReader) {
    let (out, out_r) = console_output();
    let (err, err_r) = console_output();
    install(h, ConsoleStreams { stdout: Some(out), stderr: Some(err), ..ConsoleStreams::default() }, false);
    (out_r, err_r)
}

#[test]
fn a_fast_writer_against_a_slow_reader_uses_bounded_memory() {
    let mut h = SyscallHarness::new();
    let (mut reader, _err) = streamed_stdout(&mut h);
    let charged = h.kernel.budget.used();
    const CHUNK: usize = 48 * 1024;
    const TOTAL: usize = 96 * CHUNK;
    let buf = h.alloc(u64::try_from(CHUNK).unwrap_or(0));
    let mut received = Vec::with_capacity(TOTAL);
    let mut sent = 0_usize;
    let mut blocks = 0_usize;
    while sent < TOTAL {
        let pattern: Vec<u8> = (sent..sent + CHUNK).map(|i| (i % 251) as u8).collect();
        assert_eq!(h.mem.write_bytes(buf, &pattern), Ok(()));
        let args = [1, buf, u64::try_from(CHUNK).unwrap_or(0)];
        // The reader is slow: it takes what is there only after the writer has had to wait.
        let out = h.run_nr_with_wakeup(nr::WRITE, &args, |k, _| {
            blocks += 1;
            assert!(k.console.output_room(false) == 0, "a writer waits only on a full stream");
            if let Some(bytes) = reader.try_recv() {
                received.extend_from_slice(&bytes);
            }
        });
        assert_eq!(out, SyscallOutcome::ok(i64::try_from(CHUNK).unwrap_or(0)));
        assert!(h.kernel.budget.used() <= charged, "the stream is charged once, up front");
        sent += CHUNK;
    }
    while let Some(bytes) = reader.try_recv() {
        received.extend_from_slice(&bytes);
    }
    assert!(blocks > TOTAL / CONSOLE_STREAM_CAPACITY / 2, "the writer waited {blocks} times");
    assert_eq!(reader.high_water(), CONSOLE_STREAM_CAPACITY);
    assert_eq!(received.len(), TOTAL);
    assert!(received.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8), "bytes in order");
}

#[test]
fn a_full_stdout_is_eagain_and_not_writable_until_read() {
    let mut h = SyscallHarness::new();
    let (mut reader, _err) = streamed_stdout(&mut h);
    set_nonblock(&mut h, 1);
    let big = vec![b'y'; CONSOLE_STREAM_CAPACITY + 4096];
    assert_eq!(write(&mut h, 1, &big), SyscallOutcome::ok(i64::try_from(CONSOLE_STREAM_CAPACITY).unwrap_or(0)));
    assert_eq!(write(&mut h, 1, b"more"), SyscallOutcome::err(Errno::Eagain));
    assert_eq!(revents(&h, 1) & POLLOUT, 0);
    assert_eq!(reader.try_recv().map(|b| b.len()), Some(CONSOLE_STREAM_CAPACITY));
    assert_eq!(revents(&h, 1) & POLLOUT, POLLOUT);
    assert_eq!(write(&mut h, 1, b"more"), SyscallOutcome::ok(4));
}

#[test]
fn a_blocked_writer_is_woken_when_the_reader_takes_bytes() {
    let mut h = SyscallHarness::new();
    let (mut reader, _err) = streamed_stdout(&mut h);
    let big = vec![b'z'; CONSOLE_STREAM_CAPACITY];
    assert_eq!(write(&mut h, 1, &big), SyscallOutcome::ok(i64::try_from(CONSOLE_STREAM_CAPACITY).unwrap_or(0)));
    assert_eq!(write(&mut h, 1, b"next"), SyscallOutcome::Block);
    assert!(h.kernel.threads.get(&1).is_some_and(|t| t.is_waiting_on(&h.kernel.console.stdout_wq)));
    assert!(reader.try_recv().is_some());
    // The reader's wake-up goes through the OS's wake queue, as a host socket's does.
    h.kernel.flush_net_wakes();
    assert!(!h.kernel.threads.get(&1).is_some_and(|t| t.is_waiting_on(&h.kernel.console.stdout_wq)));
}

#[test]
fn a_dropped_reader_lets_the_writer_go_on() {
    let mut h = SyscallHarness::new();
    let (reader, _err) = streamed_stdout(&mut h);
    let big = vec![b'z'; CONSOLE_STREAM_CAPACITY];
    assert_eq!(write(&mut h, 1, &big), SyscallOutcome::ok(i64::try_from(CONSOLE_STREAM_CAPACITY).unwrap_or(0)));
    assert_eq!(write(&mut h, 1, b"next"), SyscallOutcome::Block);
    drop(reader);
    h.kernel.flush_net_wakes();
    assert_eq!(write(&mut h, 1, &big), SyscallOutcome::ok(i64::try_from(CONSOLE_STREAM_CAPACITY).unwrap_or(0)));
}

#[test]
fn stdout_and_stderr_are_separate_streams() {
    let mut h = SyscallHarness::new();
    let (mut out, mut err) = streamed_stdout(&mut h);
    assert_eq!(write(&mut h, 1, b"to out"), SyscallOutcome::ok(6));
    assert_eq!(write(&mut h, 2, b"to err"), SyscallOutcome::ok(6));
    assert_eq!(write(&mut h, 1, b" again"), SyscallOutcome::ok(6));
    assert_eq!(out.try_recv(), Some(b"to out again".to_vec()));
    assert_eq!(err.try_recv(), Some(b"to err".to_vec()));
    assert!(h.kernel.console.captured_stdout().is_empty());
}

fn streamed_stdin(h: &mut SyscallHarness, tty: bool) -> (ConsoleWriter, ConsoleReader) {
    let (writer, input) = console_input();
    let (out, out_r) = console_output();
    install(h, ConsoleStreams { input: Some(input), stdout: Some(out), ..ConsoleStreams::default() }, tty);
    (writer, out_r)
}

#[test]
fn stdin_comes_from_the_embedders_writer() {
    let mut h = SyscallHarness::new();
    let (writer, _out) = streamed_stdin(&mut h, false);
    assert_eq!(read(&mut h, 0, 16), Err(SyscallOutcome::Block));
    assert_eq!(revents(&h, 0) & POLLIN, 0);
    assert_eq!(writer.try_write(b"typed"), Ok(5));
    h.kernel.flush_net_wakes();
    assert_eq!(revents(&h, 0) & POLLIN, POLLIN);
    assert_eq!(read(&mut h, 0, 16), Ok(b"typed".to_vec()));
    writer.close();
    assert_eq!(revents(&h, 0) & (POLLIN | POLLHUP), POLLIN | POLLHUP);
    assert_eq!(read(&mut h, 0, 16), Ok(Vec::new()));
}

#[test]
fn terminal_input_is_bounded_by_the_line_discipline() {
    let mut h = SyscallHarness::new();
    let (writer, _out) = streamed_stdin(&mut h, true);
    let mut raw = h.kernel.tty.termios;
    raw.c_lflag &= !ICANON;
    h.kernel.tty.apply_termios(raw, false);
    let big = vec![b'k'; CONSOLE_STREAM_CAPACITY + 10];
    assert_eq!(writer.try_write(&big), Ok(CONSOLE_STREAM_CAPACITY));
    h.kernel.pump_console_input();
    assert_eq!(h.kernel.tty.pending_input_len(), PTY_INPUT_CAP);
    assert_eq!(writer.try_write(&big), Ok(PTY_INPUT_CAP), "the stream has room for what the terminal took");
    let got = read(&mut h, 0, 8192).unwrap_or_default();
    assert_eq!(got.len(), PTY_INPUT_CAP);
    assert_eq!(h.kernel.tty.pending_input_len(), PTY_INPUT_CAP, "a read pulls the next bytes in");
    writer.close();
    let mut total = got.len();
    loop {
        match read(&mut h, 0, 4096) {
            Ok(b) if b.is_empty() => break,
            Ok(b) => total += b.len(),
            Err(other) => panic!("read: {other:?}"),
        }
    }
    assert_eq!(total, CONSOLE_STREAM_CAPACITY + PTY_INPUT_CAP);
}

#[test]
fn terminal_echo_and_output_go_to_the_stdout_stream() {
    let mut h = SyscallHarness::new();
    let (writer, mut out) = streamed_stdin(&mut h, true);
    assert_eq!(writer.try_write(b"hi\r"), Ok(3));
    h.kernel.pump_console_input();
    assert_eq!(read(&mut h, 0, 16), Ok(b"hi\n".to_vec()));
    assert_eq!(write(&mut h, 2, b"ok\n"), SyscallOutcome::ok(3));
    assert_eq!(out.try_recv(), Some(b"hi\r\nok\r\n".to_vec()));
}

#[test]
fn readv_on_open_stdin_returns_partial_without_blocking_on_next_iov() {
    let mut h = SyscallHarness::new();
    let (writer, _out) = streamed_stdin(&mut h, false);
    assert_eq!(writer.try_write(b"four"), Ok(4));
    h.kernel.flush_net_wakes();

    // Matches musl `__stdio_read`: `iov[0]` fills completely while `iov[1]` finds the open
    // stdin stream empty; `readv` must return 4 immediately instead of blocking for more input.
    let b0 = h.alloc(4);
    let b1 = h.alloc(64);
    let iov = h.alloc(32);
    assert_eq!(h.mem.write_struct(iov, &IoVec { iov_base: b0, iov_len: 4 }), Ok(()));
    assert_eq!(
        h.mem.write_struct(iov.saturating_add(16), &IoVec { iov_base: b1, iov_len: 64 }),
        Ok(())
    );
    h.begin();
    assert_eq!(h.step_nr(nr::READV, &[0, iov, 2]), SyscallOutcome::ok(4));
    assert_eq!(h.mem.read_bytes(b0, 4), Ok(b"four".to_vec()));

    // With no buffered bytes and the writer still open, a subsequent `readv` blocks until data
    // or EOF arrives.
    h.begin();
    assert_eq!(h.step_nr(nr::READV, &[0, iov, 2]), SyscallOutcome::Block);
    writer.close();
    h.kernel.flush_net_wakes();
    h.begin();
    assert_eq!(h.step_nr(nr::READV, &[0, iov, 2]), SyscallOutcome::ok(0));
}
