//! Full-duplex console streaming for daemon-backed `wasmos run` and `wasmos attach`
//! (`docs/arch.md` §13.5; `docs/arch-plan.md` M8-07).

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use tokio::sync::{mpsc, oneshot};
#[cfg(unix)]
use wasmos_daemon::{AttachExit, AttachFrame, AttachedStream, WinSizeSpec};
#[cfg(unix)]
use wasmos_kernel::tty::WinSize;

#[cfg(unix)]
use crate::host_signals::SignalProxy;
#[cfg(unix)]
use crate::terminal::query_host_winsize;

const CTRL_P: u8 = 0x10;
const CTRL_Q: u8 = 0x11;

/// Outcome of streaming an attached daemon console.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum AttachOutcome {
    /// The OS finished and flushed all buffered output.
    Exited(AttachExit),
    /// The client detached (via `Ctrl-P Ctrl-Q` or stream EOF) while the OS kept running.
    Detached,
}

/// Stateful scanner for the Docker-compatible `Ctrl-P Ctrl-Q` detach escape sequence.
#[derive(Default)]
struct DetachScanner {
    pending_ctrl_p: bool,
}

impl DetachScanner {
    /// Feeds `input` bytes, returning `(bytes_to_forward, detached)`.
    fn feed(&mut self, input: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(input.len().saturating_add(1));
        for &b in input {
            if self.pending_ctrl_p {
                if b == CTRL_Q {
                    self.pending_ctrl_p = false;
                    return (out, true);
                }
                out.push(CTRL_P);
                self.pending_ctrl_p = b == CTRL_P;
                if !self.pending_ctrl_p {
                    out.push(b);
                }
            } else if b == CTRL_P {
                self.pending_ctrl_p = true;
            } else {
                out.push(b);
            }
        }
        (out, false)
    }

    fn flush_pending(&mut self) -> Option<u8> {
        if self.pending_ctrl_p {
            self.pending_ctrl_p = false;
            Some(CTRL_P)
        } else {
            None
        }
    }
}

#[cfg(unix)]
enum StdinFrame {
    Data(Vec<u8>),
    Eof,
}

/// Bounded queue depth (16 × 4 KiB = 64 KiB, matching `CONSOLE_STREAM_CAPACITY`) so piping
/// large files into daemon-backed `wasmos run -i` applies back-pressure on host stdin.
#[cfg(unix)]
const STDIN_QUEUE_CHUNKS: usize = 16;

/// Streams stdout, stderr, stdin, terminal resize events, and proxied host signals across an
/// [`AttachedStream`] until the OS exits or the user detaches (`Ctrl-P Ctrl-Q` on a raw TTY).
#[cfg(unix)]
pub(crate) async fn pump_attached_console(
    attached: AttachedStream,
    signals: &SignalProxy,
    attach_stdin: bool,
    raw_tty: bool,
    initial_winsize: WinSize,
    allow_detach_keys: bool,
) -> Result<AttachOutcome, String> {
    let stdin_open = attached.stdin_open;
    let (mut reader, mut writer) = attached.into_split();
    let (stdin_tx, stdin_rx) = mpsc::channel::<StdinFrame>(STDIN_QUEUE_CHUNKS);
    let (resize_tx, mut resize_rx) = mpsc::unbounded_channel::<WinSizeSpec>();
    let (sig_tx, mut sig_rx) = mpsc::unbounded_channel::<u8>();
    let (detach_tx, mut detach_rx) = oneshot::channel::<()>();

    signals.attach_channel(sig_tx);

    let mut stdin_rx_opt = (attach_stdin && stdin_open).then_some(stdin_rx);
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_sig = sig_rx.recv() => {
                    let Some(sig) = maybe_sig else {
                        break;
                    };
                    if writer.send_signal(sig).await.is_err() {
                        break;
                    }
                }
                maybe_ws = resize_rx.recv() => {
                    let Some(ws) = maybe_ws else {
                        break;
                    };
                    if writer.send_resize(ws).await.is_err() {
                        break;
                    }
                }
                maybe_stdin = async {
                    match &mut stdin_rx_opt {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some(frame) = maybe_stdin else {
                        stdin_rx_opt = None;
                        continue;
                    };
                    let res = match frame {
                        StdinFrame::Data(data) => writer.send_stdin(&data).await,
                        StdinFrame::Eof => writer.send_stdin_eof().await,
                    };
                    if res.is_err() {
                        break;
                    }
                }
            }
        }
    });

    if attach_stdin && stdin_open {
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0_u8; 4096];
            let mut scanner = DetachScanner::default();
            let mut detached = false;
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        if allow_detach_keys {
                            if let Some(pending) = scanner.flush_pending() {
                                let _ = stdin_tx.blocking_send(StdinFrame::Data(vec![pending]));
                            }
                        }
                        break;
                    }
                    Ok(n) => {
                        let chunk = buf.get(..n).unwrap_or(&[]);
                        if allow_detach_keys {
                            let (forward, got_detach) = scanner.feed(chunk);
                            if !forward.is_empty()
                                && stdin_tx.blocking_send(StdinFrame::Data(forward)).is_err()
                            {
                                break;
                            }
                            if got_detach {
                                detached = true;
                                let _ = detach_tx.send(());
                                break;
                            }
                        } else if stdin_tx
                            .blocking_send(StdinFrame::Data(chunk.to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            if !detached {
                let _ = stdin_tx.blocking_send(StdinFrame::Eof);
            }
        });
    } else {
        drop(stdin_tx);
        drop(detach_tx);
    }

    let resize_task = raw_tty.then(|| {
        let resize_tx = resize_tx.clone();
        tokio::spawn(async move {
            let mut prev = initial_winsize;
            let mut winch =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();
            loop {
                if let Some(sig) = winch.as_mut() {
                    if sig.recv().await.is_none() {
                        return;
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                let cur = query_host_winsize();
                if cur != prev {
                    prev = cur;
                    if resize_tx.send(cur.into()).is_err() {
                        return;
                    }
                }
            }
        })
    });

    let mut detach_enabled = attach_stdin && stdin_open && allow_detach_keys;
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let outcome = loop {
        tokio::select! {
            biased;
            res = &mut detach_rx, if detach_enabled => {
                if res.is_ok() {
                    break Ok(AttachOutcome::Detached);
                }
                detach_enabled = false;
            }
            next = reader.next_frame() => {
                match next {
                    Ok(Some(AttachFrame::Stdout(bytes))) => {
                        let _ = stdout.write_all(&bytes).and_then(|()| stdout.flush());
                    }
                    Ok(Some(AttachFrame::Stderr(bytes))) => {
                        let _ = stderr.write_all(&bytes).and_then(|()| stderr.flush());
                    }
                    Ok(Some(AttachFrame::Exit(exit))) => {
                        break Ok(AttachOutcome::Exited(exit));
                    }
                    Ok(Some(AttachFrame::Error(msg))) => {
                        break Err(msg);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        break Ok(AttachOutcome::Detached);
                    }
                    Err(e) => {
                        break Err(e.to_string());
                    }
                }
            }
        }
    };

    if let Some(task) = resize_task {
        task.abort();
    }
    writer_task.abort();
    let _ = stdout.flush();
    let _ = stderr.flush();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_scanner_handles_single_split_and_false_alarm_sequences() {
        let mut s = DetachScanner::default();
        assert_eq!(s.feed(b"hello"), (b"hello".to_vec(), false));
        assert_eq!(s.feed(&[CTRL_P, CTRL_Q]), (Vec::new(), true));

        let mut split = DetachScanner::default();
        assert_eq!(split.feed(&[b'a', CTRL_P]), (b"a".to_vec(), false));
        assert_eq!(split.feed(&[CTRL_Q, b'b']), (Vec::new(), true));

        let mut false_alarm = DetachScanner::default();
        assert_eq!(false_alarm.feed(&[CTRL_P, b'x']), (vec![CTRL_P, b'x'], false));
        assert_eq!(
            false_alarm.feed(&[CTRL_P, CTRL_P, CTRL_Q]),
            (vec![CTRL_P], true)
        );

        let mut eof_pending = DetachScanner::default();
        assert_eq!(eof_pending.feed(&[CTRL_P]), (Vec::new(), false));
        assert_eq!(eof_pending.flush_pending(), Some(CTRL_P));
        assert_eq!(eof_pending.flush_pending(), None);
    }
}
