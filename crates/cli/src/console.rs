//! The console of `wasmos run`: the host's standard streams joined to the OS's
//! (`docs/arch.md` §5.5; `docs/arch-plan.md` M7-06).
//!
//! The guest's standard output and error go to the host's, each its own stream, as `docker
//! run` keeps them; with `-t` both are the terminal's output, which goes to the host's standard
//! output. With `-i` the host's standard input is the guest's. The streams are bounded: a guest
//! that writes faster than the host's standard output takes it waits, and so does a host
//! standard input that is faster than the guest reads. A window size change of the host
//! terminal is an event of the OS, sent once it runs.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use wasmos_kernel::tty::WinSize;
use wasmos_vm::{console_input, console_output, Console, ConsoleReader, Os};

use crate::terminal::query_host_winsize;

/// The host's side of an OS's console: the tasks that copy its streams.
pub(crate) struct HostConsole {
    writers: Vec<JoinHandle<()>>,
    resize: Option<JoinHandle<()>>,
    watch_resize: bool,
    winsize: WinSize,
}

/// Copies what `reader` gets to `out` until the OS ends. When the host stream fails (a closed
/// pipe), the reader is dropped, so the guest's output goes nowhere rather than waiting.
fn copy_out(mut reader: ConsoleReader, mut out: impl Write + Send + 'static) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(chunk) = reader.recv().await {
            if out.write_all(&chunk).and_then(|()| out.flush()).is_err() {
                return;
            }
        }
    })
}

impl HostConsole {
    /// The console of an OS run with `-t` (`tty`) and `-i` (`interactive`), on a host terminal
    /// in raw mode when `raw`, of size `winsize`.
    pub(crate) fn new(tty: bool, interactive: bool, raw: bool, winsize: WinSize) -> (Console, Self) {
        let (stdout, out_reader) = console_output();
        let mut writers = vec![copy_out(out_reader, io::stdout())];
        let stderr = if tty {
            None
        } else {
            let (stderr, err_reader) = console_output();
            writers.push(copy_out(err_reader, io::stderr()));
            Some(stderr)
        };
        let input = interactive.then(|| {
            let (writer, input) = console_input();
            let rt = tokio::runtime::Handle::current();
            // The host's standard input is read with blocking calls, on a thread of its own; it
            // waits for the guest to take each chunk before it reads the next.
            std::thread::spawn(move || {
                let mut stdin = io::stdin();
                let mut buf = [0_u8; 4096];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = buf.get(..n).unwrap_or(&[]);
                            if rt.block_on(writer.write_all(chunk)).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                writer.close();
            });
            input
        });
        let console = Console {
            tty,
            raw,
            winsize,
            stdin: Vec::new(),
            input,
            stdout: Some(stdout),
            stderr,
        };
        (console, Self { writers, resize: None, watch_resize: raw, winsize })
    }

    /// The OS runs: from now on a change of the host terminal's size is sent to it.
    pub(crate) fn attach(&mut self, os: &Arc<Os>) {
        if !self.watch_resize {
            return;
        }
        let os = Arc::downgrade(os);
        let mut prev = self.winsize;
        self.resize = Some(tokio::spawn(async move {
            #[cfg(unix)]
            let mut winch =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change()).ok();
            loop {
                #[cfg(unix)]
                if let Some(sig) = winch.as_mut() {
                    if sig.recv().await.is_none() {
                        return;
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                #[cfg(not(unix))]
                tokio::time::sleep(Duration::from_millis(250)).await;

                let cur = query_host_winsize();
                if cur != prev {
                    prev = cur;
                    let Some(os) = os.upgrade() else {
                        return;
                    };
                    if os.resize_console(cur).is_err() {
                        return;
                    }
                }
            }
        }));
    }

    /// The OS has ended: stops watching the terminal and waits until everything the guest
    /// wrote is on the host's streams.
    pub(crate) async fn finish(self) {
        if let Some(resize) = self.resize {
            resize.abort();
        }
        for writer in self.writers {
            let _ = writer.await;
        }
    }
}
