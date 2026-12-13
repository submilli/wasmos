//! Busybox OSes that a test runs side by side on one Host: the fixture, a root around it, and a
//! [`Tenant`], an OS whose shell the test holds at a barrier through its console.

#![allow(dead_code)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use wasmos_kernel::vfs::BaseImage;
use wasmos_vm::{
    Console, ConsoleReader, ConsoleWriter, Host, OsConfig, OsHandle, RunOutput, console_input,
    console_output,
};

use super::run::{LeakCheck, start_os, strs};

/// How long a test waits for something a busy Host should do well within it.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// The busybox fixture (`crates/kernel/tests/fixtures/dyncall/busybox-v2.wasm`).
pub fn busybox() -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    Arc::from(fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}")))
}

/// The applets [`busybox_root`] links into `/bin`.
const APPLETS: &[&str] = &[
    "cat", "echo", "head", "hostname", "kill", "ls", "nc", "nproc", "pidof", "sh", "sleep", "tr",
    "uname", "usleep", "wc", "yes",
];

/// A root with busybox as `/bin/busybox` and a link to it in `/bin` for each of [`APPLETS`].
pub fn busybox_root(busybox: &Arc<[u8]>) -> BaseImage {
    let mut root = BaseImage::new();
    root.insert_file("/bin/busybox", 0o755, Arc::clone(busybox));
    for applet in APPLETS {
        root.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    root
}

/// An OS that runs `script` in busybox `sh`, with `PATH=/bin`.
pub fn busybox_config(busybox: &Arc<[u8]>, script: &str) -> OsConfig {
    OsConfig {
        rootfs: busybox_root(busybox),
        argv: strs(&["/bin/sh", "-c", script]),
        env: strs(&["PATH=/bin"]),
        ..OsConfig::default()
    }
}

/// A started OS whose console input and standard output are streams the test holds: its script
/// can print a line the test waits for, then read a line the test sends, so that the test knows
/// every OS is at the same point before it lets them go on.
pub struct Tenant {
    pub name: String,
    pub handle: OsHandle,
    pub leak: LeakCheck,
    writer: ConsoleWriter,
    out: ConsoleReader,
    /// Everything read from standard output so far.
    pub stdout: String,
}

impl Tenant {
    /// Starts `config` on `host` with the console replaced by the two streams.
    pub async fn start(host: &Arc<Host>, name: &str, config: OsConfig) -> Self {
        let (writer, input) = console_input();
        let (stdout, out) = console_output();
        let console = Console { input: Some(input), stdout: Some(stdout), ..config.console };
        let handle = start_os(host, OsConfig { console, ..config }).await;
        let leak = LeakCheck::of(&handle);
        Self { name: name.to_string(), handle, leak, writer, out, stdout: String::new() }
    }

    /// Reads standard output until a whole line equal to `line` has been printed.
    pub async fn await_line(&mut self, line: &str) {
        let name = self.name.clone();
        tokio::time::timeout(PATIENCE, async {
            while !self.stdout.lines().any(|l| l == line) {
                match self.out.recv().await {
                    Some(bytes) => self.stdout.push_str(&String::from_utf8_lossy(&bytes)),
                    None => panic!("{name}: output ended before {line:?}: {:?}", self.stdout),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: no {line:?} within {PATIENCE:?}: {:?}", self.stdout));
    }

    /// Sends `line` and a newline to the console, then ends its input.
    pub async fn send(&self, line: &str) {
        let bytes = format!("{line}\n");
        self.writer
            .write_all(bytes.as_bytes())
            .await
            .unwrap_or_else(|e| panic!("{}: console write: {e:?}", self.name));
        self.writer.close();
    }

    /// Waits for the OS to end, reads the rest of its output, and checks that it let go of
    /// everything. Returns the run and the whole of standard output.
    pub async fn finish(self) -> (RunOutput, String) {
        let Self { name, handle, leak, writer, mut out, mut stdout } = self;
        writer.close();
        let drain = async {
            while let Some(bytes) = out.recv().await {
                stdout.push_str(&String::from_utf8_lossy(&bytes));
            }
            stdout
        };
        let (run, stdout) = tokio::time::timeout(PATIENCE, async {
            tokio::join!(handle.wait(), drain)
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: did not end within {PATIENCE:?}"));
        leak.assert_released();
        (run, stdout)
    }
}
