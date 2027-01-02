//! End-to-end CLI tests for `wasmos run -i` without `-t` (`SUB-2623`):
//! - piped stdin (`cat`, `wc -c`, `sh` `read`)
//! - redirected file stdin
//! - input larger than one read and larger than `CONSOLE_STREAM_CAPACITY` (64 KiB)
//! - late-arriving and interactive line-by-line stdin over an open pipe
//! - without `-i`, guest receives immediate EOF
//! - both in-process (`--rm`) and daemon-backed (`--daemon=yes` / default retained) runs.

#![forbid(unsafe_code)]
#![allow(clippy::panic)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use wasmos_daemon::{is_lock_held, read_lock_metadata};
use wasmos_oci::{ImageStore, OciRuntimeConfig};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(1);

const APPLETS: &[&str] = &["cat", "echo", "sh", "wc"];

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(tag: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let base = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("wstdin-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        for lock in [self.0.join("d.lock"), self.0.join("store/wasmosd.lock")] {
            if is_lock_held(&lock) {
                if let Some(meta) = read_lock_metadata(&lock) {
                    let _ = Command::new("kill")
                        .args(["-TERM", &meta.pid.to_string()])
                        .status();
                }
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wasmos_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_wasmos"))
}

fn seed_busybox_image(store_dir: &Path) -> String {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let wasm = fs::read(&fixture).unwrap_or_else(|e| panic!("read {}: {e}", fixture.display()));
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(u64::try_from(wasm.len()).unwrap_or(0));
        hdr.set_mode(0o755);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "bin/busybox", wasm.as_slice())
            .unwrap_or_else(|e| panic!("tar busybox: {e}"));
        for applet in APPLETS {
            let mut shdr = tar::Header::new_gnu();
            shdr.set_entry_type(tar::EntryType::Symlink);
            shdr.set_size(0);
            shdr.set_mode(0o777);
            shdr.set_cksum();
            builder
                .append_link(&mut shdr, format!("bin/{applet}"), "/bin/busybox")
                .unwrap_or_else(|e| panic!("tar symlink {applet}: {e}"));
        }
        builder.finish().unwrap_or_else(|e| panic!("tar finish: {e}"));
    }

    let store = ImageStore::new(store_dir);
    let reference = "local/busybox-stdin:v1";
    store
        .import_rootfs_archive(
            reference,
            tar_bytes.as_slice(),
            OciRuntimeConfig {
                env: vec!["PATH=/bin".to_string()],
                cmd: vec!["/bin/sh".to_string()],
                working_dir: "/".to_string(),
                ..OciRuntimeConfig::default()
            },
        )
        .unwrap_or_else(|e| panic!("import busybox: {e}"));
    reference.to_string()
}

fn large_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i.wrapping_mul(7).wrapping_add(3)) % 251).unwrap_or(0))
        .collect()
}

fn base_run_cmd(store_dir: &Path, socket: &Path, extra_args: &[&str], image: &str, cmd: &[&str]) -> Command {
    let mut c = Command::new(wasmos_bin());
    c.arg("--store-dir")
        .arg(store_dir)
        .arg("--socket")
        .arg(socket)
        .args(["run", "--no-cache", "--network", "none", "-m", "64m"])
        .args(extra_args)
        .arg(image)
        .args(cmd);
    c
}

fn run_with_piped_stdin(
    store_dir: &Path,
    socket: &Path,
    extra_args: &[&str],
    image: &str,
    cmd: &[&str],
    input: &[u8],
) -> std::process::Output {
    let mut child = base_run_cmd(store_dir, socket, extra_args, image, cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn wasmos {extra_args:?} {cmd:?}: {e}"));

    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin pipe"));
    let payload = input.to_vec();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&payload);
        drop(stdin);
    });

    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait wasmos {extra_args:?} {cmd:?}: {e}"));
    let _ = writer.join();
    out
}

fn assert_stdin_suite(store_dir: &Path, socket: &Path, image: &str, mode_args: &[&str]) {
    let mut with_i = mode_args.to_vec();
    with_i.push("-i");

    // 1. Short piped stdin: `cat`, `wc -c`, and `sh` `read`.
    let cat_out = run_with_piped_stdin(
        store_dir,
        socket,
        &with_i,
        image,
        &["/bin/busybox", "cat"],
        b"hello\n",
    );
    assert!(cat_out.status.success(), "stderr={}", String::from_utf8_lossy(&cat_out.stderr));
    assert_eq!(cat_out.stdout, b"hello\n");

    let wc_out = run_with_piped_stdin(
        store_dir,
        socket,
        &with_i,
        image,
        &["/bin/busybox", "wc", "-c"],
        b"hello\n",
    );
    assert!(wc_out.status.success(), "stderr={}", String::from_utf8_lossy(&wc_out.stderr));
    assert_eq!(String::from_utf8_lossy(&wc_out.stdout).trim(), "6");

    let sh_out = run_with_piped_stdin(
        store_dir,
        socket,
        &with_i,
        image,
        &["/bin/sh", "-c", "read line; echo \"got:$line\""],
        b"hello world\n",
    );
    assert!(sh_out.status.success(), "stderr={}", String::from_utf8_lossy(&sh_out.stderr));
    assert_eq!(sh_out.stdout, b"got:hello world\n");

    // 2. Piped input larger than one read and larger than `CONSOLE_STREAM_CAPACITY` (64 KiB).
    let big = large_payload(200_000);
    let big_pipe = run_with_piped_stdin(
        store_dir,
        socket,
        &with_i,
        image,
        &["/bin/busybox", "cat"],
        &big,
    );
    assert!(big_pipe.status.success(), "stderr={}", String::from_utf8_lossy(&big_pipe.stderr));
    assert_eq!(big_pipe.stdout.len(), big.len());
    assert_eq!(big_pipe.stdout, big);

    // 3. Redirected file stdin (large multi-read input).
    let input_path = store_dir.join("stdin-file.bin");
    fs::write(&input_path, &big).unwrap_or_else(|e| panic!("write stdin file: {e}"));
    let file = File::open(&input_path).unwrap_or_else(|e| panic!("open stdin file: {e}"));
    let file_out = base_run_cmd(store_dir, socket, &with_i, image, &["/bin/busybox", "cat"])
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap_or_else(|e| panic!("run with redirected file: {e}"));
    assert!(file_out.status.success(), "stderr={}", String::from_utf8_lossy(&file_out.stderr));
    assert_eq!(file_out.stdout.len(), big.len());
    assert_eq!(file_out.stdout, big);

    // 4. Late-arriving chunked stdin and interactive line-by-line request/response over a pipe.
    let mut child = base_run_cmd(
        store_dir,
        socket,
        &with_i,
        image,
        &["/bin/sh", "-c", "while read line; do echo \"reply:$line\"; done"],
    )
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap_or_else(|e| panic!("spawn interactive pipe: {e}"));

    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("no stdin"));
    let stdout = child.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut reader = BufReader::new(stdout);

    thread::sleep(Duration::from_millis(150));
    stdin.write_all(b"first").unwrap_or_else(|e| panic!("write chunk 1: {e}"));
    stdin.flush().unwrap_or_else(|e| panic!("flush chunk 1: {e}"));
    thread::sleep(Duration::from_millis(100));
    stdin.write_all(b"-line\n").unwrap_or_else(|e| panic!("write chunk 2: {e}"));
    stdin.flush().unwrap_or_else(|e| panic!("flush chunk 2: {e}"));

    let mut line = String::new();
    reader.read_line(&mut line).unwrap_or_else(|e| panic!("read reply 1: {e}"));
    assert_eq!(line, "reply:first-line\n");

    stdin.write_all(b"second\n").unwrap_or_else(|e| panic!("write line 2: {e}"));
    stdin.flush().unwrap_or_else(|e| panic!("flush line 2: {e}"));
    line.clear();
    reader.read_line(&mut line).unwrap_or_else(|e| panic!("read reply 2: {e}"));
    assert_eq!(line, "reply:second\n");

    drop(stdin);
    let mut trailing = Vec::new();
    reader.read_to_end(&mut trailing).unwrap_or_else(|e| panic!("read trailing: {e}"));
    assert!(trailing.is_empty(), "unexpected trailing stdout: {trailing:?}");
    let status = child.wait().unwrap_or_else(|e| panic!("wait interactive pipe: {e}"));
    assert!(status.success(), "interactive pipe exited with {status:?}");

    // 5. Without `-i`, the guest receives immediate EOF instead of host stdin.
    let no_i = run_with_piped_stdin(
        store_dir,
        socket,
        mode_args,
        image,
        &["/bin/busybox", "cat"],
        b"should-not-arrive\n",
    );
    assert!(no_i.status.success(), "stderr={}", String::from_utf8_lossy(&no_i.stderr));
    assert!(no_i.stdout.is_empty(), "without -i, stdout={:?}", no_i.stdout);
}

#[test]
fn run_interactive_without_tty_forwards_stdin_in_process() {
    let dir = WorkDir::new("inproc");
    let store_dir = dir.path().join("store");
    let socket = dir.path().join("d.sock");
    let image = seed_busybox_image(&store_dir);

    assert_stdin_suite(&store_dir, &socket, &image, &["--rm"]);
    assert!(!socket.exists(), "in-process `--rm` run must not start daemon");
}

#[cfg(unix)]
#[test]
fn run_interactive_without_tty_forwards_stdin_via_daemon() {
    let dir = WorkDir::new("daemon");
    let store_dir = dir.path().join("store");
    let socket = dir.path().join("d.sock");
    let image = seed_busybox_image(&store_dir);

    // Ephemeral daemon run (`--daemon=yes --rm`).
    assert_stdin_suite(&store_dir, &socket, &image, &["--daemon=yes", "--rm"]);

    // Default `run -i` without `--rm` routes through the daemon under `--daemon=auto`.
    let retained = run_with_piped_stdin(
        &store_dir,
        &socket,
        &["--name", "stdin-retained", "-i"],
        &image,
        &["/bin/busybox", "cat"],
        b"via-auto-daemon\n",
    );
    assert!(retained.status.success(), "stderr={}", String::from_utf8_lossy(&retained.stderr));
    assert_eq!(retained.stdout, b"via-auto-daemon\n");

    let rm = Command::new(wasmos_bin())
        .arg("--store-dir")
        .arg(&store_dir)
        .arg("--socket")
        .arg(&socket)
        .args(["rm", "stdin-retained"])
        .output()
        .unwrap_or_else(|e| panic!("rm stdin-retained: {e}"));
    assert!(rm.status.success(), "stderr={}", String::from_utf8_lossy(&rm.stderr));

    let stop = Command::new(wasmos_bin())
        .arg("--store-dir")
        .arg(&store_dir)
        .arg("--socket")
        .arg(&socket)
        .args(["daemon", "stop"])
        .output()
        .unwrap_or_else(|e| panic!("daemon stop: {e}"));
    assert!(stop.status.success(), "stderr={}", String::from_utf8_lossy(&stop.stderr));
}
