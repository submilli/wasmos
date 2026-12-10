//! An OS runs on the clock and entropy its embedder gives it (`docs/arch.md` I12, §5.4;
//! `docs/arch-plan.md` M7-03): with a `FakeClock` and a `DeterministicEntropy`, every time and
//! every random byte a guest sees is fixed, so two runs write the same bytes.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{BaseImage, DeterministicEntropy, OsConfig, RunOutput, new_host, run_os_blocking, strs};
use wasmos_kernel::entropy::Entropy;
use wasmos_vm::FakeClock;

/// The wall clock of the fake clock at boot: 2027-01-15 08:00:00 UTC.
const BOOT_SECS: u64 = 1_800_000_000;
/// How long the OS has been up when it starts.
const UPTIME_SECS: u64 = 42;

const SCRIPT: &str = concat!(
    "set -e\n",
    "date -u +%s\n",
    "date -u '+%Y-%m-%d %H:%M:%S'\n",
    "cat /proc/uptime\n",
    "grep btime /proc/stat\n",
    "touch /tmp/f\n",
    "stat -c %Y /tmp/f\n",
    "od -An -tx1 -N16 /dev/urandom\n",
);

fn busybox_root() -> BaseImage {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, Arc::<[u8]>::from(bytes));
    for applet in ["sh", "date", "cat", "grep", "touch", "stat", "od"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    base
}

/// Runs [`SCRIPT`] in an OS whose clock reads `BOOT_SECS + UPTIME_SECS` and stands still, and
/// whose entropy is the stream of `seed`.
fn run_fixed(seed: u64) -> RunOutput {
    let clock = Arc::new(FakeClock::new(BOOT_SECS));
    clock.advance(Duration::from_secs(UPTIME_SECS));
    let out = run_os_blocking(
        &new_host(),
        OsConfig {
            rootfs: busybox_root(),
            argv: strs(&["/bin/sh", "-c", SCRIPT]),
            env: strs(&["PATH=/bin"]),
            memory_max: 64 << 20,
            clock,
            entropy: Arc::new(DeterministicEntropy::new(seed)),
            ..OsConfig::default()
        },
    )
    .unwrap_or_else(|e| panic!("run: {e:?}"));
    assert_eq!(
        out.exit_code,
        0,
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The 16 bytes `od -An -tx1` printed.
fn od_bytes(line: &str) -> Vec<u8> {
    line.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap_or_else(|e| panic!("od byte {b:?}: {e}")))
        .collect()
}

#[test]
fn os_with_fake_clock_and_fixed_entropy_shows_the_guest_only_their_time_and_bytes() {
    let out = run_fixed(7);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines: Vec<&str> = stdout.lines().collect();
    let now = BOOT_SECS.saturating_add(UPTIME_SECS);

    // Wall time, uptime, boot time and a new file's mtime are all the fake clock's.
    assert_eq!(lines.first().copied(), Some(now.to_string().as_str()), "stdout:\n{stdout}");
    assert_eq!(lines.get(1).copied(), Some("2027-01-15 08:00:42"), "stdout:\n{stdout}");
    assert_eq!(lines.get(2).copied(), Some("42.00 42.00"), "stdout:\n{stdout}");
    assert_eq!(lines.get(3).copied(), Some(format!("btime {BOOT_SECS}").as_str()), "stdout:\n{stdout}");
    assert_eq!(lines.get(4).copied(), Some(now.to_string().as_str()), "stdout:\n{stdout}");

    // `/dev/urandom` is the provider's stream: the 16 bytes are one aligned window of it, after
    // the `AT_RANDOM` blocks of the processes that ran before.
    let urandom = od_bytes(lines.get(5).copied().unwrap_or_else(|| panic!("no od line:\n{stdout}")));
    assert_eq!(urandom.len(), 16, "stdout:\n{stdout}");
    let mut stream = vec![0_u8; 4096];
    assert_eq!(DeterministicEntropy::new(7).fill_bytes(&mut stream), Ok(()));
    assert!(
        stream.chunks(16).any(|block| block == urandom.as_slice()),
        "/dev/urandom gave {urandom:02x?}, not a block of the seed's stream"
    );
    assert_eq!(lines.len(), 6, "stdout:\n{stdout}");

    // The same clock and seed give the same run, to the byte; another seed other bytes.
    assert_eq!(run_fixed(7).stdout, out.stdout);
    let other = String::from_utf8_lossy(&run_fixed(8).stdout).into_owned();
    let other_lines: Vec<&str> = other.lines().collect();
    assert_eq!(other_lines.get(..5), lines.get(..5), "only the bytes depend on the seed");
    assert_ne!(other_lines.get(5), lines.get(5), "another seed, the same bytes:\n{other}");
}
