//! What a BusyBox shell learns about its system is the OS's configuration (`docs/arch.md`
//! §12.7; `docs/arch-plan.md` M7-09): the host name in `uname`, `hostname`, `/etc/hostname` and
//! `/etc/hosts`, the vCPUs in `nproc` and `cpu.max`, the memory limit in `memory.max` and
//! `/proc/meminfo`, the task limit in `pids.max`, and the OOM policy in `memory.oom.group`.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use support::{BaseImage, OsConfig, RunOutput, new_host, start_os, strs, test_runtime};
use wasmos_vm::{OomPolicy, OsOutcome};

const SCRIPT: &str = concat!(
    "uname -n; hostname; cat /etc/hostname /proc/sys/kernel/hostname\n",
    "grep -c edge-7 /etc/hosts\n",
    "nproc\n",
    "cd /sys/fs/cgroup; cat cpu.max cpu.weight cpuset.cpus.effective memory.max memory.high ",
    "memory.swap.max memory.oom.group pids.max\n",
    "grep MemTotal /proc/meminfo\n",
    "hostname renamed; uname -n; cat /proc/sys/kernel/hostname\n",
);

fn run(cfg: OsConfig) -> RunOutput {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, Arc::<[u8]>::from(bytes));
    for applet in ["sh", "uname", "hostname", "cat", "grep", "nproc"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/sh", "-c", SCRIPT]),
        env: strs(&["PATH=/bin"]),
        ..cfg
    };
    test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}"))
    })
}

#[test]
fn a_shell_sees_the_configured_name_cpus_and_limits() {
    let out = run(OsConfig {
        hostname: "edge-7".to_string(),
        vcpus: 3,
        memory_max: 192 << 20,
        oom_policy: OomPolicy::Fail,
        pids_max: 50,
        ..OsConfig::default()
    });
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.outcome, OsOutcome::Exited(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    let expected = concat!(
        "edge-7\nedge-7\nedge-7\nedge-7\n",
        "1\n",
        "3\n",
        "300000 100000\n100\n0-2\n201326592\nmax\n0\n0\n50\n",
        "MemTotal:         196608 kB\n",
        "renamed\nrenamed\n",
    );
    assert_eq!(stdout, expected, "stderr:\n{stderr}");
}

#[test]
fn a_host_name_no_os_can_have_is_refused() {
    for bad in ["", "-x", "has space", &"x".repeat(65)] {
        let created = new_host().create_os(OsConfig { hostname: bad.to_string(), ..OsConfig::default() });
        assert!(created.is_err(), "{bad:?} was accepted");
    }
}
