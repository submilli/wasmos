//! End-to-end VM integration tests for M2-08: guest-visible vCPU count across `nproc`,
//! `sched_getaffinity`, `sched_setaffinity`, `/proc/cpuinfo`, `/proc/stat`, `/sys/fs/cgroup/cpu.max`,
//! and `/sys/devices/system/cpu` (`docs/arch.md` §4.9; `docs/arch-plan.md` M2-08).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use support::{Arg, BaseImage, Errno, OsConfig, WasmProg, decode_i64s, strs, wasm_config};
use wasmos_vm::{GuestFault, Host, KernelError, MAX_OS_VCPUS};

fn fixture_bin(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures")
        .join(rel)
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    bytes
        .get(off..off.saturating_add(8))
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
}

fn run_busybox_with_vcpus(host: &Arc<Host>, bb_arc: &Arc<[u8]>, vcpus: usize, script: &str) -> (i32, String) {
    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, Arc::clone(bb_arc));
    for applet in ["sh", "nproc", "cat", "grep", "echo", "head", "ls", "cut"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/sh", "-c", script]),
        env: strs(&["PATH=/bin:/usr/bin", "HOME=/root"]),
        memory_max: 64 << 20,
        vcpus,
        ..OsConfig::default()
    };
    let os = host.create_os(cfg).unwrap_or_else(|e| panic!("create_os(vcpus={vcpus}): {e:?}"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("build tokio rt: {e}"));
    let out = rt
        .block_on(os.run())
        .unwrap_or_else(|e| panic!("run(vcpus={vcpus}): {e:?}"));
    (out.exit_code, String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn busybox_nproc_proc_and_cgroup_report_configured_vcpus() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm"))
        .unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host: {e:?}")));

    let script = concat!(
        "echo nproc=$(nproc)\n",
        "echo nproc_all=$(nproc --all)\n",
        "echo cpuinfo_cnt=$(grep -c '^processor' /proc/cpuinfo)\n",
        "echo stat_cnt=$(grep -c '^cpu[0-9]' /proc/stat)\n",
        "echo \"stat_agg=$(head -n 1 /proc/stat | cut -d ' ' -f 1-5,7-)\"\n",
        "echo cpu_max=$(cat /sys/fs/cgroup/cpu.max)\n",
        "echo cpu_online=$(cat /sys/devices/system/cpu/online)\n",
        "echo self_cgroup=$(cat /proc/self/cgroup)\n",
        "echo has_mountinfo=$(grep -c 'cgroup2' /proc/self/mountinfo)\n",
        "echo has_mounts=$(grep -c 'cgroup2 /sys/fs/cgroup' /proc/mounts)\n",
        "if (echo 'max 100000' > /sys/fs/cgroup/cpu.max) 2>/dev/null; then echo ro=fail; else echo ro=ok; fi\n",
    );

    for vcpus in [1_usize, 2, 4, 8] {
        let (code, stdout) = run_busybox_with_vcpus(&host, &bb_arc, vcpus, script);
        assert_eq!(code, 0, "vcpus={vcpus} failed; stdout:\n{stdout}");
        let quota = u64::try_from(vcpus).unwrap_or(1).saturating_mul(100_000);
        let online = if vcpus == 1 {
            "0".to_string()
        } else {
            format!("0-{}", vcpus.saturating_sub(1))
        };
        let agg_user = u64::try_from(vcpus).unwrap_or(1).saturating_mul(100);
        let agg_sys = u64::try_from(vcpus).unwrap_or(1).saturating_mul(50);
        let expected = format!(
            "nproc={vcpus}\n\
             nproc_all={vcpus}\n\
             cpuinfo_cnt={vcpus}\n\
             stat_cnt={vcpus}\n\
             stat_agg=cpu  {agg_user} 0 {agg_sys} 0 0 0 0 0 0\n\
             cpu_max={quota} 100000\n\
             cpu_online={online}\n\
             self_cgroup=0::/\n\
             has_mountinfo=1\n\
             has_mounts=1\n\
             ro=ok\n"
        );
        assert_eq!(stdout, expected, "mismatch for vcpus={vcpus}");
    }
}

#[test]
fn sched_affinity_multiword_mask_and_vcpu_upper_bound() {
    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host: {e:?}")));

    // Build a raw ABI v2 module that queries and sets affinity for a 65-vCPU OS.
    let mut p = WasmProg::new();
    let mask_out = p.scratch(16);
    let mut set_ok_bytes = Vec::with_capacity(16);
    set_ok_bytes.extend_from_slice(&0_u64.to_le_bytes());
    set_ok_bytes.extend_from_slice(&1_u64.to_le_bytes()); // bit 64 -> online on 65 vCPUs
    let set_ok = p.data(&set_ok_bytes);
    let mut set_bad_bytes = Vec::with_capacity(16);
    set_bad_bytes.extend_from_slice(&0_u64.to_le_bytes());
    set_bad_bytes.extend_from_slice(&2_u64.to_le_bytes()); // bit 65 -> offline on 65 vCPUs
    let set_bad = p.data(&set_bad_bytes);

    // 1. cpusetsize=8 -> EINVAL (65 CPUs need 16 bytes)
    let _ = p.record_sys("SYS_sched_getaffinity", &[Arg::I32(0), Arg::I64(8), Arg::I64(mask_out)]);
    // 2. cpusetsize=12 -> EINVAL (unaligned)
    let _ = p.record_sys("SYS_sched_getaffinity", &[Arg::I32(0), Arg::I64(12), Arg::I64(mask_out)]);
    // 3. cpusetsize=16 -> 16, writes [u64::MAX, 1]
    let _ = p.record_sys("SYS_sched_getaffinity", &[Arg::I32(0), Arg::I64(16), Arg::I64(mask_out)]);
    // 4. setaffinity(cpu 64) -> 0
    let _ = p.record_sys("SYS_sched_setaffinity", &[Arg::I32(0), Arg::I64(16), Arg::I64(set_ok)]);
    // 5. setaffinity(cpu 65 only) -> EINVAL
    let _ = p.record_sys("SYS_sched_setaffinity", &[Arg::I32(0), Arg::I64(16), Arg::I64(set_bad)]);
    p.write_stdout(mask_out, 16);
    let wasm = p.finish();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("build tokio rt: {e}"));

    let cfg65 = OsConfig {
        memory_max: 32 << 20,
        vcpus: 65,
        ..wasm_config(&wasm, &["/bin/aff65"], &[], b"")
    };
    let os65 = host.create_os(cfg65).unwrap_or_else(|e| panic!("create_os(65 vcpus): {e:?}"));
    let out = rt
        .block_on(os65.run())
        .unwrap_or_else(|e| panic!("run(65 vcpus): {e:?}"));
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(out.stdout.get(..40).unwrap_or(&[]));
    let einval = Errno::Einval.to_syscall_ret();
    assert_eq!(rets, vec![einval, einval, 16, 0, einval]);
    assert_eq!(read_u64_le(&out.stdout, 40), Some(u64::MAX));
    assert_eq!(read_u64_le(&out.stdout, 48), Some(1));

    // Exceeding MAX_OS_VCPUS is rejected with EINVAL when the OS is created.
    let cfg_too_many = OsConfig {
        memory_max: 16 << 20,
        vcpus: MAX_OS_VCPUS.saturating_add(1),
        ..wasm_config(&wasm, &["/bin/aff_bad"], &[], b"")
    };
    let err = host.create_os(cfg_too_many);
    assert!(
        matches!(err, Err(KernelError::Guest(GuestFault::InvalidBinary { errno: Errno::Einval, .. }))),
        "expected EINVAL for vcpus > MAX_OS_VCPUS, got: {err:?}"
    );
}
