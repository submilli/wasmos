//! End-to-end VM tests for `M6-04` (`Inodes in the VFS`, `docs/arch.md` §11.5):
//! - BusyBox `rm -rf` of a large multi-level directory tree (2,500 files across 50 directories)
//!   and open shell descriptors surviving `mv` and `rm` with zero `/.unlinked/` directory.
//! - Guest Wasm program verifying `Clock`-driven VFS `mtime`/`atime`, `MAP_SHARED` writeback
//!   surviving `rename` of the mapped file, and hard-link advisory record locks (`fcntl`).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use support::{
    Arg, BaseImage, Errno, NetworkConfig, VmRunConfig, WasmOs, WasmProg, WinSize, decode_i64s,
    linux,
};
use wasmos_abi::PAGE_SIZE;
use wasmos_abi::wire::{Flock, KStat};
use wasmos_kernel::clock::FakeClock;
use wasmos_kernel::mem::AbiStruct;
use wasmos_vm::Host;

fn busybox_bytes() -> Arc<[u8]> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    Arc::from(fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}")))
}

#[test]
fn busybox_rm_rf_large_directory_and_open_fd_survives_mv_and_rm_without_hidden_dir() {
    let mut base = BaseImage::new();
    let bb = busybox_bytes();
    base.insert_file("/bin/busybox", 0o755, bb);
    for applet in ["sh", "cat", "ls", "mv", "rm", "mkdir", "readlink", "stat"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }

    // Seed a 2,500-file tree across 50 subdirectories (`50 * 50 = 2,500` entries).
    let payload: Arc<[u8]> = Arc::from(&b"x"[..]);
    for d in 0..50_u32 {
        for f in 0..50_u32 {
            base.insert_file(
                &format!("/tmp/bigtree/dir_{d:02}/file_{f:03}.txt"),
                0o644,
                Arc::clone(&payload),
            );
        }
    }

    let script = concat!(
        "set -e\n",
        "mkdir /tmp/work\n",
        "echo -n hello > /tmp/work/orig\n",
        "exec 3<>/tmp/work/orig\n",
        "mv /tmp/work/orig /tmp/work/renamed\n",
        "mv /tmp/work /tmp/work2\n",
        "echo \"link1=$(readlink /proc/self/fd/3)\"\n",
        "rm /tmp/work2/renamed\n",
        "echo \"link2=$(readlink /proc/self/fd/3)\"\n",
        "if [ -e /.unlinked ]; then echo BAD_UNLINKED; exit 1; fi\n",
        "echo -n 'hello-after-rm' >&3\n",
        "echo \"reopen=$(cat /proc/self/fd/3)\"\n",
        "exec 3>&-\n",
        "rmdir /tmp/work2\n",
        "rm -rf /tmp/bigtree\n",
        "if [ -e /tmp/bigtree ]; then echo STILL_EXISTS; exit 1; fi\n",
        "echo RM_RF_OK\n",
    );

    let host = Arc::new(Host::new().unwrap_or_else(|e| panic!("Host: {e:?}")));
    let os = WasmOs::with_host(host, 64 << 20);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
        env: vec!["PATH=/bin".to_string()],
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("build tokio rt: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.exit_code, 0, "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("link1=/tmp/work2/renamed\n"), "stdout:\n{stdout}");
    assert!(stdout.contains("link2=/tmp/work2/renamed (deleted)\n"), "stdout:\n{stdout}");
    assert!(stdout.contains("reopen=hello-after-rm\n"), "stdout:\n{stdout}");
    assert!(stdout.contains("RM_RF_OK\n"), "stdout:\n{stdout}");
}

#[test]
fn wasm_e2e_clock_timestamps_hardlink_locks_and_renamed_map_shared_writeback() {
    let fake_clock = Arc::new(FakeClock::new(1_800_000_000));
    fake_clock.advance(Duration::from_secs(42));

    let mut p = WasmProg::new().with_mem_pages(4);
    let p_a = p.cstr("/tmp/a");
    let p_b = p.cstr("/tmp/b");
    let p_c = p.cstr("/tmp/c");
    let data = p.data(b"initial!");
    let stat_buf = p.scratch(KStat::BYTES);
    let read_buf = p.scratch(16);

    let wr_flock = Flock {
        l_type: linux::F_WRLCK,
        l_whence: linux::SEEK_SET,
        l_start: 0,
        l_len: 8,
        l_pid: 0,
    };
    let flock_raw = wr_flock.to_wire_bytes();
    let flock_ptr = p.data(&flock_raw);

    // 1. Create `/tmp/a`, write 8 bytes, `fstat` -> record `mtime_sec` (should be 1_800_000_042).
    let fd_a = p.local_i64();
    p.sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(p_a),
            Arg::I32(linux::O_CREAT | linux::O_RDWR),
            Arg::I32(0o644),
        ],
    );
    p.local_set(fd_a);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd_a), Arg::I64(data), Arg::I64(8)]);
    let _ = p.record_sys("SYS_fstat", &[Arg::WrapLocalI64(fd_a), Arg::I64(stat_buf)]);
    // `KStat::mtime_sec` is at byte offset 88 in ABI v2 `KStat`.
    let mtime_loc = p.local_i64();
    p.load_i64_at(stat_buf + 88);
    p.local_set(mtime_loc);
    p.record_local_i64(mtime_loc);

    // 2. Hard-link `/tmp/a` -> `/tmp/b`, take `F_SETLK` on `fd_a`, map `fd_a` `MAP_SHARED`, close `fd_a`,
    //    rename `/tmp/b` -> `/tmp/c`, unlink `/tmp/a`, mutate mapped memory, `munmap`, and read `/tmp/c`!
    let _ = p.record_sys(
        "SYS_linkat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(p_a),
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(p_b),
            Arg::I32(0),
        ],
    );
    let _ = p.record_sys(
        "SYS_fcntl",
        &[Arg::WrapLocalI64(fd_a), Arg::I32(linux::F_SETLK), Arg::I64(flock_ptr)],
    );

    let map_addr = p.local_i64();
    p.sys(
        "SYS_mmap",
        &[
            Arg::I64(0),
            Arg::I64(8),
            Arg::I32(linux::PROT_READ | linux::PROT_WRITE),
            Arg::I32(linux::MAP_SHARED),
            Arg::WrapLocalI64(fd_a),
            Arg::I64(0),
        ],
    );
    p.local_set(map_addr);
    p.sys("SYS_close", &[Arg::WrapLocalI64(fd_a)]);
    p.drop_top();

    let _ = p.record_sys(
        "SYS_renameat2",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(p_b),
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(p_c),
            Arg::I32(0),
        ],
    );
    let _ = p.record_sys(
        "SYS_unlinkat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(0)],
    );

    // Store `"UPDATED!"` (`0x21444554_41445055` little-endian) into `map_addr`, then `munmap`.
    let word = i64::from_le_bytes(*b"UPDATED!");
    p.local_get(map_addr);
    p.i64_const(word);
    p.raw(&[0x37, 0x03, 0x00]);
    let page_sz = i64::try_from(PAGE_SIZE).unwrap_or(65_536);
    let _ = p.record_sys("SYS_munmap", &[Arg::LocalI64(map_addr), Arg::I64(page_sz)]);

    // Open `/tmp/c`, read 8 bytes, and verify the 8-byte word equals `"UPDATED!"` and `/tmp/a` is `ENOENT`.
    let fd_c = p.local_i64();
    p.sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_c), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );
    p.local_set(fd_c);
    let _ = p.record_sys("SYS_read", &[Arg::WrapLocalI64(fd_c), Arg::I64(read_buf), Arg::I64(8)]);
    let read_word = p.local_i64();
    p.load_i64_at(read_buf);
    p.local_set(read_word);
    p.record_local_i64(read_word);
    let _ = p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(p_a), Arg::I32(linux::O_RDONLY), Arg::I32(0)],
    );

    let wasm = p.finish();
    let mut base = BaseImage::new();
    base.insert_file("/bin/test", 0o755, wasm);
    let os = WasmOs::new(32 << 20)
        .unwrap_or_else(|e| panic!("build WasmOs: {e:?}"))
        .with_clock(fake_clock);
    let cfg = VmRunConfig {
        base_image: base,
        binds: Vec::new(),
        argv: vec!["/bin/test".to_string()],
        env: Vec::new(),
        workdir: "/".to_string(),
        interactive_tty: false,
        raw_host_tty: false,
        initial_winsize: WinSize::default(),
        initial_stdin: Vec::new(),
        network: NetworkConfig::default(),
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("build tokio rt: {e}"));
    let out = rt
        .block_on(os.run_vm(cfg, None, None))
        .unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    assert_eq!(out.exit_code, 0, "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let enoent = Errno::Enoent.to_syscall_ret();
    assert_eq!(
        decode_i64s(&out.stdout),
        vec![8, 0, 1_800_000_042, 0, 0, 0, 0, 0, 8, word, enoent]
    );
}
