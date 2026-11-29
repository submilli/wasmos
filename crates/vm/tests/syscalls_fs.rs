//! Filesystem, path resolution, symlink, open-unlinked, and stat syscall characterization tests.

#![allow(clippy::panic)]

mod support;

use support::{
    decode_i64s, linux, run_wasm, run_wasm_with_env, Arg, BaseImage, Errno, NetworkConfig, WasmProg,
};

#[test]
fn mkdir_chdir_fchdir_getcwd_and_error_paths() {
    let mut p = WasmProg::new();
    let dir = p.cstr("/tmp_dir");
    let sub = p.cstr("nested");
    let file = p.cstr("/tmp_dir/file.txt");
    let missing = p.cstr("/does_not_exist");
    let cwd_buf = p.scratch(64);

    // 1. getcwd with buffer too small -> -ERANGE
    let _ = p.record_sys("SYS_getcwd", &[Arg::I64(cwd_buf), Arg::I64(1)]);
    // 2. mkdirat(/tmp_dir) -> 0; duplicate mkdirat -> -EEXIST
    let _ = p.record_sys("SYS_mkdirat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(dir), Arg::I32(0o755)]);
    let _ = p.record_sys("SYS_mkdirat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(dir), Arg::I32(0o755)]);
    // 3. chdir(/tmp_dir) -> 0, relative mkdirat(nested) -> 0
    let _ = p.record_sys("SYS_chdir", &[Arg::I64(dir)]);
    let _ = p.record_sys("SYS_mkdirat", &[Arg::I32(linux::AT_FDCWD), Arg::I64(sub), Arg::I32(0o755)]);
    // 4. chdir(nested) -> 0, getcwd -> "/tmp_dir/nested\0" (len 16)
    let _ = p.record_sys("SYS_chdir", &[Arg::I64(sub)]);
    let _ = p.record_sys("SYS_getcwd", &[Arg::I64(cwd_buf), Arg::I64(64)]);
    // 5. create file, chdir(file) -> -ENOTDIR, chdir(missing) -> -ENOENT
    let fd = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(file),
            Arg::I32(linux::O_CREAT | linux::O_RDWR),
            Arg::I32(0o644),
        ],
    );
    let _ = p.record_sys("SYS_chdir", &[Arg::I64(file)]);
    let _ = p.record_sys("SYS_fchdir", &[Arg::WrapLocalI64(fd)]);
    let _ = p.record_sys("SYS_chdir", &[Arg::I64(missing)]);
    // 6. open directory fd with O_DIRECTORY, fchdir(dir_fd) -> 0
    let dir_fd = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(dir),
            Arg::I32(linux::O_DIRECTORY),
            Arg::I32(0),
        ],
    );
    let _ = p.record_sys("SYS_fchdir", &[Arg::WrapLocalI64(dir_fd)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(fd)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(dir_fd)]);

    let out = run_wasm(&p.finish(), &["/bin/fs_cwd"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    assert_eq!(
        rets.get(0..15),
        Some(
            [
                Errno::Erange.to_syscall_ret(),
                0,
                Errno::Eexist.to_syscall_ret(),
                0,
                0,
                0,
                16,
                3,
                Errno::Enotdir.to_syscall_ret(),
                Errno::Enotdir.to_syscall_ret(),
                Errno::Enoent.to_syscall_ret(),
                4,
                0,
                0,
                0,
            ]
            .as_slice()
        )
    );
}

#[test]
fn symlinks_nofollow_excl_faccessat_chmod_and_rename() {
    let mut p = WasmProg::new();
    let f1 = p.cstr("/alpha.txt");
    let f2 = p.cstr("/beta.txt");
    let lnk = p.cstr("/link_beta");
    let payload = p.data(b"hello-fs");
    let rbuf = p.scratch(32);

    // Create /alpha.txt with O_CREAT | O_EXCL, then duplicate O_CREAT | O_EXCL -> -EEXIST
    let fd = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(f1),
            Arg::I32(linux::O_CREAT | linux::O_EXCL | linux::O_RDWR),
            Arg::I32(0o644),
        ],
    );
    let _ = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(f1),
            Arg::I32(linux::O_CREAT | linux::O_EXCL | linux::O_RDWR),
            Arg::I32(0o644),
        ],
    );
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(payload), Arg::I64(8)]);
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(fd)]);

    // faccessat X_OK (mode=1) before chmod -> -EACCES, after fchmodat(0o755) -> 0
    let _ = p.record_sys(
        "SYS_faccessat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(f1), Arg::I32(1), Arg::I32(0)],
    );
    let _ = p.record_sys(
        "SYS_fchmodat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(f1), Arg::I32(0o755), Arg::I32(0)],
    );
    let _ = p.record_sys(
        "SYS_faccessat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(f1), Arg::I32(1), Arg::I32(0)],
    );

    // renameat /alpha.txt -> /beta.txt; symlinkat("/beta.txt", "/link_beta"); readlinkat
    let _ = p.record_sys(
        "SYS_renameat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(f1),
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(f2),
        ],
    );
    let _ = p.record_sys(
        "SYS_symlinkat",
        &[Arg::I64(f2), Arg::I32(linux::AT_FDCWD), Arg::I64(lnk)],
    );
    let _ = p.record_sys(
        "SYS_readlinkat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(lnk), Arg::I64(rbuf), Arg::I64(32)],
    );
    // openat(O_NOFOLLOW) on symlink -> -ELOOP
    let _ = p.record_sys(
        "SYS_openat",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(lnk),
            Arg::I32(linux::O_NOFOLLOW),
            Arg::I32(0),
        ],
    );

    let out = run_wasm(&p.finish(), &["/bin/fs_sym"], &[], b"");
    assert_eq!(out.exit_code, 0);
    let rets = decode_i64s(&out.stdout);
    assert_eq!(
        rets,
        vec![
            3,
            Errno::Eexist.to_syscall_ret(),
            8,
            0,
            Errno::Eacces.to_syscall_ret(),
            0,
            0,
            0,
            0,
            9, // "/beta.txt".len()
            Errno::Eloop.to_syscall_ret(),
        ]
    );
}

#[test]
fn unlinked_open_file_remains_readable_and_stat_statx_statfs_getdents_work() {
    let mut base = BaseImage::new();
    base.insert_file("/etc/seed.txt", 0o644, b"seed-content".as_slice());

    let mut p = WasmProg::new();
    let seed = p.cstr("/etc/seed.txt");
    let root = p.cstr("/etc");
    let payload = p.data(b"updated!");
    let rbuf = p.scratch(32);
    let stat_buf = p.scratch(128);
    let statx_buf = p.scratch(256);
    let statfs_buf = p.scratch(120);
    let dirents_buf = p.scratch(256);

    // 1. Open base-image file RDWR (CoW copy-up on write), unlink while still open, read back!
    let fd = p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(seed), Arg::I32(linux::O_RDWR), Arg::I32(0)],
    );
    let _ = p.record_sys("SYS_ftruncate", &[Arg::WrapLocalI64(fd), Arg::I64(8)]);
    let _ = p.record_sys("SYS_write", &[Arg::WrapLocalI64(fd), Arg::I64(payload), Arg::I64(8)]);
    // Unlink while fd is open -> moves to /.unlinked/
    let _ = p.record_sys(
        "SYS_unlinkat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(seed), Arg::I32(0)],
    );
    // Path lookup now returns ENOENT, but open fd still stats and preads cleanly!
    let _ = p.record_sys(
        "SYS_newfstatat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(seed), Arg::I64(stat_buf), Arg::I32(0)],
    );
    let _ = p.record_sys("SYS_fstat", &[Arg::WrapLocalI64(fd), Arg::I64(stat_buf)]);
    let _ = p.record_sys(
        "SYS_pread64",
        &[Arg::WrapLocalI64(fd), Arg::I64(rbuf), Arg::I64(8), Arg::I64(0)],
    );
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(fd)]);

    // 2. statx(/etc), statfs(/etc), getdents64(/etc)
    let _ = p.record_sys(
        "SYS_statx",
        &[
            Arg::I32(linux::AT_FDCWD),
            Arg::I64(root),
            Arg::I32(0),
            Arg::I32(0x7ff),
            Arg::I64(statx_buf),
        ],
    );
    let _ = p.record_sys("SYS_statfs", &[Arg::I64(root), Arg::I64(statfs_buf)]);
    let dfd = p.record_sys(
        "SYS_openat",
        &[Arg::I32(linux::AT_FDCWD), Arg::I64(root), Arg::I32(linux::O_DIRECTORY), Arg::I32(0)],
    );
    let dents_n = p.record_sys(
        "SYS_getdents64",
        &[Arg::WrapLocalI64(dfd), Arg::I64(dirents_buf), Arg::I64(256)],
    );
    let _ = dents_n;
    let _ = p.record_sys("SYS_close", &[Arg::WrapLocalI64(dfd)]);

    // Emit the 8 bytes read from unlinked file + stat_buf size @ offset 48 + statfs magic @ offset 0
    p.write_stdout(rbuf, 8);
    p.write_stdout(stat_buf.saturating_add(48), 8);
    p.write_stdout(statfs_buf, 8);

    let out = run_wasm_with_env(
        &p.finish(),
        base,
        Vec::new(),
        NetworkConfig::default(),
        vec!["/bin/test".to_string()],
        Vec::new(),
    );
    assert_eq!(out.exit_code, 0);
    // 13 recorded i64s (104 bytes) + 8 bytes rbuf + 8 bytes st_size + 8 bytes f_type = 128 bytes
    assert_eq!(out.stdout.len(), 128);
    let rets = decode_i64s(out.stdout.get(..104).unwrap_or(&[]));
    assert_eq!(rets.get(0..8), Some([3, 0, 8, 0, Errno::Enoent.to_syscall_ret(), 0, 8, 0].as_slice()));
    assert_eq!(rets.get(8..10), Some([0, 0].as_slice()));
    assert!(rets.get(11).copied().unwrap_or(0) > 0, "getdents64 should return >0 bytes for . and ..");
    assert_eq!(rets.get(12), Some(&0));
    assert_eq!(out.stdout.get(104..112), Some(b"updated!".as_slice()));
    let st_size = out
        .stdout
        .get(112..120)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(i64::from_le_bytes);
    assert_eq!(st_size, Some(8));
    let fs_magic = out
        .stdout
        .get(120..128)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes);
    assert_eq!(fs_magic, Some(0x0102_1994));
}
