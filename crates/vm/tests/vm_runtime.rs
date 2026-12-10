#![allow(clippy::panic)]

mod wasm_builders;

use std::fs;
use std::sync::Arc;

use tokio::sync::mpsc;
use wasmos_abi::TargetHeader;
use wasmos_kernel::budget::MemoryBudget;
use wasmos_kernel::fd::PipeRingBuf;
use wasmos_kernel::vfs::{BaseImage, BindMount};
use wasmos_vm::{Console, Host, Os, OsConfig, VmInputEvent};

use wasm_builders::{fixture_bin, run_async};

/// An OS with a `memory_max`-byte limit, the root `rootfs` and the command `argv` with `env`.
fn os_config(rootfs: BaseImage, argv: &[&str], env: &[&str], memory_max: u64) -> OsConfig {
    let strs = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect();
    OsConfig { rootfs, argv: strs(argv), env: strs(env), memory_max, ..OsConfig::default() }
}

/// A root holding only `bytes` at `path`, executable.
fn root_with(path: &str, bytes: &[u8]) -> BaseImage {
    let mut base = BaseImage::new();
    base.insert_file(path, 0o755, Arc::<[u8]>::from(bytes));
    base
}

/// A new Host, or `None` (after a failed assertion) when it cannot be made.
fn new_host() -> Option<Arc<Host>> {
    let host = Host::new();
    assert!(host.is_ok(), "Host::new: {:?}", host.as_ref().err());
    host.ok().map(Arc::new)
}

/// Creates an OS configured by `cfg` on `host`; returns it with the memory budget it runs under.
fn create(host: &Arc<Host>, cfg: OsConfig) -> (Os, Arc<MemoryBudget>) {
    let os = host.create_os(cfg).unwrap_or_else(|e| panic!("create_os: {e:?}"));
    let budget = Arc::clone(os.budget());
    (os, budget)
}

#[test]
fn executes_non_forking_v2_program_with_zero_fork_instrumentation() {
    let bytes = fs::read(fixture_bin("signals/raise.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "signals/raise.wasm must exist");

    let Some(host) = new_host() else { return };

    let compiled = host.compile(&bytes);
    assert!(compiled.is_ok(), "compile failed: {:?}", compiled.err());
    let Ok((_mod, hdr)) = compiled else { return };
    assert_eq!(hdr.major, 2);
    assert_eq!(hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED, 0);

    let cfg = os_config(root_with("/bin/raise", &bytes), &["/bin/raise"], &["PATH=/bin"], 64 << 20);
    let (os, budget) = create(&host, cfg);
    let res = run_async(os.run());
    assert!(res.is_ok(), "raise failed: {res:?}");
    let Ok(out) = res else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "before\nhandler\ngot 10\n"
    );
    assert_eq!(budget.used(), 0, "all OS memory released on Store drop");
}

#[test]
fn executes_v2_fork_fixture_with_fork_instrumentation_in_one_store() {
    let bytes = fs::read(fixture_bin("dyncall/fork_through_pointer.wasm")).unwrap_or_default();
    assert!(
        !bytes.is_empty(),
        "dyncall/fork_through_pointer.wasm must exist"
    );

    let Some(host) = new_host() else { return };

    let compiled = host.compile(&bytes);
    assert!(compiled.is_ok(), "compile failed: {:?}", compiled.err());
    let Ok((_mod, hdr)) = compiled else { return };
    assert_eq!(hdr.major, 2);
    assert_ne!(hdr.flags & TargetHeader::FLAG_FORK_INSTRUMENTED, 0);

    let exe = "/bin/fork_through_pointer";
    let (os, budget) =
        create(&host, os_config(root_with(exe, &bytes), &[exe], &["USER=root"], 128 << 20));
    let res = run_async(os.run());
    assert!(res.is_ok(), "fork_through_pointer failed: {res:?}");
    let Ok(out) = res else { return };
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "child\nparent: child exited with 7\n"
    );
    assert_eq!(budget.used(), 0);
}

#[test]
fn executes_busybox_vfs_shebang_and_concurrent_tty_pipeline_in_one_store() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };

    let Some(host) = new_host() else { return };

    let mut base = BaseImage::new();
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
    for applet in [
        "sh", "bash", "cat", "grep", "ls", "mkdir", "rm", "ps", "tr", "sed", "uname",
    ] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    base.insert_file(
        "/usr/bin/greet",
        0o755,
        b"#!/bin/sh\necho greet_from_shebang:$1\n".as_slice(),
    );

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();

    // Feed interactive commands over TTY — including `cat | grep MATCH` where
    // `bash` (PID 1), `cat` (PID 2), and `grep` (PID 3) are ALL alive & blocked simultaneously!
    let _ = in_tx.send(VmInputEvent::Input(
        b"mkdir -p /tmp/work && echo hello_vfs > /tmp/work/a.txt\r".to_vec(),
    ));
    let _ = in_tx.send(VmInputEvent::Input(b"/usr/bin/greet world\r".to_vec()));
    let _ = in_tx.send(VmInputEvent::Input(b"cat | grep MATCH\r".to_vec()));
    let _ = in_tx.send(VmInputEvent::Input(b"ignore this line\r".to_vec()));
    let _ = in_tx.send(VmInputEvent::Input(b"line with MATCH inside\r".to_vec()));
    let _ = in_tx.send(VmInputEvent::Input(vec![4])); // Ctrl-D EOF to `cat`!
    let _ = in_tx.send(VmInputEvent::Input(
        b"cat /tmp/work/a.txt && exit 0\r".to_vec(),
    ));
    drop(in_tx);

    let env = ["PATH=/usr/bin:/bin", "HOME=/root", "TERM=xterm-256color"];
    let cfg = OsConfig {
        cwd: "/root".to_string(),
        console: Console {
            tty: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..os_config(base, &["/bin/sh"], &env, 256 << 20)
    };

    let (os, budget) = create(&host, cfg);
    let run_res = rt.block_on(os.run());
    assert!(run_res.is_ok(), "interactive VM failed: {run_res:?}");
    if let Ok(out) = run_res {
        assert_eq!(out.exit_code, 0);
    }

    let mut combined = Vec::new();
    while let Ok(chunk) = out_rx.try_recv() {
        combined.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&combined);
    assert!(
        text.contains("greet_from_shebang:world"),
        "missing shebang output in:\n{text}"
    );
    assert!(
        text.contains("line with MATCH inside"),
        "missing concurrent `cat | grep MATCH` pipeline output in:\n{text}"
    );
    assert!(
        text.contains("hello_vfs"),
        "missing VFS file output in:\n{text}"
    );
    assert_eq!(budget.used(), 0, "all Store + VFS + slot memory released");
}

#[cfg(unix)]
#[test]
fn guest_cannot_escape_bind_mount_via_host_symlink_or_remove_mount_root() {
    use std::os::unix::fs::symlink;

    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "wasmos-mount-escape-{}-{nanos}",
        std::process::id()
    ));
    let outside = root.join("outside");
    let mount = root.join("mount");
    let mount_sub = mount.join("sub");
    assert!(fs::create_dir_all(&outside).is_ok());
    assert!(fs::create_dir_all(&mount_sub).is_ok());

    let secret = outside.join("secret.txt");
    let dangling = outside.join("created_outside.txt");
    assert!(fs::write(&secret, b"HOST_SECRET\n").is_ok());
    assert!(fs::write(mount.join("inside.txt"), b"INSIDE_DATA\n").is_ok());
    assert!(symlink("../outside/secret.txt", mount.join("rel_escape")).is_ok());
    assert!(symlink(&secret, mount.join("abs_escape")).is_ok());
    assert!(symlink(
        "../outside/created_outside.txt",
        mount.join("dangling_escape")
    )
    .is_ok());
    assert!(symlink("../inside.txt", mount_sub.join("good_link")).is_ok());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else {
        let _ = fs::remove_dir_all(&root);
        return;
    };

    let Some(host) = new_host() else {
        let _ = fs::remove_dir_all(&root);
        return;
    };

    let mut base = BaseImage::new();
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
    for applet in ["sh", "cat", "rmdir", "mv"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }

    let script = "\
        if cat /mnt/rel_escape >/dev/null 2>&1; then echo LEAK_REL; exit 1; fi; \
        if cat /mnt/abs_escape >/dev/null 2>&1; then echo LEAK_ABS; exit 1; fi; \
        if (echo PWN > /mnt/rel_escape) 2>/dev/null; then echo WRITE_REL; exit 1; fi; \
        if (echo PWN > /mnt/abs_escape) 2>/dev/null; then echo WRITE_ABS; exit 1; fi; \
        if (echo PWN > /mnt/dangling_escape) 2>/dev/null; then echo WRITE_DANGLING; exit 1; fi; \
        if rmdir /mnt 2>/dev/null; then echo RMDIR_MOUNT; exit 1; fi; \
        if mv /mnt /mnt2 2>/dev/null; then echo MV_MOUNT; exit 1; fi; \
        cat /mnt/sub/good_link && echo WRITTEN > /mnt/guest_out.txt && echo CONTAINED_OK\
    ";

    let cfg = OsConfig {
        mounts: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: mount.clone(),
            read_only: false,
        }],
        ..os_config(base, &["/bin/sh", "-c", script], &["PATH=/bin"], 256 << 20)
    };

    let (os, budget) = create(&host, cfg);
    let run_res = rt.block_on(os.run());
    assert!(run_res.is_ok(), "mount containment VM failed: {run_res:?}");
    if let Ok(out) = run_res {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code, 0,
            "guest script failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
            out.exit_code
        );
        assert!(
            stdout.contains("INSIDE_DATA"),
            "missing internal symlink read: {stdout}"
        );
        assert!(
            stdout.contains("CONTAINED_OK"),
            "missing CONTAINED_OK: {stdout}"
        );
        assert!(
            !stdout.contains("HOST_SECRET"),
            "host secret leaked into stdout!"
        );
    }

    assert_eq!(
        fs::read(&secret).ok().as_deref(),
        Some(b"HOST_SECRET\n".as_slice())
    );
    assert!(
        !dangling.exists(),
        "dangling symlink must not create outside file"
    );
    assert!(
        mount.exists(),
        "mount root directory must still exist on host"
    );
    assert_eq!(
        fs::read(mount.join("guest_out.txt")).ok().as_deref(),
        Some(b"WRITTEN\n".as_slice())
    );
    assert_eq!(budget.used(), 0);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn guest_truncate_3g_in_256m_os_fails_without_allocating() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };

    let Some(host) = new_host() else { return };

    let mut base = BaseImage::new();
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
    for applet in ["sh", "truncate"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }

    let script =
        "if truncate -s 3G /tmp/huge.bin 2>/dev/null; then exit 1; fi; echo TRUNCATE_REJECTED";
    let cfg = os_config(base, &["/bin/sh", "-c", script], &["PATH=/bin"], 256 << 20);

    let (os, budget) = create(&host, cfg);
    let run_res = rt.block_on(os.run());
    assert!(run_res.is_ok(), "truncate test VM failed: {run_res:?}");
    if let Ok(out) = run_res {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
        assert!(stdout.contains("TRUNCATE_REJECTED"), "stdout={stdout}");
    }
    assert_eq!(budget.used(), 0);
}

#[test]
fn pipe_streams_300mb_in_128mb_os_with_bounded_budget() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };

    let Some(host) = new_host() else { return };

    let mut base = BaseImage::new();
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
    for applet in ["sh", "dd", "wc"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }

    // Stream 300 MiB (4800 * 64 KiB = 314,572,800 bytes) through one pipe in a 128 MiB OS.
    let script = "dd if=/dev/zero bs=65536 count=4800 2>/dev/null | wc -c";
    let cfg = os_config(base, &["/bin/sh", "-c", script], &["PATH=/bin"], 128 << 20);

    let (os, budget) = create(&host, cfg);
    let run_res = rt.block_on(os.run());
    assert!(run_res.is_ok(), "300 MB pipe test failed: {run_res:?}");
    if let Ok(out) = run_res {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, 0, "stdout={stdout}\nstderr={stderr}");
        assert_eq!(
            stdout.trim(),
            "314572800",
            "expected 300 MiB (314572800 bytes) through pipe; stdout={stdout}\nstderr={stderr}"
        );
    }
    assert_eq!(budget.used(), 0, "all pipe and process memory must be released");
}

#[test]
fn pipe_ring_buffer_wraps_cleanly_and_releases_budget_on_drop() {
    let budget = MemoryBudget::new(16);
    {
        let ring = PipeRingBuf::new(&budget, 16);
        assert!(ring.is_ok());
        let Ok(mut ring) = ring else { return };
        assert_eq!(budget.used(), 16);
        assert_eq!(ring.free_space(), 16);

        assert_eq!(ring.write(b"0123456789"), 10);
        assert_eq!(ring.len(), 10);
        assert_eq!(ring.free_space(), 6);
        assert_eq!(ring.read(6), b"012345");
        assert_eq!(ring.len(), 4);
        assert_eq!(ring.free_space(), 12);

        // Wrap around the end of the 16-byte backing slice.
        assert_eq!(ring.write(b"ABCDEFGHIJKLMNOP"), 12);
        assert_eq!(ring.len(), 16);
        assert_eq!(ring.free_space(), 0);
        assert_eq!(ring.write(b"ignored"), 0);
        assert_eq!(ring.read(16), b"6789ABCDEFGHIJKL");
        assert!(ring.is_empty());
        assert_eq!(ring.free_space(), 16);
    }
    assert_eq!(budget.used(), 0);
}

#[test]
fn interactive_tty_waits_for_live_input_channel_before_eof() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else { return };

    let Some(host) = new_host() else { return };

    let mut base = BaseImage::new();
    base.insert_file("/bin/busybox", 0o755, bytes);
    base.insert_symlink("/bin/sh", "/bin/busybox");

    let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let cfg = OsConfig {
        console: Console {
            tty: true,
            raw: true,
            input: Some(in_rx),
            output: Some(out_tx),
            ..Console::default()
        },
        ..os_config(base, &["/bin/sh"], &["PATH=/bin"], 128 << 20)
    };
    let (os, _budget) = create(&host, cfg);

    let run_res = rt.block_on(async move {
        let sender = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(
                b"echo LIVE_TTY_OK\r".to_vec(),
            ));
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let _ = in_tx.send(wasmos_vm::VmInputEvent::Input(b"exit\r".to_vec()));
        });
        let res = os.run().await;
        let _ = sender.await;
        let mut live = Vec::new();
        while let Ok(chunk) = out_rx.try_recv() {
            live.extend_from_slice(&chunk);
        }
        (res, live)
    });

    let (res, live) = run_res;
    assert!(res.is_ok(), "interactive TTY VM failed: {res:?}");
    if let Ok(out) = res {
        let text = String::from_utf8_lossy(&live);
        assert_eq!(out.exit_code, 0, "live={text}");
        assert!(
            text.contains("LIVE_TTY_OK"),
            "interactive shell exited before receiving live input; live={text}"
        );
    }
}
