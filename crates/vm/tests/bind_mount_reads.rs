#![allow(clippy::panic)]

mod wasm_builders;

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use sha2::{Digest, Sha256};
use wasmos_kernel::vfs::{BaseImage, BindMount};
use wasmos_vm::{Host, OsConfig};

use wasm_builders::fixture_bin;

fn sha256_file_hex(path: &Path) -> Result<String, std::io::Error> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 65_536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

#[test]
fn sha256sum_92mb_bind_mounted_file_in_64mb_os_is_fast_and_execve_rejects_oversized() {
    let bytes = fs::read(fixture_bin("dyncall/busybox-v2.wasm")).unwrap_or_default();
    assert!(!bytes.is_empty(), "dyncall/busybox-v2.wasm must exist");

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = std::env::temp_dir().join(format!(
        "wasmos-x06-92mb-{}-{nanos}",
        std::process::id()
    ));
    let mount = root.join("mount");
    assert!(fs::create_dir_all(&mount).is_ok());

    // 92 MiB bind-mounted file — larger than the 64 MiB OS memory limit below.
    let file_size: u64 = 92 << 20;
    let big_path = mount.join("big.bin");
    {
        let Ok(mut f) = fs::File::create(&big_path) else {
            let _ = fs::remove_dir_all(&root);
            panic!("failed to create 92 MiB test file");
        };
        assert!(f.set_len(file_size).is_ok());
        assert!(f.seek(SeekFrom::Start(0)).is_ok());
        assert!(f.write_all(b"\0asm\x01\0\0\0HEAD92MB").is_ok());
        assert!(f.seek(SeekFrom::Start(46 << 20)).is_ok());
        assert!(f.write_all(b"MIDDLE-OF-92-MIB").is_ok());
        assert!(f.seek(SeekFrom::Start(file_size.saturating_sub(16))).is_ok());
        assert!(f.write_all(b"TAIL-OF-92-MIB!!").is_ok());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&big_path, fs::Permissions::from_mode(0o755));
    }

    let expected_hex = match sha256_file_hex(&big_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_dir_all(&root);
            panic!("failed to hash test file: {e}");
        }
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    assert!(rt.is_ok());
    let Ok(rt) = rt else {
        let _ = fs::remove_dir_all(&root);
        return;
    };

    let host_res = Host::new();
    assert!(host_res.is_ok());
    let Ok(host) = host_res else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    let host = Arc::new(host);

    let mut base = BaseImage::new();
    let bb_arc: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, Arc::clone(&bb_arc));
    for applet in ["sh", "sha256sum"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }

    // 1. Stream-hash the 92 MiB bind-mounted file with sha256sum.
    // 2. Attempt to execve the same 92 MiB file; must fail cleanly without loading it.
    let script = "\
        sha256sum /mnt/big.bin && \
        if /mnt/big.bin 2>/dev/null; then echo EXEC_SHOULD_FAIL; exit 1; fi; \
        echo EXEC_REJECTED_OK\
    ";

    let cfg = OsConfig {
        rootfs: base,
        mounts: vec![BindMount {
            guest_prefix: "/mnt".to_string(),
            host_root: mount,
            read_only: true,
        }],
        argv: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
        env: vec!["PATH=/bin".to_string()],
        // 64 MiB OS memory limit, strictly smaller than the 92 MiB bind-mounted file.
        memory_max: 64 << 20,
        ..OsConfig::default()
    };
    let os_res = host.create_os(cfg);
    assert!(os_res.is_ok(), "create_os: {:?}", os_res.as_ref().err());
    let Ok(os) = os_res else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    let budget = Arc::clone(os.budget());

    let started = Instant::now();
    let run_res = rt.block_on(os.run());
    let elapsed = started.elapsed();

    let _ = fs::remove_dir_all(&root);

    assert!(run_res.is_ok(), "92 MiB bind-mount VM failed: {run_res:?}");
    if let Ok(out) = run_res {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.exit_code, 0,
            "guest script failed ({}):\nstdout: {stdout}\nstderr: {stderr}",
            out.exit_code
        );
        assert!(
            stdout.contains(&format!("{expected_hex}  /mnt/big.bin")),
            "expected sha256 {expected_hex} in stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("EXEC_REJECTED_OK"),
            "missing EXEC_REJECTED_OK in stdout:\n{stdout}"
        );
    }
    assert!(
        elapsed.as_secs() < 30,
        "sha256sum of 92 MiB bind-mounted file took too long: {elapsed:?}"
    );
    assert_eq!(
        budget.used(),
        0,
        "all OS memory must be released after VM exit"
    );
}
