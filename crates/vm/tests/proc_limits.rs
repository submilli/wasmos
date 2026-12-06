//! `/proc/<pid>/limits` and resource limits from a shell: `ulimit -c` sets `RLIMIT_CORE`, and a
//! forked subshell, a child and an `exec`ed program all see it (`docs/arch.md` §12.5).

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use support::{BaseImage, NetworkConfig, VmRunConfig, WasmOs, WinSize};
use wasmos_vm::Host;

fn run_busybox(script: &str) -> (i32, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    let bytes: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, bytes);
    for applet in ["sh", "cat", "grep", "head"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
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
    let out = rt.block_on(os.run_vm(cfg, None, None)).unwrap_or_else(|e| panic!("run_vm: {e:?}"));
    (out.exit_code, String::from_utf8_lossy(&out.stdout).into_owned())
}

#[test]
fn ulimit_core_reaches_proc_limits_of_the_shell_s_children() {
    let script = concat!(
        "head -n 1 /proc/self/limits\n",
        "grep core /proc/self/limits\n",
        // busybox's `ulimit -c` counts 512-byte blocks: 2048 of them is 1 MiB.
        "ulimit -c 2048\n",
        "ulimit -c\n",
        "cat /proc/self/limits | grep core\n",
        "(grep core /proc/self/limits)\n",
        "sh -c 'exec grep core /proc/self/limits'\n",
    );
    let (code, stdout) = run_busybox(script);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    let core = |v: &str| format!("Max core file size        {v:<20} {v:<20} bytes     \n");
    let expected = [
        "Limit                     Soft Limit           Hard Limit           Units     \n".to_string(),
        core("unlimited"),
        "2048\n".to_string(),
        core("1048576"),
        core("1048576"),
        core("1048576"),
    ]
    .concat();
    assert_eq!(stdout, expected);
}
