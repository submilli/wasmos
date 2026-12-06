//! `/proc/<pid>/oom_score_adj` from a shell: set by a redirect, inherited across fork and exec,
//! and set by a parent for its child (`docs/arch.md` §12.5).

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
    for applet in ["sh", "cat", "echo", "sleep"] {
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
fn a_shell_sets_oom_score_adj_its_children_inherit_it_and_a_parent_sets_a_childs() {
    let script = concat!(
        "cat /proc/self/oom_score_adj\n",
        "echo 500 > /proc/self/oom_score_adj\n",
        "cat /proc/self/oom_score_adj\n",
        "sh -c 'cat /proc/self/oom_score_adj; echo -3 > /proc/$$/oom_score_adj; cat /proc/$$/oom_score_adj'\n",
        "cat /proc/$$/oom_score_adj\n",
        "sleep 5 & echo 7 > /proc/$!/oom_score_adj; cat /proc/$!/oom_score_adj; kill $!\n",
        "(echo 1001 > /proc/self/oom_score_adj) 2>/dev/null || echo einval\n",
        "cat /proc/self/oom_score_adj\n",
    );
    let (code, stdout) = run_busybox(script);
    assert_eq!(code, 0, "stdout:\n{stdout}");
    assert_eq!(stdout, "0\n500\n500\n-3\n500\n7\neinval\n500\n");
}
