//! The built-in init (`wasmos run --init`; `docs/arch.md` §12.4) from a BusyBox shell: the
//! command runs as PID 2 under a thread-less PID 1 that reaps orphans at once and passes on the
//! signals sent to it, and the run's outcome is the command's.

#![allow(clippy::panic)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use support::{BaseImage, LeakCheck, OsConfig, RunOutput, new_host, start_os, strs, test_runtime};
use wasmos_vm::OsOutcome;

/// Orphans `sleep` (the inner shell exits at once) and execs a command that never calls `wait`,
/// as PID 1 often is (Node, Python); a subshell watches the orphan with shell builtins until it
/// is gone or a zombie, then lists every zombie whose parent is PID 1.
const ORPHAN_SCRIPT: &str = concat!(
    "echo self $$ $PPID\n",
    "read comm < /proc/1/comm; echo init $comm\n",
    "o=$(sh -c 'sleep 1 >/dev/null 2>&1 & echo $!')\n",
    "read st < /proc/$o/stat; echo orphan $st\n",
    "(while read st 2>/dev/null < /proc/$o/stat; do case \"$st\" in *') Z '*) break;; esac; done\n",
    " if read st 2>/dev/null < /proc/$o/stat; then echo left $st; else echo reaped; fi\n",
    " for f in /proc/[0-9]*/stat; do read st < $f; case \"$st\" in *') Z 1 '*) echo zombie $st;; esac; done) &\n",
    "exec sleep 4\n",
);

fn run_busybox(init: bool, script: &str) -> RunOutput {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kernel/tests/fixtures/dyncall/busybox-v2.wasm");
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read busybox-v2.wasm: {e}"));
    let mut base = BaseImage::new();
    let bytes: Arc<[u8]> = Arc::from(bytes);
    base.insert_file("/bin/busybox", 0o755, bytes);
    for applet in ["sh", "sleep"] {
        base.insert_symlink(&format!("/bin/{applet}"), "/bin/busybox");
    }
    let cfg = OsConfig {
        rootfs: base,
        argv: strs(&["/bin/sh", "-c", script]),
        env: strs(&["PATH=/bin"]),
        memory_max: 64 << 20,
        init,
        ..OsConfig::default()
    };
    let (out, leak) = test_runtime().block_on(async {
        let handle = start_os(&new_host(), cfg).await;
        let has_init = handle
            .lock_kernel()
            .map(|k| k.has_builtin_init())
            .unwrap_or_else(|e| panic!("lock_kernel: {e}"));
        assert_eq!(has_init, init);
        let leak = LeakCheck::of(&handle);
        (handle.wait().await.unless_faulted().unwrap_or_else(|e| panic!("wait: {e}")), leak)
    });
    assert_eq!(leak.budget.used(), 0, "OS memory budget leaked");
    out
}

/// `(state, ppid)` from a `/proc/<pid>/stat` line: `pid (comm) state ppid ...`.
fn state_and_ppid(stat: &str) -> Option<(String, String)> {
    let (_, rest) = stat.rsplit_once(") ")?;
    let mut fields = rest.split_whitespace();
    Some((fields.next()?.to_string(), fields.next()?.to_string()))
}

fn line_after<'a>(stdout: &'a str, tag: &str) -> &'a str {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(tag))
        .unwrap_or_else(|| panic!("no `{tag}` line in:\n{stdout}"))
}

#[test]
fn under_init_an_orphaned_grandchild_is_reaped_and_leaves_no_zombie() {
    let out = run_busybox(true, ORPHAN_SCRIPT);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.outcome, OsOutcome::Exited(0), "stdout:\n{stdout}");
    assert_eq!(out.main_pid, 2);
    assert_eq!(line_after(&stdout, "self "), "2 1", "the command is PID 2, a child of PID 1");
    assert_eq!(line_after(&stdout, "init "), "init");
    let orphan = state_and_ppid(line_after(&stdout, "orphan "));
    assert_eq!(orphan.map(|(_, ppid)| ppid).as_deref(), Some("1"), "init adopts the orphan");
    assert!(stdout.ends_with("reaped\n"), "the orphan must not stay a zombie:\n{stdout}");
    assert!(!stdout.contains("zombie"), "no zombie has PID 1 as its parent:\n{stdout}");
}

#[test]
fn without_init_the_orphan_stays_a_zombie_of_a_pid1_that_never_waits() {
    let out = run_busybox(false, ORPHAN_SCRIPT);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.outcome, OsOutcome::Exited(0), "stdout:\n{stdout}");
    assert_eq!(out.main_pid, 1);
    assert_eq!(line_after(&stdout, "self "), "1 0");
    assert_eq!(line_after(&stdout, "init "), "sh");
    let left = state_and_ppid(line_after(&stdout, "left "));
    assert_eq!(left, Some(("Z".to_string(), "1".to_string())), "stdout:\n{stdout}");
    assert!(line_after(&stdout, "zombie ").contains(" (sleep) Z 1 "), "stdout:\n{stdout}");
}

#[test]
fn under_init_the_run_ends_with_the_commands_status_and_signals_to_pid1_reach_it() {
    // The command's exit status is the run's, and its background child does not outlive it.
    let out = run_busybox(true, "sleep 100 & exit 7");
    assert_eq!((out.outcome, out.exit_code), (OsOutcome::Exited(7), 7));

    // Death by a signal it sends itself.
    let out = run_busybox(true, "kill -TERM $$; sleep 5");
    assert_eq!((out.outcome, out.exit_code), (OsOutcome::Signaled(15), 143));

    // A signal sent to PID 1 is passed on to the command, which dies of it.
    let out = run_busybox(true, "kill -USR1 1; sleep 5; echo survived");
    assert_eq!((out.outcome, out.exit_code), (OsOutcome::Signaled(10), 138));
    assert!(out.stdout.is_empty());

    // `SIGKILL` and `SIGSTOP` sent to PID 1 from inside do nothing.
    let out = run_busybox(true, "kill -KILL 1; kill -STOP 1; echo survived; exit 3");
    assert_eq!((out.outcome, out.exit_code), (OsOutcome::Exited(3), 3));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "survived\n");
}
