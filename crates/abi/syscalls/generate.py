#!/usr/bin/env python3
"""Generate canonical `linux.SYS_*` bindings for musl (C) and wasmos-abi (Rust).

Reads the vendored Linux `asm-generic` syscall number table from
`crates/abi/syscalls/syscall.h.in` and emits:
  1. `crates/abi/include/bits/linux_syscalls.h`
  2. `crates/abi/src/syscalls.rs`

Use `--check` in CI to fail if either checked-in file differs from the generated
output.
"""

from __future__ import annotations

import argparse
import difflib
import pathlib
import re
import sys

ABI_DIR = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_SYSCALL_IN = ABI_DIR / "syscalls/syscall.h.in"
DEFAULT_C_OUT = ABI_DIR / "include/bits/linux_syscalls.h"
DEFAULT_RS_OUT = ABI_DIR / "src/syscalls.rs"

# Synthetic imports with no Linux syscall number (docs/abi.md §5.3).
# Tuple: (import_name, c_ident_suffix, params, is_process_fork)
SYNTHETIC_IMPORTS: list[tuple[str, str, list[str], bool]] = [
    ("SYS_fork", "fork", [], True),
    ("SYS_spawn", "spawn", ["i64", "i64", "i64", "i64"], False),
    ("SYS_thread_clone", "thread_clone", ["i64", "i64", "i64", "i64", "i64"], False),
    ("SYS_sigdeliver", "sigdeliver", ["i64"], False),
    ("SYS_sigfault", "sigfault", ["i32", "i32", "i64"], False),
    ("SYS_dlopen", "dlopen", ["i64", "i32", "i64", "i64", "i64", "i64"], False),
    ("SYS_dlsym", "dlsym", ["i64", "i64", "i64", "i64", "i64"], False),
    ("SYS_dlclose", "dlclose", ["i64"], False),
    ("SYS_dladdr", "dladdr", ["i64", "i64"], False),
    ("SYS_backtrace", "backtrace", ["i64", "i32", "i32"], False),
    ("SYS_backtrace_symbolize", "backtrace_symbolize", ["i64", "i64", "i64"], False),
    # The number is only known at run time and can be `clone`, so a caller has to treat every
    # call as one that may create a process (docs/abi.md §8.2).
    (
        "SYS__syscall",
        "fallback",
        ["i64", "i64", "i64", "i64", "i64", "i64", "i64"],
        True,
    ),
]

TYPED_SIGNATURES: dict[str, list[str]] = {
    "getcwd": ["i64", "i64"],
    "eventfd2": ["i32", "i32"],
    "epoll_create1": ["i32"],
    "epoll_ctl": ["i32", "i32", "i32", "i64"],
    "epoll_pwait": ["i32", "i64", "i32", "i32", "i64", "i64"],
    "dup": ["i32"],
    "dup3": ["i32", "i32", "i32"],
    "fcntl": ["i32", "i32", "i64"],
    "ioctl": ["i32", "i64", "i64"],
    "flock": ["i32", "i32"],
    "mknodat": ["i32", "i64", "i32", "i64"],
    "mkdirat": ["i32", "i64", "i32"],
    "unlinkat": ["i32", "i64", "i32"],
    "symlinkat": ["i64", "i32", "i64"],
    "linkat": ["i32", "i64", "i32", "i64", "i32"],
    "renameat": ["i32", "i64", "i32", "i64"],
    "statfs": ["i64", "i64"],
    "fstatfs": ["i32", "i64"],
    "truncate": ["i64", "i64"],
    "ftruncate": ["i32", "i64"],
    "fallocate": ["i32", "i32", "i64", "i64"],
    "faccessat": ["i32", "i64", "i32", "i32"],
    "chdir": ["i64"],
    "fchdir": ["i32"],
    "chroot": ["i64"],
    "fchmod": ["i32", "i32"],
    "fchmodat": ["i32", "i64", "i32", "i32"],
    "fchownat": ["i32", "i64", "i32", "i32", "i32"],
    "fchown": ["i32", "i32", "i32"],
    "openat": ["i32", "i64", "i32", "i32"],
    "close": ["i32"],
    "pipe2": ["i64", "i32"],
    "getdents64": ["i32", "i64", "i64"],
    "lseek": ["i32", "i64", "i32"],
    "read": ["i32", "i64", "i64"],
    "write": ["i32", "i64", "i64"],
    "readv": ["i32", "i64", "i32"],
    "writev": ["i32", "i64", "i32"],
    "pread64": ["i32", "i64", "i64", "i64"],
    "pwrite64": ["i32", "i64", "i64", "i64"],
    "preadv": ["i32", "i64", "i32", "i64", "i64"],
    "pwritev": ["i32", "i64", "i32", "i64", "i64"],
    "sendfile": ["i32", "i32", "i64", "i64"],
    "pselect6": ["i32", "i64", "i64", "i64", "i64", "i64"],
    "ppoll": ["i64", "i64", "i64", "i64", "i64"],
    "signalfd4": ["i32", "i64", "i64", "i32"],
    "readlinkat": ["i32", "i64", "i64", "i64"],
    "newfstatat": ["i32", "i64", "i64", "i32"],
    "fstat": ["i32", "i64"],
    "sync": [],
    "fsync": ["i32"],
    "fdatasync": ["i32"],
    "timerfd_create": ["i32", "i32"],
    "timerfd_settime": ["i32", "i32", "i64", "i64"],
    "timerfd_gettime": ["i32", "i64"],
    "utimensat": ["i32", "i64", "i64", "i32"],
    "capget": ["i64", "i64"],
    "capset": ["i64", "i64"],
    "exit": ["i32"],
    "exit_group": ["i32"],
    "waitid": ["i32", "i32", "i64", "i32", "i64"],
    "set_tid_address": ["i64"],
    "futex": ["i64", "i32", "i32", "i64", "i64", "i32"],
    "set_robust_list": ["i64", "i64"],
    "get_robust_list": ["i32", "i64", "i64"],
    "nanosleep": ["i64", "i64"],
    "getitimer": ["i32", "i64"],
    "setitimer": ["i32", "i64", "i64"],
    "timer_create": ["i32", "i64", "i64"],
    "timer_gettime": ["i64", "i64"],
    "timer_getoverrun": ["i64"],
    "timer_settime": ["i64", "i32", "i64", "i64"],
    "timer_delete": ["i64"],
    "clock_settime": ["i32", "i64"],
    "clock_gettime": ["i32", "i64"],
    "clock_getres": ["i32", "i64"],
    "clock_nanosleep": ["i32", "i32", "i64", "i64"],
    "sched_setparam": ["i32", "i64"],
    "sched_setscheduler": ["i32", "i32", "i64"],
    "sched_getscheduler": ["i32"],
    "sched_getparam": ["i32", "i64"],
    "sched_setaffinity": ["i32", "i64", "i64"],
    "sched_getaffinity": ["i32", "i64", "i64"],
    "sched_yield": [],
    "sched_get_priority_max": ["i32"],
    "sched_get_priority_min": ["i32"],
    "sched_rr_get_interval": ["i32", "i64"],
    "kill": ["i32", "i32"],
    "tkill": ["i32", "i32"],
    "tgkill": ["i32", "i32", "i32"],
    "sigaltstack": ["i64", "i64"],
    "rt_sigsuspend": ["i64", "i64"],
    "rt_sigaction": ["i32", "i64", "i64", "i64"],
    "rt_sigprocmask": ["i32", "i64", "i64", "i64"],
    "rt_sigpending": ["i64", "i64"],
    "rt_sigtimedwait": ["i64", "i64", "i64", "i64"],
    "rt_sigqueueinfo": ["i32", "i32", "i64"],
    "rt_sigreturn": ["i64"],
    "setpriority": ["i32", "i32", "i32"],
    "getpriority": ["i32", "i32"],
    "setregid": ["i32", "i32"],
    "setgid": ["i32"],
    "setreuid": ["i32", "i32"],
    "setuid": ["i32"],
    "setresuid": ["i32", "i32", "i32"],
    "getresuid": ["i64", "i64", "i64"],
    "setresgid": ["i32", "i32", "i32"],
    "getresgid": ["i64", "i64", "i64"],
    "setfsuid": ["i32"],
    "setfsgid": ["i32"],
    "times": ["i64"],
    "setpgid": ["i32", "i32"],
    "getpgid": ["i32"],
    "getsid": ["i32"],
    "setsid": [],
    "getgroups": ["i32", "i64"],
    "setgroups": ["i32", "i64"],
    "uname": ["i64"],
    "sethostname": ["i64", "i64"],
    "setdomainname": ["i64", "i64"],
    "getrlimit": ["i32", "i64"],
    "setrlimit": ["i32", "i64"],
    "getrusage": ["i32", "i64"],
    "umask": ["i32"],
    "prctl": ["i32", "i64", "i64", "i64", "i64"],
    "getcpu": ["i64", "i64", "i64"],
    "gettimeofday": ["i64", "i64"],
    "settimeofday": ["i64", "i64"],
    "getpid": [],
    "getppid": [],
    "getuid": [],
    "geteuid": [],
    "getgid": [],
    "getegid": [],
    "gettid": [],
    "sysinfo": ["i64"],
    "socket": ["i32", "i32", "i32"],
    "socketpair": ["i32", "i32", "i32", "i64"],
    "bind": ["i32", "i64", "i32"],
    "listen": ["i32", "i32"],
    "accept": ["i32", "i64", "i64"],
    "connect": ["i32", "i64", "i32"],
    "getsockname": ["i32", "i64", "i64"],
    "getpeername": ["i32", "i64", "i64"],
    "sendto": ["i32", "i64", "i64", "i32", "i64", "i32"],
    "recvfrom": ["i32", "i64", "i64", "i32", "i64", "i64"],
    "setsockopt": ["i32", "i32", "i32", "i64", "i32"],
    "getsockopt": ["i32", "i32", "i32", "i64", "i64"],
    "shutdown": ["i32", "i32"],
    "sendmsg": ["i32", "i64", "i32"],
    "recvmsg": ["i32", "i64", "i32"],
    "brk": ["i64"],
    "munmap": ["i64", "i64"],
    "mremap": ["i64", "i64", "i64", "i32", "i64"],
    "clone": ["i64", "i64", "i64", "i64", "i64"],
    "execve": ["i64", "i64", "i64"],
    "mmap": ["i64", "i64", "i32", "i32", "i32", "i64"],
    "fadvise64": ["i32", "i64", "i64", "i32"],
    "mprotect": ["i64", "i64", "i32"],
    "msync": ["i64", "i64", "i32"],
    "mlock": ["i64", "i64"],
    "munlock": ["i64", "i64"],
    "mlockall": ["i32"],
    "munlockall": [],
    "mincore": ["i64", "i64", "i64"],
    "madvise": ["i64", "i64", "i32"],
    "rt_tgsigqueueinfo": ["i32", "i32", "i32", "i64"],
    "accept4": ["i32", "i64", "i64", "i32"],
    "recvmmsg": ["i32", "i64", "i32", "i32", "i64"],
    "riscv_hwprobe": ["i64", "i64", "i64", "i64", "i32"],
    "riscv_flush_icache": ["i64", "i64", "i64"],
    "wait4": ["i32", "i64", "i32", "i64"],
    "prlimit64": ["i32", "i32", "i64", "i64"],
    "sendmmsg": ["i32", "i64", "i32", "i32"],
    "renameat2": ["i32", "i64", "i32", "i64", "i32"],
    "getrandom": ["i64", "i64", "i32"],
    "memfd_create": ["i64", "i32"],
    "execveat": ["i32", "i64", "i64", "i64", "i32"],
    "membarrier": ["i32", "i32", "i32"],
    "mlock2": ["i64", "i64", "i32"],
    "copy_file_range": ["i32", "i64", "i32", "i64", "i64", "i32"],
    "preadv2": ["i32", "i64", "i32", "i64", "i64", "i32"],
    "pwritev2": ["i32", "i64", "i32", "i64", "i64", "i32"],
    "statx": ["i32", "i64", "i32", "i32", "i64"],
    "pidfd_send_signal": ["i32", "i32", "i64", "i32"],
    "pidfd_open": ["i32", "i32"],
    "clone3": ["i64", "i64"],
    "close_range": ["i32", "i32", "i32"],
    "openat2": ["i32", "i64", "i64", "i64"],
    "pidfd_getfd": ["i32", "i32", "i32"],
    "faccessat2": ["i32", "i64", "i32", "i32"],
    "epoll_pwait2": ["i32", "i64", "i32", "i64", "i64", "i64"],
    "fchmodat2": ["i32", "i64", "i32", "i32"],
}

FORK_CAPABLE_SYSCALLS = {"clone", "clone3"}


def parse_syscalls(syscall_in: pathlib.Path) -> list[tuple[str, int]]:
    entries: list[tuple[str, int]] = []
    pattern = re.compile(r"^#define\s+__NR_(\w+)\s+(\d+)\s*$")
    for line in syscall_in.read_text(encoding="utf-8").splitlines():
        m = pattern.match(line)
        if m:
            entries.append((m.group(1), int(m.group(2))))
    return entries


def c_type(wasm_ty: str) -> str:
    return "int" if wasm_ty == "i32" else "long"


def rs_type(wasm_ty: str) -> str:
    return "WasmScalar::I32" if wasm_ty == "i32" else "WasmScalar::I64"


def render_c_header(entries: list[tuple[str, int]]) -> str:
    lines = [
        "/* Auto-generated by crates/abi/syscalls/generate.py. Do not edit by hand. */",
        "#ifndef _BITS_LINUX_SYSCALLS_H",
        "#define _BITS_LINUX_SYSCALLS_H",
        "",
        '#define __LINUX_IMPORT(name) __attribute__((__import_module__("linux"), __import_name__(name)))',
        "",
        "/* Synthetic imports with no Linux syscall number (docs/abi.md §5.3) */",
    ]
    for import_name, c_suffix, params, _is_fork in SYNTHETIC_IMPORTS:
        c_params = ", ".join(c_type(p) for p in params) if params else "void"
        lines.append(
            f'__LINUX_IMPORT("{import_name}") long __linux_sys_{c_suffix}({c_params});'
        )
    lines.append("")

    arg_names = ["a", "b", "c", "d", "e", "f"]
    for name, _nr in entries:
        params = TYPED_SIGNATURES.get(name, ["i64"] * 6)
        c_params = ", ".join(c_type(p) for p in params) if params else "void"
        lines.append(
            f'__LINUX_IMPORT("SYS_{name}") long __linux_sys_{name}({c_params});'
        )

    lines.extend(
        [
            "",
            "static inline __attribute__((__always_inline__)) long __linux_dispatch(",
            "\tlong n, long a, long b, long c, long d, long e, long f)",
            "{",
            "\tif (!__builtin_constant_p(n))",
            "\t\treturn __linux_sys_fallback(n, a, b, c, d, e, f);",
            "\tswitch (n) {",
        ]
    )
    for name, nr in entries:
        params = TYPED_SIGNATURES.get(name, ["i64"] * 6)
        call_args = ", ".join(
            f"({c_type(p)}){arg_names[idx]}" for idx, p in enumerate(params)
        )
        lines.append(f"\tcase {nr}: return __linux_sys_{name}({call_args});")
    lines.extend(
        [
            "\tdefault: return __linux_sys_fallback(n, a, b, c, d, e, f);",
            "\t}",
            "}",
            "",
            "#endif /* _BITS_LINUX_SYSCALLS_H */",
            "",
        ]
    )
    return "\n".join(lines)


def render_rust_module(entries: list[tuple[str, int]]) -> str:
    lines = [
        "//! Auto-generated canonical `linux.SYS_*` syscall definitions.",
        "//! Generated by `crates/abi/syscalls/generate.py`. Do not edit by hand.",
        "",
        "/// WebAssembly scalar value type in a `linux.SYS_*` import signature.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum WasmScalar {",
        "    I32,",
        "    I64,",
        "}",
        "",
        "/// Metadata for one `linux.SYS_*` import.",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct SyscallSpec {",
        "    /// Linux `asm-generic` syscall number (`None` for synthetic imports like `SYS_fork`).",
        "    pub nr: Option<u32>,",
        '    /// Import name inside the `"linux"` module (e.g. `"SYS_read"`).',
        "    pub import_name: &'static str,",
        "    /// Parameter types; return type is always `WasmScalar::I64`.",
        "    pub params: &'static [WasmScalar],",
        "    /// Whether calling this import can clone the process address space (`fork`). True for",
        "    /// `SYS__syscall` too: its number is only known at run time and can be `clone`.",
        "    pub is_process_fork: bool,",
        "}",
        "",
        '/// WebAssembly import module name for system calls (ABI v2).',
        'pub const LINUX_MODULE: &str = "linux";',
        "",
        "/// Linux `asm-generic` syscall numbers (plus RISC-V dynamic-code syscalls 258 and 259).",
        "pub mod nr {",
    ]
    for name, nr in entries:
        lines.append(f"    pub const {name.upper()}: u32 = {nr};")
    lines.extend(
        [
            "}",
            "",
            "#[must_use]",
            "pub fn lookup_by_import_name(name: &str) -> Option<&'static SyscallSpec> {",
            "    SYSCALL_SPECS.iter().find(|spec| spec.import_name == name)",
            "}",
            "",
            "#[must_use]",
            "pub fn lookup_by_nr(nr: u32) -> Option<&'static SyscallSpec> {",
            "    SYSCALL_SPECS.iter().find(|spec| spec.nr == Some(nr))",
            "}",
            "",
            "pub const SYSCALL_SPECS: &[SyscallSpec] = &[",
        ]
    )
    for import_name, _c_suffix, params, is_fork in SYNTHETIC_IMPORTS:
        rs_params = ", ".join(rs_type(p) for p in params)
        fork_str = "true" if is_fork else "false"
        lines.extend(
            [
                "    SyscallSpec {",
                "        nr: None,",
                f'        import_name: "{import_name}",',
                f"        params: &[{rs_params}],",
                f"        is_process_fork: {fork_str},",
                "    },",
            ]
        )
    for name, nr in entries:
        params = TYPED_SIGNATURES.get(name, ["i64"] * 6)
        rs_params = ", ".join(rs_type(p) for p in params)
        is_fork = "true" if name in FORK_CAPABLE_SYSCALLS else "false"
        lines.extend(
            [
                "    SyscallSpec {",
                f"        nr: Some({nr}),",
                f'        import_name: "SYS_{name}",',
                f"        params: &[{rs_params}],",
                f"        is_process_fork: {is_fork},",
                "    },",
            ]
        )
    lines.extend(
        [
            "];",
            "",
            "#[cfg(test)]",
            "mod tests {",
            "    use super::{",
            "        lookup_by_import_name, lookup_by_nr, nr, WasmScalar, LINUX_MODULE, SYSCALL_SPECS,",
            "    };",
            "    use std::collections::BTreeSet;",
            "",
            "    #[test]",
            "    fn syscall_import_names_are_unique_and_populated() {",
            "        assert_eq!(LINUX_MODULE, \"linux\");",
            "        assert!(SYSCALL_SPECS.len() >= 310);",
            "        let mut names = BTreeSet::new();",
            "        let mut numbers = BTreeSet::new();",
            "        for spec in SYSCALL_SPECS {",
            "            assert!(names.insert(spec.import_name));",
            "            if let Some(n) = spec.nr {",
            "                assert!(numbers.insert(n));",
            "            }",
            "        }",
            '        let fork = lookup_by_import_name("SYS_fork");',
            "        assert!(fork.is_some_and(|s| s.is_process_fork && s.nr.is_none()));",
            '        assert!(lookup_by_import_name("SYS_vfork").is_none());',
            '        let spawn = lookup_by_import_name("SYS_spawn");',
            "        assert!(spawn.is_some_and(|s| s.nr.is_none() && s.params == [WasmScalar::I64; 4]));",
            '        let sigdeliver = lookup_by_import_name("SYS_sigdeliver");',
            "        assert!(sigdeliver.is_some_and(|s| s.nr.is_none() && s.params == [WasmScalar::I64]));",
            '        let sigreturn = lookup_by_import_name("SYS_rt_sigreturn");',
            "        assert!(sigreturn.is_some_and(|s| s.nr == Some(nr::RT_SIGRETURN) && s.params == [WasmScalar::I64]));",
            "        let hwprobe = lookup_by_nr(nr::RISCV_HWPROBE);",
            '        assert!(hwprobe.is_some_and(|s| s.import_name == "SYS_riscv_hwprobe" && s.nr == Some(258)));',
            "        let icache = lookup_by_nr(nr::RISCV_FLUSH_ICACHE);",
            '        assert!(icache.is_some_and(|s| s.import_name == "SYS_riscv_flush_icache" && s.nr == Some(259)));',
            '        let generic = lookup_by_import_name("SYS__syscall");',
            "        assert!(generic.is_some_and(|s| s.is_process_fork && s.nr.is_none()));",
            '        let read = lookup_by_import_name("SYS_read");',
            "        assert!(read.is_some_and(|s| !s.is_process_fork));",
            "    }",
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def check_file(path: pathlib.Path, expected: str) -> bool:
    if not path.exists():
        print(f"MISSING generated file: {path}", file=sys.stderr)
        return False
    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return True
    diff = difflib.unified_diff(
        actual.splitlines(keepends=True),
        expected.splitlines(keepends=True),
        fromfile=f"{path} (checked in)",
        tofile=f"{path} (generated)",
    )
    sys.stderr.writelines(diff)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=pathlib.Path,
        default=DEFAULT_SYSCALL_IN,
        help="Path to syscall.h.in",
    )
    parser.add_argument(
        "--c-out",
        type=pathlib.Path,
        default=DEFAULT_C_OUT,
        help="Output path for bits/linux_syscalls.h",
    )
    parser.add_argument(
        "--rs-out",
        type=pathlib.Path,
        default=DEFAULT_RS_OUT,
        help="Output path for crates/abi/src/syscalls.rs",
    )
    parser.add_argument(
        "--only-c",
        action="store_true",
        help="Emit only the C header (useful for toolchain/musl builds).",
    )
    parser.add_argument(
        "--only-rs",
        action="store_true",
        help="Emit only the Rust module.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify checked-in files match generated output without writing.",
    )
    args = parser.parse_args()

    entries = parse_syscalls(args.input)
    if len(entries) < 300:
        print(f"Expected >= 300 syscalls from {args.input}, got {len(entries)}", file=sys.stderr)
        return 1

    emit_c = not args.only_rs
    emit_rs = not args.only_c

    c_text = render_c_header(entries) if emit_c else None
    rs_text = render_rust_module(entries) if emit_rs else None

    if args.check:
        ok = True
        if c_text is not None and not check_file(args.c_out, c_text):
            ok = False
        if rs_text is not None and not check_file(args.rs_out, rs_text):
            ok = False
        if not ok:
            print(
                "Generated ABI files are out of date. Run: python3 crates/abi/syscalls/generate.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"ABI syscall outputs up to date ({len(entries)} numbered + {len(SYNTHETIC_IMPORTS)} synthetic imports)"
        )
        return 0

    if c_text is not None:
        args.c_out.parent.mkdir(parents=True, exist_ok=True)
        args.c_out.write_text(c_text, encoding="utf-8")
    if rs_text is not None:
        args.rs_out.parent.mkdir(parents=True, exist_ok=True)
        args.rs_out.write_text(rs_text, encoding="utf-8")

    print(
        f"Generated {len(entries)} numbered syscalls (+{len(SYNTHETIC_IMPORTS)} synthetic imports)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
