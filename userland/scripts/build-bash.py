#!/usr/bin/env python3
"""Configure and cross-compile GNU Bash 5.3 (+ GNU Readline 8.3) for
`wasm64-submilli-linux-musl`.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BASH_TAR = ROOT / "userland/sources/bash-5.3.tar.gz"
BASH_SRC = ROOT / "userland/sources/bash-5.3"
BASH_BUILD = ROOT / "userland/build/bash"
SYSROOT = ROOT / "toolchain/sysroot"
CROSS_BIN = ROOT / "toolchain/bin"
TRIPLE = "wasm64-submilli-linux-musl"
OUT_BIN = ROOT / "userland/bin/bash.wasm"
OUT_UNSTRIPPED = ROOT / "userland/bin/bash_unstripped.wasm"


def main() -> None:
    if not BASH_SRC.is_dir():
        if not BASH_TAR.is_file():
            raise SystemExit(f"Missing {BASH_TAR}")
        with tarfile.open(BASH_TAR, "r:gz") as tf:
            tf.extractall(ROOT / "userland/sources")
    if not (SYSROOT / "lib/libncursesw.a").exists():
        raise SystemExit("Missing libncursesw.a in sysroot; run build-ncurses.py first")

    # Ensure upstream helper scripts inside `support/` are executable.
    for helper in ("config.sub", "config.guess", "mkversion.sh", "mksignames"):
        p = BASH_SRC / "support" / helper
        if p.is_file():
            p.chmod(0o755)

    if BASH_BUILD.exists():
        shutil.rmtree(BASH_BUILD)
    BASH_BUILD.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PATH"] = f"{CROSS_BIN}:{env.get('PATH', '')}"
    env["CC"] = str(CROSS_BIN / f"{TRIPLE}-clang")
    env["AR"] = str(CROSS_BIN / f"{TRIPLE}-ar")
    env["RANLIB"] = str(CROSS_BIN / f"{TRIPLE}-ranlib")
    env["STRIP"] = str(CROSS_BIN / f"{TRIPLE}-strip")
    env["CC_FOR_BUILD"] = "/usr/bin/cc"
    env["CFLAGS"] = "-O2"
    env["CFLAGS_FOR_BUILD"] = "-O2 -Wno-implicit-function-declaration"

    cross_cache_vars = [
        "bash_cv_func_sigsetjmp=present",
        "bash_cv_job_control_missing=present",
        "bash_cv_sys_named_pipes=present",
        "bash_cv_getcwd_malloc=yes",
        "bash_cv_unusable_rtsigs=no",
        "bash_cv_printf_a_format=yes",
        "bash_cv_wcwidth_broken=no",
        "bash_cv_wexitstatus_offset=8",
        "bash_cv_func_ctype_nonascii=yes",
        "bash_cv_func_strtoimax=yes",
        "bash_cv_must_reinstall_sighandlers=no",
        "ac_cv_func_mmap_fixed_mapped=yes",
        "ac_cv_func_strcoll_works=yes",
        "ac_cv_func_working_mktime=yes",
    ]

    configure_cmd = [
        "sh",
        str(BASH_SRC / "configure"),
        "--build=aarch64-apple-darwin",
        f"--host={TRIPLE}",
        "--prefix=/usr",
        "--bindir=/bin",
        "--without-bash-malloc",
        "--disable-nls",
        "--enable-static-link",
        "--with-curses",
        "--enable-readline",
        "--enable-history",
        "--enable-bang-history",
        "--enable-job-control",
        "--enable-alias",
        "--enable-arith-for-command",
        "--enable-array-variables",
        "--enable-brace-expansion",
        "--enable-casemod-attributes",
        "--enable-casemod-expansions",
        "--enable-command-timing",
        "--enable-cond-command",
        "--enable-cond-regexp",
        "--enable-coprocesses",
        "--enable-directory-stack",
        "--enable-dparen-arithmetic",
        "--enable-extended-glob",
        "--enable-help-builtin",
        "--enable-multibyte",
        "--enable-process-substitution",
        "--enable-progcomp",
        "--enable-prompt-string-decoding",
        *cross_cache_vars,
    ]
    subprocess.run(configure_cmd, cwd=BASH_BUILD, env=env, check=True)
    subprocess.run(["make", "-j14"], cwd=BASH_BUILD, env=env, check=True)

    built_bash = BASH_BUILD / "bash"
    OUT_BIN.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_bash, OUT_UNSTRIPPED)
    shutil.copy2(built_bash, OUT_BIN)
    subprocess.run(
        [
            str(CROSS_BIN / f"{TRIPLE}-strip"),
            "--strip-debug",
            "--keep-section=submilli.target",
            str(OUT_BIN),
        ],
        check=True,
    )
    print(
        f"Built GNU Bash 5.2.37 -> {OUT_BIN} ({OUT_BIN.stat().st_size} bytes, "
        f"unstripped {OUT_UNSTRIPPED.stat().st_size} bytes)"
    )


if __name__ == "__main__":
    main()
