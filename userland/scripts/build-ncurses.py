#!/usr/bin/env python3
"""Cross-compile `ncurses-6.5` (wide-char + built-in terminfo fallbacks) for
`wasm64-submilli-linux-musl` and install static libraries + headers into `toolchain/sysroot`.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
NCURSES_SRC = ROOT / "userland/sources/ncurses-6.5"
NCURSES_BUILD = ROOT / "userland/build/ncurses"
SYSROOT = ROOT / "toolchain/sysroot"
CROSS_BIN = ROOT / "toolchain/bin"
TRIPLE = "wasm64-submilli-linux-musl"

FALLBACK_CANDIDATES = [
    "xterm",
    "xterm-256color",
    "vt100",
    "vt102",
    "linux",
    "screen",
    "screen-256color",
    "tmux",
    "tmux-256color",
    "dumb",
]


def available_fallback_terms() -> str:
    supported: list[str] = []
    for term in FALLBACK_CANDIDATES:
        res = subprocess.run(
            ["/usr/bin/infocmp", term],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode == 0:
            supported.append(term)
    return ",".join(supported)


def symlink_force(target: str, link: pathlib.Path) -> None:
    if link.is_symlink() or link.exists():
        link.unlink()
    os.symlink(target, link)


def main() -> None:
    if not NCURSES_SRC.is_dir():
        raise SystemExit(f"Missing {NCURSES_SRC}; extract ncurses-6.5.tar.gz first")

    if NCURSES_BUILD.exists():
        shutil.rmtree(NCURSES_BUILD)
    NCURSES_BUILD.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PATH"] = f"{CROSS_BIN}:{env.get('PATH', '')}"
    env["CC"] = str(CROSS_BIN / f"{TRIPLE}-clang")
    env["AR"] = str(CROSS_BIN / f"{TRIPLE}-ar")
    env["RANLIB"] = str(CROSS_BIN / f"{TRIPLE}-ranlib")
    env["STRIP"] = str(CROSS_BIN / f"{TRIPLE}-strip")
    env["BUILD_CC"] = "/usr/bin/cc"
    env["CFLAGS"] = "-O2"

    configure_cmd = [
        "sh",
        str(NCURSES_SRC / "configure"),
        "--build=aarch64-apple-darwin",
        f"--host={TRIPLE}",
        f"--prefix={SYSROOT}",
        f"--includedir={SYSROOT / 'include'}",
        f"--libdir={SYSROOT / 'lib'}",
        "--enable-widec",
        "--enable-overwrite",
        "--without-shared",
        "--without-normal",
        "--with-normal",
        "--without-debug",
        "--without-ada",
        "--without-cxx",
        "--without-cxx-binding",
        "--without-progs",
        "--without-tests",
        "--without-manpages",
        "--disable-db-install",
        "--disable-stripping",
        "--with-tic-path=/usr/bin/true",
        "--with-infocmp-path=/usr/bin/infocmp",
        f"--with-fallbacks={available_fallback_terms()}",
    ]
    subprocess.run(configure_cmd, cwd=NCURSES_BUILD, env=env, check=True)
    subprocess.run(["make", "-j14"], cwd=NCURSES_BUILD, env=env, check=True)
    subprocess.run(["make", "install.libs", "install.includes"], cwd=NCURSES_BUILD, env=env, check=True)

    # Provide standard non-wide compatibility aliases (`-lncurses`, `-ltinfo`, `-ltermcap`)
    lib_dir = SYSROOT / "lib"
    for alias in ("libncurses.a", "libtinfo.a", "libtermcap.a", "libcurses.a"):
        symlink_force("libncursesw.a", lib_dir / alias)

    # Ensure `<ncurses/ncurses.h>` as well as `<ncurses.h>` / `<curses.h>` / `<term.h>` resolve cleanly
    inc_ncursesw = SYSROOT / "include/ncursesw"
    inc_ncurses = SYSROOT / "include/ncurses"
    if inc_ncursesw.is_dir() and not inc_ncurses.exists():
        symlink_force("ncursesw", inc_ncurses)

    lib_path = lib_dir / "libncursesw.a"
    print(f"Installed ncurses-6.5 -> {lib_path} ({lib_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
