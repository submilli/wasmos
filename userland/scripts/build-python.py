#!/usr/bin/env python3
"""Cross-compile `bzip2-1.0.8`, `xz-5.6.4` (`liblzma`), `sqlite-3.49.1`, and
batteries-included static `CPython 3.13.2` for `wasm64-submilli-linux-musl`.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCES = ROOT / "userland/sources"
BUILD = ROOT / "userland/build"
SYSROOT = ROOT / "toolchain/sysroot"
CROSS_BIN = ROOT / "toolchain/bin"
TRIPLE = "wasm64-submilli-linux-musl"
JOBS = str(os.cpu_count() or 8)
PYTHON_DESTDIR = BUILD / "python-destdir"
OUT_PYTHON_WASM = ROOT / "userland/bin/python3.13.wasm"


def ensure_extracted(tar_name: str, dir_name: str) -> pathlib.Path:
    dst = SOURCES / dir_name
    if not dst.is_dir():
        tar_path = SOURCES / tar_name
        if not tar_path.is_file():
            raise SystemExit(f"Missing {tar_path}")
        subprocess.run(["tar", "-xf", str(tar_path), "-C", str(SOURCES)], check=True)
    return dst


def patch_config_sub(path: pathlib.Path) -> None:
    if not path.is_file():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    if "wasm64" not in text:
        text = text.replace("wasm32", "wasm32 | wasm64")
    # Ensure arbitrary vendor (e.g. `submilli`) with `linux-musl` is accepted.
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def cross_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{CROSS_BIN}:{env.get('PATH', '')}"
    env["CC"] = str(CROSS_BIN / f"{TRIPLE}-clang")
    env["CXX"] = str(CROSS_BIN / f"{TRIPLE}-clang++")
    env["CPP"] = str(CROSS_BIN / f"{TRIPLE}-cpp")
    env["AR"] = str(CROSS_BIN / f"{TRIPLE}-ar")
    env["RANLIB"] = str(CROSS_BIN / f"{TRIPLE}-ranlib")
    env["NM"] = str(CROSS_BIN / f"{TRIPLE}-nm")
    env["STRIP"] = str(CROSS_BIN / f"{TRIPLE}-strip")
    env["READELF"] = "/usr/bin/true"
    env["PKG_CONFIG_LIBDIR"] = str(SYSROOT / "lib/pkgconfig")
    env["PKG_CONFIG_PATH"] = str(SYSROOT / "lib/pkgconfig")
    return env


def build_bzip2() -> None:
    if (SYSROOT / "lib/libbz2.a").is_file() and (SYSROOT / "include/bzlib.h").is_file():
        print("bzip2-1.0.8 already installed in sysroot; skipping", flush=True)
        return
    src = ensure_extracted("bzip2-1.0.8.tar.gz", "bzip2-1.0.8")
    bdir = BUILD / "bzip2"
    if bdir.exists():
        shutil.rmtree(bdir)
    shutil.copytree(src, bdir)

    env = cross_env()
    subprocess.run(
        [
            "make",
            f"-j{JOBS}",
            f"CC={env['CC']}",
            f"AR={env['AR']}",
            f"RANLIB={env['RANLIB']}",
            "CFLAGS=-O2 -D_FILE_OFFSET_BITS=64",
            "libbz2.a",
        ],
        cwd=bdir,
        env=env,
        check=True,
    )
    shutil.copy2(bdir / "libbz2.a", SYSROOT / "lib/libbz2.a")
    shutil.copy2(bdir / "bzlib.h", SYSROOT / "include/bzlib.h")
    print(f"Installed bzip2 -> {SYSROOT / 'lib/libbz2.a'}", flush=True)


def build_xz() -> None:
    if (SYSROOT / "lib/liblzma.a").is_file() and (SYSROOT / "include/lzma.h").is_file():
        print("xz-5.6.4 already installed in sysroot; skipping", flush=True)
        return
    src = ensure_extracted("xz-5.6.4.tar.gz", "xz-5.6.4")
    patch_config_sub(src / "build-aux/config.sub")
    bdir = BUILD / "xz"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True, exist_ok=True)

    build_triplet = subprocess.check_output(["sh", str(src / "build-aux/config.guess")], text=True).strip()
    env = cross_env()
    env["CFLAGS"] = "-O2"
    subprocess.run(
        [
            "sh",
            str(src / "configure"),
            f"--build={build_triplet}",
            f"--host={TRIPLE}",
            f"--prefix={SYSROOT}",
            "--disable-shared",
            "--enable-static",
            "--disable-threads",
            "--disable-xz",
            "--disable-xzdec",
            "--disable-lzmadec",
            "--disable-lzmainfo",
            "--disable-lzma-links",
            "--disable-scripts",
            "--disable-doc",
            "--disable-nls",
        ],
        cwd=bdir,
        env=env,
        check=True,
    )
    subprocess.run(["make", f"-j{JOBS}"], cwd=bdir, env=env, check=True)
    subprocess.run(["make", "install"], cwd=bdir, env=env, check=True)
    print(f"Installed xz/liblzma -> {SYSROOT / 'lib/liblzma.a'}", flush=True)


def build_sqlite() -> None:
    if (SYSROOT / "lib/libsqlite3.a").is_file() and (SYSROOT / "include/sqlite3.h").is_file():
        print("sqlite-3.49.1 already installed in sysroot; skipping", flush=True)
        return
    src = ensure_extracted("sqlite-autoconf-3490100.tar.gz", "sqlite-autoconf-3490100")
    bdir = BUILD / "sqlite"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True, exist_ok=True)

    cc = str(CROSS_BIN / f"{TRIPLE}-clang")
    ar = str(CROSS_BIN / f"{TRIPLE}-ar")
    ranlib = str(CROSS_BIN / f"{TRIPLE}-ranlib")
    # Compile amalgamation `sqlite3.c` directly (avoids autosetup host quirks and takes ~3s!)
    cflags = [
        "-O2",
        "-DSQLITE_THREADSAFE=0",
        "-DSQLITE_OMIT_LOAD_EXTENSION=1",
        "-DSQLITE_ENABLE_FTS5=1",
        "-DSQLITE_ENABLE_JSON1=1",
        "-DSQLITE_ENABLE_RTREE=1",
        "-DSQLITE_ENABLE_MATH_FUNCTIONS=1",
    ]
    obj = bdir / "sqlite3.o"
    lib = bdir / "libsqlite3.a"
    subprocess.run([cc, *cflags, "-c", str(src / "sqlite3.c"), "-o", str(obj)], check=True)
    subprocess.run([ar, "rcs", str(lib), str(obj)], check=True)
    subprocess.run([ranlib, str(lib)], check=True)
    shutil.copy2(lib, SYSROOT / "lib/libsqlite3.a")
    shutil.copy2(src / "sqlite3.h", SYSROOT / "include/sqlite3.h")
    shutil.copy2(src / "sqlite3ext.h", SYSROOT / "include/sqlite3ext.h")
    pc_dir = SYSROOT / "lib/pkgconfig"
    pc_dir.mkdir(parents=True, exist_ok=True)
    (pc_dir / "sqlite3.pc").write_text(
        f"prefix={SYSROOT}\n"
        "exec_prefix=${prefix}\n"
        "libdir=${exec_prefix}/lib\n"
        "includedir=${prefix}/include\n\n"
        "Name: SQLite\n"
        "Description: SQL database engine\n"
        "Version: 3.49.1\n"
        "Libs: -L${libdir} -lsqlite3 -lm\n"
        "Cflags: -I${includedir}\n",
        encoding="utf-8",
    )
    print(f"Installed sqlite-3.49.1 -> {SYSROOT / 'lib/libsqlite3.a'}", flush=True)


def build_host_python(py_src: pathlib.Path) -> pathlib.Path:
    host_bdir = BUILD / "python-host"
    for cand in (host_bdir / "python.exe", host_bdir / "python"):
        if cand.is_file() and os.access(cand, os.X_OK):
            print(f"Reusing host build-python -> {cand}", flush=True)
            return cand

    if host_bdir.exists():
        shutil.rmtree(host_bdir)
    host_bdir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    for k in ("CC", "CXX", "CPP", "AR", "RANLIB", "NM", "STRIP", "CFLAGS", "CPPFLAGS", "LDFLAGS", "LIBS", "CONFIG_SITE"):
        env.pop(k, None)
    host_cc = shutil.which("cc") or "/usr/bin/cc"
    env["CC"] = host_cc
    env["CFLAGS"] = "-O2"

    subprocess.run(
        [
            "sh",
            str(py_src / "configure"),
            "--without-ensurepip",
            "--disable-test-modules",
            "py_cv_module__ssl=n/a",
            "py_cv_module__hashlib=n/a",
            "py_cv_module__tkinter=n/a",
            "py_cv_module__curses=n/a",
            "py_cv_module__curses_panel=n/a",
            "py_cv_module__ctypes=n/a",
            "py_cv_module_readline=n/a",
            "py_cv_module__dbm=n/a",
            "py_cv_module__gdbm=n/a",
            "py_cv_module__sqlite3=n/a",
        ],
        cwd=host_bdir,
        env=env,
        check=True,
    )
    # Build just the host interpreter + freeze machinery needed for `--with-build-python`!
    subprocess.run(["make", f"-j{JOBS}"], cwd=host_bdir, env=env, check=True)
    for cand in (host_bdir / "python.exe", host_bdir / "python"):
        if cand.is_file() and os.access(cand, os.X_OK):
            print(f"Built host build-python -> {cand}", flush=True)
            return cand
    raise SystemExit("Host build-python binary not found after make")


def patch_cpython_source(py_src: pathlib.Path) -> None:
    patch_config_sub(py_src / "config.sub")
    triplet_c = py_src / "Misc/platform_triplet.c"
    text = triplet_c.read_text(encoding="utf-8")
    if "PLATFORM_TRIPLET=wasm64-linux-LIBC" not in text:
        target = "# elif defined(__riscv)\n"
        addition = (
            "# elif defined(__wasm64__)\n"
            "PLATFORM_TRIPLET=wasm64-linux-LIBC\n"
            "# elif defined(__riscv)\n"
        )
        if target not in text:
            raise SystemExit("Could not locate __riscv anchor in Misc/platform_triplet.c")
        triplet_c.write_text(text.replace(target, addition, 1), encoding="utf-8")


def build_wasm_cpython() -> None:
    py_src = ensure_extracted("Python-3.13.2.tar.xz", "Python-3.13.2")
    patch_cpython_source(py_src)
    host_python = build_host_python(py_src)

    bdir = BUILD / "python-wasm"
    if bdir.exists():
        shutil.rmtree(bdir)
    bdir.mkdir(parents=True, exist_ok=True)
    if PYTHON_DESTDIR.exists():
        shutil.rmtree(PYTHON_DESTDIR)
    PYTHON_DESTDIR.mkdir(parents=True, exist_ok=True)

    config_site = bdir / "config.site"
    config_site.write_text(
        "\n".join(
            [
                "ac_cv_buggy_getaddrinfo=no",
                "ac_cv_file__dev_ptmx=yes",
                "ac_cv_file__dev_ptc=no",
                "ac_cv_func_dlopen=no",
                "ac_cv_lib_dl_dlopen=no",
                "ac_cv_func_posix_spawn=no",
                "ac_cv_func_posix_spawnp=no",
                "ac_cv_func_memfd_create=no",
                "ac_cv_func_preadv=no",
                "ac_cv_func_preadv2=no",
                "ac_cv_func_pwritev=no",
                "ac_cv_func_pwritev2=no",
                "ac_cv_func_pthread_kill=no",
                "ac_cv_header_linux_vm_sockets_h=no",
                "ac_cv_header_linux_can_h=no",
                "ac_cv_header_linux_can_raw_h=no",
                "ac_cv_header_linux_can_bcm_h=no",
                "ac_cv_header_linux_can_j1939_h=no",
                "ac_cv_can_raw_fd_frames=no",
                "ac_cv_can_raw_join_filters=no",
                "ac_cv_header_linux_netlink_h=no",
                "ac_cv_header_linux_qrtr_h=no",
                "ac_cv_header_linux_tipc_h=no",
                "ac_cv_header_linux_if_alg_h=no",
                "ac_cv_header_netpacket_packet_h=no",
                "py_cv_module__ctypes=n/a",
                "py_cv_module__ctypes_test=n/a",
                "py_cv_module__tkinter=n/a",
                "py_cv_module__dbm=n/a",
                "py_cv_module__gdbm=n/a",
                "py_cv_module__uuid=n/a",
                "py_cv_module__posixshmem=n/a",
                "py_cv_module__multiprocessing=n/a",
                "py_cv_module_readline=n/a",
                "py_cv_module_syslog=n/a",
                "py_cv_module_grp=yes",
                "",
            ]
        ),
        encoding="utf-8",
    )

    build_triplet = subprocess.check_output(["sh", str(py_src / "config.guess")], text=True).strip()
    env = cross_env()
    env["CONFIG_SITE"] = str(config_site)
    env["CFLAGS"] = f"-O2 -I{SYSROOT / 'include'} -I{SYSROOT / 'include/ncursesw'}"
    env["CPPFLAGS"] = f"-I{SYSROOT / 'include'} -I{SYSROOT / 'include/ncursesw'}"
    env["LDFLAGS"] = f"-static -Wl,-z,stack-size=8388608 -L{SYSROOT / 'lib'}"
    env["ZLIB_CFLAGS"] = f"-I{SYSROOT / 'include'}"
    env["ZLIB_LIBS"] = "-lz"
    env["BZIP2_CFLAGS"] = f"-I{SYSROOT / 'include'}"
    env["BZIP2_LIBS"] = "-lbz2"
    env["LIBLZMA_CFLAGS"] = f"-I{SYSROOT / 'include'}"
    env["LIBLZMA_LIBS"] = "-llzma"
    env["LIBSQLITE3_CFLAGS"] = f"-I{SYSROOT / 'include'}"
    env["LIBSQLITE3_LIBS"] = "-lsqlite3"
    env["CURSES_CFLAGS"] = f"-I{SYSROOT / 'include'} -I{SYSROOT / 'include/ncursesw'}"
    env["CURSES_LIBS"] = "-lncursesw"
    env["PANEL_CFLAGS"] = f"-I{SYSROOT / 'include'} -I{SYSROOT / 'include/ncursesw'}"
    env["PANEL_LIBS"] = "-lpanelw -lncursesw"
    # Prevent Linux defaults `-fPIC` and `-Xlinker -export-dynamic` on static Wasm builds!
    env["CCSHARED"] = " "
    env["LINKFORSHARED"] = " "
    env["LDSHARED"] = f"{env['CC']}"
    env["BLDSHARED"] = f"{env['CC']}"
    env["MODULE_BUILDTYPE"] = "static"

    configure_cmd = [
        "sh",
        str(py_src / "configure"),
        f"--build={build_triplet}",
        f"--host={TRIPLE}",
        f"--with-build-python={host_python}",
        "--prefix=/usr",
        "--disable-shared",
        "--enable-ipv6",
        "--without-mimalloc",
        "--without-ensurepip",
        "--disable-test-modules",
        f"--with-openssl={SYSROOT}",
        "--with-system-expat=no",
        "--with-system-libmpdec=no",
    ]
    subprocess.run(configure_cmd, cwd=bdir, env=env, check=True)
    subprocess.run(["make", f"-j{JOBS}"], cwd=bdir, env=env, check=True)
    subprocess.run(["make", f"DESTDIR={PYTHON_DESTDIR}", "install"], cwd=bdir, env=env, check=True)

    # Strip debug sections while preserving `submilli.target`
    py_bin = PYTHON_DESTDIR / "usr/bin/python3.13"
    subprocess.run(
        [
            str(CROSS_BIN / f"{TRIPLE}-strip"),
            "--strip-debug",
            "--keep-section=submilli.target",
            str(py_bin),
        ],
        check=True,
    )

    # Prune heavy non-runtime files from stdlib (`libpython3.13.a`, `config-3.13-*`, `test/`, `idlelib/`, `tkinter/`, `turtledemo/`, `__pycache__`)
    py_lib = PYTHON_DESTDIR / "usr/lib/python3.13"
    for heavy_dir in (
        "test",
        "tests",
        "idlelib",
        "tkinter",
        "turtledemo",
        "ensurepip",
        "pydoc_data",
    ):
        p = py_lib / heavy_dir
        if p.exists():
            shutil.rmtree(p)
    for cfg_dir in py_lib.glob("config-3.13*"):
        shutil.rmtree(cfg_dir)
    static_a = PYTHON_DESTDIR / "usr/lib/libpython3.13.a"
    if static_a.exists():
        static_a.unlink()
    for pycache in list(py_lib.rglob("__pycache__")):
        shutil.rmtree(pycache, ignore_errors=True)

    # Ensure `/usr/bin/python` symlink -> `python3`
    py_sym = PYTHON_DESTDIR / "usr/bin/python"
    if py_sym.exists() or py_sym.is_symlink():
        py_sym.unlink()
    os.symlink("python3", py_sym)

    OUT_PYTHON_WASM.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(py_bin, OUT_PYTHON_WASM)
    print(f"Built CPython 3.13.2 -> {py_bin} ({py_bin.stat().st_size} bytes)", flush=True)


def main() -> None:
    build_bzip2()
    build_xz()
    build_sqlite()
    build_wasm_cpython()


if __name__ == "__main__":
    main()
