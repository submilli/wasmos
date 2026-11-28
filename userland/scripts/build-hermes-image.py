#!/usr/bin/env python3
"""Build the `linux/wasm64` NousResearch Hermes Agent image on WasmOS.

Layers dynamic CPython 3.13 + shared libraries (`musl`, `zlib`, `bzip2`, `xz`,
`ncurses`, `sqlite`, `openssl`, `curl`, `bash`, `busybox`) from `ghcr.io/wasmos-pkgs/*`
together with `NousResearch/hermes-agent`, its pure-Python wheel closure, and
cross-compiled `wasm64-submilli-linux-musl` C & Rust (`PyO3`) shared extensions:
  - `markupsafe/_speedups.cpython-313-wasm64-linux-musl.so`
  - `PyYAML` (`yaml` / `_yaml`)
  - `psutil/_psutil_linux.cpython-313-wasm64-linux-musl.so`
  - `rpds.cpython-313-wasm64-linux-musl.so`
  - `jiter.cpython-313-wasm64-linux-musl.so`
  - `pydantic_core/_pydantic_core.cpython-313-wasm64-linux-musl.so`
  - `cryptography/_wasmos_evp.cpython-313-wasm64-linux-musl.so`

Outputs:
  - `userland/images/wasmos-hermes.tar.gz`
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILD_DIR = ROOT / "userland/build/hermes"
CACHE_DIR = ROOT / "userland/build/pkgs-cache"
CACERT_PEM = ROOT / "userland/build/cacert.pem"
OUT_ROOTFS_TGZ = ROOT / "userland/images/wasmos-hermes.tar.gz"

REGISTRY = os.environ.get("WASMOS_OCI_REGISTRY", "ghcr.io")
PKG_ORG = os.environ.get("WASMOS_OCI_ORG", "wasmos-pkgs")
CACERT_URL = "https://curl.se/ca/cacert.pem"
HERMES_GIT_URL = "https://github.com/NousResearch/hermes-agent.git"
TRIPLE = "wasm64-submilli-linux-musl"
EXT_SUFFIX = ".cpython-313-wasm64-linux-musl.so"

BASE_PACKAGES = [
    "musl",
    "busybox",
    "zlib",
    "bzip2",
    "xz",
    "ncurses",
    "sqlite",
    "openssl",
    "bash",
    "curl",
    "python",
]

BIN_APPLETS = [
    "ash", "base64", "cat", "chmod", "chown", "cp", "date", "dd", "df",
    "dmesg", "echo", "ed", "egrep", "env", "false", "fgrep", "grep", "gunzip",
    "gzip", "hostname", "kill", "ln", "ls", "mkdir", "mknod", "mktemp", "more",
    "mv", "netstat", "pidof", "printenv", "ps", "pwd", "rm", "rmdir", "sed",
    "sh", "sleep", "stat", "stty", "sync", "tar", "touch", "true", "uname",
    "usleep", "vi", "watch", "zcat",
]

USR_BIN_APPLETS = [
    "[", "[[", "awk", "basename", "cksum", "clear", "cmp", "comm", "cut",
    "diff", "dirname", "dos2unix", "du", "expand", "expr", "factor", "find",
    "fold", "free", "head", "hexdump", "id", "install", "join", "killall",
    "less", "md5sum", "mkfifo", "nc", "nl", "nohup", "nproc", "nslookup",
    "od", "paste", "patch", "pgrep", "pkill", "printf", "pstree", "pwdx",
    "readlink", "realpath", "reset", "seq", "sha1sum", "sha256sum", "sha512sum",
    "shred", "shuf", "sort", "split", "strings", "tac", "tail", "tee", "telnet",
    "test", "time", "timeout", "tr", "truncate", "tty", "unexpand", "uniq",
    "unlink", "unzip", "uptime", "uudecode", "uuencode", "wc", "wget", "which",
    "whoami", "whois", "xargs", "xxd", "yes",
]

CTYPES_INIT_PY = '''"""Pure-Python `ctypes` compatibility shim for `wasm64-submilli-linux-musl`."""

from __future__ import annotations

RTLD_LOCAL = 0
RTLD_GLOBAL = 256
DEFAULT_MODE = RTLD_LOCAL
_last_errno = 0


def get_errno() -> int:
    return _last_errno


def set_errno(val: int) -> int:
    global _last_errno
    old = _last_errno
    _last_errno = int(val)
    return old


class ArgumentError(Exception):
    pass


class _ByRef:
    def __init__(self, obj, offset: int = 0):
        self._obj = obj
        self._offset = offset


class _CDataMeta(type):
    def __mul__(cls, length: int):
        return _make_array_type(cls, int(length))


class _CData(metaclass=_CDataMeta):
    _size_ = 8
    _align_ = 8

    @classmethod
    def from_buffer(cls, source, offset: int = 0):
        inst = cls()
        inst._buf = memoryview(source)[offset : offset + sizeof(cls)]
        return inst

    @classmethod
    def from_buffer_copy(cls, source, offset: int = 0):
        inst = cls()
        inst._raw = bytes(memoryview(source)[offset : offset + sizeof(cls)])
        return inst

    @classmethod
    def from_address(cls, address: int):
        raise OSError("ctypes raw address dereference unavailable on wasm64")

    @classmethod
    def in_dll(cls, dll, name: str):
        raise OSError(f"symbol {name!r} unavailable without libffi CDLL")


class _SimpleCData(_CData):
    _type_ = "P"
    _size_ = 8
    _align_ = 8

    def __init__(self, value=None):
        if value is None:
            if self._type_ in ("z", "Z", "P"):
                self.value = None
            elif self._type_ in ("f", "d", "g"):
                self.value = 0.0
            elif self._type_ == "?":
                self.value = False
            elif self._type_ == "c":
                self.value = b"\\x00"
            elif self._type_ == "u":
                self.value = "\\x00"
            else:
                self.value = 0
        else:
            self.value = value


def _scalar(name: str, code: str, size: int) -> type[_SimpleCData]:
    return _CDataMeta(name, (_SimpleCData,), {"_type_": code, "_size_": size, "_align_": min(size, 8)})


c_bool = _scalar("c_bool", "?", 1)
c_char = _scalar("c_char", "c", 1)
c_wchar = _scalar("c_wchar", "u", 4)
c_byte = _scalar("c_byte", "b", 1)
c_ubyte = _scalar("c_ubyte", "B", 1)
c_short = _scalar("c_short", "h", 2)
c_ushort = _scalar("c_ushort", "H", 2)
c_int = _scalar("c_int", "i", 4)
c_uint = _scalar("c_uint", "I", 4)
c_long = _scalar("c_long", "l", 8)
c_ulong = _scalar("c_ulong", "L", 8)
c_longlong = _scalar("c_longlong", "q", 8)
c_ulonglong = _scalar("c_ulonglong", "Q", 8)
c_size_t = c_ulong
c_ssize_t = c_long
c_float = _scalar("c_float", "f", 4)
c_double = _scalar("c_double", "d", 8)
c_longdouble = _scalar("c_longdouble", "g", 16)
c_char_p = _scalar("c_char_p", "z", 8)
c_wchar_p = _scalar("c_wchar_p", "Z", 8)
c_void_p = _scalar("c_void_p", "P", 8)
c_voidp = c_void_p
py_object = _scalar("py_object", "O", 8)

c_int8 = c_byte
c_uint8 = c_ubyte
c_int16 = c_short
c_uint16 = c_ushort
c_int32 = c_int
c_uint32 = c_uint
c_int64 = c_longlong
c_uint64 = c_ulonglong


class Array(_CData):
    _type_ = c_char
    _length_ = 0

    def __init__(self, *args):
        self._items = list(args) + [None] * max(0, self._length_ - len(args))
        self._raw_buf = bytearray(sizeof(type(self)))

    def __len__(self) -> int:
        return self._length_


_ARRAY_CACHE: dict[tuple[type, int], type[Array]] = {}


def _make_array_type(elem_type: type, length: int) -> type[Array]:
    key = (elem_type, length)
    if key not in _ARRAY_CACHE:
        sz = sizeof(elem_type) * max(0, length)
        _ARRAY_CACHE[key] = _CDataMeta(
            f"{elem_type.__name__}_Array_{length}",
            (Array,),
            {"_type_": elem_type, "_length_": length, "_size_": sz, "_align_": alignment(elem_type)},
        )
    return _ARRAY_CACHE[key]


class Structure(_CData):
    _size_ = 8
    _align_ = 8

    def __init__(self, *args, **kwargs):
        for idx, item in enumerate(getattr(self, "_fields_", ())):
            fname = item[0]
            setattr(self, fname, args[idx] if idx < len(args) else kwargs.get(fname, 0))


BigEndianStructure = Structure
LittleEndianStructure = Structure
Union = Structure


class _Pointer(_CData):
    _type_ = c_void_p
    _size_ = 8
    _align_ = 8

    def __init__(self, contents=None):
        self.contents = contents


_PTR_CACHE: dict[object, type[_Pointer]] = {}


def POINTER(tp) -> type[_Pointer]:
    if tp is None:
        return c_void_p
    if tp not in _PTR_CACHE:
        name = getattr(tp, "__name__", repr(tp))
        _PTR_CACHE[tp] = _CDataMeta(f"LP_{name}", (_Pointer,), {"_type_": tp, "_size_": 8, "_align_": 8})
    return _PTR_CACHE[tp]


def pointer(obj) -> _Pointer:
    return POINTER(type(obj))(obj)


def byref(obj, offset: int = 0) -> _ByRef:
    return _ByRef(obj, offset)


def sizeof(tp_or_obj) -> int:
    tp = tp_or_obj if isinstance(tp_or_obj, type) else type(tp_or_obj)
    return int(getattr(tp, "_size_", 8))


def alignment(tp_or_obj) -> int:
    tp = tp_or_obj if isinstance(tp_or_obj, type) else type(tp_or_obj)
    return int(getattr(tp, "_align_", 8))


def addressof(obj) -> int:
    return id(obj)


def cast(obj, typ):
    if typ is c_void_p:
        return c_void_p(id(obj))
    if isinstance(typ, type) and issubclass(typ, _Pointer):
        return typ(obj)
    return obj


def create_string_buffer(init, size: int | None = None) -> Array:
    n = (len(init) + 1 if size is None else int(size)) if isinstance(init, (bytes, bytearray)) else int(init)
    return (c_char * n)()


def create_unicode_buffer(init, size: int | None = None) -> Array:
    n = (len(init) + 1 if size is None else int(size)) if isinstance(init, str) else int(init)
    return (c_wchar * n)()


def CFUNCTYPE(restype, *argtypes, **kwargs):
    class _CFunctionType(_CData):
        def __init__(self, func=None):
            self._func = func
    return _CFunctionType


PYFUNCTYPE = CFUNCTYPE


class CDLL:
    def __init__(self, name=None, mode: int = DEFAULT_MODE, handle=None, use_errno: bool = False, use_last_error: bool = False, winmode=None):
        raise OSError(f"CDLL({name!r}) unavailable without libffi on wasm64-submilli-linux-musl")


PyDLL = CDLL
WinDLL = CDLL
OleDLL = CDLL


class LibraryLoader:
    def __init__(self, dlltype):
        self._dlltype = dlltype

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._dlltype(name)

    def LoadLibrary(self, name: str):
        return self._dlltype(name)


cdll = LibraryLoader(CDLL)
pydll = LibraryLoader(PyDLL)
'''

CTYPES_UTIL_PY = """def find_library(name: str):\n    return None\n\ndef find_msvcrt():\n    return None\n"""

CTYPES_WINTYPES_PY = """from . import POINTER, c_bool, c_byte, c_char_p, c_int, c_long, c_longlong, c_short, c_size_t, c_ubyte, c_uint, c_ulong, c_ulonglong, c_ushort, c_void_p, c_wchar, c_wchar_p
BYTE = c_ubyte
WORD = c_ushort
DWORD = c_ulong
BOOL = c_int
BOOLEAN = BYTE
SHORT = c_short
USHORT = c_ushort
INT = c_int
UINT = c_uint
LONG = c_long
ULONG = c_ulong
LARGE_INTEGER = c_longlong
ULARGE_INTEGER = c_ulonglong
HANDLE = c_void_p
HWND = HANDLE
HMODULE = HANDLE
HINSTANCE = HANDLE
HKEY = HANDLE
LPVOID = c_void_p
LPCVOID = c_void_p
LPWSTR = c_wchar_p
LPCWSTR = c_wchar_p
LPSTR = c_char_p
LPCSTR = c_char_p
WCHAR = c_wchar
SIZE_T = c_size_t
LPDWORD = POINTER(DWORD)
LPBOOL = POINTER(BOOL)
"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ghcr_bearer_token(repo: str) -> str:
    token_env = os.environ.get("GHCR_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    user_env = os.environ.get("GHCR_USER") or os.environ.get("GITHUB_ACTOR") or PKG_ORG
    if not token_env and shutil.which("gh"):
        res = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
        if res.returncode == 0 and res.stdout.strip():
            token_env = res.stdout.strip()
            u_res = subprocess.run(["gh", "api", "user", "-q", ".login"], capture_output=True, text=True, check=False)
            if u_res.returncode == 0 and u_res.stdout.strip():
                user_env = u_res.stdout.strip()
    query = urllib.parse.urlencode({"service": REGISTRY, "scope": f"repository:{repo}:pull"})
    req = urllib.request.Request(f"https://{REGISTRY}/token?{query}")
    if token_env:
        basic = base64.b64encode(f"{user_env}:{token_env}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {basic}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data.get("token") or data.get("access_token"))


def fetch_pkg_tarball(pkg_name: str, tag: str = "latest") -> pathlib.Path:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    repo = f"{PKG_ORG}/{pkg_name}"
    token = ghcr_bearer_token(repo)
    base = f"https://{REGISTRY}"
    req = urllib.request.Request(
        f"{base}/v2/{repo}/manifests/{tag}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        manifest = json.loads(resp.read().decode("utf-8"))
    layer = manifest["layers"][0]
    digest = str(layer["digest"])
    hex_digest = digest.split(":", 1)[1]
    cached_blob = CACHE_DIR / f"{pkg_name}-{hex_digest[:16]}.tar.gz"
    if not cached_blob.is_file() or f"sha256:{sha256_hex(cached_blob.read_bytes())}" != digest:
        print(f"Pulling {REGISTRY}/{repo}:{tag} ({digest[:19]}...)", flush=True)
        blob_req = urllib.request.Request(
            f"{base}/v2/{repo}/blobs/{digest}",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(blob_req, timeout=300) as b_resp:
            blob_bytes = b_resp.read()
        if f"sha256:{sha256_hex(blob_bytes)}" != digest:
            raise RuntimeError(f"Digest mismatch for {repo}@{digest}")
        cached_blob.write_bytes(blob_bytes)
    return cached_blob


def extract_wheel(whl_path: pathlib.Path, site_packages: pathlib.Path, usr_bin: pathlib.Path) -> None:
    with zipfile.ZipFile(whl_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            parts = member.filename.split("/")
            if len(parts) >= 3 and parts[0].endswith(".data"):
                section = parts[1]
                rel = "/".join(parts[2:])
                if not rel:
                    continue
                if section in ("purelib", "platlib"):
                    dst = site_packages / rel
                elif section == "scripts":
                    dst = usr_bin / pathlib.Path(rel).name
                else:
                    continue
            else:
                dst = site_packages / member.filename
            dst.parent.mkdir(parents=True, exist_ok=True)
            data = zf.read(member)
            if dst.parent == usr_bin and data.startswith(b"#!python"):
                nl = data.find(b"\n")
                data = b"#!/usr/bin/python3\n" + (data[nl + 1 :] if nl != -1 else b"")
            dst.write_bytes(data)
            if dst.parent == usr_bin or dst.suffix == ".so":
                dst.chmod(0o755)


def write_console_script(path: pathlib.Path, module: str, func: str) -> None:
    path.write_text(
        f"#!/usr/bin/python3\nimport sys\nfrom {module} import {func}\nif __name__ == '__main__':\n    sys.exit({func}())\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hermes-src", type=pathlib.Path, help="Existing hermes-agent checkout")
    parser.add_argument("--wheelhouse", type=pathlib.Path, help="Directory of pre-downloaded py3-none-any wheels")
    parser.add_argument("--native-site", type=pathlib.Path, help="Directory of prebuilt wasm64 native site-packages")
    parser.add_argument("--output", type=pathlib.Path, default=OUT_ROOTFS_TGZ)
    args = parser.parse_args()

    stage = BUILD_DIR / "rootfs-stage"
    if stage.exists():
        shutil.rmtree(stage)
    for d in ("bin", "sbin", "lib", "etc/ssl/certs", "root", "tmp", "var/tmp", "usr/bin", "usr/sbin", "usr/lib", "opt", "work"):
        (stage / d).mkdir(parents=True, exist_ok=True)
    (stage / "tmp").chmod(0o1777)
    (stage / "var/tmp").chmod(0o1777)

    for pkg in BASE_PACKAGES:
        tar_path = fetch_pkg_tarball(pkg)
        with tarfile.open(tar_path, "r:gz") as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(stage, filter="fully_trusted")
            else:
                tf.extractall(stage)

    for applet in BIN_APPLETS:
        dst = stage / "bin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")
    for applet in USR_BIN_APPLETS:
        dst = stage / "usr/bin" / applet
        if not dst.exists() and not dst.is_symlink():
            dst.symlink_to("/bin/busybox")

    if not CACERT_PEM.is_file():
        CACERT_PEM.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(CACERT_URL, timeout=60) as resp:
            CACERT_PEM.write_bytes(resp.read())
    shutil.copy2(CACERT_PEM, stage / "etc/ssl/certs/ca-certificates.crt")
    cert_link = stage / "etc/ssl/cert.pem"
    if not cert_link.exists() and not cert_link.is_symlink():
        cert_link.symlink_to("/etc/ssl/certs/ca-certificates.crt")
    (stage / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    (stage / "etc/group").write_text("root:x:0:\n", encoding="utf-8")
    (stage / "etc/resolv.conf").write_text("nameserver 1.1.1.1\n", encoding="utf-8")

    hermes_src = args.hermes_src or (BUILD_DIR / "hermes-agent")
    if not hermes_src.is_dir():
        subprocess.run(["git", "clone", "--depth", "1", HERMES_GIT_URL, str(hermes_src)], check=True)

    site_packages = stage / "usr/lib/python3.13/site-packages"
    usr_bin = stage / "usr/bin"
    site_packages.mkdir(parents=True, exist_ok=True)

    wheelhouse = args.wheelhouse or (BUILD_DIR / "wheelhouse")
    if wheelhouse.is_dir():
        for whl in sorted(wheelhouse.glob("*.whl")):
            extract_wheel(whl, site_packages, usr_bin)

    if args.native_site and args.native_site.is_dir():
        for entry in sorted(args.native_site.iterdir()):
            dst = site_packages / entry.name
            if dst.exists():
                if dst.is_dir() and not dst.is_symlink():
                    shutil.rmtree(dst)
                else:
                    dst.unlink()
            if entry.is_dir():
                shutil.copytree(entry, dst, symlinks=True)
            else:
                shutil.copy2(entry, dst)

    for ctypes_dir in (stage / "usr/lib/python3.13/ctypes", site_packages / "ctypes"):
        if ctypes_dir.exists():
            shutil.rmtree(ctypes_dir)
        ctypes_dir.mkdir(parents=True, exist_ok=True)
        (ctypes_dir / "__init__.py").write_text(CTYPES_INIT_PY, encoding="utf-8")
        (ctypes_dir / "util.py").write_text(CTYPES_UTIL_PY, encoding="utf-8")
        (ctypes_dir / "wintypes.py").write_text(CTYPES_WINTYPES_PY, encoding="utf-8")
        (ctypes_dir / "_endian.py").write_text("from . import BigEndianStructure, LittleEndianStructure\n", encoding="utf-8")

    opt_hermes = stage / "opt/hermes"
    opt_hermes.mkdir(parents=True, exist_ok=True)
    skip_top = {".git", ".github", "tests", "website", "ui-tui", "ui-web", "node_modules", "__pycache__", ".venv"}
    for item in sorted(hermes_src.iterdir()):
        if item.name in skip_top:
            continue
        dst = opt_hermes / item.name
        if item.is_dir():
            shutil.copytree(item, dst, symlinks=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules", ".git"))
        else:
            shutil.copy2(item, dst)

    pm_store = opt_hermes / "pm/store.py"
    if pm_store.is_file():
        pm_txt = pm_store.read_text(encoding="utf-8")
        if '"wasm64"' not in pm_txt:
            pm_store.write_text(
                pm_txt.replace(
                    '    elif machine in ("x86_64", "amd64", "x64"):\n        arch = "x64"\n',
                    '    elif machine in ("x86_64", "amd64", "x64"):\n        arch = "x64"\n    elif machine in ("wasm64", "wasm32"):\n        arch = machine\n',
                    1,
                ),
                encoding="utf-8",
            )

    facts_py = opt_hermes / "hermes_platform/host/facts.py"
    if facts_py.is_file():
        facts_txt = facts_py.read_text(encoding="utf-8")
        if '"wasm64"' not in facts_txt:
            facts_py.write_text(
                facts_txt.replace(
                    '    "x86": "x86", "i386": "x86", "i686": "x86",\n',
                    '    "x86": "x86", "i386": "x86", "i686": "x86",\n    "wasm64": "wasm64", "wasm32": "wasm32",\n',
                    1,
                ),
                encoding="utf-8",
            )

    (opt_hermes / "install-stamp.json").write_text(
        json.dumps({"baseVersion": "2026.9.24", "channel": "wasmos"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (site_packages / "hermes_agent.pth").write_text("/opt/hermes\n", encoding="utf-8")
    di = site_packages / "hermes_agent-2026.9.24.dist-info"
    di.mkdir(parents=True, exist_ok=True)
    (di / "METADATA").write_text("Metadata-Version: 2.1\nName: hermes-agent\nVersion: 2026.9.24\n", encoding="utf-8")
    (di / "INSTALLER").write_text("wasmos\n", encoding="utf-8")

    write_console_script(usr_bin / "hermes", "hermes_cli.main", "main")
    write_console_script(usr_bin / "hermes-agent", "agent.legacy_cli", "main")
    write_console_script(usr_bin / "hermes-acp", "acp_adapter.entry", "main")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(args.output, "wb", compresslevel=6) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tf:
            for child in sorted(stage.iterdir()):
                tf.add(child, arcname=child.name, recursive=True)
    print(f"Built Hermes WasmOS rootfs -> {args.output} ({args.output.stat().st_size:,} bytes)", flush=True)


if __name__ == "__main__":
    main()
