"""Native C and C++ extension verification inside WasmOS (SUB-2571).

Tests:
  1. `cffi` built from sdist inside WasmOS with self-hosted `clang` + `libffi`:
     - ABI mode `dlopen(None)` calls into libc/libm
     - AArch64 `libffi` callback closures (`@ffi.callback` in `qsort`, including from worker threads)
     - API mode out-of-line C extension compilation (`ffi.compile()` -> `dlopen` -> call)
  2. `native_tls_ext` (C++17 extension built inside WasmOS with `clang++` + `setuptools`):
     - `dlopen` AFTER worker threads already exist (tests lazy post-`dlopen` DTV growth, M5-01)
     - Normal, 64-byte aligned, and 4096-byte page-aligned `thread_local` storage across 8 threads
     - Concurrent GIL-released C++ numeric matrix multiplication across threads
"""

from __future__ import annotations

import importlib
import os
import sys
import tempfile
import threading

import cffi


def test_cffi_abi_and_aarch64_callbacks() -> None:
    ffi = cffi.FFI()
    ffi.cdef(
        """
        int abs(int);
        double sin(double);
        int snprintf(char *str, size_t size, const char *format, ...);
        void qsort(void *base, size_t nmemb, size_t size,
                   int (*compar)(const void *, const void *));
        """
    )
    lib = ffi.dlopen(None)
    assert lib.abs(-42) == 42
    assert abs(lib.sin(0.0)) < 1e-12

    buf = ffi.new("char[64]")
    n = lib.snprintf(buf, 64, b"%s=%d", ffi.new("char[]", b"answer"), ffi.cast("int", 42))
    assert n == 9
    assert ffi.string(buf) == b"answer=42"

    # Sort via AArch64 libffi closure callback across 4 concurrent threads.
    errors: list[str] = []

    def sort_worker(tid: int) -> None:
        try:
            values = [(tid * 17 + i * 13) % 97 for i in range(24)]
            arr = ffi.new("int[]", values)

            @ffi.callback("int(const void *, const void *)")
            def cmp_int(a, b):
                va = ffi.cast("int *", a)[0]
                vb = ffi.cast("int *", b)[0]
                return (va > vb) - (va < vb)

            lib.qsort(arr, len(values), ffi.sizeof("int"), cmp_int)
            if list(arr) != sorted(values):
                errors.append(f"tid={tid}: wrong sort order")
        except Exception as exc:  # pragma: no cover - diagnostic
            errors.append(f"tid={tid}: {exc!r}")

    threads = [threading.Thread(target=sort_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert not errors, errors


def test_cffi_api_mode_out_of_line_compile() -> None:
    with tempfile.TemporaryDirectory(prefix="cffi-api-") as td:
        ffib = cffi.FFI()
        ffib.cdef("long long affine(long long a, long long b, long long c);")
        ffib.set_source(
            "_sub2571_cffi_api",
            "long long affine(long long a, long long b, long long c) { return a * b + c; }",
        )
        ffib.compile(tmpdir=td, verbose=False)
        sys.path.insert(0, td)
        try:
            mod = importlib.import_module("_sub2571_cffi_api")
            assert mod.lib.affine(7, 9, 5) == 68
        finally:
            sys.path.remove(td)


def test_cpp_extension_post_spawn_dlopen_dynamic_tls_stress() -> None:
    """Spawn threads BEFORE importing `native_tls_ext` so `dlopen` triggers dynamic DTV growth
    for already-live threads (M5-01), then verify 64B and 4096B aligned TLS isolation and C++
    numeric compute across 8 threads.
    """
    ready = threading.Barrier(9)
    done = threading.Barrier(8)
    go = threading.Event()
    results: dict[int, tuple[int, int, int, int, int]] = {}
    traces: dict[int, float] = {}
    errors: list[str] = []
    mod_holder: list[object] = []

    def worker(tid: int) -> None:
        try:
            ready.wait(timeout=30)
            assert go.wait(timeout=30)
            ext = mod_holder[0]
            tag = 0x55000000 + tid * 0x101
            out = ext.tls_exercise(tag, 4096)
            # Keep all 8 threads alive simultaneously so none can recycle another's TLS VMA.
            done.wait(timeout=30)
            # Run a second call on the same thread to verify TLS persists across calls.
            out2 = ext.tls_exercise(tag, 4096)
            assert out2[0] == tag
            assert out2[1] == 8192
            assert out2[2] == out[2]
            assert out2[3] == out[3]
            results[tid] = out2
            traces[tid] = ext.matmul_trace(24, 0.25 * (tid + 1))
        except Exception as exc:  # pragma: no cover - diagnostic
            errors.append(f"tid={tid}: {exc!r}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()

    # Wait until all 8 worker threads are live before dlopen'ing `native_tls_ext`.
    ready.wait(timeout=30)
    assert "native_tls_ext" not in sys.modules
    ext = importlib.import_module("native_tls_ext")
    mod_holder.append(ext)
    go.set()

    for t in threads:
        t.join(timeout=60)

    assert not errors, errors
    assert len(results) == 8

    # Every thread must have distinct, properly aligned TLS addresses.
    line_addrs = {v[2] for v in results.values()}
    page_addrs = {v[3] for v in results.values()}
    assert len(line_addrs) == 8
    assert len(page_addrs) == 8
    for tid, (scalar, count, line_addr, page_addr, magic) in results.items():
        expected_tag = 0x55000000 + tid * 0x101
        assert scalar == expected_tag
        assert count == 8192
        assert line_addr % 64 == 0
        assert page_addr % 4096 == 0
        assert magic == expected_tag

    # Verify C++ matrix trace matches closed-form reference.
    for tid in range(8):
        scale = 0.25 * (tid + 1)
        expected = sum(
            sum(((i + 1) * (k + 1) * scale) * (2 if k == i else 1) for k in range(24))
            for i in range(24)
        )
        assert abs(traces[tid] - expected) < 1e-6

    # Also verify spawning fresh threads AFTER dlopen works cleanly.
    post_errors: list[str] = []

    def fresh_worker(idx: int) -> None:
        try:
            tag = 0xAA000000 + idx
            out = ext.tls_exercise(tag, 512)
            assert out[0] == tag and out[1] == 512
        except Exception as exc:  # pragma: no cover - diagnostic
            post_errors.append(f"fresh={idx}: {exc!r}")

    fresh = [threading.Thread(target=fresh_worker, args=(i,)) for i in range(4)]
    for t in fresh:
        t.start()
    for t in fresh:
        t.join(timeout=30)
    assert not post_errors, post_errors
    assert os.getpid() > 0
