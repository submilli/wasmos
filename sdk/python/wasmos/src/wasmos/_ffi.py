"""`ctypes` bridge onto `libwasmos` with zero-race async completion callbacks and deterministic
cancellation teardown."""

from __future__ import annotations

import asyncio
import ctypes
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, Sequence, Tuple, Union

from wasmos_client.errors import HostFaultError, WasmOSError, error_from_wire

from ._envelope import decode_envelope, encode_envelope

EXPECTED_ABI_VERSION = 1
_COMPLETE_CB = ctypes.CFUNCTYPE(None, ctypes.c_uint64)


def _native_lib_filename() -> str:
    if sys.platform == "darwin":
        return "libwasmos.dylib"
    if sys.platform == "win32":
        return "wasmos.dll"
    return "libwasmos.so"


def find_libwasmos(explicit: Union[str, Path, None] = None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit))
    for env_key in ("WASMOS_FFI_LIB", "WASMOS_LIB_PATH"):
        if val := os.environ.get(env_key):
            candidates.append(Path(val))

    lib_name = _native_lib_filename()
    pkg_dir = Path(__file__).resolve().parent
    candidates.append(pkg_dir / "_lib" / lib_name)

    # Source-tree fallback (`sdk/python/wasmos/src/wasmos` -> repo root is 5 parents up).
    parents = pkg_dir.parents
    if len(parents) >= 5:
        repo_root = parents[4]
        candidates.append(repo_root / "target" / "release" / lib_name)
        candidates.append(repo_root / "target" / "debug" / lib_name)

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    searched = ", ".join(str(p) for p in candidates)
    raise HostFaultError(
        f"could not locate `{lib_name}` (searched: {searched}); build `cargo build --release -p wasmos-ffi` or set WASMOS_FFI_LIB"
    )


class FfiBridge:
    """Singleton per library path wrapping `libwasmos` C ABI entrypoints."""

    _instances_lock = threading.Lock()
    _instances: Dict[Path, FfiBridge] = {}

    @classmethod
    def load(cls, lib_path: Union[str, Path, None] = None) -> FfiBridge:
        resolved = find_libwasmos(lib_path).resolve()
        with cls._instances_lock:
            existing = cls._instances.get(resolved)
            if existing is not None:
                return existing
            inst = cls(resolved)
            cls._instances[resolved] = inst
            return inst

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lib = ctypes.CDLL(str(path))
        self._configure_signatures()

        ver = int(self._lib.wasmos_ffi_abi_version())
        if ver != EXPECTED_ABI_VERSION:
            raise HostFaultError(
                f"libwasmos ABI version {ver} does not match Python SDK version {EXPECTED_ABI_VERSION}"
            )

        self._lock = threading.Lock()
        self._next_req_id = 1
        self._pending: Dict[
            int, Tuple[asyncio.AbstractEventLoop, asyncio.Future[Tuple[int, dict[str, Any], list[bytes]]]]
        ] = {}
        # Must remain referenced on `self` for the lifetime of the process so GC never collects it.
        self._c_callback = _COMPLETE_CB(self._on_c_complete)

    def _configure_signatures(self) -> None:
        self._lib.wasmos_ffi_abi_version.argtypes = []
        self._lib.wasmos_ffi_abi_version.restype = ctypes.c_uint32

        self._lib.wasmos_ffi_call_sync.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.wasmos_ffi_call_sync.restype = ctypes.c_int32

        self._lib.wasmos_ffi_call_async.argtypes = [
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
            _COMPLETE_CB,
        ]
        self._lib.wasmos_ffi_call_async.restype = ctypes.c_int32

        self._lib.wasmos_ffi_take_completion.argtypes = [
            ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_int32),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._lib.wasmos_ffi_take_completion.restype = ctypes.c_int32

        self._lib.wasmos_ffi_cancel.argtypes = [ctypes.c_uint64, ctypes.c_uint8]
        self._lib.wasmos_ffi_cancel.restype = ctypes.c_int32

        self._lib.wasmos_ffi_buf_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self._lib.wasmos_ffi_buf_free.restype = None

    def _copy_and_free(self, ptr_val: Union[int, None], length: int) -> bytes:
        if not ptr_val or length == 0:
            return b""
        try:
            return ctypes.string_at(ptr_val, length)
        finally:
            self._lib.wasmos_ffi_buf_free(ctypes.c_void_p(ptr_val), ctypes.c_size_t(length))

    @staticmethod
    def _unwrap_response(
        status: int, payload: dict[str, Any], blobs: list[bytes]
    ) -> Tuple[dict[str, Any], list[bytes]]:
        if status == 0 and payload.get("status") != "error":
            return payload, blobs
        err_obj = payload.get("error", {})
        raise error_from_wire(
            str(err_obj.get("category", "host_fault")),
            str(err_obj.get("code", "host_fault")),
            str(err_obj.get("message", "FFI call failed")),
        )

    def call_sync(
        self, req: dict[str, Any], blobs: Sequence[bytes] = ()
    ) -> Tuple[dict[str, Any], list[bytes]]:
        encoded = encode_envelope(req, blobs)
        out_ptr = ctypes.c_void_p(0)
        out_len = ctypes.c_size_t(0)
        status = int(
            self._lib.wasmos_ffi_call_sync(
                encoded,
                len(encoded),
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
        )
        if status < 0:
            raise HostFaultError(f"wasmos_ffi_call_sync failed with rc={status}")
        raw_out = self._copy_and_free(out_ptr.value, out_len.value)
        payload, out_blobs = decode_envelope(raw_out)
        return self._unwrap_response(status, payload, out_blobs)

    def _on_c_complete(self, req_id: int) -> None:
        req_key = int(req_id)
        with self._lock:
            entry = self._pending.get(req_key)
        if entry is None:
            return
        loop, _ = entry
        try:
            loop.call_soon_threadsafe(self._deliver_on_loop, req_key)
        except RuntimeError:
            # Event loop closed after process teardown: drain and free native buffer immediately.
            with self._lock:
                self._pending.pop(req_key, None)
            self._drain_and_discard(req_key)

    def _drain_and_discard(self, req_id: int) -> None:
        out_status = ctypes.c_int32(0)
        out_ptr = ctypes.c_void_p(0)
        out_len = ctypes.c_size_t(0)
        rc = int(
            self._lib.wasmos_ffi_take_completion(
                req_id,
                ctypes.byref(out_status),
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
        )
        if rc == 0 and out_ptr.value and out_len.value:
            self._lib.wasmos_ffi_buf_free(out_ptr, out_len)

    def _take_decoded(self, req_id: int) -> Tuple[int, dict[str, Any], list[bytes]]:
        out_status = ctypes.c_int32(0)
        out_ptr = ctypes.c_void_p(0)
        out_len = ctypes.c_size_t(0)
        rc = int(
            self._lib.wasmos_ffi_take_completion(
                req_id,
                ctypes.byref(out_status),
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            )
        )
        if rc != 0:
            raise HostFaultError(f"missing async FFI completion for req_id={req_id} (rc={rc})")
        raw = self._copy_and_free(out_ptr.value, out_len.value)
        payload, blobs = decode_envelope(raw)
        return int(out_status.value), payload, blobs

    def _deliver_on_loop(self, req_id: int) -> None:
        with self._lock:
            entry = self._pending.pop(req_id, None)
        if entry is None:
            self._drain_and_discard(req_id)
            return
        _, fut = entry
        if fut.done():
            self._drain_and_discard(req_id)
            return
        try:
            taken = self._take_decoded(req_id)
        except Exception as exc:
            fut.set_exception(exc)
        else:
            fut.set_result(taken)

    async def call_async(
        self, req: dict[str, Any], blobs: Sequence[bytes] = ()
    ) -> Tuple[dict[str, Any], list[bytes]]:
        encoded = encode_envelope(req, blobs)
        loop = asyncio.get_running_loop()
        done_fut: asyncio.Future[Tuple[int, dict[str, Any], list[bytes]]] = loop.create_future()

        with self._lock:
            req_id = self._next_req_id
            self._next_req_id += 1
            self._pending[req_id] = (loop, done_fut)

        rc = int(
            self._lib.wasmos_ffi_call_async(
                req_id,
                encoded,
                len(encoded),
                self._c_callback,
            )
        )
        if rc < 0:
            with self._lock:
                self._pending.pop(req_id, None)
            raise HostFaultError(f"wasmos_ffi_call_async failed with rc={rc}")
        if rc == 1:
            with self._lock:
                self._pending.pop(req_id, None)
            status, payload, out_blobs = self._take_decoded(req_id)
            return self._unwrap_response(status, payload, out_blobs)

        try:
            status, payload, out_blobs = await asyncio.shield(done_fut)
        except asyncio.CancelledError:
            self._lib.wasmos_ffi_cancel(req_id, 0)
            try:
                await asyncio.shield(done_fut)
            except BaseException:
                with self._lock:
                    self._pending.pop(req_id, None)
                self._lib.wasmos_ffi_cancel(req_id, 1)
                raise
            raise
        return self._unwrap_response(status, payload, out_blobs)

    def try_call_sync_quiet(self, req: dict[str, Any]) -> None:
        try:
            self.call_sync(req)
        except WasmOSError:
            pass
