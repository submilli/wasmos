"""`wasmos`: Embed WasmOS in Python applications (`mode="embedded"` default via `libwasmos` FFI,
or `mode="daemon"` via `wasmos_client.DaemonHost`)."""

from __future__ import annotations

from pathlib import Path
from typing import Union

from wasmos_client import (
    CancelledError,
    ConflictError,
    ConnectMode,
    DaemonHost,
    DaemonOs,
    DaemonPreparedImage,
    FileContent,
    GuestExitError,
    HostBackend,
    HostFaultError,
    HostInfo,
    ImageBootError,
    ImageSpec,
    InputFile,
    InvalidConfigError,
    MemoryAdmission,
    Mount,
    NetPolicy,
    NotFoundError,
    OomKilledError,
    OomPolicy,
    OsConfig,
    OsInstanceBase,
    OsSummary,
    Outcome,
    OversubscribedError,
    PreparedImageBase,
    PullPolicy,
    ResourceLimitError,
    RunResult,
    WasmOSError,
    WinSize,
    resolve_daemon_socket,
)

from ._ffi import find_libwasmos
from .embedded import EmbeddedHost, EmbeddedOs, EmbeddedPreparedImage


class WasmOS:
    """Entry point for connecting to an embedded in-process WasmOS `Host` (default) or a local
    `wasmosd` daemon."""

    @staticmethod
    async def connect(
        *,
        mode: ConnectMode = "embedded",
        store_dir: Union[str, Path, None] = None,
        cache_dir: Union[str, Path, None] = None,
        no_cache: bool = False,
        workers: Union[int, None] = None,
        memory_admission: Union[MemoryAdmission, None] = None,
        socket_path: Union[str, Path, None] = None,
        auto_start_daemon: bool = True,
        wasmos_bin: Union[str, Path, None] = None,
        lib_path: Union[str, Path, None] = None,
    ) -> HostBackend:
        if mode == "embedded":
            return await EmbeddedHost.create(
                store_dir=store_dir,
                cache_dir=cache_dir,
                no_cache=no_cache,
                workers=workers,
                memory_admission=memory_admission,
                lib_path=lib_path,
            )
        if mode == "daemon":
            return await DaemonHost.connect(
                socket_path=socket_path,
                store_dir=store_dir,
                cache_dir=cache_dir,
                no_cache=no_cache,
                auto_start=auto_start_daemon,
                wasmos_bin=wasmos_bin,
            )
        if mode == "auto":
            sock = resolve_daemon_socket(socket_path, store_dir)
            if sock.exists():
                try:
                    return await DaemonHost.connect(
                        socket_path=sock,
                        store_dir=store_dir,
                        cache_dir=cache_dir,
                        no_cache=no_cache,
                        auto_start=False,
                    )
                except WasmOSError:
                    pass
            return await EmbeddedHost.create(
                store_dir=store_dir,
                cache_dir=cache_dir,
                no_cache=no_cache,
                workers=workers,
                memory_admission=memory_admission,
                lib_path=lib_path,
            )
        raise InvalidConfigError(f"unsupported mode `{mode}` (expected 'embedded', 'daemon', or 'auto')")

    @staticmethod
    async def embedded(
        *,
        store_dir: Union[str, Path, None] = None,
        cache_dir: Union[str, Path, None] = None,
        no_cache: bool = False,
        disk_cache_max_bytes: Union[int, None] = None,
        module_cache_bytes: Union[int, None] = None,
        task_size: Union[int, None] = None,
        workers: Union[int, None] = None,
        fiber_stack_size: Union[int, None] = None,
        memory_admission: Union[MemoryAdmission, None] = None,
        lib_path: Union[str, Path, None] = None,
    ) -> EmbeddedHost:
        return await EmbeddedHost.create(
            store_dir=store_dir,
            cache_dir=cache_dir,
            no_cache=no_cache,
            disk_cache_max_bytes=disk_cache_max_bytes,
            module_cache_bytes=module_cache_bytes,
            task_size=task_size,
            workers=workers,
            fiber_stack_size=fiber_stack_size,
            memory_admission=memory_admission,
            lib_path=lib_path,
        )

    @staticmethod
    async def daemon(
        *,
        socket_path: Union[str, Path, None] = None,
        store_dir: Union[str, Path, None] = None,
        cache_dir: Union[str, Path, None] = None,
        no_cache: bool = False,
        auto_start: bool = True,
        wasmos_bin: Union[str, Path, None] = None,
    ) -> DaemonHost:
        return await DaemonHost.connect(
            socket_path=socket_path,
            store_dir=store_dir,
            cache_dir=cache_dir,
            no_cache=no_cache,
            auto_start=auto_start,
            wasmos_bin=wasmos_bin,
        )


__all__ = [
    "CancelledError",
    "ConflictError",
    "ConnectMode",
    "DaemonHost",
    "DaemonOs",
    "DaemonPreparedImage",
    "EmbeddedHost",
    "EmbeddedOs",
    "EmbeddedPreparedImage",
    "FileContent",
    "GuestExitError",
    "HostBackend",
    "HostFaultError",
    "HostInfo",
    "ImageBootError",
    "ImageSpec",
    "InputFile",
    "InvalidConfigError",
    "MemoryAdmission",
    "Mount",
    "NetPolicy",
    "NotFoundError",
    "OomKilledError",
    "OomPolicy",
    "OsConfig",
    "OsInstanceBase",
    "OsSummary",
    "Outcome",
    "OversubscribedError",
    "PreparedImageBase",
    "PullPolicy",
    "ResourceLimitError",
    "RunResult",
    "WasmOS",
    "WasmOSError",
    "WinSize",
    "find_libwasmos",
    "resolve_daemon_socket",
]
