"""In-process embedded `EmbeddedHost`, `EmbeddedPreparedImage`, and `EmbeddedOs` over `libwasmos`."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, AsyncIterator, Literal, Sequence, Union

from wasmos_client.errors import CancelledError, InvalidConfigError
from wasmos_client.types import (
    HostBackend,
    HostInfo,
    ImageSpec,
    MemoryAdmission,
    OsConfig,
    OsInstanceBase,
    OsSummary,
    Outcome,
    PreparedImageBase,
    PullPolicy,
    RunResult,
    WinSize,
    normalize_env,
    normalize_input_files,
)

from ._ffi import FfiBridge


class EmbeddedPreparedImage(PreparedImageBase):
    """Handle to an immutable unpacked `(BaseImage, OciRuntimeConfig)` held in `libwasmos`."""

    def __init__(
        self,
        bridge: FfiBridge,
        host_id: int,
        image_id: int,
        reference: Union[str, None],
        entrypoint: Sequence[str],
        cmd: Sequence[str],
        env: Sequence[str],
        working_dir: str,
    ) -> None:
        self._bridge = bridge
        self.host_id = host_id
        self.image_id = image_id
        self.reference = reference
        self.entrypoint = tuple(entrypoint)
        self.cmd = tuple(cmd)
        self.env = tuple(env)
        self.working_dir = working_dir
        self._closed = False

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._bridge.try_call_sync_quiet({"op": "image_close", "image_id": self.image_id})


class EmbeddedOs(OsInstanceBase):
    """Interactive or inspectable in-process OS instance backed by `libwasmos`."""

    def __init__(self, bridge: FfiBridge, os_id: int, summary: OsSummary) -> None:
        self._bridge = bridge
        self.id = os_id
        self.summary = summary
        self._closed = False

    async def start(self) -> OsSummary:
        payload, _ = await self._bridge.call_async({"op": "os_start", "os_id": self.id})
        self.summary = OsSummary.from_dict(payload["summary"])
        return self.summary

    async def wait(self, *, timeout: Union[float, None] = None) -> RunResult:
        coro = self._bridge.call_async({"op": "os_wait", "os_id": self.id})
        try:
            if timeout is not None:
                payload, blobs = await asyncio.wait_for(coro, timeout=timeout)
            else:
                payload, blobs = await coro
        except asyncio.TimeoutError as exc:
            raise CancelledError(f"wait for OS {self.id} timed out after {timeout}s") from exc

        res = payload["result"]
        stdout = blobs[0] if len(blobs) > 0 else b""
        stderr = blobs[1] if len(blobs) > 1 else b""
        return RunResult(
            os_id=int(res["os_id"]),
            exit_code=int(res["exit_code"]),
            outcome=Outcome.from_dict(res["outcome"]),
            stdout=stdout,
            stderr=stderr,
            main_pid=int(res.get("main_pid", 1)),
            crashes=tuple(res.get("crashes", ())),
            main_crash=res.get("main_crash"),
            fork_refusals=tuple(res.get("fork_refusals", ())),
            oom_count=int(res.get("oom_count", 0)),
        )

    async def stop(self, *, grace_seconds: Union[float, None] = 5.0) -> OsSummary:
        grace_ms = None if grace_seconds is None else max(0, int(grace_seconds * 1000))
        payload, _ = await self._bridge.call_async(
            {"op": "os_stop", "os_id": self.id, "grace_ms": grace_ms}
        )
        self.summary = OsSummary.from_dict(payload["summary"])
        return self.summary

    async def kill(self) -> None:
        self._bridge.call_sync({"op": "os_kill", "os_id": self.id})

    async def signal(self, sig: int, *, pid: Union[int, None] = None) -> bool:
        payload, _ = self._bridge.call_sync(
            {"op": "os_signal", "os_id": self.id, "signal": int(sig), "pid": pid}
        )
        return bool(payload.get("delivered", False))

    async def resize(self, winsize: WinSize) -> None:
        self._bridge.call_sync(
            {"op": "os_resize", "os_id": self.id, "winsize": winsize.to_dict()}
        )

    async def write_stdin(self, data: Union[bytes, str]) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        await self._bridge.call_async(
            {"op": "os_stdin_write", "os_id": self.id, "blob_index": 0},
            blobs=[raw],
        )

    async def close_stdin(self) -> None:
        self._bridge.call_sync({"op": "os_stdin_close", "os_id": self.id})

    async def stdout_chunks(self) -> AsyncIterator[bytes]:
        while True:
            payload, blobs = await self._bridge.call_async(
                {"op": "os_stdout_read", "os_id": self.id}
            )
            if payload.get("eof", True):
                break
            yield blobs[0] if blobs else b""

    async def stderr_chunks(self) -> AsyncIterator[bytes]:
        while True:
            payload, blobs = await self._bridge.call_async(
                {"op": "os_stderr_read", "os_id": self.id}
            )
            if payload.get("eof", True):
                break
            yield blobs[0] if blobs else b""

    async def stats(self) -> dict[str, Any]:
        payload, _ = self._bridge.call_sync({"op": "os_stats", "os_id": self.id})
        return dict(payload["stats"])

    async def events(self, *, since_seq: Union[int, None] = None) -> list[dict[str, Any]]:
        payload, _ = self._bridge.call_sync(
            {"op": "os_events", "os_id": self.id, "since_seq": since_seq}
        )
        return list(payload["events"])

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._bridge.call_async({"op": "os_stop", "os_id": self.id, "grace_ms": 0})
        except Exception:
            pass
        self._bridge.try_call_sync_quiet({"op": "os_close", "os_id": self.id})


class EmbeddedHost(HostBackend):
    """In-process WasmOS `Host` sharing one Wasmtime `Engine`, `ModuleCache`, worker pool, and
    `MemoryAdmission` across isolated guest OSes (`docs/arch.md` §13.1, §13.2)."""

    mode: Literal["embedded", "daemon"] = "embedded"

    def __init__(self, bridge: FfiBridge, host_id: int, initial_info: HostInfo) -> None:
        self._bridge = bridge
        self.host_id = host_id
        self._initial_info = initial_info
        self._closed = False

    @classmethod
    async def create(
        cls,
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
        bridge = FfiBridge.load(lib_path)
        spec: dict[str, Any] = {
            "no_cache": no_cache,
            "memory_admission": (memory_admission or MemoryAdmission.default()).to_dict(),
        }
        if store_dir is not None:
            spec["store_dir"] = str(Path(store_dir).resolve())
        if cache_dir is not None:
            spec["cache_dir"] = str(Path(cache_dir).resolve())
        if disk_cache_max_bytes is not None:
            spec["disk_cache_max_bytes"] = int(disk_cache_max_bytes)
        if module_cache_bytes is not None:
            spec["module_cache_bytes"] = int(module_cache_bytes)
        if task_size is not None:
            spec["task_size"] = int(task_size)
        if workers is not None:
            spec["workers"] = int(workers)
        if fiber_stack_size is not None:
            spec["fiber_stack_size"] = int(fiber_stack_size)

        payload, _ = bridge.call_sync({"op": "host_create", "spec": spec})
        raw_info = payload["info"]
        return cls(bridge, int(raw_info["host_id"]), HostInfo.from_dict(raw_info))

    async def info(self) -> HostInfo:
        payload, _ = self._bridge.call_sync({"op": "host_info", "host_id": self.host_id})
        return HostInfo.from_dict(payload["info"])

    async def prepare_image(
        self,
        source: Union[str, Path, ImageSpec],
        *,
        pull_policy: PullPolicy = "missing",
        precompile_entrypoint: bool = True,
    ) -> EmbeddedPreparedImage:
        spec = self._coerce_image_spec(source, pull_policy)
        blobs: list[bytes] = []
        if spec.kind == "empty":
            src_dict: dict[str, Any] = {"kind": "empty"}
        elif spec.kind == "archive":
            src_dict = {"kind": "archive", "path": str(spec.archive_path)}
        elif spec.kind == "image":
            src_dict = {
                "kind": "image",
                "reference": spec.reference or "",
                "pull_policy": spec.pull_policy,
            }
        else:
            norm = normalize_input_files(spec.files)
            seed_meta = []
            for guest_path, data, mode in norm:
                idx = len(blobs)
                blobs.append(data)
                seed_meta.append({"guest_path": guest_path, "blob_index": idx, "mode": mode})
            src_dict = {
                "kind": "files",
                "files": seed_meta,
                "symlinks": [[a, b] for a, b in spec.symlinks],
                "entrypoint": list(spec.entrypoint),
                "cmd": list(spec.cmd),
                "env": normalize_env(spec.env),
                "working_dir": spec.working_dir,
            }

        payload, _ = await self._bridge.call_async(
            {
                "op": "image_prepare",
                "host_id": self.host_id,
                "source": src_dict,
                "precompile_entrypoint": precompile_entrypoint,
            },
            blobs=blobs,
        )
        img = payload["image"]
        return EmbeddedPreparedImage(
            self._bridge,
            host_id=self.host_id,
            image_id=int(img["image_id"]),
            reference=img.get("reference"),
            entrypoint=img.get("entrypoint", ()),
            cmd=img.get("cmd", ()),
            env=img.get("env", ()),
            working_dir=str(img.get("working_dir", "/")),
        )

    @staticmethod
    def _coerce_image_spec(
        source: Union[str, Path, ImageSpec], pull_policy: PullPolicy
    ) -> ImageSpec:
        if isinstance(source, ImageSpec):
            return source
        if isinstance(source, Path):
            return ImageSpec.from_archive(source)
        p = Path(source)
        if p.is_file():
            return ImageSpec.from_archive(p)
        return ImageSpec.from_reference(source, pull_policy=pull_policy)

    async def _encode_os_spec(
        self, config: OsConfig
    ) -> tuple[dict[str, Any], list[bytes], Union[EmbeddedPreparedImage, None]]:
        blobs: list[bytes] = []
        temp_prepared: Union[EmbeddedPreparedImage, None] = None

        if config.image is None:
            rootfs: dict[str, Any] = {"kind": "empty"}
        elif isinstance(config.image, EmbeddedPreparedImage):
            rootfs = {"kind": "prepared", "image_id": config.image.image_id}
        elif isinstance(config.image, ImageSpec):
            temp_prepared = await self.prepare_image(config.image, precompile_entrypoint=False)
            rootfs = {"kind": "prepared", "image_id": temp_prepared.image_id}
        elif isinstance(config.image, str):
            rootfs = {
                "kind": "image",
                "reference": config.image,
                "pull_policy": config.pull_policy,
            }
        else:
            raise InvalidConfigError(
                "PreparedImage belongs to a DaemonHost and cannot be used with EmbeddedHost"
            )

        file_meta = []
        for guest_path, data, mode in normalize_input_files(config.files):
            idx = len(blobs)
            blobs.append(data)
            file_meta.append({"guest_path": guest_path, "blob_index": idx, "mode": mode})

        stdin_blob: Union[int, None] = None
        if config.stdin is not None:
            raw_in = (
                config.stdin.encode("utf-8")
                if isinstance(config.stdin, str)
                else bytes(config.stdin)
            )
            stdin_blob = len(blobs)
            blobs.append(raw_in)

        spec: dict[str, Any] = {
            "host_id": self.host_id,
            "name": config.name,
            "rootfs": rootfs,
            "files": file_meta,
            "symlinks": [[a, b] for a, b in config.symlinks],
            "mounts": [m.to_dict() for m in config.mounts],
            "argv": list(config.argv),
            "entrypoint": config.entrypoint,
            "env": normalize_env(config.env),
            "cwd": config.cwd,
            "init": config.init,
            "vcpus": config.vcpus,
            "memory_max": config.memory_max,
            "oom_policy": config.oom_policy,
            "max_vmas": config.max_vmas,
            "pids_max": config.pids_max,
            "hostname": config.hostname,
            "machine": config.machine,
            "net_mode": config.net.to_net_mode_dict(),
            "net_allow": list(config.net.allow),
            "net_deny": list(config.net.deny),
            "publish": list(config.net.publish),
            "dns": list(config.net.dns),
            "tty": config.tty,
            "raw_tty": config.raw_tty,
            "open_stdin": config.open_stdin,
            "stream_output": config.stream_output,
            "winsize": config.winsize.to_dict(),
            "stdin_blob": stdin_blob,
        }
        return spec, blobs, temp_prepared

    async def create_os(self, config: OsConfig) -> EmbeddedOs:
        spec, blobs, temp_img = await self._encode_os_spec(config)
        try:
            payload, _ = self._bridge.call_sync({"op": "os_create", "spec": spec}, blobs=blobs)
        finally:
            if temp_img is not None:
                await temp_img.close()
        return EmbeddedOs(
            self._bridge,
            int(payload["os_id"]),
            OsSummary.from_dict(payload["summary"]),
        )

    async def run(
        self,
        config: Union[OsConfig, None] = None,
        *,
        timeout: Union[float, None] = None,
        **kwargs: Any,
    ) -> RunResult:
        cfg = config if config is not None else OsConfig(**kwargs)
        if cfg.open_stdin or cfg.stream_output:
            os_inst = await self.create_os(cfg)
            try:
                await os_inst.start()
                return await os_inst.wait(timeout=timeout)
            finally:
                await os_inst.close()

        spec, blobs, temp_img = await self._encode_os_spec(cfg)
        try:
            coro = self._bridge.call_async({"op": "os_run", "spec": spec}, blobs=blobs)
            try:
                if timeout is not None:
                    payload, out_blobs = await asyncio.wait_for(coro, timeout=timeout)
                else:
                    payload, out_blobs = await coro
            except asyncio.TimeoutError as exc:
                raise CancelledError(f"OS run timed out after {timeout}s") from exc
        finally:
            if temp_img is not None:
                await temp_img.close()

        res = payload["result"]
        stdout = out_blobs[0] if len(out_blobs) > 0 else b""
        stderr = out_blobs[1] if len(out_blobs) > 1 else b""
        return RunResult(
            os_id=int(res["os_id"]),
            exit_code=int(res["exit_code"]),
            outcome=Outcome.from_dict(res["outcome"]),
            stdout=stdout,
            stderr=stderr,
            main_pid=int(res.get("main_pid", 1)),
            crashes=tuple(res.get("crashes", ())),
            main_crash=res.get("main_crash"),
            fork_refusals=tuple(res.get("fork_refusals", ())),
            oom_count=int(res.get("oom_count", 0)),
        )

    async def create_network(self, name: str) -> None:
        self._bridge.call_sync(
            {"op": "network_create", "host_id": self.host_id, "name": name}
        )

    async def delete_network(self, name: str) -> None:
        self._bridge.call_sync(
            {"op": "network_delete", "host_id": self.host_id, "name": name}
        )

    async def list_networks(self) -> list[str]:
        payload, _ = self._bridge.call_sync(
            {"op": "network_list", "host_id": self.host_id}
        )
        return list(payload.get("networks", ()))

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._bridge.call_async(
            {"op": "host_close", "host_id": self.host_id, "grace_ms": 0}
        )

    def __del__(self) -> None:
        if not getattr(self, "_closed", True):
            self._closed = True
            try:
                self._bridge.try_call_sync_quiet(
                    {"op": "host_drop", "host_id": self.host_id}
                )
            except Exception:
                pass
