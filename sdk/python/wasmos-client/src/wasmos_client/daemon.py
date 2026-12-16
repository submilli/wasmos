"""Pure-Python async Unix-socket client for `wasmosd` (`docs/arch.md` §13.5)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import struct
import sys
from pathlib import Path
from typing import Any, AsyncIterator, Literal, Sequence, Tuple, Union

from .errors import (
    CancelledError,
    HostFaultError,
    InvalidConfigError,
    WasmOSError,
    error_from_wire,
)
from .types import (
    HostBackend,
    HostInfo,
    ImageSpec,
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

PROTOCOL_VERSION = 1
MAX_CONTROL_FRAME_BYTES = 32 << 20
MAX_ATTACH_PAYLOAD_BYTES = 1 << 20

TAG_STDIN = 1
TAG_STDOUT = 2
TAG_STDERR = 3
TAG_STDIN_EOF = 4
TAG_RESIZE = 5
TAG_SIGNAL = 6
TAG_EXIT = 7
TAG_ERROR = 8


def _default_store_dir() -> Path:
    if env_home := os.environ.get("WASMOS_HOME"):
        return Path(env_home)
    if sys.platform == "win32" and (local_app := os.environ.get("LOCALAPPDATA")):
        return Path(local_app) / "wasmos"
    return Path.home() / ".wasmos"


def resolve_daemon_socket(
    socket_path: Union[str, Path, None] = None,
    store_dir: Union[str, Path, None] = None,
) -> Path:
    if socket_path is not None:
        return Path(socket_path)
    if env_sock := os.environ.get("WASMOS_SOCKET"):
        return Path(env_sock)
    base = Path(store_dir) if store_dir is not None else _default_store_dir()
    return base / "wasmosd.sock"


async def _close_writer_quiet(writer: Union[asyncio.StreamWriter, None]) -> None:
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
    except BaseException:
        return
    try:
        await asyncio.shield(writer.wait_closed())
    except BaseException:
        pass


async def _write_json_frame(writer: asyncio.StreamWriter, msg: dict[str, Any]) -> None:
    payload = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    if not (1 <= len(payload) <= MAX_CONTROL_FRAME_BYTES):
        raise HostFaultError(f"control frame size {len(payload)} out of bounds", code="protocol")
    writer.write(struct.pack(">I", len(payload)) + payload)
    await writer.drain()


async def _read_json_frame(reader: asyncio.StreamReader) -> dict[str, Any]:
    try:
        hdr = await reader.readexactly(4)
    except asyncio.IncompleteReadError as exc:
        raise HostFaultError("daemon closed control connection unexpectedly", code="protocol") from exc
    (length,) = struct.unpack(">I", hdr)
    if not (1 <= length <= MAX_CONTROL_FRAME_BYTES):
        raise HostFaultError(f"invalid control frame length {length}", code="protocol")
    body = await reader.readexactly(length)
    data: dict[str, Any] = json.loads(body.decode("utf-8"))
    if data.get("status") == "error":
        code = str(data.get("code", "internal"))
        message = str(data.get("message", "daemon error"))
        raise error_from_wire(code, code, message)
    return data


async def _write_attach_frame(writer: asyncio.StreamWriter, tag: int, payload: bytes = b"") -> None:
    if len(payload) > MAX_ATTACH_PAYLOAD_BYTES:
        raise InvalidConfigError(f"attach payload {len(payload)} exceeds {MAX_ATTACH_PAYLOAD_BYTES}")
    writer.write(struct.pack(">BI", tag, len(payload)) + payload)
    await writer.drain()


async def _read_attach_frame(
    reader: asyncio.StreamReader,
) -> Union[Tuple[int, bytes], None]:
    try:
        hdr = await reader.readexactly(5)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise HostFaultError("truncated attach frame header", code="protocol") from exc
    tag, length = struct.unpack(">BI", hdr)
    if length > MAX_ATTACH_PAYLOAD_BYTES:
        raise HostFaultError(f"attach frame length {length} exceeds cap", code="protocol")
    payload = await reader.readexactly(length) if length > 0 else b""
    return tag, payload


def _encode_seed_files(
    files_list: Sequence[Tuple[str, bytes, int]],
) -> list[dict[str, Any]]:
    return [
        {
            "guest_path": path,
            "data_base64": base64.b64encode(data).decode("ascii"),
            "mode": mode,
        }
        for path, data, mode in files_list
    ]


class DaemonPreparedImage(PreparedImageBase):
    """Prepared image cached in `wasmosd` via `Request::PrepareImage`."""

    def __init__(
        self,
        host: DaemonHost,
        key: str,
        reference: Union[str, None],
        entrypoint: Sequence[str],
        cmd: Sequence[str],
        env: Sequence[str],
        working_dir: str,
    ) -> None:
        self._host = host
        self.key = key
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
        try:
            await self._host._request({"op": "release_image", "key": self.key})
        except WasmOSError:
            pass


class DaemonOs(OsInstanceBase):
    """OS instance running inside `wasmosd` with attached binary console stream."""

    def __init__(
        self,
        host: DaemonHost,
        summary: OsSummary,
        *,
        rm: bool,
        stream_output: bool,
        attach_reader: asyncio.StreamReader,
        attach_writer: asyncio.StreamWriter,
    ) -> None:
        self._host = host
        self.id = summary.id
        self._target = str(summary.id)
        self.summary = summary
        self._rm = rm
        self._stream_output = stream_output
        self._attach_reader = attach_reader
        self._attach_writer = attach_writer
        self._stdout_buf = bytearray()
        self._stderr_buf = bytearray()
        self._stdout_q: asyncio.Queue[Union[bytes, None]] = asyncio.Queue()
        self._stderr_q: asyncio.Queue[Union[bytes, None]] = asyncio.Queue()
        self._attach_exit: Union[dict[str, Any], None] = None
        self._pump_task = asyncio.create_task(self._pump_attach())
        self._closed = False

    async def _pump_attach(self) -> None:
        try:
            while True:
                item = await _read_attach_frame(self._attach_reader)
                if item is None:
                    break
                tag, payload = item
                if tag == TAG_STDOUT:
                    if self._stream_output:
                        await self._stdout_q.put(payload)
                    else:
                        self._stdout_buf.extend(payload)
                elif tag == TAG_STDERR:
                    if self._stream_output:
                        await self._stderr_q.put(payload)
                    else:
                        self._stderr_buf.extend(payload)
                elif tag == TAG_EXIT:
                    self._attach_exit = json.loads(payload.decode("utf-8"))
                    break
                elif tag == TAG_ERROR:
                    raise HostFaultError(payload.decode("utf-8", errors="replace"), code="attach")
        finally:
            self._stdout_q.put_nowait(None)
            self._stderr_q.put_nowait(None)
            await _close_writer_quiet(self._attach_writer)

    async def start(self) -> OsSummary:
        resp = await self._host._request({"op": "start", "target": self._target})
        self.summary = OsSummary.from_dict(resp["os"])
        return self.summary

    async def wait(self, *, timeout: Union[float, None] = None) -> RunResult:
        async def _do_wait() -> RunResult:
            wait_resp: Union[dict[str, Any], None] = None
            try:
                resp = await self._host._request({"op": "wait", "target": self._target})
                wait_resp = resp["result"]
            except WasmOSError:
                # If `rm=True` removed the tombstone right as `wait` raced with auto-remove,
                # fall back to `AttachExit`.
                pass
            await self._pump_task
            if wait_resp is not None:
                return RunResult(
                    os_id=int(wait_resp["id"]),
                    exit_code=int(wait_resp["exit_code"]),
                    outcome=Outcome.from_dict(wait_resp["outcome"]),
                    stdout=bytes(self._stdout_buf),
                    stderr=bytes(self._stderr_buf),
                    main_pid=int(wait_resp.get("main_pid", 1)),
                    crashes=tuple(wait_resp.get("crashes", ())),
                    main_crash=wait_resp.get("main_crash"),
                    fork_refusals=tuple(wait_resp.get("fork_refusals", ())),
                    oom_count=int(wait_resp.get("oom_count", 0)),
                )
            if self._attach_exit is not None:
                return RunResult(
                    os_id=self.id,
                    exit_code=int(self._attach_exit["exit_code"]),
                    outcome=Outcome.from_dict(self._attach_exit["outcome"]),
                    stdout=bytes(self._stdout_buf),
                    stderr=bytes(self._stderr_buf),
                )
            raise HostFaultError(f"daemon stream closed before OS {self.id} reported exit")

        try:
            if timeout is not None:
                return await asyncio.wait_for(_do_wait(), timeout=timeout)
            return await _do_wait()
        except asyncio.TimeoutError as exc:
            raise CancelledError(f"wait for OS {self.id} timed out after {timeout}s") from exc

    async def stop(self, *, grace_seconds: Union[float, None] = 5.0) -> OsSummary:
        grace_ms = None if grace_seconds is None else max(0, int(grace_seconds * 1000))
        resp = await self._host._request(
            {"op": "stop", "target": self._target, "grace_ms": grace_ms}
        )
        self.summary = OsSummary.from_dict(resp["os"])
        return self.summary

    async def kill(self) -> None:
        await self.stop(grace_seconds=None)

    async def signal(self, sig: int, *, pid: Union[int, None] = None) -> bool:
        resp = await self._host._request(
            {"op": "signal", "target": self._target, "signal": int(sig), "pid": pid}
        )
        return bool(resp.get("delivered", False))

    async def resize(self, winsize: WinSize) -> None:
        await self._host._request(
            {"op": "resize", "target": self._target, "winsize": winsize.to_dict()}
        )

    async def write_stdin(self, data: Union[bytes, str]) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        for off in range(0, len(raw), MAX_ATTACH_PAYLOAD_BYTES):
            chunk = raw[off : off + MAX_ATTACH_PAYLOAD_BYTES]
            await _write_attach_frame(self._attach_writer, TAG_STDIN, chunk)

    async def close_stdin(self) -> None:
        await _write_attach_frame(self._attach_writer, TAG_STDIN_EOF, b"")

    async def stdout_chunks(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self._stdout_q.get()
            if chunk is None:
                break
            yield chunk

    async def stderr_chunks(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self._stderr_q.get()
            if chunk is None:
                break
            yield chunk

    async def stats(self) -> dict[str, Any]:
        resp = await self._host._request({"op": "stats", "target": self._target})
        return dict(resp["stats"])

    async def events(self, *, since_seq: Union[int, None] = None) -> list[dict[str, Any]]:
        resp = await self._host._request(
            {"op": "events", "target": self._target, "since_seq": since_seq}
        )
        return list(resp["events"])

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await self._host._request({"op": "delete", "target": self._target, "force": True})
        except WasmOSError:
            pass
        if not self._pump_task.done():
            self._pump_task.cancel()
            try:
                await self._pump_task
            except (asyncio.CancelledError, Exception):
                pass
        await _close_writer_quiet(self._attach_writer)


class DaemonHost(HostBackend):
    """Pure-Python async client talking to `wasmosd` over a Unix domain socket."""

    mode: Literal["embedded", "daemon"] = "daemon"

    def __init__(self, socket_path: Path, initial_info: HostInfo) -> None:
        self.socket_path = socket_path
        self._last_info = initial_info
        self._idle_conns: list[Tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        self._closed = False

    @classmethod
    async def connect(
        cls,
        *,
        socket_path: Union[str, Path, None] = None,
        store_dir: Union[str, Path, None] = None,
        cache_dir: Union[str, Path, None] = None,
        no_cache: bool = False,
        auto_start: bool = True,
        wasmos_bin: Union[str, Path, None] = None,
    ) -> DaemonHost:
        if sys.platform == "win32":
            raise InvalidConfigError("DaemonHost requires a Unix host (Linux or macOS)")
        resolved_store = Path(store_dir).resolve() if store_dir else _default_store_dir()
        resolved_sock = resolve_daemon_socket(socket_path, resolved_store)

        try:
            rd, wr, info = await cls._open_and_ping(resolved_sock)
        except (OSError, WasmOSError) as first_err:
            if not auto_start:
                raise HostFaultError(
                    f"failed to connect to wasmosd at `{resolved_sock}`: {first_err}"
                ) from first_err
            exe = str(wasmos_bin) if wasmos_bin else shutil.which("wasmos")
            if not exe:
                raise HostFaultError(
                    f"no daemon listening at `{resolved_sock}` and `wasmos` binary was not found on PATH"
                ) from first_err
            cmd = [
                exe,
                "--store-dir",
                str(resolved_store),
                "daemon",
                "start",
                "--socket",
                str(resolved_sock),
            ]
            if no_cache:
                cmd.append("--no-cache")
            elif cache_dir is not None:
                cmd.extend(["--cache-dir", str(Path(cache_dir).resolve())])
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr_b = await proc.communicate()
            if proc.returncode != 0:
                raise HostFaultError(
                    f"`wasmos daemon start` failed: {stderr_b.decode('utf-8', errors='replace').strip()}"
                )
            rd, wr, info = await cls._open_and_ping(resolved_sock)

        host = cls(resolved_sock, info)
        host._idle_conns.append((rd, wr))
        return host

    @staticmethod
    async def _open_and_ping(
        sock: Path,
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, HostInfo]:
        rd, wr = await asyncio.open_unix_connection(str(sock))
        try:
            await _write_json_frame(wr, {"op": "ping"})
            resp = await _read_json_frame(rd)
            raw_info = resp["info"]
            ver = int(raw_info.get("protocol_version", 0))
            if ver != PROTOCOL_VERSION:
                raise HostFaultError(
                    f"daemon protocol version {ver} != client version {PROTOCOL_VERSION}",
                    code="protocol",
                )
            return rd, wr, HostInfo.from_dict(raw_info)
        except BaseException:
            await _close_writer_quiet(wr)
            raise

    async def _request(self, req: dict[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise HostFaultError("DaemonHost is closed")
        conn = self._idle_conns.pop() if self._idle_conns else None
        if conn is None:
            rd, wr, _ = await self._open_and_ping(self.socket_path)
        else:
            rd, wr = conn
        try:
            await _write_json_frame(wr, req)
            resp = await _read_json_frame(rd)
        except BaseException:
            await _close_writer_quiet(wr)
            raise
        if not self._closed:
            self._idle_conns.append((rd, wr))
        else:
            await _close_writer_quiet(wr)
        return resp

    async def info(self) -> HostInfo:
        resp = await self._request({"op": "ping"})
        self._last_info = HostInfo.from_dict(resp["info"])
        return self._last_info

    async def prepare_image(
        self,
        source: Union[str, Path, ImageSpec],
        *,
        pull_policy: PullPolicy = "missing",
        precompile_entrypoint: bool = True,
    ) -> DaemonPreparedImage:
        _ = precompile_entrypoint
        spec = self._coerce_image_spec(source, pull_policy)
        rootfs = self._image_spec_to_rootfs(spec)
        resp = await self._request({"op": "prepare_image", "rootfs": rootfs})
        img = resp["image"]
        return DaemonPreparedImage(
            self,
            key=str(img["key"]),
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

    @staticmethod
    def _image_spec_to_rootfs(spec: ImageSpec) -> dict[str, Any]:
        if spec.kind == "empty":
            return {"kind": "empty"}
        if spec.kind == "archive":
            return {
                "kind": "image",
                "reference": str(spec.archive_path),
                "pull_policy": "never",
            }
        if spec.kind == "image":
            return {
                "kind": "image",
                "reference": spec.reference or "",
                "pull_policy": spec.pull_policy,
            }
        files_norm = normalize_input_files(spec.files)
        return {
            "kind": "files",
            "files": _encode_seed_files(files_norm),
            "symlinks": [[a, b] for a, b in spec.symlinks],
        }

    def _build_create_spec(self, config: OsConfig, *, rm: bool) -> dict[str, Any]:
        image_env: list[str] = []
        image_ep: list[str] = []
        image_cmd: list[str] = []
        image_cwd: Union[str, None] = None

        if config.image is None:
            rootfs: dict[str, Any] = {"kind": "empty"}
        elif isinstance(config.image, DaemonPreparedImage):
            rootfs = {"kind": "prepared", "key": config.image.key}
            image_env = list(config.image.env)
            image_ep = list(config.image.entrypoint)
            image_cmd = list(config.image.cmd)
            image_cwd = config.image.working_dir
        elif isinstance(config.image, ImageSpec):
            rootfs = self._image_spec_to_rootfs(config.image)
            image_env = normalize_env(config.image.env)
            image_ep = list(config.image.entrypoint)
            image_cmd = list(config.image.cmd)
            image_cwd = config.image.working_dir
        elif isinstance(config.image, str):
            spec = self._coerce_image_spec(config.image, config.pull_policy)
            rootfs = self._image_spec_to_rootfs(spec)
        else:
            raise InvalidConfigError(
                "PreparedImage belongs to an embedded Host and cannot be used with DaemonHost"
            )

        merged_env = image_env + normalize_env(config.env)
        argv = list(config.argv)
        ep = config.entrypoint
        if ep is None and image_ep and not argv:
            argv = image_ep + image_cmd
        elif ep is None and image_ep and argv:
            argv = image_ep + argv
        elif not argv and image_cmd:
            argv = image_cmd

        stdin_bytes = (
            config.stdin.encode("utf-8")
            if isinstance(config.stdin, str)
            else (bytes(config.stdin) if config.stdin is not None else b"")
        )
        overlay_files = _encode_seed_files(normalize_input_files(config.files))

        return {
            "name": config.name,
            "rm": rm,
            "rootfs": rootfs,
            "files": overlay_files,
            "symlinks": [[a, b] for a, b in config.symlinks],
            "mounts": [m.to_dict() for m in config.mounts],
            "argv": argv,
            "entrypoint": ep,
            "env": merged_env,
            "cwd": config.cwd or image_cwd,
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
            "winsize": config.winsize.to_dict(),
            "stdin": list(stdin_bytes),
        }

    async def create_os(self, config: OsConfig) -> DaemonOs:
        spec = self._build_create_spec(config, rm=False)
        resp = await self._request({"op": "create", "spec": spec})
        summary = OsSummary.from_dict(resp["os"])
        target = str(summary.id)
        awr: Union[asyncio.StreamWriter, None] = None
        try:
            ard, awr = await asyncio.open_unix_connection(str(self.socket_path))
            await _write_json_frame(awr, {"op": "attach", "target": target, "replay": True})
            _ = await _read_json_frame(ard)
        except BaseException:
            await _close_writer_quiet(awr)
            try:
                await asyncio.shield(
                    self._request({"op": "delete", "target": target, "force": True})
                )
            except BaseException:
                pass
            raise
        return DaemonOs(
            self,
            summary,
            rm=False,
            stream_output=config.stream_output,
            attach_reader=ard,
            attach_writer=awr,
        )

    async def run(
        self,
        config: Union[OsConfig, None] = None,
        *,
        timeout: Union[float, None] = None,
        **kwargs: Any,
    ) -> RunResult:
        cfg = config if config is not None else OsConfig(**kwargs)
        os_inst = await self.create_os(cfg)
        try:
            await os_inst.start()
            return await os_inst.wait(timeout=timeout)
        except asyncio.CancelledError:
            await os_inst.close()
            raise
        finally:
            await os_inst.close()

    async def create_network(self, name: str) -> None:
        await self._request({"op": "create_network", "name": name})

    async def delete_network(self, name: str) -> None:
        await self._request({"op": "delete_network", "name": name})

    async def list_networks(self) -> list[str]:
        resp = await self._request({"op": "list_networks"})
        return list(resp.get("networks", ()))

    async def shutdown_daemon(self) -> None:
        await self._request({"op": "shutdown_daemon"})

    async def close(self) -> None:
        self._closed = True
        while self._idle_conns:
            _, wr = self._idle_conns.pop()
            await _close_writer_quiet(wr)
