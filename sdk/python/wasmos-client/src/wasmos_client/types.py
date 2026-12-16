"""Shared typed models and protocols for WasmOS embedded and daemon modes."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Literal, Mapping, Sequence, Tuple, Union

from .errors import GuestExitError, HostFaultError, OomKilledError

PullPolicy = Literal["missing", "always", "never"]
OomPolicy = Literal["kill_os", "fail"]
ConnectMode = Literal["embedded", "daemon", "auto"]


@dataclass(frozen=True)
class WinSize:
    rows: int = 24
    cols: int = 80
    xpixel: int = 0
    ypixel: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "rows": self.rows,
            "cols": self.cols,
            "xpixel": self.xpixel,
            "ypixel": self.ypixel,
        }


@dataclass(frozen=True)
class Mount:
    host_path: Union[str, Path]
    guest_path: str
    read_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host_path": str(Path(self.host_path).resolve()),
            "guest_path": self.guest_path,
            "read_only": self.read_only,
        }


@dataclass(frozen=True)
class InputFile:
    data: Union[bytes, str]
    mode: int = 0o644

    def to_bytes(self) -> bytes:
        return self.data.encode("utf-8") if isinstance(self.data, str) else bytes(self.data)


FileContent = Union[bytes, bytearray, memoryview, str, InputFile]


def normalize_input_files(
    files: Union[Mapping[str, FileContent], None],
) -> list[tuple[str, bytes, int]]:
    if not files:
        return []
    out: list[tuple[str, bytes, int]] = []
    for guest_path, raw in files.items():
        if isinstance(raw, InputFile):
            out.append((guest_path, raw.to_bytes(), raw.mode))
        elif isinstance(raw, str):
            out.append((guest_path, raw.encode("utf-8"), 0o644))
        else:
            out.append((guest_path, bytes(raw), 0o644))
    return out


def normalize_env(env: Union[Mapping[str, str], Sequence[str], None]) -> list[str]:
    if env is None:
        return []
    if isinstance(env, Mapping):
        return [f"{k}={v}" for k, v in env.items()]
    return list(env)


@dataclass(frozen=True)
class MemoryAdmission:
    kind: Literal["default", "host_share", "bytes", "unlimited"] = "default"
    percent: Union[int, None] = None
    bytes_limit: Union[int, None] = None

    @classmethod
    def default(cls) -> MemoryAdmission:
        return cls(kind="default")

    @classmethod
    def host_share(cls, percent: int = 80) -> MemoryAdmission:
        return cls(kind="host_share", percent=percent)

    @classmethod
    def bytes(cls, limit: int) -> MemoryAdmission:
        return cls(kind="bytes", bytes_limit=limit)

    @classmethod
    def unlimited(cls) -> MemoryAdmission:
        return cls(kind="unlimited")

    def to_dict(self) -> dict[str, Any]:
        if self.kind == "host_share":
            return {"kind": "host_share", "percent": int(self.percent or 80)}
        if self.kind == "bytes":
            return {"kind": "bytes", "bytes": int(self.bytes_limit or 0)}
        return {"kind": self.kind}


@dataclass(frozen=True)
class NetPolicy:
    """Network namespace and destination policy for an OS (`docs/arch.md` §12.6, §12.8)."""

    mode: Literal["none", "bridge", "host", "named"] = "none"
    network: Union[str, None] = None
    aliases: Tuple[str, ...] = ()
    allow: Tuple[str, ...] = ()
    deny: Tuple[str, ...] = ()
    publish: Tuple[str, ...] = ()
    dns: Tuple[str, ...] = ()

    @classmethod
    def deny_all(
        cls,
        *,
        allow: Sequence[str] = (),
        deny: Sequence[str] = (),
        publish: Sequence[str] = (),
        dns: Sequence[str] = (),
    ) -> NetPolicy:
        return cls(
            mode="none",
            allow=tuple(allow),
            deny=tuple(deny),
            publish=tuple(publish),
            dns=tuple(dns),
        )

    @classmethod
    def external(
        cls,
        *,
        allow: Sequence[str] = (),
        deny: Sequence[str] = (),
        publish: Sequence[str] = (),
        dns: Sequence[str] = (),
    ) -> NetPolicy:
        return cls(
            mode="bridge",
            allow=tuple(allow),
            deny=tuple(deny),
            publish=tuple(publish),
            dns=tuple(dns),
        )

    @classmethod
    def allow_all(
        cls,
        *,
        allow: Sequence[str] = (),
        deny: Sequence[str] = (),
        publish: Sequence[str] = (),
        dns: Sequence[str] = (),
    ) -> NetPolicy:
        return cls(
            mode="host",
            allow=tuple(allow),
            deny=tuple(deny),
            publish=tuple(publish),
            dns=tuple(dns),
        )

    @classmethod
    def named(
        cls,
        network: str,
        *,
        aliases: Sequence[str] = (),
        allow: Sequence[str] = (),
        deny: Sequence[str] = (),
        publish: Sequence[str] = (),
        dns: Sequence[str] = (),
    ) -> NetPolicy:
        return cls(
            mode="named",
            network=network,
            aliases=tuple(aliases),
            allow=tuple(allow),
            deny=tuple(deny),
            publish=tuple(publish),
            dns=tuple(dns),
        )

    def to_net_mode_dict(self) -> dict[str, Any]:
        if self.mode == "named":
            return {
                "mode": "named",
                "network": self.network or "",
                "aliases": list(self.aliases),
            }
        return {"mode": self.mode}


@dataclass(frozen=True)
class ImageSpec:
    """Describes an image to prepare once on a Host and reuse across OSes."""

    kind: Literal["empty", "image", "archive", "files"] = "empty"
    reference: Union[str, None] = None
    pull_policy: PullPolicy = "missing"
    archive_path: Union[Path, None] = None
    files: Mapping[str, FileContent] = field(default_factory=dict)
    symlinks: Sequence[Tuple[str, str]] = ()
    entrypoint: Sequence[str] = ()
    cmd: Sequence[str] = ()
    env: Union[Mapping[str, str], Sequence[str], None] = None
    working_dir: str = "/"

    @classmethod
    def empty(cls) -> ImageSpec:
        return cls(kind="empty")

    @classmethod
    def from_reference(cls, reference: str, *, pull_policy: PullPolicy = "missing") -> ImageSpec:
        return cls(kind="image", reference=reference, pull_policy=pull_policy)

    @classmethod
    def from_archive(cls, path: Union[str, Path]) -> ImageSpec:
        return cls(kind="archive", archive_path=Path(path).resolve())

    @classmethod
    def from_files(
        cls,
        files: Mapping[str, FileContent],
        *,
        symlinks: Sequence[Tuple[str, str]] = (),
        entrypoint: Sequence[str] = (),
        cmd: Sequence[str] = (),
        env: Union[Mapping[str, str], Sequence[str], None] = None,
        working_dir: str = "/",
    ) -> ImageSpec:
        return cls(
            kind="files",
            files=files,
            symlinks=list(symlinks),
            entrypoint=list(entrypoint),
            cmd=list(cmd),
            env=env,
            working_dir=working_dir,
        )


@dataclass(frozen=True)
class Outcome:
    kind: Literal["exited", "signaled", "oom_killed", "deadlocked", "faulted", "shutdown"]
    code: Union[int, None] = None
    signal: Union[int, None] = None
    diagnosis: Union[str, None] = None
    reason: Union[str, None] = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Outcome:
        return cls(
            kind=raw["kind"],
            code=raw.get("code"),
            signal=raw.get("signal"),
            diagnosis=raw.get("diagnosis"),
            reason=raw.get("reason"),
        )


@dataclass(frozen=True)
class RunResult:
    os_id: int
    exit_code: int
    outcome: Outcome
    stdout: bytes
    stderr: bytes
    main_pid: int = 1
    crashes: Tuple[str, ...] = ()
    main_crash: Union[str, None] = None
    fork_refusals: Tuple[str, ...] = ()
    oom_count: int = 0

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return self.outcome.kind == "exited" and self.exit_code == 0

    @property
    def is_guest_exit(self) -> bool:
        return self.outcome.kind in ("exited", "signaled", "deadlocked")

    @property
    def is_resource_limit(self) -> bool:
        return self.outcome.kind == "oom_killed" or self.oom_count > 0

    @property
    def is_host_fault(self) -> bool:
        return self.outcome.kind == "faulted"

    @property
    def is_cancelled(self) -> bool:
        return self.outcome.kind == "shutdown"

    def check(self, *, check_exit_code: bool = False) -> RunResult:
        """Raises `HostFaultError` on `faulted`, `OomKilledError` on `oom_killed`, and optionally
        `GuestExitError` on non-zero guest termination."""
        if self.outcome.kind == "faulted":
            raise HostFaultError(self.outcome.reason or "OS faulted")
        if self.outcome.kind == "oom_killed":
            raise OomKilledError(self.outcome.diagnosis or "OS exceeded memory_max")
        if check_exit_code and not self.ok:
            raise GuestExitError(
                self.exit_code,
                f"OS ended with {self.outcome.kind} (exit_code={self.exit_code})",
            )
        return self


@dataclass(frozen=True)
class HostInfo:
    package_version: str
    workers: int
    task_size: int
    admission_capacity: Union[int, None]
    admitted_memory: int
    os_count: int
    network_count: int
    warnings: Tuple[str, ...] = ()
    live_address_spaces: int = 0
    committed_address_space_bytes: int = 0
    module_cache_entries: int = 0
    module_cache_bytes: int = 0
    module_cache_hits: int = 0
    module_cache_misses: int = 0

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> HostInfo:
        return cls(
            package_version=str(raw.get("package_version", "")),
            workers=int(raw.get("workers", 0)),
            task_size=int(raw.get("task_size", 0)),
            admission_capacity=raw.get("admission_capacity"),
            admitted_memory=int(raw.get("admitted_memory", 0)),
            os_count=int(raw.get("os_count", 0)),
            network_count=int(raw.get("network_count", 0)),
            warnings=tuple(raw.get("warnings", ())),
            live_address_spaces=int(raw.get("live_address_spaces", 0)),
            committed_address_space_bytes=int(raw.get("committed_address_space_bytes", 0)),
            module_cache_entries=int(raw.get("module_cache_entries", 0)),
            module_cache_bytes=int(raw.get("module_cache_bytes", 0)),
            module_cache_hits=int(raw.get("module_cache_hits", 0)),
            module_cache_misses=int(raw.get("module_cache_misses", 0)),
        )


@dataclass(frozen=True)
class OsSummary:
    id: int
    name: Union[str, None]
    state: str
    vcpus: int
    memory_max: int
    memory_used: int
    hostname: str
    argv: Tuple[str, ...]
    exit_code: Union[int, None] = None
    outcome: Union[Outcome, None] = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> OsSummary:
        outcome_raw = raw.get("outcome")
        return cls(
            id=int(raw["id"]),
            name=raw.get("name"),
            state=str(raw["state"]),
            vcpus=int(raw["vcpus"]),
            memory_max=int(raw["memory_max"]),
            memory_used=int(raw["memory_used"]),
            hostname=str(raw["hostname"]),
            argv=tuple(raw.get("argv", ())),
            exit_code=raw.get("exit_code"),
            outcome=Outcome.from_dict(outcome_raw) if outcome_raw else None,
        )


@dataclass
class OsConfig:
    """Configuration for one isolated guest OS instance."""

    image: Union[PreparedImageBase, str, ImageSpec, None] = None
    argv: Sequence[str] = ()
    entrypoint: Union[str, None] = None
    env: Union[Mapping[str, str], Sequence[str], None] = None
    cwd: Union[str, None] = None
    files: Union[Mapping[str, FileContent], None] = None
    symlinks: Sequence[Tuple[str, str]] = ()
    mounts: Sequence[Mount] = ()
    stdin: Union[bytes, str, None] = None
    open_stdin: bool = False
    stream_output: bool = False
    init: bool = False
    vcpus: int = 1
    memory_max: int = 512 << 20
    oom_policy: OomPolicy = "kill_os"
    max_vmas: int = 65_536
    pids_max: int = 4_096
    hostname: str = "wasmos"
    machine: str = "wasm64"
    net: NetPolicy = field(default_factory=NetPolicy.deny_all)
    tty: bool = False
    raw_tty: bool = False
    winsize: WinSize = field(default_factory=WinSize)
    name: Union[str, None] = None
    pull_policy: PullPolicy = "missing"


class PreparedImageBase(ABC):
    """Handle to an unpacked immutable rootfs image prepared on a Host."""

    reference: Union[str, None]
    entrypoint: Tuple[str, ...]
    cmd: Tuple[str, ...]
    env: Tuple[str, ...]
    working_dir: str

    @abstractmethod
    async def close(self) -> None: ...

    async def __aenter__(self) -> PreparedImageBase:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


class OsInstanceBase(ABC):
    """Handle to a created or running OS supporting streaming I/O, signals, stats, and wait."""

    id: int

    @abstractmethod
    async def start(self) -> OsSummary: ...

    @abstractmethod
    async def wait(self, *, timeout: Union[float, None] = None) -> RunResult: ...

    @abstractmethod
    async def stop(self, *, grace_seconds: Union[float, None] = 5.0) -> OsSummary: ...

    @abstractmethod
    async def kill(self) -> None: ...

    @abstractmethod
    async def signal(self, sig: int, *, pid: Union[int, None] = None) -> bool: ...

    @abstractmethod
    async def resize(self, winsize: WinSize) -> None: ...

    @abstractmethod
    async def write_stdin(self, data: Union[bytes, str]) -> None: ...

    @abstractmethod
    async def close_stdin(self) -> None: ...

    @abstractmethod
    def stdout_chunks(self) -> AsyncIterator[bytes]: ...

    @abstractmethod
    def stderr_chunks(self) -> AsyncIterator[bytes]: ...

    @abstractmethod
    async def stats(self) -> dict[str, Any]: ...

    @abstractmethod
    async def events(self, *, since_seq: Union[int, None] = None) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def close(self) -> None: ...

    async def __aenter__(self) -> OsInstanceBase:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


class HostBackend(ABC):
    """Common async Host interface implemented by both `EmbeddedHost` and `DaemonHost`."""

    mode: Literal["embedded", "daemon"]

    @abstractmethod
    async def info(self) -> HostInfo: ...

    @abstractmethod
    async def prepare_image(
        self,
        source: Union[str, Path, ImageSpec],
        *,
        pull_policy: PullPolicy = "missing",
        precompile_entrypoint: bool = True,
    ) -> PreparedImageBase: ...

    @abstractmethod
    async def create_os(self, config: OsConfig) -> OsInstanceBase: ...

    @abstractmethod
    async def run(
        self,
        config: Union[OsConfig, None] = None,
        *,
        timeout: Union[float, None] = None,
        **kwargs: Any,
    ) -> RunResult: ...

    @abstractmethod
    async def create_network(self, name: str) -> None: ...

    @abstractmethod
    async def delete_network(self, name: str) -> None: ...

    @abstractmethod
    async def list_networks(self) -> list[str]: ...

    @abstractmethod
    async def close(self) -> None: ...

    async def __aenter__(self) -> HostBackend:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()
