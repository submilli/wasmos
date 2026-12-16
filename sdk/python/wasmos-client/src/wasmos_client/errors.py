"""Structured error hierarchy distinguishing guest/image faults, resource limits, and host failures."""

from __future__ import annotations


class WasmOSError(Exception):
    """Base exception raised by WasmOS SDK operations."""

    def __init__(self, message: str, *, category: str = "host_fault", code: str = "internal") -> None:
        super().__init__(message)
        self.category = category
        self.code = code
        self.message = message


class InvalidConfigError(WasmOSError):
    """Raised when a Host or OS configuration is invalid (`EINVAL`)."""

    def __init__(self, message: str, *, code: str = "invalid_config") -> None:
        super().__init__(message, category="invalid_config", code=code)


class ResourceLimitError(WasmOSError):
    """Raised when Host admission or per-OS memory/resource limits are exceeded."""

    def __init__(self, message: str, *, code: str = "resource_limit") -> None:
        super().__init__(message, category="resource_limit", code=code)


class OversubscribedError(ResourceLimitError):
    """Raised when `create_os` exceeds the Host's configured `MemoryAdmission` capacity."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="oversubscribed")


class OomKilledError(ResourceLimitError):
    """Raised by `RunResult.check()` when an OS terminated due to exceeding `memory_max`."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="oom_killed")


class ImageBootError(WasmOSError):
    """Raised when pulling, unpacking, resolving, or booting a guest image fails."""

    def __init__(self, message: str, *, code: str = "image_or_boot") -> None:
        super().__init__(message, category="guest_or_image", code=code)


class NotFoundError(WasmOSError):
    """Raised when a referenced Host, PreparedImage, OS, or virtual network does not exist."""

    def __init__(self, message: str) -> None:
        super().__init__(message, category="not_found", code="not_found")


class ConflictError(WasmOSError):
    """Raised when an operation conflicts with current lifecycle state."""

    def __init__(self, message: str) -> None:
        super().__init__(message, category="conflict", code="conflict")


class CancelledError(WasmOSError):
    """Raised when an OS run or wait operation is cancelled or times out."""

    def __init__(self, message: str = "operation cancelled") -> None:
        super().__init__(message, category="cancelled", code="cancelled")


class HostFaultError(WasmOSError):
    """Raised on internal engine/kernel/daemon failures or when an OS ends as `Faulted`."""

    def __init__(self, message: str, *, code: str = "host_fault") -> None:
        super().__init__(message, category="host_fault", code=code)


class GuestExitError(WasmOSError):
    """Raised by `RunResult.check(check_exit_code=True)` on non-zero guest exit."""

    def __init__(self, exit_code: int, message: str) -> None:
        super().__init__(message, category="guest_exit", code="non_zero_exit")
        self.exit_code = exit_code


def error_from_wire(category: str, code: str, message: str) -> WasmOSError:
    """Maps a wire error `{category, code, message}` to the corresponding typed exception."""
    if code == "oversubscribed":
        return OversubscribedError(message)
    if category == "resource_limit" or code in ("out_of_memory", "resource_limit"):
        return ResourceLimitError(message, code=code)
    if category == "invalid_config" or code == "invalid_config":
        return InvalidConfigError(message, code=code)
    if category == "guest_or_image" or code == "image_or_boot":
        return ImageBootError(message, code=code)
    if category == "not_found" or code == "not_found":
        return NotFoundError(message)
    if category == "conflict" or code == "conflict":
        return ConflictError(message)
    if category == "cancelled" or code == "cancelled":
        return CancelledError(message)
    return HostFaultError(message, code=code)
