"""Binary envelope codec (`[json_len: u32le][blob_count: u32le][json][blobs...]`) matching
`crates/ffi/src/envelope.rs`."""

from __future__ import annotations

import json
import struct
from typing import Any, Sequence, Tuple

from wasmos_client.errors import HostFaultError


def encode_envelope(msg: dict[str, Any], blobs: Sequence[bytes] = ()) -> bytes:
    json_bytes = json.dumps(msg, separators=(",", ":")).encode("utf-8")
    parts = [struct.pack("<II", len(json_bytes), len(blobs)), json_bytes]
    for blob in blobs:
        b = bytes(blob)
        parts.append(struct.pack("<I", len(b)))
        parts.append(b)
    return b"".join(parts)


def decode_envelope(raw: bytes) -> Tuple[dict[str, Any], list[bytes]]:
    if len(raw) < 8:
        raise HostFaultError("FFI response shorter than 8-byte envelope header")
    json_len, blob_count = struct.unpack_from("<II", raw, 0)
    json_end = 8 + json_len
    if json_end > len(raw):
        raise HostFaultError("FFI response JSON truncated")
    payload: dict[str, Any] = json.loads(raw[8:json_end].decode("utf-8"))
    cursor = json_end
    blobs: list[bytes] = []
    for _ in range(blob_count):
        if cursor + 4 > len(raw):
            raise HostFaultError("FFI response blob header truncated")
        (blen,) = struct.unpack_from("<I", raw, cursor)
        cursor += 4
        bend = cursor + blen
        if bend > len(raw):
            raise HostFaultError("FFI response blob truncated")
        blobs.append(raw[cursor:bend])
        cursor = bend
    return payload, blobs
