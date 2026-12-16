/** Binary envelope codec (`[json_len: u32le][blob_count: u32le][json][blobs...]`) matching
 *  `crates/ffi/src/envelope.rs`.
 */

import { HostFaultError } from "@submilli/wasmos-client";

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: false });

export function encodeEnvelope(
  msg: Record<string, unknown>,
  blobs: readonly Uint8Array[] = [],
): Buffer {
  const jsonBytes = UTF8_ENC.encode(JSON.stringify(msg));
  let total = 8 + jsonBytes.byteLength;
  for (const b of blobs) {
    total += 4 + b.byteLength;
  }
  const out = Buffer.allocUnsafe(total);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(0, jsonBytes.byteLength, true);
  view.setUint32(4, blobs.length, true);
  out.set(jsonBytes, 8);
  let cursor = 8 + jsonBytes.byteLength;
  for (const b of blobs) {
    view.setUint32(cursor, b.byteLength, true);
    cursor += 4;
    if (b.byteLength > 0) {
      out.set(b, cursor);
      cursor += b.byteLength;
    }
  }
  return out;
}

export function decodeEnvelope(raw: Uint8Array): {
  payload: Record<string, unknown>;
  blobs: Uint8Array[];
} {
  if (raw.byteLength < 8) {
    throw new HostFaultError("FFI response shorter than 8-byte envelope header");
  }
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const jsonLen = view.getUint32(0, true);
  const blobCount = view.getUint32(4, true);
  const jsonEnd = 8 + jsonLen;
  if (jsonEnd > raw.byteLength) {
    throw new HostFaultError("FFI response JSON truncated");
  }
  const jsonSlice = raw.subarray(8, jsonEnd);
  const payload = JSON.parse(UTF8_DEC.decode(jsonSlice)) as Record<string, unknown>;

  let cursor = jsonEnd;
  const blobs: Uint8Array[] = [];
  for (let i = 0; i < blobCount; i++) {
    if (cursor + 4 > raw.byteLength) {
      throw new HostFaultError("FFI response blob header truncated");
    }
    const blen = view.getUint32(cursor, true);
    cursor += 4;
    const bend = cursor + blen;
    if (bend > raw.byteLength) {
      throw new HostFaultError("FFI response blob truncated");
    }
    blobs.push(raw.subarray(cursor, bend));
    cursor = bend;
  }
  return { payload, blobs };
}
