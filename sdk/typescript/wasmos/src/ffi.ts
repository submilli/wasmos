/** Node-API bridge onto `libwasmos` via `process.dlopen` (`crates/ffi/src/napi_api.rs`). */

import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { CancelledError, HostFaultError, errorFromWire } from "@submilli/wasmos-client";
import { decodeEnvelope, encodeEnvelope } from "./envelope.js";

const EXPECTED_ABI_VERSION = 1;

interface NativeAddon {
  abiVersion(): number;
  initNotifier(cb: (reqId: number) => void): void;
  callSync(req: Buffer): Buffer;
  callAsync(reqId: number, req: Buffer): number;
  takeCompletion(reqId: number): Buffer | null;
  cancel(reqId: number, discard: boolean): number;
}

function nativeLibFilename(): string {
  if (process.platform === "darwin") return "libwasmos.dylib";
  if (process.platform === "win32") return "wasmos.dll";
  return "libwasmos.so";
}

export function findLibwasmos(explicit?: string): string {
  const candidates: string[] = [];
  if (explicit) candidates.push(path.resolve(explicit));
  if (process.env.WASMOS_FFI_LIB) candidates.push(path.resolve(process.env.WASMOS_FFI_LIB));
  if (process.env.WASMOS_LIB_PATH) candidates.push(path.resolve(process.env.WASMOS_LIB_PATH));

  const libName = nativeLibFilename();
  const here = path.dirname(fileURLToPath(import.meta.url));
  const pkgRoot = path.resolve(here, "..");

  // 1. Platform optional dependency (`@submilli/wasmos-<platform>-<arch>`) if installed.
  try {
    const req = createRequire(import.meta.url);
    const platPkg = `@submilli/wasmos-${process.platform}-${process.arch}/package.json`;
    const platDir = path.dirname(req.resolve(platPkg));
    candidates.push(path.join(platDir, libName));
  } catch {
    // Platform package not installed.
  }

  // 2. Bundled `native/` inside `wasmos` package tarball.
  candidates.push(path.join(pkgRoot, "native", libName));

  // 3. Repository build artifacts (`sdk/typescript/wasmos` -> repo root is `../../..`).
  const repoRoot = path.resolve(pkgRoot, "..", "..", "..");
  candidates.push(path.join(repoRoot, "target", "release", libName));
  candidates.push(path.join(repoRoot, "target", "debug", libName));

  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    } catch {
      // Continue searching.
    }
  }
  throw new HostFaultError(
    `could not locate ${libName} (searched: ${candidates.join(", ")}); build \`cargo build --release -p wasmos-ffi\` or set WASMOS_FFI_LIB`,
  );
}

interface PendingEntry {
  resolve: (val: { payload: Record<string, unknown>; blobs: Uint8Array[] }) => void;
  reject: (err: Error) => void;
}

export class FfiBridge {
  private static readonly instances = new Map<string, FfiBridge>();
  readonly libPath: string;
  private readonly addon: NativeAddon;
  private nextReqId = 1;
  private readonly pending = new Map<number, PendingEntry>();
  private keepAliveTimer: ReturnType<typeof setInterval> | null = null;

  static load(libPath?: string): FfiBridge {
    const resolved = findLibwasmos(libPath);
    const existing = FfiBridge.instances.get(resolved);
    if (existing) return existing;
    const bridge = new FfiBridge(resolved);
    FfiBridge.instances.set(resolved, bridge);
    return bridge;
  }

  private constructor(resolvedPath: string) {
    this.libPath = resolvedPath;
    const mod: { exports: unknown } = { exports: {} };
    process.dlopen(mod, resolvedPath);
    this.addon = mod.exports as NativeAddon;

    const ver = this.addon.abiVersion();
    if (ver !== EXPECTED_ABI_VERSION) {
      throw new HostFaultError(
        `libwasmos ABI version ${ver} does not match TypeScript SDK version ${EXPECTED_ABI_VERSION}`,
      );
    }
    this.addon.initNotifier((reqId: number) => {
      this.onComplete(reqId);
    });
  }

  private updateKeepAlive(): void {
    if (this.pending.size > 0 && this.keepAliveTimer === null) {
      this.keepAliveTimer = setInterval(() => {}, 60_000);
    } else if (this.pending.size === 0 && this.keepAliveTimer !== null) {
      clearInterval(this.keepAliveTimer);
      this.keepAliveTimer = null;
    }
  }

  private unwrapEnvelope(raw: Uint8Array): {
    payload: Record<string, unknown>;
    blobs: Uint8Array[];
  } {
    const decoded = decodeEnvelope(raw);
    if (decoded.payload.status === "error") {
      const errObj = (decoded.payload.error ?? {}) as Record<string, unknown>;
      throw errorFromWire(
        String(errObj.category ?? "host_fault"),
        String(errObj.code ?? "host_fault"),
        String(errObj.message ?? "FFI call failed"),
      );
    }
    return decoded;
  }

  callSync(
    req: Record<string, unknown>,
    blobs: readonly Uint8Array[] = [],
  ): { payload: Record<string, unknown>; blobs: Uint8Array[] } {
    const encoded = encodeEnvelope(req, blobs);
    const rawOut = this.addon.callSync(encoded);
    return this.unwrapEnvelope(rawOut);
  }

  tryCallSyncQuiet(req: Record<string, unknown>): void {
    try {
      this.callSync(req);
    } catch {
      // Best-effort cleanup.
    }
  }

  private allocReqId(): number {
    const id = this.nextReqId;
    this.nextReqId = this.nextReqId >= 0x7fff_fffe ? 1 : this.nextReqId + 1;
    return id;
  }

  private onComplete(reqId: number): void {
    const entry = this.pending.get(reqId);
    this.pending.delete(reqId);
    this.updateKeepAlive();
    const buf = this.addon.takeCompletion(reqId);
    if (!entry) return;
    if (!buf) {
      entry.reject(new HostFaultError(`missing async FFI completion for reqId=${reqId}`));
      return;
    }
    try {
      entry.resolve(this.unwrapEnvelope(buf));
    } catch (err) {
      entry.reject(err instanceof Error ? err : new HostFaultError(String(err)));
    }
  }

  async callAsync(
    req: Record<string, unknown>,
    blobs: readonly Uint8Array[] = [],
    signal?: AbortSignal,
    timeoutMs?: number,
  ): Promise<{ payload: Record<string, unknown>; blobs: Uint8Array[] }> {
    if (signal?.aborted) {
      throw new CancelledError("operation aborted");
    }
    const encoded = encodeEnvelope(req, blobs);
    const reqId = this.allocReqId();

    let timer: ReturnType<typeof setTimeout> | undefined;
    let abortHandler: (() => void) | undefined;

    const promise = new Promise<{
      payload: Record<string, unknown>;
      blobs: Uint8Array[];
    }>((resolve, reject) => {
      this.pending.set(reqId, { resolve, reject });
      this.updateKeepAlive();

      const rc = this.addon.callAsync(reqId, encoded);
      if (rc !== 0) {
        this.pending.delete(reqId);
        this.updateKeepAlive();
        const immediate = this.addon.takeCompletion(reqId);
        if (!immediate) {
          reject(new HostFaultError(`wasmos callAsync failed with rc=${rc}`));
          return;
        }
        try {
          resolve(this.unwrapEnvelope(immediate));
        } catch (err) {
          reject(err instanceof Error ? err : new HostFaultError(String(err)));
        }
        return;
      }

      if (signal) {
        abortHandler = (): void => {
          this.addon.cancel(reqId, false);
        };
        signal.addEventListener("abort", abortHandler, { once: true });
      }
      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          this.addon.cancel(reqId, false);
        }, timeoutMs);
      }
    });

    try {
      return await promise;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      if (signal && abortHandler) signal.removeEventListener("abort", abortHandler);
    }
  }
}
