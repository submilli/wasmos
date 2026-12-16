/** `@submilli/wasmos`: Embed WasmOS in Node.js and TypeScript applications (`mode: "embedded"`
 *  default via `libwasmos` FFI, or `mode: "daemon"` via `@submilli/wasmos-client`).
 */

import * as fs from "node:fs";

import {
  type ConnectMode,
  type DaemonConnectOptions,
  DaemonHost,
  type HostBackend,
  InvalidConfigError,
  resolveDaemonSocket,
} from "@submilli/wasmos-client";

import { EmbeddedHost, type EmbeddedHostOptions } from "./embedded.js";

export * from "@submilli/wasmos-client";
export {
  type EmbeddedHostOptions,
  EmbeddedHost,
  EmbeddedOs,
  EmbeddedPreparedImage,
} from "./embedded.js";
export { findLibwasmos } from "./ffi.js";

export interface WasmOSConnectOptions extends EmbeddedHostOptions {
  /** Execution mode: `"embedded"` (default, in-process via `libwasmos` FFI), `"daemon"`, or `"auto"`. */
  mode?: ConnectMode;
  /** Optional `wasmosd` Unix socket path when using `"daemon"` or `"auto"` mode. */
  socketPath?: string;
  /** Automatically spawn `wasmos daemon start` in `"daemon"` mode when not listening (default `true`). */
  autoStartDaemon?: boolean;
  /** Optional explicit path to the `wasmos` CLI binary for `"daemon"` auto-start. */
  wasmosBin?: string;
}

export class WasmOS {
  /** Connects to an in-process embedded WasmOS `Host` (`mode: "embedded"`, the default) or to a
   *  local `wasmosd` daemon (`mode: "daemon"` / `"auto"`).
   */
  static async connect(opts?: WasmOSConnectOptions): Promise<HostBackend> {
    const mode: ConnectMode = opts?.mode ?? "embedded";
    if (mode === "embedded") {
      return await EmbeddedHost.create(opts);
    }
    if (mode === "daemon") {
      return await DaemonHost.connect({
        socketPath: opts?.socketPath,
        storeDir: opts?.storeDir,
        cacheDir: opts?.cacheDir,
        noCache: opts?.noCache,
        autoStart: opts?.autoStartDaemon ?? true,
        wasmosBin: opts?.wasmosBin,
      });
    }
    if (mode === "auto") {
      const sock = resolveDaemonSocket(opts?.socketPath, opts?.storeDir);
      if (fs.existsSync(sock)) {
        try {
          return await DaemonHost.connect({
            socketPath: sock,
            storeDir: opts?.storeDir,
            cacheDir: opts?.cacheDir,
            noCache: opts?.noCache,
            autoStart: false,
          });
        } catch {
          // Fall back to embedded Host.
        }
      }
      return await EmbeddedHost.create(opts);
    }
    throw new InvalidConfigError(
      `unsupported mode "${String(mode)}" (expected "embedded", "daemon", or "auto")`,
    );
  }

  static async embedded(opts?: EmbeddedHostOptions): Promise<EmbeddedHost> {
    return await EmbeddedHost.create(opts);
  }

  static async daemon(opts?: DaemonConnectOptions): Promise<DaemonHost> {
    return await DaemonHost.connect(opts);
  }
}
