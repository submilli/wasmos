/** Pure TypeScript async Unix-socket client for `wasmosd` (`docs/arch.md` §13.5). */

import * as childProcess from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import {
  CancelledError,
  HostFaultError,
  InvalidConfigError,
  WasmOSError,
  errorFromWire,
} from "./errors.js";
import {
  type HostBackend,
  type HostInfo,
  ImageSpec,
  type NormalizedFile,
  type OsConfig,
  type OsInstance,
  type OsSummary,
  type PrepareImageOptions,
  type PreparedImage,
  type PullPolicy,
  RunResult,
  type WaitOptions,
  type WinSize,
  mountToWire,
  normalizeEnv,
  normalizeInputFiles,
  parseHostInfo,
  parseOsSummary,
  parseOutcome,
  toUtf8Bytes,
  winSizeToWire,
} from "./types.js";

const PROTOCOL_VERSION = 1;
const MAX_CONTROL_FRAME_BYTES = 32 << 20;
const MAX_ATTACH_PAYLOAD_BYTES = 1 << 20;

const TAG_STDIN = 1;
const TAG_STDOUT = 2;
const TAG_STDERR = 3;
const TAG_STDIN_EOF = 4;
const TAG_EXIT = 7;
const TAG_ERROR = 8;

const UTF8_DEC = new TextDecoder("utf-8", { fatal: false });

export function defaultStoreDir(): string {
  if (process.env.WASMOS_HOME) return process.env.WASMOS_HOME;
  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    return path.join(process.env.LOCALAPPDATA, "wasmos");
  }
  return path.join(os.homedir(), ".wasmos");
}

export function resolveDaemonSocket(socketPath?: string, storeDir?: string): string {
  if (socketPath) return path.resolve(socketPath);
  if (process.env.WASMOS_SOCKET) return path.resolve(process.env.WASMOS_SOCKET);
  const base = storeDir ? path.resolve(storeDir) : defaultStoreDir();
  return path.join(base, "wasmosd.sock");
}

class SocketReader {
  private readonly sock: net.Socket;
  private chunks: Buffer[] = [];
  private totalBytes = 0;
  private ended = false;
  private fatalErr: Error | null = null;
  private waiter: (() => void) | null = null;

  constructor(sock: net.Socket) {
    this.sock = sock;
    sock.on("data", (chunk: Uint8Array) => {
      const buf = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      this.chunks.push(buf);
      this.totalBytes += buf.length;
      this.wake();
    });
    sock.on("end", () => {
      this.ended = true;
      this.wake();
    });
    sock.on("close", () => {
      this.ended = true;
      this.wake();
    });
    sock.on("error", (err: Error) => {
      this.fatalErr = err;
      this.ended = true;
      this.wake();
    });
  }

  private wake(): void {
    const w = this.waiter;
    this.waiter = null;
    if (w) w();
  }

  async readExact(n: number, allowCleanEof = false): Promise<Buffer | null> {
    while (this.totalBytes < n) {
      if (this.fatalErr) {
        throw new HostFaultError(`daemon socket I/O error: ${this.fatalErr.message}`);
      }
      if (this.ended) {
        if (allowCleanEof && this.totalBytes === 0) return null;
        throw new HostFaultError("daemon closed connection unexpectedly", "protocol");
      }
      await new Promise<void>((resolve) => {
        this.waiter = resolve;
      });
    }
    if (n === 0) return Buffer.alloc(0);
    const out = Buffer.allocUnsafe(n);
    let copied = 0;
    while (copied < n && this.chunks.length > 0) {
      const head = this.chunks[0]!;
      const take = Math.min(head.length, n - copied);
      out.set(head.subarray(0, take), copied);
      copied += take;
      if (take === head.length) {
        this.chunks.shift();
      } else {
        this.chunks[0] = Buffer.from(head.subarray(take));
      }
    }
    this.totalBytes -= n;
    return out;
  }

  async writeAll(buf: Uint8Array): Promise<void> {
    if (this.fatalErr) {
      throw new HostFaultError(`daemon socket error: ${this.fatalErr.message}`);
    }
    const ok = this.sock.write(buf);
    if (!ok) {
      await new Promise<void>((resolve, reject) => {
        this.sock.once("drain", resolve);
        this.sock.once("error", reject);
      });
    }
  }

  close(): void {
    this.sock.destroy();
  }
}

async function openUnixSocket(sockPath: string): Promise<SocketReader> {
  return await new Promise<SocketReader>((resolve, reject) => {
    const sock = net.createConnection(sockPath);
    const onErr = (err: Error): void => {
      sock.destroy();
      reject(err);
    };
    sock.once("error", onErr);
    sock.once("connect", () => {
      sock.removeListener("error", onErr as (...args: never[]) => void);
      resolve(new SocketReader(sock));
    });
  });
}

async function writeJsonFrame(conn: SocketReader, msg: Record<string, unknown>): Promise<void> {
  const payload = Buffer.from(JSON.stringify(msg), "utf8");
  if (payload.length < 1 || payload.length > MAX_CONTROL_FRAME_BYTES) {
    throw new HostFaultError(`control frame size ${payload.length} out of bounds`, "protocol");
  }
  const frame = Buffer.allocUnsafe(4 + payload.length);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(0, payload.length, false);
  frame.set(payload, 4);
  await conn.writeAll(frame);
}

async function readJsonFrame(conn: SocketReader): Promise<Record<string, unknown>> {
  const hdr = await conn.readExact(4, false);
  if (!hdr) throw new HostFaultError("daemon closed control socket", "protocol");
  const view = new DataView(hdr.buffer, hdr.byteOffset, 4);
  const len = view.getUint32(0, false);
  if (len < 1 || len > MAX_CONTROL_FRAME_BYTES) {
    throw new HostFaultError(`invalid control frame length ${len}`, "protocol");
  }
  const body = await conn.readExact(len, false);
  if (!body) throw new HostFaultError("truncated control frame body", "protocol");
  const parsed = JSON.parse(UTF8_DEC.decode(body)) as Record<string, unknown>;
  if (parsed.status === "error") {
    const code = String(parsed.code ?? "internal");
    const message = String(parsed.message ?? "daemon error");
    throw errorFromWire(code, code, message);
  }
  return parsed;
}

async function writeAttachFrame(conn: SocketReader, tag: number, payload: Uint8Array): Promise<void> {
  if (payload.byteLength > MAX_ATTACH_PAYLOAD_BYTES) {
    throw new InvalidConfigError(`attach payload ${payload.byteLength} exceeds cap`);
  }
  const frame = Buffer.allocUnsafe(5 + payload.byteLength);
  frame[0] = tag;
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  view.setUint32(1, payload.byteLength, false);
  if (payload.byteLength > 0) {
    frame.set(payload, 5);
  }
  await conn.writeAll(frame);
}

async function readAttachFrame(
  conn: SocketReader,
): Promise<{ tag: number; payload: Uint8Array } | null> {
  const hdr = await conn.readExact(5, true);
  if (!hdr) return null;
  const tag = hdr[0]!;
  const view = new DataView(hdr.buffer, hdr.byteOffset, 5);
  const len = view.getUint32(1, false);
  if (len > MAX_ATTACH_PAYLOAD_BYTES) {
    throw new HostFaultError(`attach frame length ${len} exceeds cap`, "protocol");
  }
  const payload = len > 0 ? await conn.readExact(len, false) : Buffer.alloc(0);
  return { tag, payload: payload ?? Buffer.alloc(0) };
}

function encodeSeedFiles(files: readonly NormalizedFile[]): Array<Record<string, unknown>> {
  return files.map((f) => ({
    guest_path: f.guestPath,
    data_base64: Buffer.from(f.data).toString("base64"),
    mode: f.mode,
  }));
}

class AsyncByteQueue {
  private items: Array<Uint8Array | null> = [];
  private waiters: Array<(val: Uint8Array | null) => void> = [];

  push(chunk: Uint8Array | null): void {
    const w = this.waiters.shift();
    if (w) {
      w(chunk);
    } else {
      this.items.push(chunk);
    }
  }

  async nextChunk(): Promise<Uint8Array | null> {
    if (this.items.length > 0) {
      return this.items.shift() ?? null;
    }
    return await new Promise<Uint8Array | null>((resolve) => {
      this.waiters.push(resolve);
    });
  }
}

export class DaemonPreparedImage implements PreparedImage {
  readonly key: string;
  readonly reference: string | null;
  readonly entrypoint: readonly string[];
  readonly cmd: readonly string[];
  readonly env: readonly string[];
  readonly workingDir: string;
  private readonly host: DaemonHost;
  private closed = false;

  constructor(
    host: DaemonHost,
    params: {
      key: string;
      reference: string | null;
      entrypoint: readonly string[];
      cmd: readonly string[];
      env: readonly string[];
      workingDir: string;
    },
  ) {
    this.host = host;
    this.key = params.key;
    this.reference = params.reference;
    this.entrypoint = params.entrypoint;
    this.cmd = params.cmd;
    this.env = params.env;
    this.workingDir = params.workingDir;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.host._request({ op: "release_image", key: this.key });
    } catch {
      // Ignore release errors if daemon already stopped.
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class DaemonOs implements OsInstance {
  readonly id: number;
  summary: OsSummary;
  private readonly host: DaemonHost;
  private readonly target: string;
  private readonly streamOutput: boolean;
  private readonly attachConn: SocketReader;
  private readonly stdoutParts: Uint8Array[] = [];
  private readonly stderrParts: Uint8Array[] = [];
  private readonly stdoutQueue = new AsyncByteQueue();
  private readonly stderrQueue = new AsyncByteQueue();
  private attachExit: Record<string, unknown> | null = null;
  private readonly pumpPromise: Promise<void>;
  private closed = false;

  constructor(
    host: DaemonHost,
    summary: OsSummary,
    streamOutput: boolean,
    attachConn: SocketReader,
  ) {
    this.host = host;
    this.id = summary.id;
    this.target = String(summary.id);
    this.summary = summary;
    this.streamOutput = streamOutput;
    this.attachConn = attachConn;
    this.pumpPromise = this.pumpAttach();
  }

  private async pumpAttach(): Promise<void> {
    try {
      for (;;) {
        const frame = await readAttachFrame(this.attachConn);
        if (!frame) break;
        if (frame.tag === TAG_STDOUT) {
          if (this.streamOutput) {
            this.stdoutQueue.push(frame.payload);
          } else {
            this.stdoutParts.push(frame.payload);
          }
        } else if (frame.tag === TAG_STDERR) {
          if (this.streamOutput) {
            this.stderrQueue.push(frame.payload);
          } else {
            this.stderrParts.push(frame.payload);
          }
        } else if (frame.tag === TAG_EXIT) {
          this.attachExit = JSON.parse(UTF8_DEC.decode(frame.payload)) as Record<string, unknown>;
          break;
        } else if (frame.tag === TAG_ERROR) {
          break;
        }
      }
    } catch {
      // Stream detached or closed during OS delete.
    } finally {
      this.stdoutQueue.push(null);
      this.stderrQueue.push(null);
      this.attachConn.close();
    }
  }

  async start(): Promise<OsSummary> {
    const resp = await this.host._request({ op: "start", target: this.target });
    this.summary = parseOsSummary(resp.os as Record<string, unknown>);
    return this.summary;
  }

  async wait(opts?: WaitOptions): Promise<RunResult> {
    const doWait = async (): Promise<RunResult> => {
      let waitRes: Record<string, unknown> | null = null;
      try {
        const resp = await this.host._request({ op: "wait", target: this.target });
        waitRes = resp.result as Record<string, unknown>;
      } catch {
        // Fallback to attachExit if tombstone was deleted.
      }
      await this.pumpPromise;
      const stdout = Buffer.concat(this.stdoutParts);
      const stderr = Buffer.concat(this.stderrParts);
      if (waitRes) {
        return new RunResult({
          osId: Number(waitRes.id),
          exitCode: Number(waitRes.exit_code),
          outcome: parseOutcome(waitRes.outcome as Record<string, unknown>),
          stdout,
          stderr,
          mainPid: Number(waitRes.main_pid ?? 1),
          crashes: Array.isArray(waitRes.crashes) ? waitRes.crashes.map(String) : [],
          mainCrash: waitRes.main_crash ? String(waitRes.main_crash) : null,
          forkRefusals: Array.isArray(waitRes.fork_refusals)
            ? waitRes.fork_refusals.map(String)
            : [],
          oomCount: Number(waitRes.oom_count ?? 0),
        });
      }
      if (this.attachExit) {
        return new RunResult({
          osId: this.id,
          exitCode: Number(this.attachExit.exit_code),
          outcome: parseOutcome(this.attachExit.outcome as Record<string, unknown>),
          stdout,
          stderr,
        });
      }
      throw new HostFaultError(`daemon stream closed before OS ${this.id} reported exit`);
    };

    return await raceAbortAndTimeout(doWait(), opts?.signal, opts?.timeoutMs);
  }

  async stop(graceMs: number | null = 5_000): Promise<OsSummary> {
    const resp = await this.host._request({
      op: "stop",
      target: this.target,
      grace_ms: graceMs === null ? null : Math.max(0, Math.trunc(graceMs)),
    });
    this.summary = parseOsSummary(resp.os as Record<string, unknown>);
    return this.summary;
  }

  async kill(): Promise<void> {
    await this.stop(null);
  }

  async signal(sig: number, pid?: number): Promise<boolean> {
    const resp = await this.host._request({
      op: "signal",
      target: this.target,
      signal: sig,
      pid: pid ?? null,
    });
    return Boolean(resp.delivered);
  }

  async resize(winsize: WinSize): Promise<void> {
    await this.host._request({
      op: "resize",
      target: this.target,
      winsize: winSizeToWire(winsize),
    });
  }

  async writeStdin(data: Uint8Array | string): Promise<void> {
    const bytes = toUtf8Bytes(data);
    for (let off = 0; off < bytes.byteLength; off += MAX_ATTACH_PAYLOAD_BYTES) {
      const slice = bytes.subarray(off, Math.min(bytes.byteLength, off + MAX_ATTACH_PAYLOAD_BYTES));
      await writeAttachFrame(this.attachConn, TAG_STDIN, slice);
    }
  }

  async closeStdin(): Promise<void> {
    await writeAttachFrame(this.attachConn, TAG_STDIN_EOF, new Uint8Array(0));
  }

  async *stdoutChunks(): AsyncIterable<Uint8Array> {
    for (;;) {
      const chunk = await this.stdoutQueue.nextChunk();
      if (!chunk) break;
      yield chunk;
    }
  }

  async *stderrChunks(): AsyncIterable<Uint8Array> {
    for (;;) {
      const chunk = await this.stderrQueue.nextChunk();
      if (!chunk) break;
      yield chunk;
    }
  }

  async stats(): Promise<Record<string, unknown>> {
    const resp = await this.host._request({ op: "stats", target: this.target });
    return (resp.stats ?? {}) as Record<string, unknown>;
  }

  async events(sinceSeq?: number): Promise<Array<Record<string, unknown>>> {
    const resp = await this.host._request({
      op: "events",
      target: this.target,
      since_seq: sinceSeq ?? null,
    });
    return (resp.events ?? []) as Array<Record<string, unknown>>;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.host._request({ op: "delete", target: this.target, force: true });
    } catch {
      // Already deleted or daemon closed.
    }
    this.attachConn.close();
    await this.pumpPromise;
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export async function raceAbortAndTimeout<T>(
  work: Promise<T>,
  signal?: AbortSignal,
  timeoutMs?: number,
  onCancel?: () => void,
): Promise<T> {
  if (signal?.aborted) {
    if (onCancel) onCancel();
    throw new CancelledError("operation aborted");
  }
  if (!signal && timeoutMs === undefined) {
    return await work;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  let abortHandler: (() => void) | undefined;

  const cancelPromise = new Promise<never>((_, reject) => {
    if (signal) {
      abortHandler = (): void => {
        if (onCancel) onCancel();
        reject(new CancelledError("operation aborted"));
      };
      signal.addEventListener("abort", abortHandler, { once: true });
    }
    if (timeoutMs !== undefined) {
      timer = setTimeout(() => {
        if (onCancel) onCancel();
        reject(new CancelledError(`operation timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    }
  });

  try {
    return await Promise.race([work, cancelPromise]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (signal && abortHandler) signal.removeEventListener("abort", abortHandler);
  }
}

export interface DaemonConnectOptions {
  socketPath?: string;
  storeDir?: string;
  cacheDir?: string;
  noCache?: boolean;
  autoStart?: boolean;
  wasmosBin?: string;
}

export class DaemonHost implements HostBackend {
  readonly mode = "daemon" as const;
  readonly socketPath: string;
  private idleConns: SocketReader[] = [];
  private closed = false;

  private constructor(socketPath: string) {
    this.socketPath = socketPath;
  }

  static async connect(opts?: DaemonConnectOptions): Promise<DaemonHost> {
    if (process.platform === "win32") {
      throw new InvalidConfigError("DaemonHost requires a Unix host (Linux or macOS)");
    }
    const storeDir = opts?.storeDir ? path.resolve(opts.storeDir) : defaultStoreDir();
    const sockPath = resolveDaemonSocket(opts?.socketPath, storeDir);
    const autoStart = opts?.autoStart ?? true;

    let initial: SocketReader;
    try {
      initial = await DaemonHost.openAndPing(sockPath);
    } catch (firstErr) {
      if (!autoStart) {
        const msg = firstErr instanceof Error ? firstErr.message : String(firstErr);
        throw new HostFaultError(`failed to connect to wasmosd at ${sockPath}: ${msg}`);
      }
      await DaemonHost.spawnDaemonStart(sockPath, storeDir, opts);
      initial = await DaemonHost.openAndPing(sockPath);
    }
    const host = new DaemonHost(sockPath);
    host.idleConns.push(initial);
    return host;
  }

  private static async spawnDaemonStart(
    sockPath: string,
    storeDir: string,
    opts?: DaemonConnectOptions,
  ): Promise<void> {
    const exe = opts?.wasmosBin ?? "wasmos";
    const args = ["--store-dir", storeDir, "daemon", "start", "--socket", sockPath];
    if (opts?.noCache) {
      args.push("--no-cache");
    } else if (opts?.cacheDir) {
      args.push("--cache-dir", path.resolve(opts.cacheDir));
    }
    await new Promise<void>((resolve, reject) => {
      const child = childProcess.spawn(exe, args, { stdio: "pipe" });
      const errParts: Uint8Array[] = [];
      child.stderr?.on("data", (c: Uint8Array) => errParts.push(c));
      child.on("error", (err: Error) => {
        reject(new HostFaultError(`failed to spawn ${exe} daemon start: ${err.message}`));
      });
      child.on("close", (code: number | null) => {
        if (code === 0) {
          resolve();
        } else {
          const stderr = UTF8_DEC.decode(Buffer.concat(errParts)).trim();
          reject(new HostFaultError(`wasmos daemon start exited with ${code}: ${stderr}`));
        }
      });
    });
  }

  private static async openAndPing(sockPath: string): Promise<SocketReader> {
    const conn = await openUnixSocket(sockPath);
    try {
      await writeJsonFrame(conn, { op: "ping" });
      const resp = await readJsonFrame(conn);
      const info = (resp.info ?? {}) as Record<string, unknown>;
      const ver = Number(info.protocol_version ?? 0);
      if (ver !== PROTOCOL_VERSION) {
        throw new HostFaultError(
          `daemon protocol version ${ver} != client version ${PROTOCOL_VERSION}`,
          "protocol",
        );
      }
      return conn;
    } catch (err) {
      conn.close();
      throw err;
    }
  }

  /** @internal */
  async _request(req: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new HostFaultError("DaemonHost is closed");
    const conn = this.idleConns.pop() ?? (await DaemonHost.openAndPing(this.socketPath));
    try {
      await writeJsonFrame(conn, req);
      const resp = await readJsonFrame(conn);
      if (!this.closed) {
        this.idleConns.push(conn);
      } else {
        conn.close();
      }
      return resp;
    } catch (err) {
      conn.close();
      throw err;
    }
  }

  async info(): Promise<HostInfo> {
    const resp = await this._request({ op: "ping" });
    return parseHostInfo((resp.info ?? {}) as Record<string, unknown>);
  }

  private coerceImageSpec(source: string | ImageSpec, pullPolicy: PullPolicy): ImageSpec {
    if (source instanceof ImageSpec) return source;
    try {
      if (fs.existsSync(source) && fs.statSync(source).isFile()) {
        return ImageSpec.fromArchive(source);
      }
    } catch {
      // Not a local file path.
    }
    return ImageSpec.fromReference(source, pullPolicy);
  }

  private imageSpecToRootfs(spec: ImageSpec): Record<string, unknown> {
    if (spec.kind === "empty") return { kind: "empty" };
    if (spec.kind === "archive") {
      return { kind: "image", reference: spec.archivePath, pull_policy: "never" };
    }
    if (spec.kind === "image") {
      return { kind: "image", reference: spec.reference ?? "", pull_policy: spec.pullPolicy };
    }
    return {
      kind: "files",
      files: encodeSeedFiles(normalizeInputFiles(spec.files)),
      symlinks: spec.symlinks.map(([a, b]) => [a, b]),
    };
  }

  async prepareImage(
    source: string | ImageSpec,
    opts?: PrepareImageOptions,
  ): Promise<DaemonPreparedImage> {
    const spec = this.coerceImageSpec(source, opts?.pullPolicy ?? "missing");
    const rootfs = this.imageSpecToRootfs(spec);
    const resp = await this._request({ op: "prepare_image", rootfs });
    const img = resp.image as Record<string, unknown>;
    return new DaemonPreparedImage(this, {
      key: String(img.key),
      reference: img.reference ? String(img.reference) : null,
      entrypoint: Array.isArray(img.entrypoint) ? img.entrypoint.map(String) : [],
      cmd: Array.isArray(img.cmd) ? img.cmd.map(String) : [],
      env: Array.isArray(img.env) ? img.env.map(String) : [],
      workingDir: String(img.working_dir ?? "/"),
    });
  }

  private buildCreateSpec(config: OsConfig): Record<string, unknown> {
    let rootfs: Record<string, unknown>;
    let imgEnv: string[] = [];
    let imgEp: string[] = [];
    let imgCmd: string[] = [];
    let imgCwd: string | undefined;

    if (!config.image) {
      rootfs = { kind: "empty" };
    } else if (config.image instanceof DaemonPreparedImage) {
      rootfs = { kind: "prepared", key: config.image.key };
      imgEnv = [...config.image.env];
      imgEp = [...config.image.entrypoint];
      imgCmd = [...config.image.cmd];
      imgCwd = config.image.workingDir;
    } else if (config.image instanceof ImageSpec) {
      rootfs = this.imageSpecToRootfs(config.image);
      imgEnv = normalizeEnv(config.image.env);
      imgEp = [...config.image.entrypoint];
      imgCmd = [...config.image.cmd];
      imgCwd = config.image.workingDir;
    } else if (typeof config.image === "string") {
      const spec = this.coerceImageSpec(config.image, config.pullPolicy ?? "missing");
      rootfs = this.imageSpecToRootfs(spec);
    } else {
      throw new InvalidConfigError(
        "PreparedImage belongs to an EmbeddedHost and cannot be used with DaemonHost",
      );
    }

    let argv = config.argv ? [...config.argv] : [];
    const ep = config.entrypoint ?? null;
    if (ep === null && imgEp.length > 0) {
      argv = argv.length > 0 ? [...imgEp, ...argv] : [...imgEp, ...imgCmd];
    } else if (argv.length === 0 && imgCmd.length > 0) {
      argv = [...imgCmd];
    }

    const stdinBytes = config.stdin ? toUtf8Bytes(config.stdin) : new Uint8Array(0);
    const netCfg = config.net;

    return {
      name: config.name ?? null,
      rm: false,
      rootfs,
      files: encodeSeedFiles(normalizeInputFiles(config.files)),
      symlinks: (config.symlinks ?? []).map(([a, b]) => [a, b]),
      mounts: (config.mounts ?? []).map(mountToWire),
      argv,
      entrypoint: ep,
      env: [...imgEnv, ...normalizeEnv(config.env)],
      cwd: config.cwd ?? imgCwd ?? null,
      init: Boolean(config.init),
      vcpus: config.vcpus ?? 1,
      memory_max: config.memoryMax ?? 512 * 1024 * 1024,
      oom_policy: config.oomPolicy ?? "kill_os",
      max_vmas: config.maxVmas ?? 65_536,
      pids_max: config.pidsMax ?? 4_096,
      hostname: config.hostname ?? "wasmos",
      machine: config.machine ?? "wasm64",
      net_mode: netCfg ? netCfg.toNetModeWire() : { mode: "none" },
      net_allow: netCfg ? [...netCfg.allow] : [],
      net_deny: netCfg ? [...netCfg.deny] : [],
      publish: netCfg ? [...netCfg.publish] : [],
      dns: netCfg ? [...netCfg.dns] : [],
      tty: Boolean(config.tty),
      raw_tty: Boolean(config.rawTty),
      open_stdin: Boolean(config.openStdin),
      winsize: winSizeToWire(config.winsize),
      stdin: Array.from(stdinBytes),
    };
  }

  async createOs(config: OsConfig): Promise<DaemonOs> {
    const spec = this.buildCreateSpec(config);
    const resp = await this._request({ op: "create", spec });
    const summary = parseOsSummary(resp.os as Record<string, unknown>);
    const target = String(summary.id);

    const attachConn = await openUnixSocket(this.socketPath);
    try {
      await writeJsonFrame(attachConn, { op: "attach", target, replay: true });
      await readJsonFrame(attachConn);
    } catch (err) {
      attachConn.close();
      try {
        await this._request({ op: "delete", target, force: true });
      } catch {
        // Ignore cleanup failure.
      }
      throw err;
    }
    return new DaemonOs(this, summary, Boolean(config.streamOutput), attachConn);
  }

  async run(config: OsConfig): Promise<RunResult> {
    if (config.signal?.aborted) {
      throw new CancelledError("OS run aborted before creation");
    }
    const osInst = await this.createOs(config);
    try {
      await osInst.start();
      return await osInst.wait({ signal: config.signal, timeoutMs: config.timeoutMs });
    } catch (err) {
      await osInst.close();
      if (err instanceof WasmOSError) throw err;
      throw err;
    } finally {
      await osInst.close();
    }
  }

  async createNetwork(name: string): Promise<void> {
    await this._request({ op: "create_network", name });
  }

  async deleteNetwork(name: string): Promise<void> {
    await this._request({ op: "delete_network", name });
  }

  async listNetworks(): Promise<string[]> {
    const resp = await this._request({ op: "list_networks" });
    return Array.isArray(resp.networks) ? resp.networks.map(String) : [];
  }

  async shutdownDaemon(): Promise<void> {
    await this._request({ op: "shutdown_daemon" });
  }

  async close(): Promise<void> {
    this.closed = true;
    while (this.idleConns.length > 0) {
      this.idleConns.pop()?.close();
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
