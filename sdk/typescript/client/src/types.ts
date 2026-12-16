/** Shared TypeScript models and interfaces for WasmOS embedded and daemon modes. */

import * as path from "node:path";
import { GuestExitError, HostFaultError, OomKilledError } from "./errors.js";

export type PullPolicy = "missing" | "always" | "never";
export type OomPolicy = "kill_os" | "fail";
export type ConnectMode = "embedded" | "daemon" | "auto";

export interface WinSize {
  rows: number;
  cols: number;
  xpixel?: number;
  ypixel?: number;
}

export interface Mount {
  hostPath: string;
  guestPath: string;
  readOnly?: boolean;
}

export interface InputFile {
  data: Uint8Array | string;
  mode?: number;
}

export type FileContent = Uint8Array | string | InputFile;

export interface NormalizedFile {
  guestPath: string;
  data: Uint8Array;
  mode: number;
}

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder("utf-8", { fatal: false });

export function toUtf8Bytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? UTF8_ENC.encode(input) : input;
}

export function normalizeInputFiles(
  files?: Record<string, FileContent>,
): NormalizedFile[] {
  if (!files) return [];
  const out: NormalizedFile[] = [];
  for (const [guestPath, raw] of Object.entries(files)) {
    if (typeof raw === "string") {
      out.push({ guestPath, data: UTF8_ENC.encode(raw), mode: 0o644 });
    } else if (raw instanceof Uint8Array) {
      out.push({ guestPath, data: raw, mode: 0o644 });
    } else {
      out.push({
        guestPath,
        data: toUtf8Bytes(raw.data),
        mode: raw.mode ?? 0o644,
      });
    }
  }
  return out;
}

export function normalizeEnv(env?: Record<string, string> | readonly string[]): string[] {
  if (!env) return [];
  if (Array.isArray(env)) return [...env];
  const rec = env as Record<string, string>;
  return Object.entries(rec).map(([k, v]) => `${k}=${v}`);
}

export function mountToWire(m: Mount): {
  host_path: string;
  guest_path: string;
  read_only: boolean;
} {
  return {
    host_path: path.resolve(m.hostPath),
    guest_path: m.guestPath,
    read_only: Boolean(m.readOnly),
  };
}

export function winSizeToWire(ws?: WinSize): {
  rows: number;
  cols: number;
  xpixel: number;
  ypixel: number;
} {
  return {
    rows: ws?.rows ?? 24,
    cols: ws?.cols ?? 80,
    xpixel: ws?.xpixel ?? 0,
    ypixel: ws?.ypixel ?? 0,
  };
}

export class MemoryAdmission {
  readonly kind: "default" | "host_share" | "bytes" | "unlimited";
  readonly percent?: number;
  readonly bytesLimit?: number;

  private constructor(
    kind: "default" | "host_share" | "bytes" | "unlimited",
    percent?: number,
    bytesLimit?: number,
  ) {
    this.kind = kind;
    this.percent = percent;
    this.bytesLimit = bytesLimit;
  }

  static default(): MemoryAdmission {
    return new MemoryAdmission("default");
  }

  static hostShare(percent = 80): MemoryAdmission {
    return new MemoryAdmission("host_share", percent);
  }

  static bytes(bytesLimit: number): MemoryAdmission {
    return new MemoryAdmission("bytes", undefined, bytesLimit);
  }

  static unlimited(): MemoryAdmission {
    return new MemoryAdmission("unlimited");
  }

  toWire(): Record<string, unknown> {
    if (this.kind === "host_share") {
      return { kind: "host_share", percent: this.percent ?? 80 };
    }
    if (this.kind === "bytes") {
      return { kind: "bytes", bytes: this.bytesLimit ?? 0 };
    }
    return { kind: this.kind };
  }
}

export interface NetRuleOptions {
  allow?: readonly string[];
  deny?: readonly string[];
  publish?: readonly string[];
  dns?: readonly string[];
  aliases?: readonly string[];
}

export class NetPolicy {
  readonly mode: "none" | "bridge" | "host" | "named";
  readonly network?: string;
  readonly aliases: readonly string[];
  readonly allow: readonly string[];
  readonly deny: readonly string[];
  readonly publish: readonly string[];
  readonly dns: readonly string[];

  private constructor(
    mode: "none" | "bridge" | "host" | "named",
    opts?: NetRuleOptions,
    network?: string,
  ) {
    this.mode = mode;
    this.network = network;
    this.aliases = opts?.aliases ? [...opts.aliases] : [];
    this.allow = opts?.allow ? [...opts.allow] : [];
    this.deny = opts?.deny ? [...opts.deny] : [];
    this.publish = opts?.publish ? [...opts.publish] : [];
    this.dns = opts?.dns ? [...opts.dns] : [];
  }

  static denyAll(opts?: NetRuleOptions): NetPolicy {
    return new NetPolicy("none", opts);
  }

  static external(opts?: NetRuleOptions): NetPolicy {
    return new NetPolicy("bridge", opts);
  }

  static allowAll(opts?: NetRuleOptions): NetPolicy {
    return new NetPolicy("host", opts);
  }

  static named(network: string, opts?: NetRuleOptions): NetPolicy {
    return new NetPolicy("named", opts, network);
  }

  toNetModeWire(): Record<string, unknown> {
    if (this.mode === "named") {
      return {
        mode: "named",
        network: this.network ?? "",
        aliases: [...this.aliases],
      };
    }
    return { mode: this.mode };
  }
}

export interface ImageFromFilesOptions {
  symlinks?: ReadonlyArray<readonly [string, string]>;
  entrypoint?: readonly string[];
  cmd?: readonly string[];
  env?: Record<string, string> | readonly string[];
  workingDir?: string;
}

export class ImageSpec {
  readonly kind: "empty" | "image" | "archive" | "files";
  readonly reference?: string;
  readonly pullPolicy: PullPolicy;
  readonly archivePath?: string;
  readonly files: Record<string, FileContent>;
  readonly symlinks: ReadonlyArray<readonly [string, string]>;
  readonly entrypoint: readonly string[];
  readonly cmd: readonly string[];
  readonly env?: Record<string, string> | readonly string[];
  readonly workingDir: string;

  private constructor(
    kind: "empty" | "image" | "archive" | "files",
    params?: {
      reference?: string;
      pullPolicy?: PullPolicy;
      archivePath?: string;
      files?: Record<string, FileContent>;
      symlinks?: ReadonlyArray<readonly [string, string]>;
      entrypoint?: readonly string[];
      cmd?: readonly string[];
      env?: Record<string, string> | readonly string[];
      workingDir?: string;
    },
  ) {
    this.kind = kind;
    this.reference = params?.reference;
    this.pullPolicy = params?.pullPolicy ?? "missing";
    this.archivePath = params?.archivePath;
    this.files = params?.files ?? {};
    this.symlinks = params?.symlinks ?? [];
    this.entrypoint = params?.entrypoint ?? [];
    this.cmd = params?.cmd ?? [];
    this.env = params?.env;
    this.workingDir = params?.workingDir ?? "/";
  }

  static empty(): ImageSpec {
    return new ImageSpec("empty");
  }

  static fromReference(reference: string, pullPolicy: PullPolicy = "missing"): ImageSpec {
    return new ImageSpec("image", { reference, pullPolicy });
  }

  static fromArchive(archivePath: string): ImageSpec {
    return new ImageSpec("archive", { archivePath: path.resolve(archivePath) });
  }

  static fromFiles(
    files: Record<string, FileContent>,
    opts?: ImageFromFilesOptions,
  ): ImageSpec {
    return new ImageSpec("files", {
      files,
      symlinks: opts?.symlinks,
      entrypoint: opts?.entrypoint,
      cmd: opts?.cmd,
      env: opts?.env,
      workingDir: opts?.workingDir,
    });
  }
}

export type Outcome =
  | { kind: "exited"; code: number }
  | { kind: "signaled"; signal: number }
  | { kind: "oom_killed"; diagnosis: string }
  | { kind: "deadlocked" }
  | { kind: "faulted"; reason: string }
  | { kind: "shutdown" };

export function parseOutcome(raw: Record<string, unknown>): Outcome {
  const kind = String(raw.kind);
  switch (kind) {
    case "exited":
      return { kind: "exited", code: Number(raw.code ?? 0) };
    case "signaled":
      return { kind: "signaled", signal: Number(raw.signal ?? 0) };
    case "oom_killed":
      return { kind: "oom_killed", diagnosis: String(raw.diagnosis ?? "") };
    case "deadlocked":
      return { kind: "deadlocked" };
    case "faulted":
      return { kind: "faulted", reason: String(raw.reason ?? "") };
    case "shutdown":
    default:
      return { kind: "shutdown" };
  }
}

export class RunResult {
  readonly osId: number;
  readonly exitCode: number;
  readonly outcome: Outcome;
  readonly stdout: Uint8Array;
  readonly stderr: Uint8Array;
  readonly mainPid: number;
  readonly crashes: readonly string[];
  readonly mainCrash: string | null;
  readonly forkRefusals: readonly string[];
  readonly oomCount: number;

  constructor(params: {
    osId: number;
    exitCode: number;
    outcome: Outcome;
    stdout: Uint8Array;
    stderr: Uint8Array;
    mainPid?: number;
    crashes?: readonly string[];
    mainCrash?: string | null;
    forkRefusals?: readonly string[];
    oomCount?: number;
  }) {
    this.osId = params.osId;
    this.exitCode = params.exitCode;
    this.outcome = params.outcome;
    this.stdout = params.stdout;
    this.stderr = params.stderr;
    this.mainPid = params.mainPid ?? 1;
    this.crashes = params.crashes ?? [];
    this.mainCrash = params.mainCrash ?? null;
    this.forkRefusals = params.forkRefusals ?? [];
    this.oomCount = params.oomCount ?? 0;
  }

  get stdoutText(): string {
    return UTF8_DEC.decode(this.stdout);
  }

  get stderrText(): string {
    return UTF8_DEC.decode(this.stderr);
  }

  get ok(): boolean {
    return this.outcome.kind === "exited" && this.exitCode === 0;
  }

  get isGuestExit(): boolean {
    return (
      this.outcome.kind === "exited" ||
      this.outcome.kind === "signaled" ||
      this.outcome.kind === "deadlocked"
    );
  }

  get isResourceLimit(): boolean {
    return this.outcome.kind === "oom_killed" || this.oomCount > 0;
  }

  get isHostFault(): boolean {
    return this.outcome.kind === "faulted";
  }

  get isCancelled(): boolean {
    return this.outcome.kind === "shutdown";
  }

  check(opts?: { checkExitCode?: boolean }): RunResult {
    if (this.outcome.kind === "faulted") {
      throw new HostFaultError(this.outcome.reason || "OS faulted");
    }
    if (this.outcome.kind === "oom_killed") {
      throw new OomKilledError(this.outcome.diagnosis || "OS exceeded memoryMax");
    }
    if (opts?.checkExitCode && !this.ok) {
      throw new GuestExitError(
        this.exitCode,
        `OS ended with ${this.outcome.kind} (exitCode=${this.exitCode})`,
      );
    }
    return this;
  }
}

export interface HostInfo {
  packageVersion: string;
  workers: number;
  taskSize: number;
  admissionCapacity: number | null;
  admittedMemory: number;
  osCount: number;
  networkCount: number;
  warnings: readonly string[];
  liveAddressSpaces: number;
  committedAddressSpaceBytes: number;
  moduleCacheEntries: number;
  moduleCacheBytes: number;
  moduleCacheHits: number;
  moduleCacheMisses: number;
}

export function parseHostInfo(raw: Record<string, unknown>): HostInfo {
  return {
    packageVersion: String(raw.package_version ?? ""),
    workers: Number(raw.workers ?? 0),
    taskSize: Number(raw.task_size ?? 0),
    admissionCapacity:
      raw.admission_capacity === null || raw.admission_capacity === undefined
        ? null
        : Number(raw.admission_capacity),
    admittedMemory: Number(raw.admitted_memory ?? 0),
    osCount: Number(raw.os_count ?? 0),
    networkCount: Number(raw.network_count ?? 0),
    warnings: Array.isArray(raw.warnings) ? raw.warnings.map(String) : [],
    liveAddressSpaces: Number(raw.live_address_spaces ?? 0),
    committedAddressSpaceBytes: Number(raw.committed_address_space_bytes ?? 0),
    moduleCacheEntries: Number(raw.module_cache_entries ?? 0),
    moduleCacheBytes: Number(raw.module_cache_bytes ?? 0),
    moduleCacheHits: Number(raw.module_cache_hits ?? 0),
    moduleCacheMisses: Number(raw.module_cache_misses ?? 0),
  };
}

export interface OsSummary {
  id: number;
  name: string | null;
  state: string;
  vcpus: number;
  memoryMax: number;
  memoryUsed: number;
  hostname: string;
  argv: readonly string[];
  exitCode: number | null;
  outcome: Outcome | null;
}

export function parseOsSummary(raw: Record<string, unknown>): OsSummary {
  return {
    id: Number(raw.id),
    name: raw.name === null || raw.name === undefined ? null : String(raw.name),
    state: String(raw.state ?? ""),
    vcpus: Number(raw.vcpus ?? 1),
    memoryMax: Number(raw.memory_max ?? 0),
    memoryUsed: Number(raw.memory_used ?? 0),
    hostname: String(raw.hostname ?? "wasmos"),
    argv: Array.isArray(raw.argv) ? raw.argv.map(String) : [],
    exitCode: raw.exit_code === null || raw.exit_code === undefined ? null : Number(raw.exit_code),
    outcome:
      raw.outcome && typeof raw.outcome === "object"
        ? parseOutcome(raw.outcome as Record<string, unknown>)
        : null,
  };
}

export interface PreparedImage {
  readonly reference: string | null;
  readonly entrypoint: readonly string[];
  readonly cmd: readonly string[];
  readonly env: readonly string[];
  readonly workingDir: string;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export interface OsConfig {
  image?: PreparedImage | ImageSpec | string;
  argv?: readonly string[];
  entrypoint?: string;
  env?: Record<string, string> | readonly string[];
  cwd?: string;
  files?: Record<string, FileContent>;
  symlinks?: ReadonlyArray<readonly [string, string]>;
  mounts?: readonly Mount[];
  stdin?: Uint8Array | string;
  openStdin?: boolean;
  streamOutput?: boolean;
  init?: boolean;
  vcpus?: number;
  memoryMax?: number;
  oomPolicy?: OomPolicy;
  maxVmas?: number;
  pidsMax?: number;
  hostname?: string;
  machine?: string;
  net?: NetPolicy;
  tty?: boolean;
  rawTty?: boolean;
  winsize?: WinSize;
  name?: string;
  pullPolicy?: PullPolicy;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface WaitOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface OsInstance {
  readonly id: number;
  start(): Promise<OsSummary>;
  wait(opts?: WaitOptions): Promise<RunResult>;
  stop(graceMs?: number | null): Promise<OsSummary>;
  kill(): Promise<void>;
  signal(sig: number, pid?: number): Promise<boolean>;
  resize(winsize: WinSize): Promise<void>;
  writeStdin(data: Uint8Array | string): Promise<void>;
  closeStdin(): Promise<void>;
  stdoutChunks(): AsyncIterable<Uint8Array>;
  stderrChunks(): AsyncIterable<Uint8Array>;
  stats(): Promise<Record<string, unknown>>;
  events(sinceSeq?: number): Promise<Array<Record<string, unknown>>>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export interface PrepareImageOptions {
  pullPolicy?: PullPolicy;
  precompileEntrypoint?: boolean;
}

export interface HostBackend {
  readonly mode: "embedded" | "daemon";
  info(): Promise<HostInfo>;
  prepareImage(
    source: string | ImageSpec,
    opts?: PrepareImageOptions,
  ): Promise<PreparedImage>;
  createOs(config: OsConfig): Promise<OsInstance>;
  run(config: OsConfig): Promise<RunResult>;
  createNetwork(name: string): Promise<void>;
  deleteNetwork(name: string): Promise<void>;
  listNetworks(): Promise<string[]>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}
