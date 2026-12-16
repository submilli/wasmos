// Internal minimal Node.js declarations so `@submilli/wasmos-client` compiles offline with `tsc --strict`
// without requiring `@types/node` in consumer projects.

declare module "node:os" {
  export function homedir(): string;
  export function platform(): string;
  export function tmpdir(): string;
}

declare module "node:path" {
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function dirname(p: string): string;
}

declare module "node:fs" {
  export function existsSync(p: string): boolean;
  export function statSync(p: string): { isFile(): boolean };
}

declare module "node:child_process" {
  export function spawn(
    command: string,
    args: readonly string[],
    options?: { stdio?: "pipe" | "ignore" },
  ): {
    stderr: { on(event: "data", cb: (chunk: Uint8Array) => void): void } | null;
    on(event: "error", cb: (err: Error) => void): void;
    on(event: "close", cb: (code: number | null) => void): void;
  };
}

declare module "node:net" {
  export interface Socket {
    write(chunk: Uint8Array, cb?: (err?: Error | null) => void): boolean;
    end(): void;
    destroy(): void;
    on(event: "data", listener: (chunk: Uint8Array) => void): this;
    on(event: "end", listener: () => void): this;
    on(event: "close", listener: () => void): this;
    on(event: "error", listener: (err: Error) => void): this;
    once(event: "connect", listener: () => void): this;
    once(event: "drain", listener: () => void): this;
    once(event: "error", listener: (err: Error) => void): this;
    removeListener(event: string, listener: (...args: never[]) => void): this;
  }
  export function createConnection(path: string): Socket;
}

declare const process: {
  env: Record<string, string | undefined>;
  platform: string;
};

declare class Buffer extends Uint8Array {
  static from(arrayBuffer: ArrayBufferLike, byteOffset?: number, length?: number): Buffer;
  static from(data: Uint8Array | string | readonly number[], encoding?: string): Buffer;
  static alloc(size: number): Buffer;
  static allocUnsafe(size: number): Buffer;
  static concat(list: readonly Uint8Array[], totalLength?: number): Buffer;
  toString(encoding?: "utf8" | "base64" | "ascii"): string;
}
