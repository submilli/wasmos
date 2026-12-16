declare module "node:path" {
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function dirname(p: string): string;
}

declare module "node:fs" {
  export function existsSync(p: string): boolean;
  export function statSync(p: string): { isFile(): boolean };
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

declare module "node:module" {
  export function createRequire(filename: string): {
    resolve(id: string): string;
  };
}

declare const process: {
  env: Record<string, string | undefined>;
  platform: string;
  arch: string;
  dlopen(module: { exports: unknown }, filename: string): void;
};

declare class Buffer extends Uint8Array {
  static from(arrayBuffer: ArrayBufferLike, byteOffset?: number, length?: number): Buffer;
  static from(data: Uint8Array | string | readonly number[], encoding?: string): Buffer;
  static alloc(size: number): Buffer;
  static allocUnsafe(size: number): Buffer;
  static concat(list: readonly Uint8Array[], totalLength?: number): Buffer;
  toString(encoding?: "utf8" | "base64" | "ascii"): string;
}
