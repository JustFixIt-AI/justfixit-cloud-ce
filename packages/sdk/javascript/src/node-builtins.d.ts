/**
 * Minimal ambient type declarations for Node.js built-in modules used by
 * `@justfixit/sdk` IoT execution agents (`consent.ts`, `snapshot-store.ts`,
 * `lan-dns.ts`) so `@justfixit/sdk` builds clean `.d.ts` bundles without
 * requiring `@types/node` as a consumer dependency.
 */

declare module "node:crypto" {
  export interface Hash {
    update(data: string | Uint8Array): Hash;
    digest(): Uint8Array;
    digest(encoding: "hex" | "base64" | "base64url"): string;
  }
  export interface Hmac {
    update(data: string | Uint8Array): Hmac;
    digest(): Uint8Array;
    digest(encoding: "hex" | "base64" | "base64url"): string;
  }
  export function createHash(algorithm: string): Hash;
  export function createHmac(
    algorithm: string,
    key: string | Uint8Array,
  ): Hmac;
  export function randomBytes(size: number): Uint8Array & {
    toString(encoding: "hex" | "base64" | "base64url" | "utf8"): string;
  };
  export function randomUUID(): string;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
}

declare module "node:fs" {
  export interface Stats {
    isSymbolicLink(): boolean;
    isDirectory(): boolean;
    isFile(): boolean;
    size: number;
    mtimeMs: number;
    mode: number;
  }
  export function chmodSync(path: string, mode: number): void;
  export function existsSync(path: string): boolean;
  export function lstatSync(path: string): Stats;
  export function mkdirSync(
    path: string,
    options?: { recursive?: boolean; mode?: number },
  ): string | undefined;
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function realpathSync(path: string): string;
  export function renameSync(oldPath: string, newPath: string): void;
  export function unlinkSync(path: string): void;
  export function writeFileSync(
    path: string,
    data: string,
    options?: { encoding?: "utf8"; mode?: number; flag?: string },
  ): void;
}

declare module "node:path" {
  export const sep: string;
  export function join(...paths: string[]): string;
  export function relative(from: string, to: string): string;
  export function resolve(...paths: string[]): string;
}

declare module "node:dns/promises" {
  export interface LookupAddress {
    address: string;
    family: number;
  }
  export function lookup(
    hostname: string,
    options: { all: true; verbatim?: boolean },
  ): Promise<LookupAddress[]>;
}
