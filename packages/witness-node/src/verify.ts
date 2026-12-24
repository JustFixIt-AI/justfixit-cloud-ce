/**
 * Zero-trust cryptographic verification, safe URL/SSRF guards, and canonical
 * serialization helpers for `@justfixit/witness-node` (ADR-033).
 *
 * Uses strictly built-in Node.js 22+ modules — zero runtime dependencies.
 */

import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

/**
 * Official JustFixIt.AI catalog / revocations / pointer Ed25519 public key (hex).
 * Matches `PRIMARY_SIGNING_KEY` in `justfixit-desktop/src-tauri/src/bootstrap.rs`
 * (distinct from the individual JFX package signing key `5e6dfb42...`).
 */
export const OFFICIAL_PUBLIC_KEY_HEX =
  "14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc";

/** Domain separation prefixes matching JustFixIt signing contracts. */
export const CATALOG_SIG_DOMAIN_V1 = Buffer.from("justfixit-catalog-v1\n", "utf8");
export const CATALOG_SIG_DOMAIN_V2 = Buffer.from("justfixit-catalog-v2\n", "utf8");
export const REVOCATIONS_SIG_DOMAIN_V1 = Buffer.from("justfixit-revocations-v1\n", "utf8");
export const POINTER_SIG_DOMAIN_V1 = Buffer.from("justfixit-catalog-pointer-v1\n", "utf8");

/** SPKI DER prefix for a raw 32-byte Ed25519 public key (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_128_RE = /^[0-9a-f]{128}$/i;
const CATALOG_DIR_RE = /^catalog-v[0-9][0-9.]*$/;

export function parseEd25519PublicKey(pubKeyHex: string) {
  const clean = pubKeyHex.trim();
  if (!HEX_64_RE.test(clean)) {
    throw new Error(`Invalid Ed25519 public key hex (expected 64 hex chars, got ${clean.length})`);
  }
  const raw = Buffer.from(clean, "hex");
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

function parseHexSignature(sigText: string): Buffer | null {
  const clean = sigText.trim();
  if (!HEX_128_RE.test(clean)) return null;
  return Buffer.from(clean, "hex");
}

function verifyDomainEd25519(
  domain: Buffer,
  payload: Buffer,
  sigText: string,
  pubKeyHex: string,
): boolean {
  const sig = parseHexSignature(sigText);
  if (!sig) return false;
  try {
    const key = parseEd25519PublicKey(pubKeyHex);
    return verify(null, Buffer.concat([domain, payload]), key, sig);
  } catch {
    return false;
  }
}

/**
 * Verify a detached Ed25519 signature over `catalog.json`.
 * Accepts both:
 *   - v1: `justfixit-catalog-v1\n || raw_bytes`
 *   - v2: `justfixit-catalog-v2\n || SHA384(raw_bytes)`
 */
export function verifyCatalogSignature(
  catalogBytes: Buffer,
  sigText: string,
  pubKeyHex: string = OFFICIAL_PUBLIC_KEY_HEX,
): boolean {
  if (verifyDomainEd25519(CATALOG_SIG_DOMAIN_V1, catalogBytes, sigText, pubKeyHex)) {
    return true;
  }
  const digest = createHash("sha384").update(catalogBytes).digest();
  return verifyDomainEd25519(CATALOG_SIG_DOMAIN_V2, digest, sigText, pubKeyHex);
}

/** Verify a detached Ed25519 signature over `revocations.json` (`justfixit-revocations-v1\n`). */
export function verifyRevocationsSignature(
  revocationsBytes: Buffer,
  sigText: string,
  pubKeyHex: string = OFFICIAL_PUBLIC_KEY_HEX,
): boolean {
  return verifyDomainEd25519(REVOCATIONS_SIG_DOMAIN_V1, revocationsBytes, sigText, pubKeyHex);
}

/** Verify a detached Ed25519 signature over `pointer.json` (`justfixit-catalog-pointer-v1\n`). */
export function verifyPointerSignature(
  pointerBytes: Buffer,
  sigText: string,
  pubKeyHex: string = OFFICIAL_PUBLIC_KEY_HEX,
): boolean {
  return verifyDomainEd25519(POINTER_SIG_DOMAIN_V1, pointerBytes, sigText, pubKeyHex);
}

export function sha256Hex(bytes: Buffer | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a.toLowerCase(), "utf8"), Buffer.from(b.toLowerCase(), "utf8"));
}

export function isSafeCatalogDirName(name: string): boolean {
  return CATALOG_DIR_RE.test(name) && !name.includes("..");
}

export function isHex64(value: string): boolean {
  return HEX_64_RE.test(value.trim());
}

/**
 * Deterministic canonical JSON serialization (sorted object keys recursively).
 * Used to compute tamper-evident SHA-256 hash links in `witness-log.jsonl`.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${pairs.join(",")}}`;
}

function isLoopbackHost(hostname: string): boolean {
  const h = stripIpv6Brackets(hostname).toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

function stripIpv6Brackets(hostname: string): string {
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

/** Validate a catalog/mirror/alias URL (HTTPS unless explicit loopback opt-in). */
export function validateSafeUrl(raw: string, allowInsecureLocalhost: boolean = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid URL: ${raw}`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`URL must not contain credentials, query string, or fragment: ${raw}`);
  }
  if (!parsed.hostname) {
    throw new Error(`URL missing hostname: ${raw}`);
  }
  if (parsed.protocol === "https:") return parsed;
  if (allowInsecureLocalhost && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw new Error(`URL must use https:// (got ${parsed.protocol}): ${raw}`);
}

function isDisallowedIpv4(ip: string, allowLoopback: boolean): boolean {
  const octets = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return !allowLoopback; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function extractMappedIpv4(normalizedIpv6: string): string | null {
  const lower = normalizedIpv6.toLowerCase();
  if (!lower.startsWith("::ffff:")) return null;
  const tail = lower.slice("::ffff:".length);
  if (isIP(tail) === 4) return tail;
  const parts = tail.split(":");
  if (parts.length !== 2) return null;
  const hi = Number.parseInt(parts[0], 16);
  const lo = Number.parseInt(parts[1], 16);
  if (!Number.isInteger(hi) || !Number.isInteger(lo) || hi < 0 || hi > 0xffff || lo < 0 || lo > 0xffff) {
    return null;
  }
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function expandIpv6(ip: string): number[] | null {
  let text = ip.toLowerCase();
  const lastColon = text.lastIndexOf(":");
  const tail = text.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (isIP(tail) !== 4) return null;
    const o = tail.split(".").map((n) => Number.parseInt(n, 10));
    text = `${text.slice(0, lastColon + 1)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...rest].map((g) =>
    Number.parseInt(g, 16),
  );
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/** Tunnel/translation IPv6 forms that embed or reach an IPv4 address (NAT64, 6to4, Teredo, IPv4-compatible). */
function isDisallowedTransitionIpv6(groups: number[], allowLoopback: boolean): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true; // ::/96 IPv4-compatible
  if (g0 === 0x64 && g1 === 0xff9b) {
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return isDisallowedIpv4(groupsToIpv4(g6, g7), allowLoopback);
    if (g2 === 1) return true; // 64:ff9b:1::/48 local-use NAT64
  }
  if (g0 === 0x2002) return isDisallowedIpv4(groupsToIpv4(g1, g2), allowLoopback); // 6to4
  if (g0 === 0x2001 && g1 === 0) return true; // Teredo
  return false;
}

export function isDisallowedIpAddress(rawIp: string, allowLoopback: boolean = false): boolean {
  const ip = stripIpv6Brackets(rawIp.trim()).split("%")[0];
  const family = isIP(ip);
  if (family === 4) {
    return isDisallowedIpv4(ip, allowLoopback);
  }
  if (family === 6) {
    const lower = ip.toLowerCase();
    if (lower === "::") return true;
    if (lower === "::1") return !allowLoopback;
    const mapped = extractMappedIpv4(lower);
    if (mapped) return isDisallowedIpv4(mapped, allowLoopback);
    const groups = expandIpv6(lower);
    if (!groups) return true;
    if (isDisallowedTransitionIpv6(groups, allowLoopback)) return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 ULA
    if (
      lower.startsWith("fe8") ||
      lower.startsWith("fe9") ||
      lower.startsWith("fea") ||
      lower.startsWith("feb")
    ) {
      return true; // fe80::/10 link-local
    }
    if (lower.startsWith("fec") || lower.startsWith("fed") || lower.startsWith("fee") || lower.startsWith("fef")) {
      return true; // fec0::/10 deprecated site-local
    }
    if (lower.startsWith("ff")) return true; // ff00::/8 multicast
    return false;
  }
  return true;
}

export type LookupAllFn = (
  hostname: string,
  options: { all: true },
) => Promise<Array<{ address: string; family: number }>>;

/**
 * SSRF-guarded validation for outbound alert webhook URLs.
 * Rejects embedded credentials, fragments, non-HTTPS (unless explicit loopback),
 * and any resolved private/link-local/metadata/multicast/reserved IP address.
 */
export async function validateWebhookUrl(
  raw: string,
  options: { allowInsecureLocalhost?: boolean; lookupFn?: LookupAllFn } = {},
): Promise<URL> {
  const allowInsecure = options.allowInsecureLocalhost === true;
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid webhook URL: ${raw}`);
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error("Webhook URL must not contain credentials or fragments");
  }
  const host = stripIpv6Brackets(parsed.hostname);
  if (!host) {
    throw new Error("Webhook URL missing hostname");
  }
  if (parsed.protocol === "https:") {
    // OK
  } else if (allowInsecure && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname)) {
    // Explicit loopback testing opt-in
  } else {
    throw new Error(`Webhook URL must use https:// (got ${parsed.protocol})`);
  }

  const allowLoopback = allowInsecure && isLoopbackHost(parsed.hostname);
  if (isIP(host) !== 0) {
    if (isDisallowedIpAddress(host, allowLoopback)) {
      throw new Error(`Webhook URL targets disallowed IP address: ${host}`);
    }
    return parsed;
  }

  const lookupFn: LookupAllFn = options.lookupFn ?? (lookup as unknown as LookupAllFn);
  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookupFn(host, { all: true });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Webhook DNS resolution failed for ${host}: ${msg}`, { cause: err });
  }
  if (!records || records.length === 0) {
    throw new Error(`Webhook hostname resolved to zero addresses: ${host}`);
  }
  for (const rec of records) {
    if (isDisallowedIpAddress(rec.address, allowLoopback)) {
      throw new Error(`Webhook hostname ${host} resolved to disallowed IP address: ${rec.address}`);
    }
  }
  return parsed;
}
