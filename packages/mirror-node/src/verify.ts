/**
 * Zero-trust cryptographic verification and path/URL validation helpers for
 * `@justfixit/mirror-node` (ADR-029).
 *
 * Uses strictly built-in `node:crypto` — zero external runtime dependencies.
 */

import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

/**
 * Official JustFixIt.AI catalog / revocations / release Ed25519 public key (hex).
 * Matches `PRIMARY_SIGNING_KEY` in `justfixit-desktop/src-tauri/src/bootstrap.rs`
 * (generated 2026-08-24; distinct from the JFX package signing key `5e6dfb42...`).
 */
export const OFFICIAL_PUBLIC_KEY_HEX =
  "14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc";

/** Domain separation prefixes matching JustFixIt signing contracts. */
export const CATALOG_SIG_DOMAIN_V1 = Buffer.from("justfixit-catalog-v1\n", "utf8");
export const CATALOG_SIG_DOMAIN_V2 = Buffer.from("justfixit-catalog-v2\n", "utf8");
export const REVOCATIONS_SIG_DOMAIN_V1 = Buffer.from("justfixit-revocations-v1\n", "utf8");
export const POINTER_SIG_DOMAIN_V1 = Buffer.from("justfixit-catalog-pointer-v1\n", "utf8");
export const MANIFEST_SIG_DOMAIN_V1 = Buffer.from("justfixit-manifest-v1\n", "utf8");

/** SPKI DER prefix for a raw 32-byte Ed25519 public key (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_96_RE = /^[0-9a-f]{96}$/i;
const HEX_128_RE = /^[0-9a-f]{128}$/i;
const CATALOG_DIR_RE = /^catalog-v[0-9][0-9.]*$/;
const PACKAGE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/;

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

/** Verify a detached Ed25519 signature over `manifest.json` (`justfixit-manifest-v1\n`). */
export function verifyManifestSignature(
  manifestBytes: Buffer,
  sigText: string,
  pubKeyHex: string = OFFICIAL_PUBLIC_KEY_HEX,
): boolean {
  return verifyDomainEd25519(MANIFEST_SIG_DOMAIN_V1, manifestBytes, sigText, pubKeyHex);
}

export interface ManifestCatalogInfo {
  url?: string;
  sha256?: string;
  sequence?: number;
}

export function parseManifestCatalog(manifestBytes: Buffer): ManifestCatalogInfo | undefined {
  const manifest = JSON.parse(manifestBytes.toString("utf8")) as {
    components?: { catalog?: ManifestCatalogInfo };
  } | null;
  return manifest?.components?.catalog;
}

/**
 * Checks a signature-verified manifest's own optional `sequence` and `expires_at`, and returns the
 * sequence to use as the next watermark. The manifest sequence is independent of the catalog sequence.
 */
export function assertManifestFresh(manifestBytes: Buffer, previousSequence: number, nowMs: number): number {
  const manifest = JSON.parse(manifestBytes.toString("utf8")) as { sequence?: unknown; expires_at?: string } | null;
  if (manifest?.expires_at !== undefined && !isNotExpired(manifest.expires_at, nowMs)) {
    throw new Error(`Signed manifest.json expired at ${String(manifest.expires_at)}`);
  }
  const sequence = manifest?.sequence;
  if (sequence !== undefined && (!Number.isSafeInteger(sequence) || (sequence as number) < 1)) {
    throw new Error(`Signed manifest.json has an invalid sequence: ${String(sequence)}`);
  }
  const received = (sequence as number | undefined) ?? 0;
  if (received < previousSequence) {
    throw new Error(`Signed manifest.json rollback rejected: sequence ${received} < ${previousSequence}`);
  }
  return received;
}

/** Throws unless a signature-verified manifest names exactly the verified catalog (its `sequence` is optional). */
export function assertManifestMatchesCatalog(
  manifestBytes: Buffer,
  catalog: { catalogDir?: string; sequence?: number; sha256: string },
  allowInsecureLocalhost: boolean = false,
): string {
  const info = parseManifestCatalog(manifestBytes);
  if (typeof info?.url !== "string") {
    throw new Error("Signed manifest.json has no components.catalog.url");
  }
  const manifestDir = extractCatalogDirFromUrl(info.url);
  if (
    !isValidBaseUrl(info.url, allowInsecureLocalhost) ||
    !new URL(info.url).pathname.endsWith(`/releases/${manifestDir}/catalog.json`)
  ) {
    throw new Error(`Signed manifest.json has an invalid catalog url: ${info.url}`);
  }
  if (catalog.catalogDir !== undefined && manifestDir !== catalog.catalogDir) {
    throw new Error(`Signed manifest.json catalog directory ${manifestDir} does not match ${catalog.catalogDir}`);
  }
  if (typeof info.sha256 !== "string" || !HEX_64_RE.test(info.sha256)) {
    throw new Error("Signed manifest.json has a missing or malformed catalog sha256");
  }
  if (!timingSafeHexEqual(info.sha256, catalog.sha256)) {
    throw new Error(`Signed manifest.json catalog sha256 ${info.sha256} does not match ${catalog.sha256}`);
  }
  if (info.sequence !== undefined && info.sequence !== catalog.sequence) {
    throw new Error(
      `Signed manifest.json catalog sequence ${String(info.sequence)} does not match ${String(catalog.sequence)}`,
    );
  }
  return manifestDir;
}

export function extractCatalogDirFromUrl(catalogUrl: string): string {
  const parsed = new URL(catalogUrl);
  const parts = parsed.pathname.split("/").filter(Boolean);
  const idx = parts.indexOf("releases");
  if (idx === -1 || idx + 1 >= parts.length) {
    throw new Error(`Cannot determine immutable catalog directory from URL: ${catalogUrl}`);
  }
  const dirName = parts[idx + 1];
  if (!isSafeCatalogDirName(dirName)) {
    throw new Error(`Unsafe or invalid catalog directory name: ${dirName}`);
  }
  return dirName;
}

export function sha256Hex(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function sha384Hex(bytes: Buffer): string {
  return createHash("sha384").update(bytes).digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Constant-time package digest check supporting `sha256:<64-hex>` and
 * `sha384:<96-hex>`. Unknown algorithms or malformed digests fail closed.
 */
export function verifyPackageDigest(bytes: Buffer, expectedHash: string): boolean {
  const trimmed = expectedHash.trim();
  if (trimmed.startsWith("sha256:")) {
    const hex = trimmed.slice("sha256:".length);
    if (!HEX_64_RE.test(hex)) return false;
    return timingSafeHexEqual(sha256Hex(bytes), hex);
  }
  if (trimmed.startsWith("sha384:")) {
    const hex = trimmed.slice("sha384:".length);
    if (!HEX_96_RE.test(hex)) return false;
    return timingSafeHexEqual(sha384Hex(bytes), hex);
  }
  return false;
}

export function isSafeCatalogDirName(name: string): boolean {
  return CATALOG_DIR_RE.test(name) && !name.includes("..") && !name.endsWith(".");
}

export function isSafePackageId(id: string): boolean {
  return PACKAGE_ID_RE.test(id) && !id.includes("..");
}

export function isSafeVersion(version: string): boolean {
  return VERSION_RE.test(version) && !version.includes("..");
}

export function isSafePackSegment(seg: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(seg) && !seg.includes("..");
}

/**
 * Validate an upstream or mirror base URL:
 *   - No username, password, query string, or fragment.
 *   - Strictly HTTPS unless `allowInsecureLocalhost` is true AND host is loopback.
 */
export function isValidBaseUrl(raw: string, allowInsecureLocalhost: boolean = false): boolean {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return false;
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) return false;
  if (parsed.protocol === "https:") return true;
  if (
    allowInsecureLocalhost &&
    parsed.protocol === "http:" &&
    (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]")
  ) {
    return true;
  }
  return false;
}

/** Verify an RFC 3339 `expires_at` timestamp is valid and strictly in the future. */
export function isNotExpired(expiresAt: string | undefined, nowMs: number = Date.now()): boolean {
  if (typeof expiresAt !== "string" || !expiresAt.trim()) return false;
  const parsedMs = Date.parse(expiresAt);
  if (!Number.isFinite(parsedMs)) return false;
  return parsedMs > nowMs;
}
