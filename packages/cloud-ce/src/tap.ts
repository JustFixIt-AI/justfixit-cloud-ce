/**
 * Opt-in community catalog tap descriptor & compliance checker (`OSS-4` / `ADR-032`).
 *
 * Taps are not active yet: the agent validates `community_taps` in
 * `catalog-policy.json` but does not fetch or install anything from a tap.
 *
 * Same descriptor rules as Rust `justfixit-agent::cache::taps`:
 * - `schema_version` 1 only; unknown fields refused
 * - Mandatory non-empty `allowed_namespace_prefixes` ending with `.`
 * - Hard-blocks reserved official prefix `com.justfixit.` (and parent overlap)
 * - Enforces HTTPS-only no-credentials catalog URLs & 64-hex Ed25519 public keys
 * - Verifies every package inside a signed tap catalog stays within declared prefixes
 */

import { assertSafeJcsJsonText } from "@justfixit/jfx-lang/jcs-guard";
import { verifyCatalogDirectory, type VerifiedCatalogResult } from "./catalog-tools.js";

export const RESERVED_OFFICIAL_PREFIX = "com.justfixit.";
export const MAX_COMMUNITY_TAPS = 8;

/**
 * Vendor labels a community tap may never claim in any reverse-DNS namespace
 * prefix label (e.g. `com.microsoft.`, `org.mozilla.`, `com.mojang.`).
 */
export const RESERVED_VENDOR_LABELS: readonly string[] = Object.freeze([
  "microsoft",
  "mojang",
  "google",
  "apple",
  "oracle",
  "adobe",
  "mozilla",
  "amazon",
  "meta",
  "nvidia",
  "intel",
  "amd",
  "dell",
  "hp",
  "lenovo",
  "justfixit",
]);

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata.azure.com",
  "metadata.tencentyun.com",
]);
const BLOCKED_HOST_SUFFIXES = [".localhost", ".internal", ".local", ".localdomain", ".home.arpa"];

const RESERVED_TAP_IDS = new Set(["official", "justfixit", "default", "core", "system"]);
const ED25519_HEX_RE = /^[0-9a-f]{64}$/i;
const TAP_ID_RE = /^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$/;

const TAP_FIELDS = new Set([
  "schema_version",
  "tap_id",
  "display_name",
  "catalog_url",
  "public_key",
  "allowed_namespace_prefixes",
  "enabled",
]);

export interface CommunityTapDescriptor {
  schema_version: 1;
  tap_id: string;
  display_name: string;
  catalog_url: string;
  public_key: string;
  allowed_namespace_prefixes: string[];
  enabled: boolean;
}

export interface TapComplianceResult {
  descriptor: CommunityTapDescriptor;
  verifiedCatalog: VerifiedCatalogResult;
  packageCount: number;
}

function parseIpv4(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const octets = m.slice(1).map(Number);
  return octets.every((o) => o <= 255) ? octets : null;
}

function isBlockedIpv4(o: readonly number[]): boolean {
  const [a, b] = o;
  return (
    a === 0 ||
    a === 10 ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && o[2] === 0) ||
    a >= 224
  );
}

function parseIpv6(host: string): number[] | null {
  let h = host.toLowerCase();
  const zone = h.indexOf("%");
  if (zone !== -1) h = h.slice(0, zone);
  const lastColon = h.lastIndexOf(":");
  if (lastColon !== -1 && h.includes(".", lastColon)) {
    const v4 = parseIpv4(h.slice(lastColon + 1));
    if (!v4) return null;
    h = `${h.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = h.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
    return groups.map((g) => parseInt(g, 16));
  };
  const head = parse(halves[0]);
  if (!head) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const tail = parse(halves[1]);
  if (!tail || head.length + tail.length > 7) return null;
  return [...head, ...Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

function isBlockedIpv6(g: readonly number[]): boolean {
  const embedded = (hi: number, lo: number): number[] => [hi >> 8, hi & 255, lo >> 8, lo & 255];
  if (g.every((x) => x === 0)) return true;
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true;
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  if ((g[0] & 0xff00) === 0xff00) return true;
  const isMapped = g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff;
  const isCompat = g.slice(0, 6).every((x) => x === 0);
  const isNat64 = g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0);
  if (isMapped || isCompat || isNat64) return isBlockedIpv4(embedded(g[6], g[7]));
  return false;
}

function assertPublicCatalogHost(tapId: string, hostname: string): void {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const bracketed = host.startsWith("[") && host.endsWith("]");
  const bare = bracketed ? host.slice(1, -1) : host;
  const v4 = parseIpv4(bare);
  const v6 = bracketed || bare.includes(":") ? parseIpv6(bare) : null;
  const blocked =
    BLOCKED_HOSTNAMES.has(bare) ||
    BLOCKED_HOST_SUFFIXES.some((suffix) => bare.endsWith(suffix)) ||
    (v4 !== null && isBlockedIpv4(v4)) ||
    (v6 !== null && isBlockedIpv6(v6)) ||
    ((bracketed || bare.includes(":")) && v6 === null);
  if (blocked) {
    throw new Error(
      `Invalid catalog_url for tap "${tapId}": host "${hostname}" is a loopback, private, link-local, metadata, or otherwise non-public address`,
    );
  }
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

// Rust `str::trim` and `to_ascii_lowercase`; the JS built-ins also strip U+FEFF and fold U+212A to "k".
function trimLikeAgent(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && /\p{White_Space}/u.test(value[start])) start += 1;
  while (end > start && /\p{White_Space}/u.test(value[end - 1])) end -= 1;
  return value.slice(start, end);
}

function asciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function validateNamespacePrefix(prefix: string): void {
  if (prefix.length < 4 || prefix.length > 64) {
    throw new Error(`Invalid namespace prefix "${prefix}": length must be 4-64 chars`);
  }
  if (!prefix.endsWith(".")) {
    throw new Error(`Invalid namespace prefix "${prefix}": must end with '.' (e.g. "org.homelab.")`);
  }
  if (prefix.startsWith(".") || prefix.includes("..")) {
    throw new Error(`Invalid namespace prefix "${prefix}": must not start with '.' or contain '..'`);
  }
  if (!/^[a-z0-9.-]+$/.test(prefix)) {
    throw new Error(
      `Invalid namespace prefix "${prefix}": must contain only lowercase ASCII letters, digits, '.', and '-'`,
    );
  }
  const labels = prefix.slice(0, -1).split(".");
  if (labels.length < 2 || labels.some((l) => l.length === 0)) {
    throw new Error(
      `Invalid namespace prefix "${prefix}": must contain at least two reverse-DNS labels`,
    );
  }
  if (
    prefix === RESERVED_OFFICIAL_PREFIX ||
    prefix.startsWith(RESERVED_OFFICIAL_PREFIX) ||
    RESERVED_OFFICIAL_PREFIX.startsWith(prefix)
  ) {
    throw new Error(
      `Invalid namespace prefix "${prefix}": overlaps reserved official namespace "${RESERVED_OFFICIAL_PREFIX}"`,
    );
  }
  const reservedVendor = labels.find((l) => RESERVED_VENDOR_LABELS.includes(l));
  if (reservedVendor) {
    throw new Error(
      `Invalid namespace prefix "${prefix}": claims reserved vendor namespace "${reservedVendor}"`,
    );
  }
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1;
  return value.slice(0, end);
}

export function validateCommunityTapDescriptor(
  input: Omit<CommunityTapDescriptor, "schema_version" | "enabled"> & {
    schema_version?: unknown;
    enabled?: unknown;
  },
  options: { allowDevHttpLoopback?: boolean } = {},
): CommunityTapDescriptor {
  for (const field of Object.keys(input)) {
    if (!TAP_FIELDS.has(field)) {
      throw new Error(`Invalid tap descriptor: unknown field ${JSON.stringify(field)}`);
    }
  }
  for (const field of ["tap_id", "display_name", "catalog_url", "public_key"] as const) {
    if (typeof input[field] !== "string") {
      throw new Error(`Invalid tap descriptor: ${field} must be a string`);
    }
    if (/\p{Surrogate}/u.test(input[field])) {
      throw new Error(`Invalid tap descriptor: ${field} contains an unpaired surrogate`);
    }
  }
  if (input.schema_version !== undefined && input.schema_version !== 1) {
    throw new Error(`Unsupported tap schema_version ${JSON.stringify(input.schema_version)} (expected 1)`);
  }
  if (input.enabled !== undefined && typeof input.enabled !== "boolean") {
    throw new Error("Invalid tap descriptor: enabled must be a boolean");
  }
  const tapId = trimLikeAgent(input.tap_id);
  if (!TAP_ID_RE.test(tapId)) {
    throw new Error(
      `Invalid tap_id "${tapId}": must be 3-48 lowercase ASCII letters, digits, or hyphens`,
    );
  }
  if (RESERVED_TAP_IDS.has(tapId)) {
    throw new Error(`Reserved tap_id "${tapId}" cannot be used by a community tap`);
  }

  const displayName = trimLikeAgent(input.display_name);
  if (!displayName || [...displayName].length > 80 || hasControlChar(displayName)) {
    throw new Error(`Invalid display_name for tap "${tapId}"`);
  }

  const rawUrl = trimTrailingSlashes(trimLikeAgent(input.catalog_url));
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid catalog_url for tap "${tapId}"`);
  }
  if (parsed.username || parsed.password || /[?#]/.test(rawUrl)) {
    throw new Error(
      `Invalid catalog_url for tap "${tapId}": credentials, query strings, and fragments are forbidden`,
    );
  }
  const hostLower = parsed.hostname.toLowerCase();
  const isLoopback =
    hostLower === "localhost" ||
    hostLower === "127.0.0.1" ||
    hostLower === "::1" ||
    hostLower === "[::1]";
  const devLoopbackException = Boolean(options.allowDevHttpLoopback && isLoopback);
  if (parsed.protocol !== "https:" && !(devLoopbackException && parsed.protocol === "http:")) {
    throw new Error(
      `Invalid catalog_url for tap "${tapId}": must use https://`,
    );
  }
  if (!devLoopbackException) {
    assertPublicCatalogHost(tapId, parsed.hostname);
  }
  if (!parsed.hostname || !/^(\[[0-9a-f:.]+\]|[a-z0-9-]+(\.[a-z0-9-]+)*)$/.test(hostLower) || parsed.port === "0") {
    throw new Error(`Invalid catalog_url for tap "${tapId}": invalid host or port`);
  }
  if (/%2e|%5c|%00/i.test(parsed.pathname) || /%2e|%5c|%00/i.test(rawUrl)) {
    throw new Error(
      `Invalid catalog_url for tap "${tapId}": encoded dots, backslashes, and NUL are forbidden`,
    );
  }
  const canonicalUrl = `${parsed.origin}${trimTrailingSlashes(parsed.pathname)}`;
  if (canonicalUrl.length > 2048) {
    throw new Error(`Invalid catalog_url for tap "${tapId}": exceeds 2048 characters`);
  }

  const publicKey = asciiLower(trimLikeAgent(input.public_key));
  if (!ED25519_HEX_RE.test(publicKey)) {
    throw new Error(`Invalid public_key for tap "${tapId}": expected 64 hex characters`);
  }

  if (!Array.isArray(input.allowed_namespace_prefixes) || input.allowed_namespace_prefixes.length === 0) {
    throw new Error(`Tap "${tapId}" must declare at least one allowed_namespace_prefixes entry`);
  }
  const namespaces: string[] = [];
  for (const rawNs of input.allowed_namespace_prefixes) {
    if (typeof rawNs !== "string") {
      throw new Error(`Tap "${tapId}" allowed_namespace_prefixes entries must be strings`);
    }
    const ns = asciiLower(trimLikeAgent(rawNs));
    validateNamespacePrefix(ns);
    if (!namespaces.includes(ns)) namespaces.push(ns);
  }

  return {
    schema_version: 1,
    tap_id: tapId,
    display_name: displayName,
    // Canonical form (lowercased host, default port stripped, no trailing slash) for dedup/hashing.
    catalog_url: canonicalUrl,
    public_key: publicKey,
    allowed_namespace_prefixes: namespaces,
    enabled: input.enabled === undefined ? true : (input.enabled as boolean),
  };
}

/** Parse descriptor JSON, refusing text that `JSON.parse` accepts but the agent does not. */
export function parseCommunityTapJson(text: string): CommunityTapDescriptor {
  assertSafeJcsJsonText(text);
  const descriptor = JSON.parse(text) as CommunityTapDescriptor;
  if (!/"schema_version"\s*:\s*1\s*[,}]/.test(text)) {
    throw new Error("Tap descriptor must declare schema_version as the integer 1");
  }
  return descriptor;
}

/**
 * Verify both cryptographic catalog validity AND strict namespace compliance
 * for a community tap directory.
 */
export function verifyTapCatalogCompliance(
  rawDescriptor: CommunityTapDescriptor,
  catalogDir: string,
  options: { allowDevHttpLoopback?: boolean; allowExpired?: boolean; now?: () => number } = {},
): TapComplianceResult {
  if ((rawDescriptor as { schema_version?: unknown }).schema_version !== 1) {
    throw new Error("Tap descriptor must declare schema_version 1");
  }
  const descriptor = validateCommunityTapDescriptor(rawDescriptor, {
    allowDevHttpLoopback: options.allowDevHttpLoopback,
  });
  const verifiedCatalog = verifyCatalogDirectory(catalogDir, {
    catalogPublicKeyHex: descriptor.public_key,
    allowExpired: options.allowExpired,
    now: options.now,
  });

  const pkgIds = Object.keys(verifiedCatalog.catalog.packages);
  for (const pkgId of pkgIds) {
    const lower = pkgId.trim().toLowerCase();
    if (lower.startsWith(RESERVED_OFFICIAL_PREFIX)) {
      throw new Error(
        `Tap "${descriptor.tap_id}" contains forbidden official package_id "${pkgId}"`,
      );
    }
    const allowed = descriptor.allowed_namespace_prefixes.some((prefix) =>
      lower.startsWith(prefix),
    );
    if (!allowed) {
      throw new Error(
        `Tap "${descriptor.tap_id}" package_id "${pkgId}" is outside allowed_namespace_prefixes [${descriptor.allowed_namespace_prefixes.join(", ")}]`,
      );
    }
  }

  return {
    descriptor,
    verifiedCatalog,
    packageCount: pkgIds.length,
  };
}
