/**
 * Opt-in community catalog tap descriptor & compliance checker (`OSS-4` / `ADR-032`).
 *
 * Exact TypeScript parity with Rust `justfixit-agent::cache::taps`:
 * - Mandatory non-empty `allowed_namespace_prefixes` ending with `.`
 * - Hard-blocks reserved official prefix `com.justfixit.` (and parent overlap)
 * - Enforces HTTPS-only no-credentials catalog URLs & 64-hex Ed25519 public keys
 * - Verifies every package inside a signed tap catalog stays within declared prefixes
 */

import { verifyCatalogDirectory, type VerifiedCatalogResult } from "./catalog-tools.js";

export const RESERVED_OFFICIAL_PREFIX = "com.justfixit.";
export const MAX_COMMUNITY_TAPS = 8;

const RESERVED_TAP_IDS = new Set(["official", "justfixit", "default", "core", "system"]);
const ED25519_HEX_RE = /^[0-9a-f]{64}$/i;
const TAP_ID_RE = /^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$/;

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
}

export function validateCommunityTapDescriptor(
  input: Omit<CommunityTapDescriptor, "schema_version" | "enabled"> & {
    schema_version?: number;
    enabled?: boolean;
  },
  options: { allowDevHttpLoopback?: boolean } = {},
): CommunityTapDescriptor {
  const tapId = String(input.tap_id ?? "").trim();
  if (!TAP_ID_RE.test(tapId)) {
    throw new Error(
      `Invalid tap_id "${tapId}": must be 3-48 lowercase ASCII letters, digits, or hyphens`,
    );
  }
  if (RESERVED_TAP_IDS.has(tapId)) {
    throw new Error(`Reserved tap_id "${tapId}" cannot be used by a community tap`);
  }

  const displayName = String(input.display_name ?? "").trim();
  if (!displayName || displayName.length > 80 || /[\x00-\x1f\x7f]/.test(displayName)) {
    throw new Error(`Invalid display_name for tap "${tapId}"`);
  }

  const rawUrl = String(input.catalog_url ?? "").trim().replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid catalog_url for tap "${tapId}": ${rawUrl}`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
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
  if (
    parsed.protocol !== "https:" &&
    !(options.allowDevHttpLoopback && parsed.protocol === "http:" && isLoopback)
  ) {
    throw new Error(
      `Invalid catalog_url for tap "${tapId}": must use https://`,
    );
  }

  const publicKey = String(input.public_key ?? "").trim().toLowerCase();
  if (!ED25519_HEX_RE.test(publicKey)) {
    throw new Error(`Invalid public_key for tap "${tapId}": expected 64 hex characters`);
  }

  if (!Array.isArray(input.allowed_namespace_prefixes) || input.allowed_namespace_prefixes.length === 0) {
    throw new Error(`Tap "${tapId}" must declare at least one allowed_namespace_prefixes entry`);
  }
  const namespaces: string[] = [];
  for (const rawNs of input.allowed_namespace_prefixes) {
    const ns = String(rawNs ?? "").trim().toLowerCase();
    validateNamespacePrefix(ns);
    if (!namespaces.includes(ns)) namespaces.push(ns);
  }

  return {
    schema_version: 1,
    tap_id: tapId,
    display_name: displayName,
    catalog_url: rawUrl,
    public_key: publicKey,
    allowed_namespace_prefixes: namespaces,
    enabled: input.enabled ?? true,
  };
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
