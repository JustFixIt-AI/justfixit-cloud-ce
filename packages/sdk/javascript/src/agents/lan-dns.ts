/**
 * DNS / mDNS Rebinding Protection & Pinned LAN IP Resolution for IoT Agents (`BUG-054`).
 *
 * Security invariants:
 * - Resolves `.local` / LAN hostnames ONCE before transport connection via a
 *   pluggable `LanHostResolver` (defaulting to `node:dns/promises` `lookup`).
 * - Validates EVERY resolved IP address strictly against RFC1918 IPv4
 *   (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or RFC 4193 IPv6 ULA
 *   (`fc00::/7`).
 * - Rejects public internet IPs, loopback (`127.0.0.0/8`, `::1`), link-local
 *   (`169.254.0.0/16`, `fe80::/10`), cloud metadata (`169.254.169.254`),
 *   unspecified (`0.0.0.0`, `::`), RFC 6598 shared address space, and ALL
 *   IPv4-mapped IPv6 addresses (`::ffff:...`).
 * - Returns the pinned resolved IP so transports connect directly to the
 *   validated IP without re-resolving `.local` (eliminating DNS rebinding TOCTOU).
 */
import { lookup as dnsLookup } from "node:dns/promises";
import { IoTAgentError } from "./types.js";

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SHELL_META_RE = /[;&|`$(){}[\]<>\\'"\n\r]/;

/**
 * Pluggable DNS/mDNS hostname resolver returning one or more resolved IP strings.
 */
export type LanHostResolver = (
  hostname: string,
) => Promise<string | readonly string[]> | string | readonly string[];

/** Strict dotted-quad IPv4 validator (4 decimal octets `0..255`). */
function isStrictIpv4(raw: string): boolean {
  if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) return false;
  const match =
    /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(
      raw.trim(),
    );
  if (!match) return false;
  return match.slice(1).every((part) => Number(part) <= 255);
}

/** Strict pure-hex RFC 4291 IPv6 validator (rejects IPv4-mapped dotted suffixes). */
function isStrictPureHexIpv6(raw: string): boolean {
  if (typeof raw !== "string" || CONTROL_CHAR_RE.test(raw)) return false;
  const host = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.length > 45 || !/^[0-9a-f:]+$/.test(host)) return false;
  const colonCount = (host.match(/:/g) ?? []).length;
  if (colonCount < 2 || host.includes(":::")) return false;
  const parts = host.split("::");
  if (parts.length > 2) return false;
  if (parts.length === 1) {
    const groups = host.split(":");
    return groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/.test(g));
  }
  const [left, right] = parts;
  if (
    left.startsWith(":") ||
    left.endsWith(":") ||
    right.startsWith(":") ||
    right.endsWith(":")
  ) {
    return false;
  }
  const leftGroups = left === "" ? [] : left.split(":");
  const rightGroups = right === "" ? [] : right.split(":");
  const all = [...leftGroups, ...rightGroups];
  return all.length < 8 && all.every((g) => /^[0-9a-f]{1,4}$/.test(g));
}

/**
 * Returns `true` iff `rawIp` is strictly a private LAN RFC1918 IPv4 address
 * (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or IPv6 ULA (`fc00::/7`).
 *
 * Explicitly rejects:
 * - Public IPs (`8.8.8.8`, `2606:4700::1`, etc.)
 * - Loopback (`127.0.0.0/8`, `::1`)
 * - Link-local & cloud metadata (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`)
 * - Unspecified (`0.0.0.0`, `::`)
 * - IPv4-mapped IPv6 (`::ffff:192.168.1.1`, `::ffff:a9fe:a9fe`, etc.)
 */
export function isStrictPrivateLanIp(rawIp: string): boolean {
  if (typeof rawIp !== "string" || CONTROL_CHAR_RE.test(rawIp)) {
    return false;
  }
  const bare = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!bare || bare.includes("%")) {
    return false;
  }

  if (isStrictIpv4(bare)) {
    const [a, b] = bare.split(".").map(Number);
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }

  // Reject any IPv4-mapped IPv6 (dotted or hex form like ::ffff:a9fe:a9fe / 0:0:0:0:0:ffff:...)
  if (bare.includes(":")) {
    if (!isStrictPureHexIpv6(bare)) {
      return false;
    }
    const firstHextet = bare.split(":")[0] || "";
    // Strictly RFC 4193 IPv6 ULA (fc00::/7): first hextet must be fc00..fdff
    return /^f[cd][0-9a-f]{2}$/.test(firstHextet);
  }

  return false;
}

/** Default OS DNS/mDNS resolver using Node's `dns.lookup(..., { all: true })`. */
export async function defaultLanHostResolver(
  hostname: string,
): Promise<readonly string[]> {
  const results = await dnsLookup(hostname, { all: true, verbatim: true });
  return results.map((entry) => entry.address);
}

/** Format an IPv4 or IPv6 address for safe embedding as a URL hostname. */
export function formatIpForUrl(ip: string): string {
  const bare = ip.trim().replace(/^\[|\]$/g, "");
  return bare.includes(":") ? `[${bare}]` : bare;
}

/**
 * Resolve a LAN target host ONCE and pin its validated RFC1918 / IPv6 ULA IP.
 *
 * - If `rawHost` is already an IPv4/IPv6 literal, validates it directly against
 *   {@link isStrictPrivateLanIp} without issuing a DNS query.
 * - If `rawHost` is an mDNS `.local` hostname, calls `resolveHost` ONCE,
 *   verifies EVERY returned address satisfies {@link isStrictPrivateLanIp}
 *   (fail-closed on dual-record public/metadata/loopback/IPv4-mapped answers),
 *   and returns the pinned first IP address.
 */
export async function resolveAndPinLanHost(
  rawHost: string,
  resolveHost: LanHostResolver = defaultLanHostResolver,
): Promise<string> {
  if (
    typeof rawHost !== "string" ||
    CONTROL_CHAR_RE.test(rawHost) ||
    SHELL_META_RE.test(rawHost)
  ) {
    throw new IoTAgentError(
      "INVALID_TARGET_HOST",
      "Target host must be a valid control-char-free LAN host",
    );
  }

  const bare = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!bare || bare.length > 253) {
    throw new IoTAgentError("INVALID_TARGET_HOST", "Target host is empty or too long");
  }

  // Direct IP literal: validate strictly without DNS resolution.
  if (isStrictIpv4(bare) || bare.includes(":")) {
    if (!isStrictPrivateLanIp(bare)) {
      throw new IoTAgentError(
        "INVALID_TARGET_HOST",
        `Target IP "${bare}" is not a strict private LAN RFC1918/ULA address`,
      );
    }
    return bare;
  }

  // Only mDNS `.local` hostnames are eligible for resolution.
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local$/.test(bare)) {
    throw new IoTAgentError(
      "INVALID_TARGET_HOST",
      `Target host "${bare}" is not an authorized RFC1918, IPv6 ULA, or .local LAN host`,
    );
  }

  let rawResolved: string | readonly string[];
  try {
    rawResolved = await resolveHost(bare);
  } catch (err) {
    throw new IoTAgentError(
      "INVALID_TARGET_HOST",
      `Failed to resolve LAN host "${bare}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const addresses = (Array.isArray(rawResolved) ? rawResolved : [rawResolved])
    .map((addr) => (typeof addr === "string" ? addr.trim().toLowerCase().replace(/^\[|\]$/g, "") : ""))
    .filter(Boolean);

  if (addresses.length === 0) {
    throw new IoTAgentError(
      "INVALID_TARGET_HOST",
      `LAN host "${bare}" resolved to zero IP addresses`,
    );
  }

  for (const ip of addresses) {
    if (!isStrictPrivateLanIp(ip)) {
      throw new IoTAgentError(
        "INVALID_TARGET_HOST",
        `DNS/mDNS rebinding guard blocked "${bare}": resolved address "${ip}" is not a strict private LAN RFC1918/ULA IP`,
      );
    }
  }

  return addresses[0];
}
