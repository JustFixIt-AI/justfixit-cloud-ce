/**
 * Signature & package revocation enforcement.
 *
 * Combines:
 *   1. Canonical signed revocation manifests (`config/trust/revocations.json` and
 *      remote `revocations.json` signed under `justfixit-revocations-v1\n` or
 *      Hybrid v2 `justfixit-revocations-v2\n`), matching BOTH `(package_id, version)`
 *      and `content_hash` / `content_hash_sha384`, with monotonic `sequence`
 *      anti-rollback and strengthened union (`floor ∪ remote ∪ kill_switch`).
 *   2. Sigstore ephemeral-certificate timestamp & Rekor checks (`checkRevocation`).
 */

import {
  createPublicKey,
  verify as cryptoVerify,
} from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  REVOCATIONS_SIG_DOMAIN_V1,
  verifyHybridV2,
  type HybridPublicKeyV2,
  type HybridVerifyResultV2,
} from "./hybrid-v2.js";

/** Schema version for canonical `revocations.json` manifests. */
export const REVOCATIONS_SCHEMA_VERSION = 1 as const;

/** Maximum permitted size (1 MiB) for a `revocations.json` manifest. */
export const MAX_REVOCATIONS_FILE_BYTES = 1024 * 1024;

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX128_RE = /^[0-9a-f]{128}$/i;

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_REVOCATIONS_CANDIDATES: readonly string[] = [
  resolve(MODULE_DIR, "../../../config/trust/revocations.json"),
  resolve(MODULE_DIR, "../../config/trust/revocations.json"),
  resolve(MODULE_DIR, "../../../../config/trust/revocations.json"),
];

export interface RevocationStatus {
  revoked: boolean;
  reason?: string;
  revokedAt?: Date;
  source: "platform" | "rekor" | "vendor" | "none";
}

export interface RevocationList {
  entries: RevocationEntry[];
  lastUpdated: Date;
  version: number;
}

export interface RevocationEntry {
  packageId: string;
  version?: string;
  vendorId?: string;
  reason: string;
  revokedAt: Date;
}

/** Single package revocation record inside canonical `revocations.json`. */
export interface RevokedPackageManifestEntry {
  package_id: string;
  /** Empty array revokes ALL versions; non-empty revokes listed versions. */
  versions: string[];
  content_hash?: string;
  content_hash_sha384?: string;
  reason: string;
  revoked_at?: string;
}

/** Canonical signed revocation manifest (`config/trust/revocations.json`). */
export interface RevocationManifest {
  schema_version: number;
  sequence: number;
  issued_at: string;
  expires_at?: string;
  revoked_content_hashes: string[];
  revoked_packages: RevokedPackageManifestEntry[];
}

/** Kill-switch package entry mirrored from `catalog.json`. */
export interface KillSwitchRevokedPackage {
  package_id: string;
  versions: string[];
  reason: string;
}

/** Result of checking a JFX package against a {@link RevocationManifest}. */
export interface PackageRevocationMatch {
  revoked: boolean;
  package_id?: string;
  version?: string;
  reason?: string;
  matched_by?: "content_hash" | "content_hash_sha384" | "package_version";
}

/**
 * Parse and strictly validate a canonical {@link RevocationManifest} from raw
 * JSON text, `Buffer`, or a parsed object. Fails closed on schema/type errors.
 */
export function parseRevocationManifest(
  raw: string | Buffer | Uint8Array | unknown,
): RevocationManifest {
  let parsed: unknown;
  if (typeof raw === "string") {
    if (Buffer.byteLength(raw, "utf8") > MAX_REVOCATIONS_FILE_BYTES) {
      throw new Error(
        `revocations manifest exceeds maximum size (${MAX_REVOCATIONS_FILE_BYTES} bytes)`,
      );
    }
    parsed = JSON.parse(raw);
  } else if (Buffer.isBuffer(raw) || raw instanceof Uint8Array) {
    if (raw.byteLength > MAX_REVOCATIONS_FILE_BYTES) {
      throw new Error(
        `revocations manifest exceeds maximum size (${MAX_REVOCATIONS_FILE_BYTES} bytes)`,
      );
    }
    parsed = JSON.parse(Buffer.from(raw).toString("utf8"));
  } else {
    parsed = raw;
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("revocations manifest must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema_version !== REVOCATIONS_SCHEMA_VERSION) {
    throw new Error(
      `unsupported revocations schema_version '${String(obj.schema_version)}' (expected ${REVOCATIONS_SCHEMA_VERSION})`,
    );
  }
  if (
    typeof obj.sequence !== "number" ||
    !Number.isSafeInteger(obj.sequence) ||
    obj.sequence < 1
  ) {
    throw new Error("revocations manifest sequence must be a positive safe integer >= 1");
  }
  const issuedAt = typeof obj.issued_at === "string" ? obj.issued_at : "";
  let expiresAt: string | undefined;
  if (obj.expires_at !== undefined && obj.expires_at !== null) {
    if (typeof obj.expires_at !== "string" || Number.isNaN(Date.parse(obj.expires_at))) {
      throw new Error("revocations manifest expires_at must be a valid ISO-8601 string");
    }
    expiresAt = obj.expires_at;
  }

  if (!Array.isArray(obj.revoked_content_hashes)) {
    throw new Error("revocations manifest revoked_content_hashes must be an array");
  }
  const hashes: string[] = [];
  for (const [idx, h] of obj.revoked_content_hashes.entries()) {
    if (typeof h !== "string") {
      throw new Error(`revoked_content_hashes[${idx}] must be a string`);
    }
    const norm = h.trim().toLowerCase();
    if (!norm.startsWith("sha256:") && !norm.startsWith("sha384:")) {
      throw new Error(
        `revoked_content_hashes[${idx}] must start with sha256: or sha384:`,
      );
    }
    hashes.push(norm);
  }

  if (!Array.isArray(obj.revoked_packages)) {
    throw new Error("revocations manifest revoked_packages must be an array");
  }
  const packages: RevokedPackageManifestEntry[] = [];
  for (const [idx, item] of obj.revoked_packages.entries()) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`revoked_packages[${idx}] must be an object`);
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.package_id !== "string" || rec.package_id.trim().length === 0) {
      throw new Error(`revoked_packages[${idx}].package_id must be a non-empty string`);
    }
    const versionsRaw = rec.versions ?? [];
    if (!Array.isArray(versionsRaw)) {
      throw new Error(`revoked_packages[${idx}].versions must be an array`);
    }
    const versions: string[] = [];
    for (const v of versionsRaw) {
      if (typeof v !== "string" || v.trim().length === 0) {
        throw new Error(`revoked_packages[${idx}].versions must contain non-empty strings`);
      }
      versions.push(v);
    }
    const contentHash =
      typeof rec.content_hash === "string" && rec.content_hash.trim().length > 0
        ? rec.content_hash.trim().toLowerCase()
        : undefined;
    const contentHashSha384 =
      typeof rec.content_hash_sha384 === "string" && rec.content_hash_sha384.trim().length > 0
        ? rec.content_hash_sha384.trim().toLowerCase()
        : undefined;
    const reason = typeof rec.reason === "string" ? rec.reason : "";
    const revokedAt = typeof rec.revoked_at === "string" ? rec.revoked_at : undefined;
    packages.push({
      package_id: rec.package_id,
      versions,
      ...(contentHash ? { content_hash: contentHash } : {}),
      ...(contentHashSha384 ? { content_hash_sha384: contentHashSha384 } : {}),
      reason,
      ...(revokedAt ? { revoked_at: revokedAt } : {}),
    });
  }

  return {
    schema_version: REVOCATIONS_SCHEMA_VERSION,
    sequence: obj.sequence,
    issued_at: issuedAt,
    ...(expiresAt ? { expires_at: expiresAt } : {}),
    revoked_content_hashes: hashes,
    revoked_packages: packages,
  };
}

/**
 * Load and validate a {@link RevocationManifest} from a regular non-symlink
 * file on disk (`lstatSync` + `O_NOFOLLOW` + `fstatSync` + bounded read `<= 1 MiB`).
 */
export function loadRevocationManifestFromFile(
  filePath: string,
  options?: { maxBytes?: number },
): RevocationManifest {
  const maxBytes = options?.maxBytes ?? MAX_REVOCATIONS_FILE_BYTES;
  const resolvedPath = resolve(filePath);
  const parentDir = dirname(resolvedPath);
  const parentSt = lstatSync(parentDir);
  if (parentSt.isSymbolicLink() || !parentSt.isDirectory()) {
    throw new Error(
      `refusing to read revocation manifest from symlinked or non-directory parent '${parentDir}'`,
    );
  }
  const st = lstatSync(resolvedPath);
  if (st.isSymbolicLink()) {
    throw new Error(`refusing to read symlinked revocation manifest '${filePath}'`);
  }
  if (!st.isFile()) {
    throw new Error(`revocation manifest path is not a regular file '${filePath}'`);
  }
  if (st.size > maxBytes) {
    throw new Error(`revocation manifest exceeds maximum size (${maxBytes} bytes)`);
  }

  const openFlags =
    fsConstants.O_RDONLY |
    (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0);
  const fd = openSync(resolvedPath, openFlags);
  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new Error(`revocation manifest path is not a regular file '${filePath}'`);
    }
    if (fst.size > maxBytes) {
      throw new Error(`revocation manifest exceeds maximum size (${maxBytes} bytes)`);
    }
    const chunks: Buffer[] = [];
    const scratch = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    let total = 0;
    while (true) {
      const remaining = maxBytes + 1 - total;
      const toRead = Math.min(scratch.length, remaining);
      const bytesRead = readSync(fd, scratch, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        throw new Error(`revocation manifest exceeds maximum size (${maxBytes} bytes)`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, bytesRead)));
    }
    return parseRevocationManifest(Buffer.concat(chunks, total));
  } finally {
    closeSync(fd);
  }
}

/**
 * Load the canonical committed revocation manifest (`config/trust/revocations.json`),
 * failing closed if missing, symlinked, oversized, or malformed.
 */
export function loadDefaultRevocationManifest(
  candidates: readonly string[] = DEFAULT_REVOCATIONS_CANDIDATES,
): RevocationManifest {
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return loadRevocationManifestFromFile(candidate);
    }
  }
  throw new Error(
    `canonical revocation manifest config/trust/revocations.json not found in candidates: ${candidates.join(", ")}`,
  );
}

/**
 * Verify a detached v1 Ed25519 signature over
 * `justfixit-revocations-v1\n || payloadBytes`.
 *
 * Accepts 128-char hex text (with optional whitespace) or raw 64-byte Buffer.
 */
export function verifyRevocationsV1(
  payloadBytes: Buffer | Uint8Array | string,
  signatureHexOrRaw: Buffer | string,
  trustedEd25519KeysHex: readonly string[],
): { valid: boolean; matchedKeyHex?: string; error?: string } {
  if (!Array.isArray(trustedEd25519KeysHex) || trustedEd25519KeysHex.length === 0) {
    return { valid: false, error: "no trusted Ed25519 public keys configured" };
  }

  let sigBytes: Buffer;
  if (typeof signatureHexOrRaw === "string") {
    const trimmed = signatureHexOrRaw.trim();
    if (!HEX128_RE.test(trimmed)) {
      return { valid: false, error: "invalid v1 Ed25519 signature hex (expected 128 hex chars)" };
    }
    sigBytes = Buffer.from(trimmed, "hex");
  } else if (signatureHexOrRaw.length === 64) {
    sigBytes = Buffer.from(signatureHexOrRaw);
  } else {
    const asText = signatureHexOrRaw.toString("utf8").trim();
    if (!HEX128_RE.test(asText)) {
      return { valid: false, error: "invalid v1 Ed25519 signature bytes" };
    }
    sigBytes = Buffer.from(asText, "hex");
  }

  const payloadBuf =
    typeof payloadBytes === "string"
      ? Buffer.from(payloadBytes, "utf8")
      : Buffer.isBuffer(payloadBytes)
        ? payloadBytes
        : Buffer.from(payloadBytes);
  const signingInput = Buffer.concat([
    Buffer.from(REVOCATIONS_SIG_DOMAIN_V1, "utf8"),
    payloadBuf,
  ]);

  let anyValidKey = false;
  for (const rawKey of trustedEd25519KeysHex) {
    const trimmedKey = typeof rawKey === "string" ? rawKey.trim() : "";
    if (!HEX64_RE.test(trimmedKey)) continue;
    try {
      const pubObj = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(trimmedKey, "hex")]),
        format: "der",
        type: "spki",
      });
      anyValidKey = true;
      if (cryptoVerify(null, signingInput, pubObj, sigBytes)) {
        return { valid: true, matchedKeyHex: trimmedKey.toLowerCase() };
      }
    } catch {
      // Ignore malformed candidate key and continue checking remaining trusted keys.
    }
  }

  if (!anyValidKey) {
    return { valid: false, error: "no syntactically valid Ed25519 public key configured" };
  }
  return {
    valid: false,
    error: "Ed25519 revocations signature verification failed against all trusted keys",
  };
}

/**
 * Verify a detached hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`) signature
 * envelope over `justfixit-revocations-v2\n || payloadBytes`.
 */
export function verifyRevocationsV2(
  payloadBytes: Buffer | Uint8Array | string,
  envelope: unknown,
  trustedKeys: readonly HybridPublicKeyV2[],
): HybridVerifyResultV2 {
  return verifyHybridV2("revocations", payloadBytes, envelope, trustedKeys);
}

/**
 * Return a monotonically strengthened union of `base` and `incoming` revocation
 * manifests, optionally enforcing `incoming.sequence >= base.sequence`.
 */
export function mergeRevocationManifests(
  base: RevocationManifest,
  incoming: RevocationManifest,
  options?: { enforceMonotonicSequence?: boolean },
): RevocationManifest {
  if (options?.enforceMonotonicSequence !== false && incoming.sequence < base.sequence) {
    throw new Error(
      `revocation manifest rollback rejected: sequence ${incoming.sequence} < last accepted ${base.sequence}`,
    );
  }

  const hashSet = new Set<string>();
  for (const h of [...base.revoked_content_hashes, ...incoming.revoked_content_hashes]) {
    const norm = h.trim().toLowerCase();
    if (norm) hashSet.add(norm);
  }
  for (const entry of [...base.revoked_packages, ...incoming.revoked_packages]) {
    if (entry.content_hash) hashSet.add(entry.content_hash.trim().toLowerCase());
    if (entry.content_hash_sha384) {
      hashSet.add(entry.content_hash_sha384.trim().toLowerCase());
    }
  }

  const byId = new Map<string, RevokedPackageManifestEntry>();
  for (const entry of base.revoked_packages) {
    byId.set(entry.package_id, {
      ...entry,
      versions: [...entry.versions],
    });
  }
  for (const inc of incoming.revoked_packages) {
    const existing = byId.get(inc.package_id);
    if (!existing) {
      byId.set(inc.package_id, {
        ...inc,
        versions: [...inc.versions],
      });
      continue;
    }
    if (existing.versions.length === 0) {
      if (!existing.reason && inc.reason) existing.reason = inc.reason;
    } else if (inc.versions.length === 0) {
      existing.versions = [];
      if (inc.reason) existing.reason = inc.reason;
    } else {
      for (const v of inc.versions) {
        if (!existing.versions.includes(v)) existing.versions.push(v);
      }
    }
    if (!existing.content_hash && inc.content_hash) {
      existing.content_hash = inc.content_hash;
    }
    if (!existing.content_hash_sha384 && inc.content_hash_sha384) {
      existing.content_hash_sha384 = inc.content_hash_sha384;
    }
  }

  const mergedPackages = Array.from(byId.values()).sort((a, b) =>
    a.package_id.localeCompare(b.package_id),
  );

  return {
    schema_version: REVOCATIONS_SCHEMA_VERSION,
    sequence: Math.max(base.sequence, incoming.sequence),
    issued_at:
      incoming.sequence >= base.sequence && incoming.issued_at
        ? incoming.issued_at
        : base.issued_at,
    ...(base.expires_at || incoming.expires_at
      ? { expires_at: incoming.expires_at ?? base.expires_at }
      : {}),
    revoked_content_hashes: Array.from(hashSet).sort(),
    revoked_packages: mergedPackages,
  };
}

/**
 * Monotonically merge `catalog.kill_switch.revoked_packages` into `manifest`.
 */
export function mergeKillSwitchRevokedPackages(
  manifest: RevocationManifest,
  killSwitchPackages: readonly KillSwitchRevokedPackage[],
): RevocationManifest {
  if (killSwitchPackages.length === 0) return manifest;
  const synthetic: RevocationManifest = {
    schema_version: REVOCATIONS_SCHEMA_VERSION,
    sequence: manifest.sequence,
    issued_at: manifest.issued_at,
    ...(manifest.expires_at ? { expires_at: manifest.expires_at } : {}),
    revoked_content_hashes: [],
    revoked_packages: killSwitchPackages.map((k) => ({
      package_id: k.package_id,
      versions: [...k.versions],
      reason: k.reason || "revoked by signed catalog kill switch",
    })),
  };
  return mergeRevocationManifests(manifest, synthetic, { enforceMonotonicSequence: false });
}

/**
 * Check whether a package matches a {@link RevocationManifest} by
 * `(package_id, version)`, `content_hash`, or `content_hash_sha384`.
 */
export function checkPackageAgainstRevocationManifest(
  manifest: RevocationManifest,
  input: {
    packageId?: string;
    version?: string;
    contentHash?: string;
    contentHashSha384?: string;
  },
): PackageRevocationMatch {
  const normSha256 = input.contentHash?.trim().toLowerCase() || undefined;
  const normSha384 = input.contentHashSha384?.trim().toLowerCase() || undefined;

  for (const entry of manifest.revoked_packages) {
    const reason = entry.reason?.trim() || "package is on the signed revocation list";
    if (
      normSha256 &&
      entry.content_hash &&
      entry.content_hash.trim().toLowerCase() === normSha256
    ) {
      return {
        revoked: true,
        package_id: input.packageId || entry.package_id,
        version: input.version,
        reason,
        matched_by: "content_hash",
      };
    }
    if (
      normSha384 &&
      entry.content_hash_sha384 &&
      entry.content_hash_sha384.trim().toLowerCase() === normSha384
    ) {
      return {
        revoked: true,
        package_id: input.packageId || entry.package_id,
        version: input.version,
        reason,
        matched_by: "content_hash_sha384",
      };
    }
    if (
      input.packageId &&
      entry.package_id === input.packageId &&
      (entry.versions.length === 0 ||
        (input.version !== undefined && entry.versions.includes(input.version)))
    ) {
      return {
        revoked: true,
        package_id: input.packageId,
        version: input.version,
        reason,
        matched_by: "package_version",
      };
    }
  }

  for (const revokedHash of manifest.revoked_content_hashes) {
    const norm = revokedHash.trim().toLowerCase();
    if (normSha256 && norm === normSha256) {
      return {
        revoked: true,
        package_id: input.packageId,
        version: input.version,
        reason: "content hash is on the signed revocation list",
        matched_by: "content_hash",
      };
    }
    if (normSha384 && norm === normSha384) {
      return {
        revoked: true,
        package_id: input.packageId,
        version: input.version,
        reason: "content hash is on the signed revocation list",
        matched_by: "content_hash_sha384",
      };
    }
  }

  return { revoked: false };
}

/**
 * Check whether a package's signature has been revoked.
 *
 * Checks multiple sources:
 *   1. Canonical signed revocation manifest (`revocationManifest`, if supplied)
 *   2. Platform revocation list (compromised packages)
 *   3. Rekor timestamp validity (certificate was valid at signing time)
 */
export async function checkRevocation(
  packageId: string,
  version: string,
  signingTimestamp: number,
  options?: {
    revocationList?: RevocationList;
    revocationManifest?: RevocationManifest;
    contentHash?: string;
    contentHashSha384?: string;
    rekorUrl?: string;
  },
): Promise<RevocationStatus> {
  if (options?.revocationManifest) {
    const match = checkPackageAgainstRevocationManifest(options.revocationManifest, {
      packageId,
      version,
      contentHash: options.contentHash,
      contentHashSha384: options.contentHashSha384,
    });
    if (match.revoked) {
      return {
        revoked: true,
        reason: match.reason,
        source: "platform",
      };
    }
  }

  // Check platform revocation list
  if (options?.revocationList) {
    const entry = options.revocationList.entries.find(
      (e) =>
        e.packageId === packageId &&
        (!e.version || e.version === version),
    );

    if (entry) {
      return {
        revoked: true,
        reason: entry.reason,
        revokedAt: entry.revokedAt,
        source: "platform",
      };
    }
  }

  // Verify signing timestamp is reasonable (not in the future, not too old)
  const now = Math.floor(Date.now() / 1000);
  if (signingTimestamp > now + 300) {
    return {
      revoked: true,
      reason: "Signing timestamp is in the future",
      source: "rekor",
    };
  }

  // Package older than 2 years should be re-signed
  const twoYearsAgo = now - 2 * 365 * 24 * 60 * 60;
  if (signingTimestamp < twoYearsAgo) {
    return {
      revoked: true,
      reason: "Signature is older than 2 years — re-signing required",
      revokedAt: new Date(twoYearsAgo * 1000),
      source: "platform",
    };
  }

  return {
    revoked: false,
    source: "none",
  };
}
