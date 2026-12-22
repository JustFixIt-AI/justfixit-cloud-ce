/**
 * JFX Signature Contract v1 + v2 Hybrid PQC (`ADR-019` Phase 2).
 *
 * - **v1 (transition):** Ed25519 over the UTF-8 bytes of the `content_hash`
 *   string (`sha256:<64-hex>` over RFC 8785 JCS canonical content minus
 *   `signatures`); signatures are emitted as lowercase hex and keys are raw
 *   32-byte hex. See `docs/architecture/SIGNATURE_CONTRACT.md`.
 * - **v2 (hybrid PQC):** `ML-DSA-87 (FIPS 204) + ECDSA P-384 (SHA-384)` dual
 *   signature over `justfixit-jfx-v2\n || canonical_bytes`, paired with
 *   `signatures.content_hash_sha384` (`sha384:<96-hex>`). Additive alongside
 *   v1 so existing v1 verifiers continue working during transition.
 */
import {
  createHash,
  sign as edSign,
  verify as edVerify,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import canonicalize from "canonicalize";
import type {
  HybridPublicKeyV2,
  JfxPackage,
  SignatureEnvelopeV2,
} from "@justfixit/shared-types";
import {
  checkPackageAgainstRevocationManifest,
  loadDefaultRevocationManifest,
  mergeKillSwitchRevokedPackages,
  mergeRevocationManifests,
  signHybridV2,
  verifyHybridV2,
  type HybridKeyPairV2,
  type HybridPrivateKeyV2,
  type KillSwitchRevokedPackage,
  type RevocationManifest,
} from "@justfixit/signing";
import { prepareCanonicalPackageObject } from "./jcs-guard.js";

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REVOCATION_MANIFEST_CANDIDATES: readonly string[] = [
  resolve(THIS_DIR, "../../../config/trust/revocations.json"),
  resolve(THIS_DIR, "../../config/trust/revocations.json"),
  resolve(THIS_DIR, "../../../../config/trust/revocations.json"),
];

let cachedDefaultRevocationManifest: RevocationManifest | null = null;

/**
 * Return the canonical built-in revocation manifest loaded from
 * `config/trust/revocations.json` (cached after first fail-closed read).
 */
export function getDefaultRevocationManifest(): RevocationManifest {
  if (!cachedDefaultRevocationManifest) {
    cachedDefaultRevocationManifest = loadDefaultRevocationManifest(
      REVOCATION_MANIFEST_CANDIDATES,
    );
  }
  return cachedDefaultRevocationManifest;
}

/** Optional revocation overrides and separate vendor keys merged monotonically. */
export interface VerifyPackageOptions {
  revocationManifest?: RevocationManifest;
  killSwitchRevokedPackages?: readonly KillSwitchRevokedPackage[];
  trustedVendorKeys?: readonly HybridPublicKeyV2[];
}

function resolveEffectiveRevocationManifest(
  options?: VerifyPackageOptions,
): RevocationManifest {
  let effective = getDefaultRevocationManifest();
  if (options?.revocationManifest) {
    effective = mergeRevocationManifests(effective, options.revocationManifest, {
      enforceMonotonicSequence: false,
    });
  }
  if (options?.killSwitchRevokedPackages && options.killSwitchRevokedPackages.length > 0) {
    effective = mergeKillSwitchRevokedPackages(
      effective,
      options.killSwitchRevokedPackages,
    );
  }
  return effective;
}

function formatRevokedError(
  packageId: string | undefined,
  version: string | undefined,
  reason: string | undefined,
): string {
  const idLabel = packageId || "<unknown>";
  const verLabel = version || "<unknown>";
  return `package ${idLabel}@${verLabel} is revoked: ${reason || "package is on the signed revocation list"}`;
}

function checkPackageRevocation(
  pkg: JfxPackage,
  manifest: RevocationManifest,
): string | null {
  const raw = pkg as unknown as {
    package_id?: unknown;
    version?: unknown;
    signatures?: Record<string, unknown>;
  };
  const packageId = typeof raw.package_id === "string" ? raw.package_id : undefined;
  const version = typeof raw.version === "string" ? raw.version : undefined;
  const sigs = raw.signatures && typeof raw.signatures === "object" ? raw.signatures : undefined;
  const contentHash =
    typeof sigs?.["content_hash"] === "string" ? sigs["content_hash"] : undefined;
  const contentHashSha384 =
    typeof sigs?.["content_hash_sha384"] === "string"
      ? sigs["content_hash_sha384"]
      : undefined;

  const hit = checkPackageAgainstRevocationManifest(manifest, {
    packageId,
    version,
    contentHash,
    contentHashSha384,
  });
  if (hit.revoked) {
    return formatRevokedError(packageId, version, hit.reason);
  }
  // Recompute canonical SHA-256 and SHA-384 so v2-only packages (omitting
  // `signatures.content_hash`) or swapped headers cannot bypass hash revocations.
  try {
    const canonicalBytes = computeCanonicalPackageBytes(pkg);
    const recomputedSha256 = `sha256:${createHash("sha256").update(canonicalBytes).digest("hex")}`;
    const recomputedSha384 = `sha384:${createHash("sha384").update(canonicalBytes).digest("hex")}`;
    if (recomputedSha256 !== contentHash || recomputedSha384 !== contentHashSha384) {
      const recomputedHit = checkPackageAgainstRevocationManifest(manifest, {
        packageId,
        version,
        contentHash: recomputedSha256,
        contentHashSha384: recomputedSha384,
      });
      if (recomputedHit.revoked) {
        return formatRevokedError(packageId, version, recomputedHit.reason);
      }
    }
  } catch {
    // Non-canonicalizable packages fail downstream validation/signature checks.
  }
  return null;
}

/** RFC 8785 (JCS) canonical UTF-8 bytes of `pkg` with `signatures` removed. */
export function computeCanonicalPackageBytes(pkg: unknown): Buffer {
  const rest = prepareCanonicalPackageObject(pkg);
  const canonical = canonicalize(rest);
  if (typeof canonical !== "string") {
    throw new Error("RFC 8785 canonicalization failed for JFX package");
  }
  return Buffer.from(canonical, "utf8");
}

/** sha256:<hex> over the RFC 8785 canonical form of the package minus signatures. */
export function computeContentHash(pkg: unknown): string {
  const canonicalBytes = computeCanonicalPackageBytes(pkg);
  const digest = createHash("sha256").update(canonicalBytes).digest("hex");
  return `sha256:${digest}`;
}

/** sha384:<96-hex> over the RFC 8785 canonical form of the package minus signatures (`ADR-019`). */
export function computeCanonicalContentHashSha384(pkg: unknown): string {
  const canonicalBytes = computeCanonicalPackageBytes(pkg);
  const digest = createHash("sha384").update(canonicalBytes).digest("hex");
  return `sha384:${digest}`;
}

const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const HEX64 = /^[0-9a-f]{64}$/i;
const HEX128 = /^[0-9a-f]{128}$/i;

export function isHexSignature(value: string): boolean {
  return HEX128.test(value);
}

function privateKeyFromHex(hex: string) {
  if (!HEX64.test(hex)) throw new Error("private key must be 64 hex chars (32 bytes)");
  return createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(hex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
}

function publicKeyFromHex(hex: string) {
  if (!HEX64.test(hex)) throw new Error("public key must be 64 hex chars (32 bytes)");
  return createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, Buffer.from(hex, "hex")]),
    format: "der",
    type: "spki",
  });
}

/** Raw 32-byte public key (hex) from a raw 32-byte private seed (hex). */
export function derivePublicKeyHex(privateKeyHex: string): string {
  const jwk = privateKeyFromHex(privateKeyHex).export({ format: "jwk" }) as { x: string };
  return Buffer.from(jwk.x, "base64url").toString("hex");
}

/** Ed25519-sign the UTF-8 bytes of the content_hash STRING. Returns 128-hex. */
export function signContentHash(contentHash: string, privateKeyHex: string): string {
  const sig = edSign(null, Buffer.from(contentHash, "utf-8"), privateKeyFromHex(privateKeyHex));
  return Buffer.from(sig).toString("hex");
}

/** Verify a 128-hex Ed25519 signature over the content_hash string under a 64-hex key. */
export function verifyEd25519(contentHash: string, signatureHex: string, publicKeyHex: string): boolean {
  if (!HEX128.test(signatureHex)) return false;
  try {
    return edVerify(null, Buffer.from(contentHash, "utf-8"), publicKeyFromHex(publicKeyHex), Buffer.from(signatureHex, "hex"));
  } catch {
    return false;
  }
}

export interface VerificationResult {
  valid: boolean;
  contentHash?: string;
  error?: string;
}

/**
 * Full verification: revocation check (`config/trust/revocations.json` plus any
 * optional remote/kill-switch revocations), fixed-algorithm (Ed25519 only —
 * never dispatch on the package-supplied signature_format), content integrity
 * (recompute + match content_hash), v2 `vendor != platform` independence, then
 * signature over the content_hash string under the trusted key. Prefers the
 * platform signature, falls back to vendor.
 */
export function verifyPackage(
  pkg: JfxPackage,
  trustedPublicKeyHex: string,
  options?: VerifyPackageOptions,
): VerificationResult {
  let manifest: RevocationManifest;
  try {
    manifest = resolveEffectiveRevocationManifest(options);
  } catch (err) {
    return {
      valid: false,
      error: `revocation check failed closed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  const revokedErr = checkPackageRevocation(pkg, manifest);
  if (revokedErr) {
    return { valid: false, error: revokedErr };
  }

  const sigs = (pkg as unknown as { signatures?: Record<string, unknown> }).signatures;
  if (!sigs || typeof sigs !== "object") return { valid: false, error: "missing signatures block" };
  const dualSlotErr = validateV2DualSlotIndependence(sigs);
  if (dualSlotErr) return { valid: false, error: dualSlotErr };

  const fmt = sigs["signature_format"];
  if (fmt !== undefined && fmt !== "ed25519") {
    return { valid: false, error: `unsupported signature_format: ${String(fmt)} (only ed25519)` };
  }

  const declared = sigs["content_hash"];
  if (typeof declared !== "string" || declared.length === 0) {
    return { valid: false, error: "missing content_hash" };
  }
  const hashResult = safeComputeContentHash(pkg);
  if (!hashResult.ok) return { valid: false, error: hashResult.error };
  if (hashResult.hash !== declared) {
    return { valid: false, contentHash: hashResult.hash, error: "content_hash does not match package content" };
  }

  const rawMeta = pkg as unknown as { package_id?: unknown; version?: unknown };
  const computedRevoked = checkPackageAgainstRevocationManifest(manifest, {
    packageId: typeof rawMeta.package_id === "string" ? rawMeta.package_id : undefined,
    version: typeof rawMeta.version === "string" ? rawMeta.version : undefined,
    contentHash: hashResult.hash,
  });
  if (computedRevoked.revoked) {
    return {
      valid: false,
      contentHash: hashResult.hash,
      error: formatRevokedError(
        typeof rawMeta.package_id === "string" ? rawMeta.package_id : undefined,
        typeof rawMeta.version === "string" ? rawMeta.version : undefined,
        computedRevoked.reason,
      ),
    };
  }

  const entry = (sigs["platform"] ?? sigs["vendor"]) as { signature?: string } | undefined;
  if (!entry?.signature) return { valid: false, error: "no platform or vendor signature" };

  const ok = verifyEd25519(declared, entry.signature, trustedPublicKeyHex);
  return ok
    ? { valid: true, contentHash: declared }
    : { valid: false, error: "signature does not verify under the trusted key" };
}

const SHA384_HASH_RE = /^sha384:[0-9a-f]{96}$/;

/** Result of {@link verifyPackageHybridV2}. */
export interface HybridVerificationResultV2 {
  valid: boolean;
  key_id?: string;
  contentHashSha384?: string;
  error?: string;
}

/**
 * Sign a JFX package with a hybrid v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`)
 * dual-signature envelope (`ADR-019` Phase 2).
 *
 * Returns a shallow-cloned package with `signatures.content_hash_sha384` and
 * `signatures.v2` populated while preserving all existing v1 `signatures`
 * fields (`platform`, `vendor`, `content_hash`, `signature_format`).
 */
export function signPackageHybridV2(
  pkg: JfxPackage,
  keyPairOrPrivateKey: HybridKeyPairV2 | HybridPrivateKeyV2,
): JfxPackage {
  const privateKey: HybridPrivateKeyV2 =
    "privateKey" in keyPairOrPrivateKey
      ? keyPairOrPrivateKey.privateKey
      : keyPairOrPrivateKey;
  const canonicalBytes = computeCanonicalPackageBytes(pkg);
  const contentHashSha384 = `sha384:${createHash("sha384").update(canonicalBytes).digest("hex")}`;
  const envelope: SignatureEnvelopeV2 = signHybridV2("jfx", canonicalBytes, privateKey);
  const existingSigs = pkg.signatures ?? { content_hash: computeContentHash(pkg) };
  return {
    ...pkg,
    signatures: {
      ...existingSigs,
      content_hash: existingSigs.content_hash || computeContentHash(pkg),
      content_hash_sha384: contentHashSha384,
      v2: envelope,
    },
  };
}

/**
 * Verify a JFX package's hybrid v2 dual-signature envelope (`signatures.v2`)
 * and `signatures.content_hash_sha384` against `trustedKeys` (`ADR-019` Phase 2),
 * enforcing the canonical revocation list (`config/trust/revocations.json` plus
 * any optional remote/kill-switch revocations).
 *
 * Security invariants (fail-closed):
 * - Enforces revocation checks by `(package_id, version)`, `content_hash`, and
 *   `content_hash_sha384` before returning valid.
 * - Recomputes RFC 8785 JCS canonical bytes (minus `signatures`) and requires
 *   `signatures.content_hash_sha384` to be present, well-formed, and match.
 * - Verifies BOTH `ECDSA P-384 / SHA-384` and `ML-DSA-87` over
 *   `justfixit-jfx-v2\n || canonical_bytes` via {@link verifyHybridV2}.
 */
export function verifyPackageHybridV2(
  pkg: JfxPackage,
  trustedKeys: readonly HybridPublicKeyV2[],
  optionsOrVendorKeys?: VerifyPackageOptions | readonly HybridPublicKeyV2[],
): HybridVerificationResultV2 {
  const isVendorArray = Array.isArray(optionsOrVendorKeys);
  const options = isVendorArray
    ? undefined
    : (optionsOrVendorKeys as VerifyPackageOptions | undefined);
  const trustedVendorKeys = isVendorArray
    ? (optionsOrVendorKeys as readonly HybridPublicKeyV2[])
    : options?.trustedVendorKeys;
  let manifest: RevocationManifest;
  try {
    manifest = resolveEffectiveRevocationManifest(options);
  } catch (err) {
    return {
      valid: false,
      error: `revocation check failed closed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  const revokedErr = checkPackageRevocation(pkg, manifest);
  if (revokedErr) {
    return { valid: false, error: revokedErr };
  }

  const sigs = (pkg as unknown as { signatures?: Record<string, unknown> }).signatures;
  if (!sigs || typeof sigs !== "object" || Array.isArray(sigs)) {
    return { valid: false, error: "missing signatures block" };
  }

  if (trustedVendorKeys) {
    for (const pk of trustedKeys) {
      for (const vk of trustedVendorKeys) {
        if (
          pk.key_id === vk.key_id ||
          pk.p384_spki_b64 === vk.p384_spki_b64 ||
          pk.ml_dsa_87_pub_b64 === vk.ml_dsa_87_pub_b64
        ) {
          return {
            valid: false,
            error: `fix-packages-platform and fix-packages-vendor must not share key_id or key material ('${pk.key_id}')`,
          };
        }
      }
    }
  }

  const dualSlotErr = validateV2DualSlotIndependence(sigs);
  if (dualSlotErr) {
    return { valid: false, error: dualSlotErr };
  }

  const declaredSha384 = sigs["content_hash_sha384"];
  if (typeof declaredSha384 !== "string" || !SHA384_HASH_RE.test(declaredSha384)) {
    return {
      valid: false,
      error: "missing or malformed signatures.content_hash_sha384 (expected sha384:<96-hex>)",
    };
  }

  let canonicalBytes: Buffer;
  try {
    canonicalBytes = computeCanonicalPackageBytes(pkg);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "canonicalization failed",
    };
  }

  const computedSha256 = `sha256:${createHash("sha256").update(canonicalBytes).digest("hex")}`;
  const computedSha384 = `sha384:${createHash("sha384").update(canonicalBytes).digest("hex")}`;
  if (computedSha384 !== declaredSha384) {
    return {
      valid: false,
      contentHashSha384: computedSha384,
      error: "content_hash_sha384 does not match canonical package content",
    };
  }

  const rawMeta = pkg as unknown as { package_id?: unknown; version?: unknown };
  const computedRevoked = checkPackageAgainstRevocationManifest(manifest, {
    packageId: typeof rawMeta.package_id === "string" ? rawMeta.package_id : undefined,
    version: typeof rawMeta.version === "string" ? rawMeta.version : undefined,
    contentHash: computedSha256,
    contentHashSha384: computedSha384,
  });
  if (computedRevoked.revoked) {
    return {
      valid: false,
      contentHashSha384: computedSha384,
      error: formatRevokedError(
        typeof rawMeta.package_id === "string" ? rawMeta.package_id : undefined,
        typeof rawMeta.version === "string" ? rawMeta.version : undefined,
        computedRevoked.reason,
      ),
    };
  }

  const envelope = sigs["v2"];
  if (!envelope || typeof envelope !== "object") {
    return { valid: false, error: "missing signatures.v2 hybrid envelope" };
  }

  const res = verifyHybridV2("jfx", canonicalBytes, envelope, trustedKeys);
  if (!res.valid) {
    return {
      valid: false,
      contentHashSha384: computedSha384,
      error: res.error ?? "hybrid v2 signature verification failed",
    };
  }

  if (sigs["v2_vendor"] !== undefined && sigs["v2_vendor"] !== null) {
    const vendorKeys = trustedVendorKeys ?? trustedKeys;
    const vendorRes = verifyHybridV2(
      "jfx",
      canonicalBytes,
      sigs["v2_vendor"],
      vendorKeys,
    );
    if (!vendorRes.valid) {
      return {
        valid: false,
        contentHashSha384: computedSha384,
        error: vendorRes.error ?? "hybrid v2 vendor signature verification failed",
      };
    }
  }

  return {
    valid: true,
    key_id: res.key_id,
    contentHashSha384: computedSha384,
  };
}

function safeComputeContentHash(
  pkg: unknown,
): { ok: true; hash: string } | { ok: false; error: string } {
  try {
    return { ok: true, hash: computeContentHash(pkg) };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "canonicalization failed",
    };
  }
}

export {
  MAX_JCS_DEPTH,
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  prepareCanonicalPackageObject,
} from "./jcs-guard.js";

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function normalizedHexSignatureBytes(rawSig: string): Buffer {
  const trimmed = rawSig.trim();
  if (/^[0-9a-f]+$/i.test(trimmed) && trimmed.length % 2 === 0) {
    return Buffer.from(trimmed.toLowerCase(), "hex");
  }
  if (trimmed.length > 0 && trimmed.length % 4 === 0 && STRICT_BASE64_RE.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.toString("base64") === trimmed) {
      return buf;
    }
  }
  return Buffer.from(trimmed.toLowerCase(), "utf8");
}

function normalizedB64SignatureBytes(rawSig: string): Buffer {
  const trimmed = rawSig.trim();
  if (trimmed.length > 0 && trimmed.length % 4 === 0 && STRICT_BASE64_RE.test(trimmed)) {
    const buf = Buffer.from(trimmed, "base64");
    if (buf.toString("base64") === trimmed) {
      return buf;
    }
  }
  return Buffer.from(trimmed, "utf8");
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

/**
 * Enforce `vendor != platform` signature and `key_id` independence on v2
 * dual-slot packages (`SIGNATURE_CONTRACT.md` §1.6).
 *
 * Returns `null` when valid, or an error string when violated.
 */
export function validateV2DualSlotIndependence(
  sigs: Record<string, unknown>,
): string | null {
  const hasV2 =
    sigs["v2"] !== undefined ||
    sigs["v2_vendor"] !== undefined ||
    sigs["content_hash_sha384"] !== undefined;

  const vendorObj = isPlainRecord(sigs["vendor"]) ? sigs["vendor"] : null;
  const platformObj = isPlainRecord(sigs["platform"]) ? sigs["platform"] : null;

  if (vendorObj && platformObj) {
    const vk =
      typeof vendorObj["key_id"] === "string" ? vendorObj["key_id"].trim() : "";
    const pk =
      typeof platformObj["key_id"] === "string"
        ? platformObj["key_id"].trim()
        : "";
    if (vk.length > 0 && pk.length > 0 && vk === pk) {
      return `vendor and platform slots must not share key_id '${vk}'`;
    }

    if (hasV2) {
      const vs =
        typeof vendorObj["signature"] === "string"
          ? vendorObj["signature"].trim()
          : "";
      const ps =
        typeof platformObj["signature"] === "string"
          ? platformObj["signature"].trim()
          : "";
      if (
        vs.length > 0 &&
        ps.length > 0 &&
        normalizedHexSignatureBytes(vs).equals(normalizedHexSignatureBytes(ps))
      ) {
        return "v2 dual-slot package must not share identical vendor and platform signature bytes";
      }
    }
  }

  const v2Plat = isPlainRecord(sigs["v2"]) ? sigs["v2"] : null;
  const v2Vend = isPlainRecord(sigs["v2_vendor"]) ? sigs["v2_vendor"] : null;
  if (v2Plat && v2Vend) {
    const pk = typeof v2Plat["key_id"] === "string" ? v2Plat["key_id"].trim() : "";
    const vk = typeof v2Vend["key_id"] === "string" ? v2Vend["key_id"].trim() : "";
    if (pk.length > 0 && vk.length > 0 && pk === vk) {
      return `v2 dual-slot package must not share identical vendor and platform key_id '${pk}'`;
    }
    const pP384 =
      typeof v2Plat["p384_sig"] === "string" ? v2Plat["p384_sig"].trim() : "";
    const vP384 =
      typeof v2Vend["p384_sig"] === "string" ? v2Vend["p384_sig"].trim() : "";
    if (
      pP384.length > 0 &&
      vP384.length > 0 &&
      normalizedB64SignatureBytes(pP384).equals(normalizedB64SignatureBytes(vP384))
    ) {
      return "v2 dual-slot package must not share identical vendor and platform signature bytes";
    }
    const pMl =
      typeof v2Plat["ml_dsa_87_sig"] === "string"
        ? v2Plat["ml_dsa_87_sig"].trim()
        : "";
    const vMl =
      typeof v2Vend["ml_dsa_87_sig"] === "string"
        ? v2Vend["ml_dsa_87_sig"].trim()
        : "";
    if (
      pMl.length > 0 &&
      vMl.length > 0 &&
      normalizedB64SignatureBytes(pMl).equals(normalizedB64SignatureBytes(vMl))
    ) {
      return "v2 dual-slot package must not share identical vendor and platform signature bytes";
    }
  }

  return null;
}

export {
  REVOCATIONS_SIG_DOMAIN_V1,
  checkPackageAgainstRevocationManifest,
  mergeRevocationManifests,
  parseRevocationManifest,
  verifyHybridV2,
  verifyRevocationsV1,
  verifyRevocationsV2,
  type RevocationManifest,
} from "@justfixit/signing";
