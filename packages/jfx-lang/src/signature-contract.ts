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
import canonicalize from "canonicalize";
import type {
  HybridPublicKeyV2,
  JfxPackage,
  SignatureEnvelopeV2,
} from "@justfixit/shared-types";
import {
  signHybridV2,
  verifyHybridV2,
  type HybridKeyPairV2,
  type HybridPrivateKeyV2,
} from "@justfixit/signing";
import { prepareCanonicalPackageObject } from "./jcs-guard.js";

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
 * Full verification: fixed-algorithm (Ed25519 only — never dispatch on the
 * package-supplied signature_format), content integrity (recompute + match
 * content_hash), then signature over the content_hash string under the trusted
 * key. Prefers the platform signature, falls back to vendor.
 */
export function verifyPackage(pkg: JfxPackage, trustedPublicKeyHex: string): VerificationResult {
  const sigs = (pkg as unknown as { signatures?: Record<string, unknown> }).signatures;
  if (!sigs || typeof sigs !== "object") return { valid: false, error: "missing signatures block" };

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
 * and `signatures.content_hash_sha384` against `trustedKeys` (`ADR-019` Phase 2).
 *
 * Security invariants (fail-closed):
 * - Recomputes RFC 8785 JCS canonical bytes (minus `signatures`) and requires
 *   `signatures.content_hash_sha384` to be present, well-formed, and match.
 * - Verifies BOTH `ECDSA P-384 / SHA-384` and `ML-DSA-87` over
 *   `justfixit-jfx-v2\n || canonical_bytes` via {@link verifyHybridV2}.
 */
export function verifyPackageHybridV2(
  pkg: JfxPackage,
  trustedKeys: readonly HybridPublicKeyV2[],
): HybridVerificationResultV2 {
  const sigs = (pkg as unknown as { signatures?: Record<string, unknown> }).signatures;
  if (!sigs || typeof sigs !== "object" || Array.isArray(sigs)) {
    return { valid: false, error: "missing signatures block" };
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

  const computedSha384 = `sha384:${createHash("sha384").update(canonicalBytes).digest("hex")}`;
  if (computedSha384 !== declaredSha384) {
    return {
      valid: false,
      contentHashSha384: computedSha384,
      error: "content_hash_sha384 does not match canonical package content",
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

export { assertSafeJcsJsonText, assertSafeJcsValue } from "./jcs-guard.js";
