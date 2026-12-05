/**
 * JFX Signature Contract v1 (single TS implementation).
 * See docs/architecture/SIGNATURE_CONTRACT.md. Ed25519 over the UTF-8 bytes of
 * the `content_hash` string; signatures are EMITTED as lowercase hex and keys
 * are raw 32-byte hex. Verification accepts hex case-insensitively (a
 * byte-identical uppercase signature must still verify).
 * content_hash = sha256 of RFC 8785 (JCS) canonical content minus signatures.
 */
import {
  createHash,
  sign as edSign,
  verify as edVerify,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import canonicalize from "canonicalize";
import type { JfxPackage } from "@justfixit/shared-types";

/** sha256:<hex> over the RFC 8785 canonical form of the package minus signatures. */
export function computeContentHash(pkg: unknown): string {
  const rest = { ...(pkg as Record<string, unknown>) };
  delete rest.signatures;
  const canonical = canonicalize(rest) as string;
  const digest = createHash("sha256").update(canonical, "utf-8").digest("hex");
  return `sha256:${digest}`;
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

  const computed = computeContentHash(pkg);
  if (computed !== declared) {
    return { valid: false, contentHash: computed, error: "content_hash does not match package content" };
  }

  const entry = (sigs["platform"] ?? sigs["vendor"]) as { signature?: string } | undefined;
  if (!entry?.signature) return { valid: false, error: "no platform or vendor signature" };

  const ok = verifyEd25519(declared, entry.signature, trustedPublicKeyHex);
  return ok
    ? { valid: true, contentHash: declared }
    : { valid: false, error: "signature does not verify under the trusted key" };
}
