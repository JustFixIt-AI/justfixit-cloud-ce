/**
 * Vendor-native signature format verification (`ADR-019` / `FEAT-016`).
 *
 * Large vendors (Microsoft, Apple, Linux distros) have existing signing
 * infrastructure. Rather than forcing them to adopt Sigstore, we accept
 * their native signatures as the "vendor signature" layer.
 *
 * Supported formats:
 *   - Authenticode (Windows PE/MSI/CAB signing)
 *   - Apple notarization (Developer ID + notarization ticket)
 *   - GPG (Linux RPM/DEB package signing)
 *   - Sigstore (native — handled by sigstore.ts)
 *
 * All verifiers use algorithm-aware digest selection (`P-384 -> SHA384`,
 * `P-521 -> SHA512`, `RSA >= 3072 -> SHA384`, `Ed25519 / Ed448 -> null`,
 * or explicit `hashAlgorithm`) and support strict `requirePqcOr384: true`
 * enforcement via {@link verifySignatureWithPolicy}.
 */

import { X509Certificate } from "node:crypto";
import {
  verifySignatureWithPolicy,
  type SupportedHashAlgorithm,
} from "./crypto-policy.js";

export type VendorSignatureFormat =
  | "authenticode"
  | "apple-notarization"
  | "gpg"
  | "sigstore";

export interface VendorNativeVerifyResult {
  valid: boolean;
  format: VendorSignatureFormat;
  signer?: string;
  issuer?: string;
  digestUsed?: SupportedHashAlgorithm | null;
  timestamp?: number;
  error?: string;
}

export interface VendorSignatureInput {
  format: VendorSignatureFormat;
  signature: string;
  certificate?: string;
  publicKey?: string;
  artifactDigest: string;
  /** Optional explicit digest override (`SHA256`, `SHA384`, `SHA512`). Auto-detected from key if omitted. */
  hashAlgorithm?: SupportedHashAlgorithm;
  /** When `true`, fail closed on `< 384-bit` ECC (`P-256`, `Ed25519`), `< 3072-bit` RSA, or `SHA256`. */
  requirePqcOr384?: boolean;
  /** Optional custom minimum ECC field size (bits). */
  minEccBits?: number;
  /** Optional custom minimum RSA modulus size (bits). */
  minRsaBits?: number;
}

/**
 * Verify a vendor-native signature.
 *
 * Dispatches to the appropriate verification handler based on format.
 */
export async function verifyVendorNativeSignature(
  input: VendorSignatureInput,
): Promise<VendorNativeVerifyResult> {
  switch (input.format) {
    case "authenticode":
      return verifyAuthenticode(input);
    case "apple-notarization":
      return verifyAppleNotarization(input);
    case "gpg":
      return verifyGpg(input);
    case "sigstore":
      return {
        valid: false,
        format: "sigstore",
        error: "Use signPackage/verifyPackage for Sigstore signatures",
      };
  }
}

/**
 * Verify an Authenticode signature (Windows).
 *
 * Verifies the signature against the supplied certificate or SPKI public key
 * using algorithm-aware digest selection and key-strength policy.
 */
async function verifyAuthenticode(
  input: VendorSignatureInput,
): Promise<VendorNativeVerifyResult> {
  if (!input.certificate) {
    return {
      valid: false,
      format: "authenticode",
      error: "Authenticode verification requires a certificate",
    };
  }

  const result = verifySignatureWithPolicy(
    input.artifactDigest,
    input.signature,
    input.certificate,
    {
      hashAlgorithm: input.hashAlgorithm,
      requirePqcOr384: input.requirePqcOr384,
      minEccBits: input.minEccBits,
      minRsaBits: input.minRsaBits,
    },
  );

  return {
    valid: result.valid,
    format: "authenticode",
    signer: result.valid ? extractCertSubject(input.certificate) : undefined,
    digestUsed: result.digestUsed,
    timestamp: result.valid ? Math.floor(Date.now() / 1000) : undefined,
    error: result.valid
      ? undefined
      : (result.error ?? "Authenticode signature verification failed"),
  };
}

/**
 * Verify an Apple notarization signature.
 *
 * Verifies the Developer ID signature against the supplied certificate or SPKI
 * public key using algorithm-aware digest selection and key-strength policy.
 */
async function verifyAppleNotarization(
  input: VendorSignatureInput,
): Promise<VendorNativeVerifyResult> {
  if (!input.certificate) {
    return {
      valid: false,
      format: "apple-notarization",
      error: "Apple notarization verification requires a certificate",
    };
  }

  const result = verifySignatureWithPolicy(
    input.artifactDigest,
    input.signature,
    input.certificate,
    {
      hashAlgorithm: input.hashAlgorithm,
      requirePqcOr384: input.requirePqcOr384,
      minEccBits: input.minEccBits,
      minRsaBits: input.minRsaBits,
    },
  );

  return {
    valid: result.valid,
    format: "apple-notarization",
    signer: result.valid ? extractCertSubject(input.certificate) : undefined,
    digestUsed: result.digestUsed,
    timestamp: result.valid ? Math.floor(Date.now() / 1000) : undefined,
    error: result.valid
      ? undefined
      : (result.error ?? "Apple notarization verification failed"),
  };
}

/**
 * Verify a GPG detached signature (Linux).
 *
 * Verifies the signature against the supplied public key using algorithm-aware
 * digest selection (`P-384 -> SHA384`, `P-521 -> SHA512`, `RSA >= 3072 -> SHA384`,
 * `Ed25519 / Ed448 -> null`) and key-strength policy.
 */
async function verifyGpg(
  input: VendorSignatureInput,
): Promise<VendorNativeVerifyResult> {
  if (!input.publicKey) {
    return {
      valid: false,
      format: "gpg",
      error: "GPG verification requires a public key",
    };
  }

  const result = verifySignatureWithPolicy(
    input.artifactDigest,
    input.signature,
    input.publicKey,
    {
      hashAlgorithm: input.hashAlgorithm,
      requirePqcOr384: input.requirePqcOr384,
      minEccBits: input.minEccBits,
      minRsaBits: input.minRsaBits,
    },
  );

  return {
    valid: result.valid,
    format: "gpg",
    signer: result.valid ? "gpg-signer" : undefined,
    digestUsed: result.digestUsed,
    timestamp: result.valid ? Math.floor(Date.now() / 1000) : undefined,
    error: result.valid
      ? undefined
      : (result.error ?? "GPG signature verification failed"),
  };
}

/**
 * Extract subject from a PEM X.509 certificate when present; falls back to
 * `"vendor-certificate"` if PEM framing is present without parseable X.509
 * metadata, or `"unknown"` for bare SPKI public keys.
 */
function extractCertSubject(certPem: string): string {
  if (certPem.includes("BEGIN CERTIFICATE")) {
    try {
      const cert = new X509Certificate(certPem);
      return cert.subject || "vendor-certificate";
    } catch {
      return "vendor-certificate";
    }
  }
  return "unknown";
}
