/**
 * Cryptographic strength policy and algorithm-aware signature verification
 * helpers for `@justfixit/signing` (`ADR-019` / `FEAT-016`).
 *
 * Responsibilities:
 *   - Enforce minimum asymmetric key strength (`>= 384-bit` ECC / `>= 3072-bit`
 *     RSA in strict CNSA 2.0 / Dec-2026 policy mode; fail-closed on weaker keys,
 *     unknown curves, malformed PEMs, or mistakenly supplied private keys).
 *   - Auto-select the matching cryptographic digest for a public key or X.509
 *     certificate (`P-384 -> SHA384`, `P-521 -> SHA512`, `RSA >= 3072 -> SHA384`,
 *     `P-256 / RSA-2048 -> SHA256`, `Ed25519 / Ed448 -> null` for PureEdDSA).
 *   - Provide a single fail-closed signature verification primitive shared by
 *     `platform-cosign.ts` and `vendor-formats.ts`.
 */

import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";

/** Supported cryptographic digest algorithms for RSA/ECDSA signature verification. */
export type SupportedHashAlgorithm = "SHA256" | "SHA384" | "SHA512";

/** Centralized policy constants (no magic literals scattered across callers). */
export const CRYPTO_STRENGTH_DEFAULTS = Object.freeze({
  /** CNSA 2.0 / Dec-2026 strict minimum elliptic-curve field size (bits). */
  STRICT_MIN_ECC_BITS: 384,
  /** CNSA 2.0 / Dec-2026 strict minimum RSA modulus size (bits). */
  STRICT_MIN_RSA_BITS: 3072,
  /** Transition-window compatibility minimum ECC field size (bits). */
  COMPAT_MIN_ECC_BITS: 256,
  /** Transition-window compatibility minimum RSA modulus size (bits). */
  COMPAT_MIN_RSA_BITS: 2048,
});

const SUPPORTED_HASH_ALGORITHMS = new Set<SupportedHashAlgorithm>([
  "SHA256",
  "SHA384",
  "SHA512",
]);

/**
 * Explicit allowlist mapping OpenSSL / Node `namedCurve` identifiers to their
 * field size in bits. Unlisted curves (e.g., `secp224r1`, `secp256k1`) fail
 * closed.
 */
const ALLOWED_EC_CURVE_BITS: Readonly<Record<string, number>> = Object.freeze({
  prime256v1: 256,
  secp256r1: 256,
  "P-256": 256,
  secp384r1: 384,
  "P-384": 384,
  secp521r1: 521,
  "P-521": 521,
});

const PRIVATE_KEY_PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/** Policy options for {@link validateAsymmetricKeyStrength}. */
export interface KeyStrengthPolicy {
  /** Minimum elliptic-curve field size in bits (default: 384 in strict mode, 256 in compat mode). */
  minEccBits?: number;
  /** Minimum RSA modulus size in bits (default: 3072 in strict mode, 2048 in compat mode). */
  minRsaBits?: number;
  /**
   * When `true` (default for {@link validateAsymmetricKeyStrength}), enforces
   * the `ADR-019` floor (`>= 384-bit` ECC, `>= 3072-bit` RSA), rejecting
   * standalone `P-256`, `Ed25519`, and `RSA-2048` fail-closed.
   *
   * When `false`, permits transition-window `P-256`, `Ed25519`, and `RSA-2048`
   * keys while still failing closed on weaker keys (`RSA < 2048`, `P-224`,
   * unknown curves, or invalid PEMs).
   */
  requirePqcOr384?: boolean;
}

/** Result of inspecting and validating an asymmetric public key or certificate. */
export interface KeyStrengthResult {
  valid: boolean;
  keyType?: string;
  curve?: string;
  bits?: number;
  recommendedHash?: SupportedHashAlgorithm | null;
  reason?: string;
}

/** Options for policy-aware asymmetric signature verification. */
export interface VerifyWithPolicyOptions extends KeyStrengthPolicy {
  /**
   * Explicit digest override for ECDSA/RSA keys (`SHA256`, `SHA384`, `SHA512`).
   * Omit to auto-detect from the public key (`P-384 -> SHA384`, `P-521 -> SHA512`,
   * `RSA >= 3072 -> SHA384`, `P-256 / RSA-2048 -> SHA256`, `Ed25519 / Ed448 -> null`).
   */
  hashAlgorithm?: SupportedHashAlgorithm;
}

/** Result of {@link verifySignatureWithPolicy}. */
export interface VerifyWithPolicyResult {
  valid: boolean;
  digestUsed?: SupportedHashAlgorithm | null;
  keyStrength?: KeyStrengthResult;
  error?: string;
}

/**
 * Parse a PEM-encoded SPKI public key or X.509 certificate into a Node
 * `KeyObject`, refusing private-key PEMs fail-closed.
 */
function parseVerificationPublicKey(publicKeyOrCertPem: string): KeyObject {
  if (typeof publicKeyOrCertPem !== "string" || publicKeyOrCertPem.trim().length === 0) {
    throw new Error("Public key or certificate PEM must be a non-empty string");
  }
  if (PRIVATE_KEY_PEM_RE.test(publicKeyOrCertPem)) {
    throw new Error("Private key PEM is not permitted as a verification key");
  }
  return createPublicKey(publicKeyOrCertPem);
}

/**
 * Validate positive finite integer bit floors fail-closed.
 */
function resolveBitFloor(
  requested: number | undefined,
  defaultFloor: number,
  hardMinimum: number,
  label: string,
): number {
  const value = requested ?? defaultFloor;
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${label} must be a positive integer`);
  }
  return Math.max(value, hardMinimum);
}

/**
 * Validate an asymmetric public key (or X.509 certificate PEM) against minimum
 * cryptographic strength policy (`ADR-019` / `FEAT-016`).
 *
 * Defaults to strict CNSA 2.0 / Dec-2026 thresholds (`minEccBits: 384`,
 * `minRsaBits: 3072`), rejecting standalone `P-256`, `Ed25519`, and `RSA-2048`
 * fail-closed unless `requirePqcOr384: false` is explicitly specified for
 * transition-window verification.
 *
 * @param publicKeyPem PEM-encoded SPKI public key or X.509 certificate.
 * @param policy Optional strength thresholds and strictness switch.
 * @returns Structured validation result including key type, curve/bits, and
 *          recommended hash algorithm (`null` for PureEdDSA).
 */
export function validateAsymmetricKeyStrength(
  publicKeyPem: string,
  policy: KeyStrengthPolicy = {},
): KeyStrengthResult {
  let minEccBits: number;
  let minRsaBits: number;
  try {
    if (policy.requirePqcOr384 === true) {
      minEccBits = resolveBitFloor(
        policy.minEccBits,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_ECC_BITS,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_ECC_BITS,
        "minEccBits",
      );
      minRsaBits = resolveBitFloor(
        policy.minRsaBits,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_RSA_BITS,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_RSA_BITS,
        "minRsaBits",
      );
    } else if (policy.requirePqcOr384 === false) {
      minEccBits = resolveBitFloor(
        policy.minEccBits,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_ECC_BITS,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_ECC_BITS,
        "minEccBits",
      );
      minRsaBits = resolveBitFloor(
        policy.minRsaBits,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_RSA_BITS,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_RSA_BITS,
        "minRsaBits",
      );
    } else {
      minEccBits = resolveBitFloor(
        policy.minEccBits,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_ECC_BITS,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_ECC_BITS,
        "minEccBits",
      );
      minRsaBits = resolveBitFloor(
        policy.minRsaBits,
        CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_RSA_BITS,
        CRYPTO_STRENGTH_DEFAULTS.COMPAT_MIN_RSA_BITS,
        "minRsaBits",
      );
    }
  } catch (error) {
    return {
      valid: false,
      reason: error instanceof Error ? error.message : "Invalid key strength policy",
    };
  }

  let keyObj: KeyObject;
  try {
    keyObj = parseVerificationPublicKey(publicKeyPem);
  } catch (error) {
    return {
      valid: false,
      reason: error instanceof Error ? error.message : "Invalid public key or certificate PEM",
    };
  }

  const keyType = keyObj.asymmetricKeyType;
  const details = keyObj.asymmetricKeyDetails;

  if (keyType === "ec") {
    const curve = details?.namedCurve;
    if (!curve || !(curve in ALLOWED_EC_CURVE_BITS)) {
      return {
        valid: false,
        keyType,
        curve,
        reason: `Unsupported or disallowed elliptic curve: ${curve ?? "unknown"}`,
      };
    }
    const bits = ALLOWED_EC_CURVE_BITS[curve];
    const recommendedHash: SupportedHashAlgorithm =
      bits >= 521 ? "SHA512" : bits >= 384 ? "SHA384" : "SHA256";
    if (bits < minEccBits) {
      return {
        valid: false,
        keyType,
        curve,
        bits,
        recommendedHash,
        reason: `EC key curve ${curve} (${bits}-bit) is below minimum required ${minEccBits}-bit ECC strength`,
      };
    }
    return {
      valid: true,
      keyType,
      curve,
      bits,
      recommendedHash,
    };
  }

  if (keyType === "rsa" || keyType === "rsa-pss") {
    const bits = details?.modulusLength;
    if (typeof bits !== "number" || !Number.isInteger(bits) || bits <= 0) {
      return {
        valid: false,
        keyType,
        reason: "Unable to determine RSA modulus length",
      };
    }
    const recommendedHash: SupportedHashAlgorithm =
      bits >= CRYPTO_STRENGTH_DEFAULTS.STRICT_MIN_RSA_BITS ? "SHA384" : "SHA256";
    if (bits < minRsaBits) {
      return {
        valid: false,
        keyType,
        bits,
        recommendedHash,
        reason: `RSA key size (${bits}-bit) is below minimum required ${minRsaBits}-bit strength`,
      };
    }
    return {
      valid: true,
      keyType,
      bits,
      recommendedHash,
    };
  }

  if (keyType === "ed25519") {
    const bits = 256;
    if (bits < minEccBits) {
      return {
        valid: false,
        keyType,
        curve: "ed25519",
        bits,
        recommendedHash: null,
        reason: `Standalone Ed25519 (${bits}-bit) is below minimum required ${minEccBits}-bit ECC strength`,
      };
    }
    return {
      valid: true,
      keyType,
      curve: "ed25519",
      bits,
      recommendedHash: null,
    };
  }

  if (keyType === "ed448") {
    const bits = 448;
    if (bits < minEccBits) {
      return {
        valid: false,
        keyType,
        curve: "ed448",
        bits,
        recommendedHash: null,
        reason: `Ed448 (${bits}-bit) is below minimum required ${minEccBits}-bit ECC strength`,
      };
    }
    return {
      valid: true,
      keyType,
      curve: "ed448",
      bits,
      recommendedHash: null,
    };
  }

  return {
    valid: false,
    keyType: keyType ?? "unknown",
    reason: `Unsupported asymmetric key type: ${keyType ?? "unknown"}`,
  };
}

/**
 * Select the verification digest algorithm for a PEM-encoded public key or
 * certificate.
 *
 * - For `Ed25519` / `Ed448`: returns `null` (Node's `crypto.verify` PureEdDSA
 *   mode). Supplying an explicit pre-hash algorithm throws fail-closed.
 * - For ECDSA / RSA: returns `explicitHash` if provided (validated against the
 *   allowlist), otherwise auto-detects (`P-384 -> SHA384`, `P-521 -> SHA512`,
 *   `RSA >= 3072 -> SHA384`, `P-256 / RSA-2048 -> SHA256`).
 *
 * @throws If the PEM is invalid, the key type/curve is unsupported, or an
 *         invalid/incompatible digest algorithm is requested.
 */
export function selectVerificationDigest(
  publicKeyPem: string,
  explicitHash?: SupportedHashAlgorithm,
): SupportedHashAlgorithm | null {
  const inspection = validateAsymmetricKeyStrength(publicKeyPem, {
    requirePqcOr384: false,
  });
  if (!inspection.valid) {
    throw new Error(inspection.reason ?? "Unsupported verification key");
  }

  if (inspection.keyType === "ed25519" || inspection.keyType === "ed448") {
    if (explicitHash !== undefined) {
      throw new Error(
        `Digest override '${explicitHash}' is not valid for ${inspection.keyType} PureEdDSA verification`,
      );
    }
    return null;
  }

  if (explicitHash !== undefined) {
    if (!SUPPORTED_HASH_ALGORITHMS.has(explicitHash)) {
      throw new Error(`Unsupported hash algorithm: ${String(explicitHash)}`);
    }
    return explicitHash;
  }

  return inspection.recommendedHash ?? "SHA384";
}

/**
 * Verify a base64-encoded signature against UTF-8 or raw binary data using
 * algorithm-aware digest selection and fail-closed key-strength policy.
 *
 * When `options.requirePqcOr384` is `true`, rejects standalone 256-bit ECC
 * (`P-256`, `Ed25519`), `RSA < 3072`, and `SHA256` digests fail-closed.
 * When `options.requirePqcOr384` is omitted or `false`, permits transition-
 * window `P-256`, `Ed25519`, and `RSA-2048` keys while still enforcing minimum
 * 256-bit ECC / 2048-bit RSA hygiene and rejecting malformed keys/signatures.
 */
export function verifySignatureWithPolicy(
  data: string | Buffer,
  signatureBase64: string,
  publicKeyOrCertPem: string,
  options: VerifyWithPolicyOptions = {},
): VerifyWithPolicyResult {
  if (
    typeof signatureBase64 !== "string" ||
    signatureBase64.trim().length === 0 ||
    !BASE64_RE.test(signatureBase64.trim())
  ) {
    return {
      valid: false,
      error: "Invalid base64 signature",
    };
  }

  const strict = options.requirePqcOr384 === true;
  const keyStrength = validateAsymmetricKeyStrength(publicKeyOrCertPem, {
    requirePqcOr384: strict,
    minEccBits: options.minEccBits,
    minRsaBits: options.minRsaBits,
  });
  if (!keyStrength.valid) {
    return {
      valid: false,
      keyStrength,
      error: keyStrength.reason ?? "Public key failed cryptographic strength policy",
    };
  }

  let digestUsed: SupportedHashAlgorithm | null;
  try {
    digestUsed = selectVerificationDigest(publicKeyOrCertPem, options.hashAlgorithm);
  } catch (error) {
    return {
      valid: false,
      keyStrength,
      error: error instanceof Error ? error.message : "Failed to select verification digest",
    };
  }

  if (strict && digestUsed === "SHA256") {
    return {
      valid: false,
      digestUsed,
      keyStrength,
      error: "Strict PQC/384-bit policy rejects SHA256 digest; require SHA384 or SHA512",
    };
  }

  try {
    const keyObj = parseVerificationPublicKey(publicKeyOrCertPem);
    const dataBuf = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
    const sigBuf = Buffer.from(signatureBase64.trim(), "base64");
    const valid = cryptoVerify(digestUsed, dataBuf, keyObj, sigBuf);
    return {
      valid,
      digestUsed,
      keyStrength,
      error: valid ? undefined : "Signature verification failed",
    };
  } catch (error) {
    return {
      valid: false,
      digestUsed,
      keyStrength,
      error: error instanceof Error ? error.message : "Signature verification error",
    };
  }
}
