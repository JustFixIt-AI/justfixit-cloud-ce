/**
 * Platform co-signing via GCP Cloud KMS (`ADR-019` / `FEAT-016`).
 *
 * After automated review (sandbox testing, static analysis), the platform
 * adds its own signature using a Cloud KMS-managed key. This provides
 * a second layer of trust: vendor signed + platform approved.
 *
 * Supports `EC_SIGN_P384_SHA384` (default CNSA 2.0 digest: `sha384`),
 * `sha512`, and legacy `sha256` during transition, with algorithm-aware
 * verification and optional strict `>= 384-bit` ECC / `>= 3072-bit` RSA
 * enforcement via {@link verifySignatureWithPolicy}.
 */

import { createHash } from "node:crypto";
import type { JfxPackage } from "@justfixit/shared-types";
import { computePackageDigest } from "./sigstore.js";
import {
  verifySignatureWithPolicy,
  type SupportedHashAlgorithm,
  type VerifyWithPolicyOptions,
} from "./crypto-policy.js";

/** Digest algorithms accepted by Cloud KMS `asymmetricSign`. */
export type KmsHashAlgorithm = "sha256" | "sha384" | "sha512";

const VALID_KMS_HASH_ALGORITHMS = new Set<KmsHashAlgorithm>(["sha256", "sha384", "sha512"]);

export interface PlatformCoSignResult {
  success: boolean;
  signature?: string;
  keyVersion?: string;
  digestAlgorithm?: KmsHashAlgorithm;
  timestamp?: number;
  error?: string;
}

export interface KmsConfig {
  projectId: string;
  location: string;
  keyring: string;
  key: string;
  keyVersion: string;
  /** Digest algorithm matching the Cloud KMS key version (default: `"sha384"`). */
  hashAlgorithm?: KmsHashAlgorithm;
}

/** Options for {@link verifyPlatformCoSignature}. */
export type VerifyCoSignatureOptions = VerifyWithPolicyOptions;

function resolveKmsHashAlgorithm(raw?: string): KmsHashAlgorithm {
  const normalized = (raw ?? "sha384").trim().toLowerCase() as KmsHashAlgorithm;
  if (!VALID_KMS_HASH_ALGORITHMS.has(normalized)) {
    throw new Error(
      `Unsupported KMS hash algorithm '${raw ?? ""}': expected sha256, sha384, or sha512`,
    );
  }
  return normalized;
}

const REQUIRED_KMS_ENV_VARS = [
  ["GCP_PROJECT_ID", "projectId"],
  ["KMS_LOCATION", "location"],
  ["KMS_KEYRING", "keyring"],
  ["KMS_KEY", "key"],
  ["KMS_KEY_VERSION", "keyVersion"],
] as const;

function validateKmsConfigFields(config: KmsConfig): void {
  const missingFields: string[] = [];
  if (!config.projectId?.trim()) missingFields.push("projectId");
  if (!config.location?.trim()) missingFields.push("location");
  if (!config.keyring?.trim()) missingFields.push("keyring");
  if (!config.key?.trim()) missingFields.push("key");
  if (!config.keyVersion?.trim()) missingFields.push("keyVersion");
  if (missingFields.length > 0) {
    throw new Error(
      `Invalid Cloud KMS configuration: missing required field(s): ${missingFields.join(", ")}`,
    );
  }
}

/**
 * Load Cloud KMS co-signing configuration from environment variables.
 *
 * Fails closed when any required KMS resource identifier (`GCP_PROJECT_ID`,
 * `KMS_LOCATION`, `KMS_KEYRING`, `KMS_KEY`, `KMS_KEY_VERSION`) is unset or
 * blank so self-hosted and community builds never silently target maintainer
 * KMS resources.
 *
 * Defaults `hashAlgorithm` to `"sha384"` (`EC_SIGN_P384_SHA384` per `ADR-019`)
 * unless overridden via `KMS_HASH_ALGORITHM`.
 *
 * @param env Environment variable map (defaults to `process.env`).
 * @returns Validated {@link KmsConfig}.
 * @throws Error listing every missing required environment variable or an
 *   unsupported `KMS_HASH_ALGORITHM`.
 */
export function loadKmsConfig(env: NodeJS.ProcessEnv = process.env): KmsConfig {
  const missing: string[] = [];
  const values: Partial<Record<(typeof REQUIRED_KMS_ENV_VARS)[number][1], string>> = {};

  for (const [envName, fieldName] of REQUIRED_KMS_ENV_VARS) {
    const raw = env[envName]?.trim();
    if (!raw) {
      missing.push(envName);
    } else {
      values[fieldName] = raw;
    }
  }

  if (missing.length > 0) {
    throw new Error(
      `Missing required Cloud KMS environment variable(s): ${missing.join(", ")}. All KMS resource identifiers must be configured explicitly.`,
    );
  }

  const envHash = env.KMS_HASH_ALGORITHM;
  return {
    projectId: values.projectId!,
    location: values.location!,
    keyring: values.keyring!,
    key: values.key!,
    keyVersion: values.keyVersion!,
    hashAlgorithm: envHash ? resolveKmsHashAlgorithm(envHash) : "sha384",
  };
}

/**
 * Co-sign a JFX package using the platform's Cloud KMS key.
 *
 * This is called after:
 *   1. Vendor/community Sigstore signature is verified
 *   2. Package passes sandbox testing
 *   3. Package passes static analysis checks
 */
export async function platformCoSign(
  pkg: JfxPackage,
  kmsConfig?: KmsConfig,
): Promise<PlatformCoSignResult> {
  let config: KmsConfig;
  let hashAlgorithm: KmsHashAlgorithm;
  try {
    config = kmsConfig ?? loadKmsConfig();
    validateKmsConfigFields(config);
    hashAlgorithm = resolveKmsHashAlgorithm(config.hashAlgorithm);
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : "Invalid KMS configuration",
    };
  }

  const digest = computePackageDigest(pkg);
  const digestBuffer = Buffer.from(
    createHash(hashAlgorithm).update(digest).digest(),
  );

  const kmsDigest =
    hashAlgorithm === "sha512"
      ? { sha512: digestBuffer }
      : hashAlgorithm === "sha384"
        ? { sha384: digestBuffer }
        : { sha256: digestBuffer };

  try {
    const { KeyManagementServiceClient } = await import("@google-cloud/kms");
    const client = new KeyManagementServiceClient();

    const keyVersionName = client.cryptoKeyVersionPath(
      config.projectId,
      config.location,
      config.keyring,
      config.key,
      config.keyVersion,
    );

    const [signResponse] = await client.asymmetricSign({
      name: keyVersionName,
      digest: kmsDigest,
    });

    if (!signResponse.signature) {
      return {
        success: false,
        error: "KMS returned empty signature",
      };
    }

    const signatureBase64 = Buffer.from(signResponse.signature).toString("base64");

    return {
      success: true,
      signature: signatureBase64,
      keyVersion: config.keyVersion,
      digestAlgorithm: hashAlgorithm,
      timestamp: Math.floor(Date.now() / 1000),
    };
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : "Platform co-signing failed",
    };
  }
}

/**
 * Verify a platform co-signature against a JFX package.
 *
 * Uses algorithm-aware digest selection (`P-384 -> SHA384`, `P-521 -> SHA512`,
 * `RSA >= 3072 -> SHA384`, `P-256 / RSA-2048 -> SHA256`, `Ed25519 / Ed448 -> null`)
 * or an explicit `options.hashAlgorithm`. Pass `{ requirePqcOr384: true }` to
 * enforce strict `>= 384-bit` ECC / `>= 3072-bit` RSA / `>= SHA384` policy
 * fail-closed (`ADR-019`).
 */
export async function verifyPlatformCoSignature(
  pkg: JfxPackage,
  signature: string,
  publicKeyPem: string,
  options?: VerifyCoSignatureOptions,
): Promise<boolean> {
  const digest = computePackageDigest(pkg);
  const result = verifySignatureWithPolicy(digest, signature, publicKeyPem, options);
  return result.valid;
}

export type { SupportedHashAlgorithm };
