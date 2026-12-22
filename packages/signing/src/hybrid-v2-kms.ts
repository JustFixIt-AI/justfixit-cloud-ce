/**
 * Cloud KMS signing backend for Hybrid Post-Quantum (`ML-DSA-87` FIPS 204 +
 * `ECDSA P-384 / SHA-384`) v2 envelopes (`ADR-019` Phase 3).
 *
 * Keeps all private key material inside GCP Cloud KMS (`EC_SIGN_P384_SHA384`
 * via pre-hashed `digest.sha384`, and `PQ_SIGN_ML_DSA_87` via raw domain-
 * separated `data`) and returns wire-compatible {@link SignatureEnvelopeV2}
 * envelopes verified by both `@justfixit/signing` and Rust `justfixit-jfx`.
 */

import { createHash } from "node:crypto";
import type { SignatureEnvelopeV2 } from "@justfixit/shared-types";
import {
  HYBRID_V2_ALG,
  HYBRID_V2_DIGEST_ALG,
  HYBRID_V2_SIG_VERSION,
  ML_DSA_87_SIGNATURE_BYTES,
  buildHybridV2SigningInput,
  isValidHybridKeyId,
  type HybridV2DomainName,
  type HybridV2DomainPrefix,
} from "./hybrid-v2.js";

const MIN_P384_DER_SIG_BYTES = 8;
const MAX_P384_DER_SIG_BYTES = 128;

/** Canonical GCP Cloud KMS CryptoKeyVersion resource path pattern. */
export const KMS_CRYPTO_KEY_VERSION_RE =
  /^projects\/[^/\s]+\/locations\/[^/\s]+\/keyRings\/[^/\s]+\/cryptoKeys\/[^/\s]+\/cryptoKeyVersions\/[^/\s]+$/;

/** Minimal subset of `@google-cloud/kms` `KeyManagementServiceClient` used by v2 signing. */
export interface KmsAsymmetricSignClient {
  asymmetricSign(request: {
    name: string;
    digest?: { sha384?: Buffer | Uint8Array };
    data?: Buffer | Uint8Array;
  }): Promise<[{ signature?: Uint8Array | Buffer | string | null }]>;
}

/** Paired Cloud KMS key versions (`EC_SIGN_P384_SHA384` + `PQ_SIGN_ML_DSA_87`) for one role. */
export interface HybridV2KmsKeySpec {
  keyId: string;
  p384KeyVersion: string;
  mlDsa87KeyVersion: string;
}

/**
 * Validate a Cloud KMS `CryptoKeyVersion` resource path fail-closed.
 *
 * @throws Error if `resourceName` is malformed.
 */
export function assertValidKmsKeyVersionPath(
  resourceName: string,
  label = "KMS key version",
): string {
  const trimmed = resourceName.trim();
  if (!KMS_CRYPTO_KEY_VERSION_RE.test(trimmed)) {
    throw new Error(
      `Invalid ${label} '${resourceName}': expected projects/<project>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<ver>`,
    );
  }
  return trimmed;
}

/**
 * Validate a {@link HybridV2KmsKeySpec} fail-closed (`keyId`, distinct P-384
 * and ML-DSA-87 Cloud KMS resource paths).
 */
export function validateHybridV2KmsKeySpec(
  spec: HybridV2KmsKeySpec,
  label = "hybrid v2 KMS key",
): HybridV2KmsKeySpec {
  const keyId = spec.keyId.trim();
  if (!isValidHybridKeyId(keyId)) {
    throw new Error(`Invalid ${label} keyId '${spec.keyId}'`);
  }
  const p384KeyVersion = assertValidKmsKeyVersionPath(
    spec.p384KeyVersion,
    `${label} P-384 key version`,
  );
  const mlDsa87KeyVersion = assertValidKmsKeyVersionPath(
    spec.mlDsa87KeyVersion,
    `${label} ML-DSA-87 key version`,
  );
  if (p384KeyVersion === mlDsa87KeyVersion) {
    throw new Error(
      `Invalid ${label}: P-384 and ML-DSA-87 Cloud KMS key versions must be distinct`,
    );
  }
  return { keyId, p384KeyVersion, mlDsa87KeyVersion };
}

/**
 * Enforce `vendor != platform` independence between `fix-packages-platform`
 * and `fix-packages-vendor` Cloud KMS key specs (`SIGNATURE_CONTRACT.md` §1.6).
 */
export function assertDistinctVendorPlatformKmsSpecs(
  platform: HybridV2KmsKeySpec,
  vendor: HybridV2KmsKeySpec,
): void {
  if (platform.keyId.trim() === vendor.keyId.trim()) {
    throw new Error(
      `vendor and platform Cloud KMS key specs must not share key_id '${platform.keyId}'`,
    );
  }
  if (platform.p384KeyVersion.trim() === vendor.p384KeyVersion.trim()) {
    throw new Error(
      "vendor and platform Cloud KMS key specs must not share the same P-384 key version",
    );
  }
  if (platform.mlDsa87KeyVersion.trim() === vendor.mlDsa87KeyVersion.trim()) {
    throw new Error(
      "vendor and platform Cloud KMS key specs must not share the same ML-DSA-87 key version",
    );
  }
}

/** Instantiate the default `@google-cloud/kms` `KeyManagementServiceClient`. */
export async function createGoogleCloudKmsClient(): Promise<KmsAsymmetricSignClient> {
  const { KeyManagementServiceClient } = await import("@google-cloud/kms");
  return new KeyManagementServiceClient() as unknown as KmsAsymmetricSignClient;
}

function normalizeKmsSignatureBytes(
  sig: Uint8Array | Buffer | string | null | undefined,
  label: string,
): Buffer {
  if (sig === null || sig === undefined) {
    throw new Error(`Cloud KMS returned empty ${label} signature`);
  }
  const buf =
    typeof sig === "string" ? Buffer.from(sig, "base64") : Buffer.from(sig);
  if (buf.length === 0) {
    throw new Error(`Cloud KMS returned zero-byte ${label} signature`);
  }
  return buf;
}

/**
 * Sign `DOMAIN_PREFIX || payload` using GCP Cloud KMS (`EC_SIGN_P384_SHA384`
 * with SHA-384 digest + `PQ_SIGN_ML_DSA_87` with raw domain-separated bytes).
 */
export async function signHybridV2WithKms(
  domain: HybridV2DomainName | HybridV2DomainPrefix,
  payload: Buffer | Uint8Array | string,
  kmsSpec: HybridV2KmsKeySpec,
  kmsClient?: KmsAsymmetricSignClient,
): Promise<SignatureEnvelopeV2> {
  const validated = validateHybridV2KmsKeySpec(kmsSpec);
  const signingInput = buildHybridV2SigningInput(domain, payload);
  const sha384Digest = createHash("sha384").update(signingInput).digest();
  const client = kmsClient ?? (await createGoogleCloudKmsClient());

  const [[p384Resp], [mlDsaResp]] = await Promise.all([
    client.asymmetricSign({
      name: validated.p384KeyVersion,
      digest: { sha384: sha384Digest },
    }),
    client.asymmetricSign({
      name: validated.mlDsa87KeyVersion,
      data: signingInput,
    }),
  ]);

  const p384Sig = normalizeKmsSignatureBytes(p384Resp.signature, "P-384");
  if (
    p384Sig.length < MIN_P384_DER_SIG_BYTES ||
    p384Sig.length > MAX_P384_DER_SIG_BYTES
  ) {
    throw new Error(
      `Cloud KMS P-384 signature byte length ${p384Sig.length} out of bounds (${MIN_P384_DER_SIG_BYTES}..=${MAX_P384_DER_SIG_BYTES})`,
    );
  }

  const mlDsaSig = normalizeKmsSignatureBytes(mlDsaResp.signature, "ML-DSA-87");
  if (mlDsaSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(
      `Cloud KMS ML-DSA-87 signature must be exactly ${ML_DSA_87_SIGNATURE_BYTES} bytes, got ${mlDsaSig.length}`,
    );
  }

  return {
    sig_version: HYBRID_V2_SIG_VERSION,
    hybrid_alg: HYBRID_V2_ALG,
    key_id: validated.keyId,
    digest_alg: HYBRID_V2_DIGEST_ALG,
    p384_sig: p384Sig.toString("base64"),
    ml_dsa_87_sig: mlDsaSig.toString("base64"),
  };
}
