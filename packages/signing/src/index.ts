/**
 * @justfixit/signing
 *
 * Sigstore-based package signing and verification for justfixit.AI.
 *
 * Provides:
 *   - Keyless signing via Sigstore (OIDC → Fulcio certificate → Rekor log)
 *   - Signature verification with Rekor inclusion proofs
 *   - Platform co-signing via GCP Cloud KMS
 *   - TUF repository metadata for delegated vendor trust
 *   - Content integrity via SHA-256 Merkle trees
 *   - Vendor-native signature acceptance (Authenticode, Apple notarization, GPG)
 *   - Signature revocation checking
 */

export {
  signPackage,
  verifyPackage,
  type SigstoreSignResult,
  type SigstoreVerifyResult,
} from "./sigstore.js";

export {
  submitToRekor,
  verifyRekorInclusion,
  searchRekorByHash,
  type RekorEntry,
} from "./rekor.js";

export {
  requestFulcioCert,
  type FulcioCertificate,
} from "./fulcio.js";

export {
  initTufRepo,
  addDelegation,
  verifyDelegation,
  type TufDelegation,
  type TufRepoConfig,
} from "./tuf.js";

export {
  CRYPTO_STRENGTH_DEFAULTS,
  validateAsymmetricKeyStrength,
  selectVerificationDigest,
  verifySignatureWithPolicy,
  type SupportedHashAlgorithm,
  type KeyStrengthPolicy,
  type KeyStrengthResult,
  type VerifyWithPolicyOptions,
  type VerifyWithPolicyResult,
} from "./crypto-policy.js";

export {
  loadKmsConfig,
  platformCoSign,
  verifyPlatformCoSignature,
  type KmsConfig,
  type KmsHashAlgorithm,
  type PlatformCoSignResult,
  type VerifyCoSignatureOptions,
} from "./platform-cosign.js";

export {
  computeMerkleRoot,
  verifyMerkleProof,
  buildMerkleTree,
  type MerkleTree,
  type MerkleProof,
} from "./merkle.js";

export {
  verifyVendorNativeSignature,
  type VendorSignatureFormat,
  type VendorSignatureInput,
  type VendorNativeVerifyResult,
} from "./vendor-formats.js";

export {
  REVOCATIONS_SCHEMA_VERSION,
  MAX_REVOCATIONS_FILE_BYTES,
  checkRevocation,
  parseRevocationManifest,
  loadRevocationManifestFromFile,
  loadDefaultRevocationManifest,
  verifyRevocationsV1,
  verifyRevocationsV2,
  mergeRevocationManifests,
  mergeKillSwitchRevokedPackages,
  checkPackageAgainstRevocationManifest,
  type RevocationStatus,
  type RevocationList,
  type RevocationEntry,
  type RevocationManifest,
  type RevokedPackageManifestEntry,
  type KillSwitchRevokedPackage,
  type PackageRevocationMatch,
} from "./revocation.js";

export {
  HYBRID_V2_ALG,
  HYBRID_V2_DIGEST_ALG,
  HYBRID_V2_SIG_VERSION,
  HYBRID_V2_DOMAINS,
  SECURITY_POLICY_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  MAX_SECURITY_POLICY_BYTES,
  ML_DSA_87_RAW_PUBLIC_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  ML_DSA_87_SPKI_PREFIX,
  P384_SPKI_PREFIX,
  P384_RAW_POINT_BYTES,
  P384_SPKI_DER_BYTES,
  MAX_ENVELOPE_V2_HEADER_BYTES,
  resolveHybridV2DomainPrefix,
  buildSecurityPolicySignedPayload,
  buildSecurityPolicyV1SigningInput,
  buildHybridV2SigningInput,
  isValidHybridKeyId,
  extractP384RawPointFromSpki,
  p384SpkiFromRawPoint,
  generateHybridKeyPairV2,
  deriveHybridPublicKeyV2,
  parseHybridPrivateKeyV2Json,
  signHybridV2,
  verifyHybridV2,
  encodeEnvelopeV2Header,
  decodeEnvelopeV2Header,
  type SignatureEnvelopeV2,
  type HybridPublicKeyV2,
  type HybridPrivateKeyV2,
  type HybridKeyPairV2,
  type HybridV2DomainName,
  type HybridV2DomainPrefix,
  type HybridVerifyResultV2,
} from "./hybrid-v2.js";

export {
  KMS_CRYPTO_KEY_VERSION_RE,
  assertValidKmsKeyVersionPath,
  validateHybridV2KmsKeySpec,
  assertDistinctVendorPlatformKmsSpecs,
  createGoogleCloudKmsClient,
  signHybridV2WithKms,
  type KmsAsymmetricSignClient,
  type HybridV2KmsKeySpec,
} from "./hybrid-v2-kms.js";
