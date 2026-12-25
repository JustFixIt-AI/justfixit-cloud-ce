/**
 * Public exports for `@justfixit/witness-node` (OSS-5 / ADR-033).
 */

export {
  CATALOG_SIG_DOMAIN_V1,
  CATALOG_SIG_DOMAIN_V2,
  OFFICIAL_PUBLIC_KEY_HEX,
  POINTER_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  canonicalJson,
  isDisallowedIpAddress,
  isHex64,
  isSafeCatalogDirName,
  parseEd25519PublicKey,
  sha256Hex,
  timingSafeHexEqual,
  validateSafeUrl,
  validateWebhookUrl,
  verifyCatalogSignature,
  verifyPointerSignature,
  verifyRevocationsSignature,
  type LookupAllFn,
} from "./verify.js";

export {
  GENESIS_PREV_HASH,
  appendWitnessLogEntry,
  WitnessLogIntegrityError,
  withWitnessLogLock,
  computeEntryHash,
  verifyWitnessLogChain,
  type AlertSeverity,
  type LogVerificationResult,
  type MirrorObservation,
  type WitnessAlert,
  type WitnessAlertCode,
  type WitnessLogEntry,
  type WitnessLogEntryBody,
} from "./log.js";

export {
  runWitnessCheck,
  type WitnessCheckOptions,
  type WitnessCheckResult,
} from "./witness.js";
