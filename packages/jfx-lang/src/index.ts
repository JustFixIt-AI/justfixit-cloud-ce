/**
 * @justfixit/jfx-lang — Public API
 *
 * Exports:
 *   validatePackage  — validate a JFX package (schema + semantics)
 *   parseOperation   — parse a single JFX operation string
 *   verifyPackage    — Ed25519 signature + content-hash verification
 *   createInterpreter — create a JFX interpreter instance
 */

// ── Validator ──
export {
  validatePackage,
  validateProvenance,
  isDestructiveOperation,
  isIdempotentSystemTool,
  isRestorativeOperation,
  isPairedCryptsvcStopAllowed,
  isPackagePairedCryptsvcStopAllowed,
  MAX_STEPS,
  MAX_OPERATION_LENGTH,
} from "./validator.js";
export type { PackageValidationResult, PackageValidationError } from "./validator.js";

// ── Parser ──
export {
  parseOperation,
  validateOperation,
  validateConditionExpression,
  parseAndValidate,
  VALID_ON_FAIL,
  MIN_WAIT_SECONDS,
  MAX_WAIT_SECONDS,
} from "./parser.js";
export type {
  JFXOperation,
  ValidationResult,
  ValidateOperationOptions,
  OnFail,
} from "./parser.js";

export {
  parseConditionPredicate,
  evaluatePredicateComparison,
  normalizeDiagnosticValue,
  parseDfAvailableGb,
} from "./predicate.js";
export type {
  ComparisonOperator,
  ParsedConditionPredicate,
  PredicateParseResult,
  DiagnosticCommandOutput,
} from "./predicate.js";

// ── Signature verification (Ed25519 v1 + Hybrid ML-DSA-87/P-384 v2) ──
export {
  MAX_JCS_DEPTH,
  REVOCATIONS_SIG_DOMAIN_V1,
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  prepareCanonicalPackageObject,
  computeCanonicalPackageBytes,
  computeContentHash,
  computeCanonicalContentHashSha384,
  signContentHash,
  verifyEd25519,
  verifyPackage,
  signPackageHybridV2,
  verifyPackageHybridV2,
  derivePublicKeyHex,
  getDefaultRevocationManifest,
  parseRevocationManifest,
  mergeRevocationManifests,
  checkPackageAgainstRevocationManifest,
  verifyHybridV2,
  verifyRevocationsV1,
  verifyRevocationsV2,
  isHexSignature,
  verifyContentHash,
} from "./signature.js";
export type {
  RevocationManifest,
  VerificationResult,
  VerifyPackageOptions,
  HybridVerificationResultV2,
} from "./signature.js";

// ── Interpreter ──
export {
  createInterpreter,
  DEFAULT_SERVICE_STOP_POLL_INTERVAL_MS,
  DEFAULT_SERVICE_STOP_TIMEOUT_MS,
  DEFAULT_SERVICE_STOP_MAX_ATTEMPTS,
} from "./interpreter.js";
export type {
  JFXInterpreter,
  InterpreterOptions,
  CommandExecutor,
  CommandResult,
  PlatformCommand,
  StepEvent,
} from "./interpreter.js";

// ── Operations registry ──
export {
  operationRegistry,
  isKnownOperation,
  getOperation,
  operationNames,
  WHITELISTED_SYSTEM_TOOLS,
} from "./operations/index.js";
export type {
  OperationDefinition,
  OperationCategory,
  RiskLevel,
  ArgSchema,
} from "./operations/index.js";

// ── Real executor ──
export { createRealExecutor, validateExecutorCommand } from "./executor.js";

// ── Dry-run ──
export { dryRunPackage } from "./dry-run.js";
export type { DryRunResult, DryRunStep, DryRunPlatform } from "./dry-run.js";

// ── AI diagnosis ──
export { diagnoseWithAI } from "./ai-diagnose.js";
export type { Diagnosis, DiagnoseComplete, DiagnoseCompletionRequest } from "./ai-diagnose.js";

// ── Fixture catalog ──
export {
  loadFixtureCatalog,
  loadFixtureCatalogWithReport,
  loadFixtureById,
} from "./fixture-catalog.js";
export type {
  FixtureSummary,
  FixtureFailure,
  FixtureFailureReason,
  FixtureCatalogReport,
} from "./fixture-catalog.js";

// ── Safety config & strict system-tool argv validation ──
export { isSensitivePath, loadDeniedPathsConfig, resetDeniedPathsConfig } from "./parser.js";
export type { DeniedPathsConfig } from "./parser.js";
export {
  validateSystemToolArgs,
  expandSystemToolArgs,
  isBlockedSystemdTargetUnit,
  isCriticalService,
  isCriticalProcess,
  isBlockedMutatingRegistryKey,
  validateMutatingWindowsRegistryPath,
  validatePathAscii,
  validatePathLength,
  isIpLiteral,
  MAX_PATH_LENGTH,
  MIN_DELETE_REGISTRY_SEGMENTS,
} from "./platform/validate.js";
export type { SystemToolArgPolicyOptions } from "./platform/validate.js";

// ── Script-to-JFX 1.0 converter ──
export {
  convertScriptToJfx,
  convertScriptToJfxDraft,
  detectScriptLanguage,
  MAX_CONVERTER_SCRIPT_BYTES,
  MAX_CONVERTER_SCRIPT_LINES,
} from "./converter.js";
export type {
  ConvertScriptOptions,
  DetectedScriptLanguage,
  MappedScriptStep,
  ScriptConversionResult,
  ScriptLanguage,
  UnsupportedScriptLine,
} from "./converter.js";

// ── Pre-execution snapshots & restore ──
export {
  attachSnapshotSession,
  createPreExecutionSnapshot,
  createSnapshotSession,
  extractSnapshotTargetPaths,
  restorePreExecutionSnapshot,
  DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  DEFAULT_SNAPSHOT_MAX_FILES,
} from "./snapshot.js";
export type {
  CreateSnapshotOptions,
  PackageRestorePlanItem,
  PreExecutionSnapshot,
  RestoreActionRecord,
  RestoreSnapshotOptions,
  RestoreSnapshotResult,
  SnapshotDirectoryEntry,
  SnapshotDnsEntry,
  SnapshotDnsState,
  SnapshotExecFileRunner,
  SnapshotFileEntry,
  SnapshotManifest,
  SnapshotMethod,
  SnapshotPackageEntry,
  SnapshotPackageState,
  SnapshotProvider,
  SnapshotRegistryEntry,
  SnapshotRegistryState,
  SnapshotServiceEntry,
  SnapshotServiceState,
  SnapshotSession,
  SnapshotStateReader,
  SnapshotStateRestorer,
  SnapshotUncapturableOp,
} from "./snapshot.js";
