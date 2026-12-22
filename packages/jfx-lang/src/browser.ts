/**
 * @justfixit/jfx-lang/browser — Browser-Safe Public API
 *
 * Exports pure JFX 1.0 package validation, RFC 8785 JCS input guards,
 * operation parsing, dry-run planning, and script-to-JFX conversion without
 * any Node built-in (`node:*`) or `Buffer` dependencies so Vite and browser
 * bundles resolve cleanly without polyfills.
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

// ── JCS Guards ──
export {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  prepareCanonicalPackageObject,
} from "./jcs-guard.js";

// ── Parser & Predicate ──
export {
  parseOperation,
  validateOperation,
  validateConditionExpression,
  parseAndValidate,
  isSensitivePath,
  loadDeniedPathsConfig,
  resetDeniedPathsConfig,
  VALID_ON_FAIL,
  MIN_WAIT_SECONDS,
  MAX_WAIT_SECONDS,
} from "./parser.js";
export type {
  JFXOperation,
  ValidationResult,
  ValidateOperationOptions,
  OnFail,
  DeniedPathsConfig,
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

// ── Dry-run ──
export { dryRunPackage } from "./dry-run.js";
export type { DryRunResult, DryRunStep, DryRunPlatform } from "./dry-run.js";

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

// ── Safety config & strict system-tool argv validation ──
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

// ── Script-to-JFX 1.0 converter (browser-safe draft) ──
export {
  convertScriptToJfxDraft,
  detectScriptLanguage,
  MAX_CONVERTER_SCRIPT_BYTES,
  MAX_CONVERTER_SCRIPT_LINES,
} from "./converter-core.js";
export type {
  ConvertScriptOptions,
  DetectedScriptLanguage,
  MappedScriptStep,
  ScriptConversionResult,
  ScriptLanguage,
  UnsupportedScriptLine,
} from "./converter-core.js";
