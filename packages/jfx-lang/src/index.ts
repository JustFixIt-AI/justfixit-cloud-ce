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
export { validatePackage } from "./validator.js";
export type { PackageValidationResult, PackageValidationError } from "./validator.js";

// ── Parser ──
export { parseOperation, validateOperation, parseAndValidate } from "./parser.js";
export type { JFXOperation, ValidationResult, OnFail } from "./parser.js";

// ── Signature verification (Ed25519, canonical contract) ──
export {
  computeContentHash,
  signContentHash,
  verifyEd25519,
  verifyPackage,
  derivePublicKeyHex,
  isHexSignature,
  verifyContentHash,
} from "./signature.js";
export type { VerificationResult } from "./signature.js";

// ── Interpreter ──
export { createInterpreter } from "./interpreter.js";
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

// ── Safety config & strict system-tool argv validation (BUG-003 / BUG-014) ──
export { isSensitivePath, loadDeniedPathsConfig, resetDeniedPathsConfig } from "./parser.js";
export type { DeniedPathsConfig } from "./parser.js";
export {
  validateSystemToolArgs,
  expandSystemToolArgs,
} from "./platform/validate.js";
export type { SystemToolArgPolicyOptions } from "./platform/validate.js";
