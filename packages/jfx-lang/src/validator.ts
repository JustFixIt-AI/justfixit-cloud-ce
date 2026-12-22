/**
 * JFX Package Validator
 *
 * Validates entire JFX packages against the JSON Schema and performs full
 * semantic, safety, platform-scoping, size-limit, signature-integrity (VAL-01),
 * destructive rollback-coverage (VAL-02), and provenance validation with
 * 1:1 parity against the Rust `justfixit-jfx` validator.
 */

import type { JfxPackage } from "@justfixit/shared-types";
import schema from "./schema/jfx-package.schema.json" with { type: "json" };
import { getOperation, type Platform } from "./operations/index.js";
import {
  MAX_OPERATION_LENGTH,
  parseOperation,
  validateConditionExpression,
  validateOperation,
  type JFXOperation,
  type ValidateOperationOptions,
} from "./parser.js";
import {
  expandSystemToolArgs,
  isTransientStopExemptService,
  normalizeServiceNameForPolicy,
} from "./platform/validate.js";
import { SECURITY_POLICY_V1 } from "./config/security-policy.js";

// ─── Constants ───────────────────────────────────────────────────

/** Maximum total execution steps allowed in a single JFX package (matches Rust validator). */
export const MAX_STEPS = 10_000;

export { MAX_OPERATION_LENGTH };

const VALID_PLATFORMS: ReadonlySet<Platform> = new Set(["windows", "macos", "linux"]);

/** Destructive operation categories requiring restorative rollback coverage (VAL-02). */
const DESTRUCTIVE_CATEGORIES: ReadonlySet<string> = new Set([
  "file",
  "registry",
  "software",
  "system",
]);

/** Specific non-file/registry/software/system operations that mutate persistent state (VAL-02). */
const DESTRUCTIVE_OP_NAMES: ReadonlySet<string> = new Set([
  "STOP_SERVICE",
  "DISABLE_SERVICE",
  "SET_DNS_SERVER",
]);

// ─── Types ───────────────────────────────────────────────────────

export interface PackageValidationResult {
  valid: boolean;
  errors: PackageValidationError[];
}

export interface PackageValidationError {
  path: string;
  message: string;
}

// ─── Schema validation (lightweight, no external dep) ───────────

/**
 * Validate a value against a simple type constraint from the schema.
 * This is a minimal JSON Schema validator that covers the subset
 * used by jfx-package.schema.json.
 */
function validateSchema(
  data: unknown,
  schemaDef: Record<string, unknown>,
  definitions: Record<string, unknown>,
  path: string,
  errors: PackageValidationError[],
): void {
  // Handle $ref
  if (schemaDef["$ref"]) {
    const refPath = (schemaDef["$ref"] as string).replace(
      "#/definitions/",
      "",
    );
    const refDef = definitions[refPath] as Record<string, unknown> | undefined;
    if (refDef) {
      validateSchema(data, refDef, definitions, path, errors);
    }
    return;
  }

  const expectedType = schemaDef["type"] as string | undefined;

  // Type check
  if (expectedType) {
    const actualType = Array.isArray(data) ? "array" : typeof data;
    const typeMatch =
      expectedType === "integer"
        ? typeof data === "number" && Number.isInteger(data)
        : actualType === expectedType;

    if (!typeMatch) {
      errors.push({
        path,
        message: `Expected type "${expectedType}" but got "${actualType}"`,
      });
      return;
    }
  }

  // String constraints
  if (expectedType === "string" && typeof data === "string") {
    const minLength = schemaDef["minLength"] as number | undefined;
    if (minLength !== undefined && data.length < minLength) {
      errors.push({
        path,
        message: `String must have minimum length of ${minLength}`,
      });
    }
    const pattern = schemaDef["pattern"] as string | undefined;
    if (pattern && !new RegExp(pattern).test(data)) {
      errors.push({
        path,
        message: `String does not match pattern "${pattern}"`,
      });
    }
    const enumValues = schemaDef["enum"] as string[] | undefined;
    if (enumValues && !enumValues.includes(data)) {
      errors.push({
        path,
        message: `Value must be one of: ${enumValues.join(", ")}`,
      });
    }
  }

  // Number constraints
  if (
    (expectedType === "number" || expectedType === "integer") &&
    typeof data === "number"
  ) {
    const min = schemaDef["minimum"] as number | undefined;
    if (min !== undefined && data < min) {
      errors.push({ path, message: `Value must be >= ${min}` });
    }
    const max = schemaDef["maximum"] as number | undefined;
    if (max !== undefined && data > max) {
      errors.push({ path, message: `Value must be <= ${max}` });
    }
  }

  // Array constraints
  if (expectedType === "array" && Array.isArray(data)) {
    const minItems = schemaDef["minItems"] as number | undefined;
    if (minItems !== undefined && data.length < minItems) {
      errors.push({
        path,
        message: `Array must have at least ${minItems} items`,
      });
    }
    const items = schemaDef["items"] as Record<string, unknown> | undefined;
    if (items) {
      data.forEach((item, i) => {
        validateSchema(item, items, definitions, `${path}[${i}]`, errors);
      });
    }
  }

  // Object constraints
  if (expectedType === "object" && typeof data === "object" && data !== null) {
    const obj = data as Record<string, unknown>;
    const required = (schemaDef["required"] as string[]) ?? [];
    const properties =
      (schemaDef["properties"] as Record<string, Record<string, unknown>>) ??
      {};

    for (const key of required) {
      if (!(key in obj)) {
        errors.push({
          path: `${path}.${key}`,
          message: `Required property "${key}" is missing`,
        });
      }
    }

    for (const [key, propSchema] of Object.entries(properties)) {
      if (key in obj) {
        validateSchema(
          obj[key],
          propSchema,
          definitions,
          `${path}.${key}`,
          errors,
        );
      }
    }

    // additionalProperties check
    if (schemaDef["additionalProperties"] === false) {
      for (const key of Object.keys(obj)) {
        if (!(key in properties)) {
          errors.push({
            path: `${path}.${key}`,
            message: `Additional property "${key}" is not allowed`,
          });
        }
      }
    }
  }
}

// ─── Semantic validation helpers ─────────────────────────────────

/**
 * Returns `true` if a `RUN_SYSTEM_TOOL` invocation is a strictly idempotent
 * read-only scan or self-healing repair command that does not require a
 * separate restorative rollback step under VAL-02 (1:1 parity with Rust
 * `operations::is_idempotent_system_tool`):
 *   - `sfc /scannow`, `sfc /verifyonly`
 *   - `dism /Online /Cleanup-Image /CheckHealth|/ScanHealth|/RestoreHealth`
 *   - `chkdsk [drive:] /scan [read-only display flags]` (never `/f`, `/r`, `/x`, `/spotfix`)
 *   - `ipconfig /flushdns`
 *
 * All other `RUN_SYSTEM_TOOL` invocations fail closed as destructive.
 */
export function isIdempotentSystemTool(tool: string, args: readonly string[]): boolean {
  const canonical = tool.trim().toLowerCase().replace(/\.exe$/, "");
  const expanded = expandSystemToolArgs(args).map((a) => a.toLowerCase());

  switch (canonical) {
    case "sfc":
      return expanded.length === 1 && (expanded[0] === "/scannow" || expanded[0] === "/verifyonly");
    case "dism":
      return (
        expanded.length === 3 &&
        expanded[0] === "/online" &&
        expanded[1] === "/cleanup-image" &&
        (expanded[2] === "/checkhealth" ||
          expanded[2] === "/scanhealth" ||
          expanded[2] === "/restorehealth")
      );
    case "chkdsk": {
      const hasScan = expanded.includes("/scan");
      const hasMutating = expanded.some(
        (a) => a === "/f" || a === "/r" || a === "/x" || a === "/spotfix",
      );
      const allSafe = expanded.every(
        (a) =>
          a === "/scan" ||
          a === "/v" ||
          a === "/i" ||
          a === "/c" ||
          a === "/b" ||
          a === "/perf" ||
          /^[a-z]:$/.test(a),
      );
      return hasScan && !hasMutating && allSafe;
    }
    case "ipconfig":
      return expanded.length === 1 && expanded[0] === "/flushdns";
    default:
      return false;
  }
}

/**
 * Returns `true` if `opOrName` is a destructive operation requiring restorative
 * rollback coverage under VAL-02 (`file`, `registry`, `software`, `system`,
 * `STOP_SERVICE`, `DISABLE_SERVICE`, `SET_DNS_SERVER`), excluding strictly
 * idempotent scan/repair `RUN_SYSTEM_TOOL` invocations.
 */
export function isDestructiveOperation(
  opOrName: string | JFXOperation,
  args?: readonly string[],
): boolean {
  let opName: string;
  let opArgs: readonly string[];

  if (typeof opOrName === "object" && opOrName !== null) {
    opName = opOrName.type;
    opArgs = opOrName.args;
  } else if (args !== undefined) {
    opName = opOrName;
    opArgs = args;
  } else if (/\s/.test(opOrName.trim())) {
    try {
      const parsed = parseOperation(opOrName);
      opName = parsed.type;
      opArgs = parsed.args;
    } catch {
      opName = opOrName.trim();
      opArgs = [];
    }
  } else {
    opName = opOrName.trim();
    opArgs = [];
  }

  if (opName === "RUN_SYSTEM_TOOL") {
    if (opArgs.length < 1) {
      return true;
    }
    try {
      return !isIdempotentSystemTool(opArgs[0], opArgs.slice(1));
    } catch {
      return true;
    }
  }
  if (DESTRUCTIVE_OP_NAMES.has(opName)) {
    return true;
  }
  const def = getOperation(opName);
  return def !== undefined && DESTRUCTIVE_CATEGORIES.has(def.category);
}

/**
 * Returns `true` if `opName` can serve as a restorative rollback action
 * (any non-`flow`, non-`diagnostic` operation).
 */
export function isRestorativeOperation(opName: string): boolean {
  const def = getOperation(opName);
  return def !== undefined && def.category !== "flow" && def.category !== "diagnostic";
}

/** Extracts validated target platforms from `pkg.metadata.platform`. */
function extractTargetPlatforms(pkg: JfxPackage): Platform[] {
  const raw = (pkg.metadata as { platform?: unknown } | undefined)?.platform;
  if (!Array.isArray(raw)) {
    return [];
  }
  const platforms: Platform[] = [];
  for (const item of raw) {
    if (
      typeof item === "string" &&
      VALID_PLATFORMS.has(item as Platform) &&
      !platforms.includes(item as Platform)
    ) {
      platforms.push(item as Platform);
    }
  }
  return platforms;
}

/** Collects raw operation strings from an array of step objects. */
function collectStepOpStrings(steps: unknown): string[] {
  if (!Array.isArray(steps)) {
    return [];
  }
  const ops: string[] = [];
  for (const step of steps) {
    if (step && typeof step === "object" && !Array.isArray(step)) {
      const opVal = (step as Record<string, unknown>)["op"];
      if (typeof opVal === "string") {
        ops.push(opVal);
      }
    }
  }
  return ops;
}

/**
 * Determines whether a package satisfies the strict paired transient-stop policy:
 *   1. Execution (`pre_flight` -> `steps` -> `post_flight`) tracks `IF`/`END_IF`
 *      nesting depth; EVERY `STOP_SERVICE <svc>` at any depth MUST be followed
 *      later in execution by an **unconditional** (`depth === 0`) `START_SERVICE <svc>`.
 *   2. `rollback.steps` MUST contain at least one **unconditional** (`depth === 0`)
 *      `START_SERVICE <svc>` and MUST NOT contain any `STOP_SERVICE`, `RESTART_SERVICE`,
 *      or `DISABLE_SERVICE` targeting `<svc>`.
 */
function isServicePairedTransientStopAllowed(
  executionOps: readonly string[],
  rollbackOps: readonly string[],
  targetNormService: string,
): boolean {
  const matchesTarget = (raw: string | undefined): boolean =>
    typeof raw === "string" &&
    normalizeServiceNameForPolicy(raw) === targetNormService &&
    isTransientStopExemptService(raw);

  // Check execution: track IF nesting depth so STOP before unconditional START
  // (`execDepth === 0`) guarantees the service is left running at end of execution.
  let execDepth = 0;
  let hasStop = false;
  let pendingStop = false;
  for (const line of executionOps) {
    let parsed;
    try {
      parsed = parseOperation(line);
    } catch {
      continue;
    }
    if (parsed.type === "IF") {
      execDepth += 1;
      continue;
    }
    if (parsed.type === "END_IF") {
      execDepth = Math.max(0, execDepth - 1);
      continue;
    }
    if (parsed.type === "STOP_SERVICE" && matchesTarget(parsed.args[0])) {
      hasStop = true;
      pendingStop = true;
    } else if (execDepth === 0 && parsed.type === "START_SERVICE" && matchesTarget(parsed.args[0])) {
      pendingStop = false;
    }
  }
  if (!hasStop || pendingStop) {
    return false;
  }

  // Check rollback: must include an unconditional START_SERVICE and never stop/disable/restart it.
  let rbDepth = 0;
  let hasUnconditionalRollbackRestore = false;
  for (const line of rollbackOps) {
    let parsed;
    try {
      parsed = parseOperation(line);
    } catch {
      continue;
    }
    if (parsed.type === "IF") {
      rbDepth += 1;
      continue;
    }
    if (parsed.type === "END_IF") {
      rbDepth = Math.max(0, rbDepth - 1);
      continue;
    }
    if (
      (parsed.type === "STOP_SERVICE" ||
        parsed.type === "DISABLE_SERVICE" ||
        parsed.type === "RESTART_SERVICE") &&
      matchesTarget(parsed.args[0])
    ) {
      return false;
    }
    if (rbDepth === 0 && parsed.type === "START_SERVICE" && matchesTarget(parsed.args[0])) {
      hasUnconditionalRollbackRestore = true;
    }
  }
  return hasUnconditionalRollbackRestore;
}

export function isPairedCryptsvcStopAllowed(
  executionOps: readonly string[],
  rollbackOps: readonly string[],
): boolean {
  return isServicePairedTransientStopAllowed(executionOps, rollbackOps, "cryptsvc");
}

export function getAllowedPairedTransientStopServices(
  executionOps: readonly string[],
  rollbackOps: readonly string[],
): ReadonlySet<string> {
  const allowed = new Set<string>();
  for (const svc of SECURITY_POLICY_V1.services.transientStopExemptServices) {
    if (isServicePairedTransientStopAllowed(executionOps, rollbackOps, svc)) {
      allowed.add(svc);
    }
  }
  return allowed;
}

/** Convenience wrapper computing {@link getAllowedPairedTransientStopServices} for a `JfxPackage`. */
export function getPackageAllowedPairedTransientStopServices(pkg: JfxPackage): ReadonlySet<string> {
  const executionOpStrings = [
    ...collectStepOpStrings(pkg.execution?.pre_flight),
    ...collectStepOpStrings(pkg.execution?.steps),
    ...collectStepOpStrings(pkg.execution?.post_flight),
  ];
  const rollbackOpStrings = collectStepOpStrings(pkg.rollback?.steps);
  return getAllowedPairedTransientStopServices(executionOpStrings, rollbackOpStrings);
}

/** Convenience wrapper computing {@link isPairedCryptsvcStopAllowed} for a `JfxPackage`. */
export function isPackagePairedCryptsvcStopAllowed(pkg: JfxPackage): boolean {
  return getPackageAllowedPairedTransientStopServices(pkg).has("cryptsvc");
}

function validateConditionList(
  expressions: unknown,
  sectionPath: string,
  options: ValidateOperationOptions,
  errors: PackageValidationError[],
): void {
  if (!Array.isArray(expressions)) {
    return;
  }
  expressions.forEach((line, i) => {
    const itemPath = `${sectionPath}[${i}]`;
    if (typeof line !== "string") {
      if (!errors.some((e) => e.path === itemPath)) {
        errors.push({
          path: itemPath,
          message: "Condition expression must be a non-empty string",
        });
      }
      return;
    }
    const result = validateConditionExpression(line, options);
    if (!result.valid) {
      for (const err of result.errors) {
        errors.push({
          path: itemPath,
          message: err,
        });
      }
    }
  });
}

function validateVerificationSteps(
  steps: unknown,
  sectionPath: string,
  options: ValidateOperationOptions,
  errors: PackageValidationError[],
): void {
  if (!Array.isArray(steps)) {
    return;
  }
  steps.forEach((step, i) => {
    const stepPath = `${sectionPath}[${i}]`;
    if (!step || typeof step !== "object" || Array.isArray(step)) {
      return;
    }
    const opValue = (step as Record<string, unknown>)["op"];
    if (typeof opValue !== "string") {
      return;
    }
    const result = validateConditionExpression(opValue, options);
    if (!result.valid) {
      for (const err of result.errors) {
        errors.push({
          path: `${stepPath}.op`,
          message: err,
        });
      }
    }
  });
}

/**
 * VAL-02: Every package performing a destructive operation in `execution` must
 * provide at least one restorative rollback step (not merely LOG/WAIT/VERIFY
 * or read-only diagnostic checks).
 */
function validateRollbackCoverage(
  executionOps: readonly string[],
  rollbackOps: readonly string[],
  errors: PackageValidationError[],
): void {
  let hasDestructive = false;
  for (const line of executionOps) {
    try {
      const parsed = parseOperation(line);
      if (isDestructiveOperation(parsed)) {
        hasDestructive = true;
        break;
      }
    } catch {
      // Syntax errors are already reported by step validation.
    }
  }
  if (!hasDestructive) {
    return;
  }

  let hasRestorative = false;
  for (const line of rollbackOps) {
    try {
      const parsed = parseOperation(line);
      if (isRestorativeOperation(parsed.type)) {
        hasRestorative = true;
        break;
      }
    } catch {
      // Syntax errors are already reported by step validation.
    }
  }

  if (!hasRestorative) {
    errors.push({
      path: "$.rollback",
      message:
        "Package performs a destructive operation but the rollback section provides no restorative rollback coverage (only logging/diagnostic steps); each destructive package must include a restorative rollback step (VAL-02)",
    });
  }
}

// ─── Signature integrity (VAL-01) ───────────────────────────────
//
// A package may legitimately arrive UNSIGNED (only `content_hash`, no
// vendor/platform block) — it is then eligible for server-side signing at
// ingest. But a signature that is PRESENT must be well-formed: any vendor or
// platform signature whose value is malformed (missing field or a `signature`
// payload that is not valid hex and could therefore never cryptographically
// verify) is a TAMPERED/invalid signature and is hard-rejected (fail-closed).
//
// Per docs/architecture/SIGNATURE_CONTRACT.md the wire format is hex (case-insensitive on input).

const HEX_SIG_RE = /^[0-9a-fA-F]+$/;

function isPlausibleSignatureEncoding(value: string): boolean {
  return value.length > 0 && value.length % 2 === 0 && HEX_SIG_RE.test(value);
}

function validateSignatureBlock(
  sig: unknown,
  sectionPath: string,
  errors: PackageValidationError[],
): void {
  if (sig === undefined || sig === null) {
    return;
  }
  if (typeof sig !== "object" || Array.isArray(sig)) {
    errors.push({ path: sectionPath, message: "Signature must be an object" });
    return;
  }
  const s = sig as Record<string, unknown>;
  for (const field of ["signer", "signature"] as const) {
    if (typeof s[field] !== "string" || (s[field] as string).length === 0) {
      errors.push({
        path: `${sectionPath}.${field}`,
        message: `Signature is present but malformed: "${field}" is missing or empty — unsigned packages are accepted but a present signature must be well-formed (VAL-01)`,
      });
    }
  }
  // Per docs/architecture/SIGNATURE_CONTRACT.md §1.7, `certificate` is optional
  // and reserved (may be absent or empty string ""). Reject non-string values.
  if (
    "certificate" in s &&
    s["certificate"] !== undefined &&
    typeof s["certificate"] !== "string"
  ) {
    errors.push({
      path: `${sectionPath}.certificate`,
      message:
        'Signature is present but malformed: "certificate" must be a string when present (VAL-01)',
    });
  }
  // A present signature value that is not valid hex can never verify —
  // treat it as a tampered/invalid signature and hard-reject.
  if (typeof s["signature"] === "string" && (s["signature"] as string).length > 0) {
    if (!isPlausibleSignatureEncoding(s["signature"] as string)) {
      errors.push({
        path: `${sectionPath}.signature`,
        message:
          "Signature value is not valid hex — invalid/tampered signature, hard-rejected (VAL-01); see SIGNATURE_CONTRACT.md",
      });
    }
  }
}

function validateSignatures(
  signatures: unknown,
  errors: PackageValidationError[],
): void {
  if (typeof signatures !== "object" || signatures === null) {
    return;
  }
  const sigs = signatures as Record<string, unknown>;
  validateSignatureBlock(sigs["vendor"], "$.signatures.vendor", errors);
  validateSignatureBlock(sigs["platform"], "$.signatures.platform", errors);
}

// ─── Provenance validation (additive contract) ──────────────────
//
// Provenance is OPTIONAL — absence is never an error. When present, the
// generated_by enum (`"pipeline" | "human" | "converted"`), forbidden internal host fields,
// and generated_at ISO-date are checked semantically.
//
// Provenance is part of the canonical signed payload (computeContentHash strips
// only `signatures`), so tampering breaks signature verification.

const VALID_GENERATED_BY = new Set<string>(["pipeline", "human", "converted"]);

export function validateProvenance(
  provenance: unknown,
  errors: PackageValidationError[],
): void {
  if (provenance === undefined || provenance === null) {
    return; // absent provenance is always valid
  }
  if (typeof provenance !== "object" || Array.isArray(provenance)) {
    errors.push({
      path: "$.provenance",
      message: "provenance must be an object",
    });
    return;
  }
  const p = provenance as Record<string, unknown>;

  if ("worker_host" in p && !errors.some((e) => e.path === "$.provenance.worker_host")) {
    errors.push({
      path: "$.provenance.worker_host",
      message: 'provenance field "worker_host" is forbidden',
    });
  }

  // generated_by is required inside the block and must be an allowed enum value
  if (!("generated_by" in p)) {
    if (!errors.some((e) => e.path === "$.provenance.generated_by")) {
      errors.push({
        path: "$.provenance.generated_by",
        message: "provenance.generated_by is required",
      });
    }
  } else if (typeof p["generated_by"] !== "string" || !VALID_GENERATED_BY.has(p["generated_by"])) {
    errors.push({
      path: "$.provenance.generated_by",
      message: `provenance.generated_by must be one of: ${[...VALID_GENERATED_BY].join(", ")}`,
    });
  }

  // generated_at is optional but must be a valid ISO date when present
  if ("generated_at" in p) {
    if (typeof p["generated_at"] !== "string" || Number.isNaN(Date.parse(p["generated_at"] as string))) {
      errors.push({
        path: "$.provenance.generated_at",
        message: "provenance.generated_at must be a valid ISO-8601 date string",
      });
    }
  }
}

function validateSteps(
  steps: unknown,
  sectionPath: string,
  options: ValidateOperationOptions,
  errors: PackageValidationError[],
): void {
  if (!Array.isArray(steps)) {
    return;
  }
  steps.forEach((step, i) => {
    const stepPath = `${sectionPath}[${i}]`;
    if (!step || typeof step !== "object" || Array.isArray(step)) {
      if (typeof step === "string") {
        errors.push({
          path: stepPath,
          message:
            'Legacy string step is not supported; use an object with "step", "op" and "on_fail"',
        });
      } else if (!errors.some((e) => e.path === stepPath)) {
        errors.push({
          path: stepPath,
          message: "Step must be an object",
        });
      }
      return;
    }
    const record = step as Record<string, unknown>;
    const opValue = record["op"];
    const opPath = `${stepPath}.op`;
    if (typeof opValue !== "string") {
      if ("action" in record) {
        errors.push({
          path: opPath,
          message:
            'Step is missing required string property "op" (legacy "action" field is not supported)',
        });
      } else if (!errors.some((e) => e.path === opPath)) {
        errors.push({
          path: opPath,
          message: 'Step must define a non-empty string "op" property',
        });
      }
      return;
    }
    try {
      const op = parseOperation(opValue);
      const result = validateOperation(op, options);
      if (!result.valid) {
        for (const err of result.errors) {
          errors.push({
            path: opPath,
            message: err,
          });
        }
      }
    } catch (e: unknown) {
      errors.push({
        path: opPath,
        message: e instanceof Error ? e.message : String(e),
      });
    }
  });
}

/**
 * Reject an empty `rollback.steps` array whenever `execution`
 * (`pre_flight`, `steps`, or `post_flight`) contains a destructive operation,
 * reporting explicitly at `$.rollback.steps` to match Rust validator feedback.
 * Read-only and non-destructive packages with empty `rollback.steps` remain
 * accepted in TypeScript so existing signed non-destructive golden vectors
 * continue to validate.
 */
function validateRollbackPresence(
  pkg: Record<string, unknown>,
  executionOps: readonly string[],
  errors: PackageValidationError[],
): void {
  const rollback = pkg["rollback"] as Record<string, unknown> | undefined;
  const rollbackSteps = rollback?.["steps"];
  if (!Array.isArray(rollbackSteps) || rollbackSteps.length > 0) {
    return;
  }
  const hasDestructive = executionOps.some((line) => {
    try {
      return isDestructiveOperation(parseOperation(line));
    } catch {
      return false;
    }
  });
  if (hasDestructive) {
    errors.push({
      path: "$.rollback.steps",
      message:
        "rollback steps must not be empty when the package contains a destructive operation (file, registry, software, system, STOP_SERVICE, DISABLE_SERVICE, or SET_DNS_SERVER)",
    });
  }
}

// ─── Public API ─────────────────────────────────────────────────

/**
 * Validate an entire JFX package — both structural (JSON Schema) and
 * semantic (operation validity, platform scoping, safety checks, limits,
 * VAL-01 signature integrity, VAL-02 destructive rollback coverage, provenance).
 */
export function validatePackage(pkg: unknown): PackageValidationResult {
  const errors: PackageValidationError[] = [];

  // Phase 1: JSON Schema validation
  const definitions = (schema as Record<string, unknown>)["definitions"] as
    | Record<string, unknown>
    | undefined;
  validateSchema(pkg, schema as Record<string, unknown>, definitions ?? {}, "$", errors);

  // If structural validation fails badly, return early
  if (typeof pkg !== "object" || pkg === null) {
    return { valid: false, errors };
  }

  // Phase 2: Semantic validation of operations
  const jfx = pkg as JfxPackage;
  const targetPlatforms = extractTargetPlatforms(jfx);

  // Phase 1b: Signature integrity (VAL-01) — a present signature must be
  // well-formed; a malformed/invalid signature is a hard error, not a warning.
  validateSignatures((pkg as Record<string, unknown>)["signatures"], errors);

  // Phase 1c: Provenance — optional, additive; flags forbidden fields + bad enum + bad date
  validateProvenance((pkg as Record<string, unknown>)["provenance"], errors);

  // Phase 1d: Step count limits (matches Rust MAX_STEPS = 10_000)
  const preFlightCount = Array.isArray(jfx.execution?.pre_flight)
    ? jfx.execution.pre_flight.length
    : 0;
  const mainStepCount = Array.isArray(jfx.execution?.steps)
    ? jfx.execution.steps.length
    : 0;
  const postFlightCount = Array.isArray(jfx.execution?.post_flight)
    ? jfx.execution.post_flight.length
    : 0;
  const totalExecutionSteps = preFlightCount + mainStepCount + postFlightCount;
  if (totalExecutionSteps > MAX_STEPS) {
    errors.push({
      path: "$.execution.steps",
      message: `Package has ${totalExecutionSteps} execution steps, exceeds maximum of ${MAX_STEPS}`,
    });
  }

  const executionOpStrings = [
    ...collectStepOpStrings(jfx.execution?.pre_flight),
    ...collectStepOpStrings(jfx.execution?.steps),
    ...collectStepOpStrings(jfx.execution?.post_flight),
  ];
  const rollbackOpStrings = collectStepOpStrings(jfx.rollback?.steps);

  // `STOP_SERVICE` on transient-stop-exempt critical services (`cryptsvc`, `wuauserv`)
  // is allowed only when every stop precedes an unconditional `START_SERVICE` in execution
  // AND rollback unconditionally restores the service without stopping/disabling/restarting it.
  const allowedTransientStopServices = getAllowedPairedTransientStopServices(
    executionOpStrings,
    rollbackOpStrings,
  );
  const allowPairedCryptsvcStop = allowedTransientStopServices.has("cryptsvc");

  const execOptions: ValidateOperationOptions = {
    platforms: targetPlatforms,
    allowPairedCryptsvcStop,
    allowedTransientStopServices,
  };
  const strictOptions: ValidateOperationOptions = {
    platforms: targetPlatforms,
    allowPairedCryptsvcStop: false,
    allowedTransientStopServices: new Set(),
  };

  if (jfx.prerequisites) {
    validateConditionList(jfx.prerequisites, "$.prerequisites", strictOptions, errors);
  }
  if (jfx.diagnostics?.detection_rules) {
    validateConditionList(
      jfx.diagnostics.detection_rules,
      "$.diagnostics.detection_rules",
      strictOptions,
      errors,
    );
  }
  if (jfx.execution?.pre_flight) {
    validateSteps(jfx.execution.pre_flight, "$.execution.pre_flight", execOptions, errors);
  }
  if (jfx.execution?.steps) {
    validateSteps(jfx.execution.steps, "$.execution.steps", execOptions, errors);
  }
  if (jfx.execution?.post_flight) {
    validateSteps(jfx.execution.post_flight, "$.execution.post_flight", execOptions, errors);
  }
  if (jfx.rollback?.steps) {
    validateSteps(jfx.rollback.steps, "$.rollback.steps", strictOptions, errors);
  }
  validateRollbackPresence(pkg as Record<string, unknown>, executionOpStrings, errors);
  if (jfx.verification?.success_criteria) {
    validateConditionList(
      jfx.verification.success_criteria,
      "$.verification.success_criteria",
      strictOptions,
      errors,
    );
  }
  if ((jfx.verification as { verification_steps?: unknown } | undefined)?.verification_steps) {
    validateVerificationSteps(
      (jfx.verification as { verification_steps?: unknown }).verification_steps,
      "$.verification.verification_steps",
      strictOptions,
      errors,
    );
  }

  // Phase 2b: VAL-02 destructive rollback coverage
  validateRollbackCoverage(executionOpStrings, rollbackOpStrings, errors);

  return {
    valid: errors.length === 0,
    errors,
  };
}
