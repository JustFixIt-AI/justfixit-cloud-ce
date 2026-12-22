/**
 * JFX Operation Parser & Semantic Validator
 *
 * Parses JFX operation strings into typed AST nodes, enforces vocabulary,
 * argument schemas, platform scoping, read-only condition predicates,
 * per-tool `RUN_SYSTEM_TOOL` argv allowlists, denied/sensitive/homoglyph path
 * policies, and security-critical service/process/registry denylists.
 */

import {
  isKnownOperation,
  getOperation,
  WHITELISTED_SYSTEM_TOOLS,
  type Platform,
} from "./operations/index.js";
import {
  isSensitivePath,
  isSensitiveStatPath,
} from "./config/denied-paths.js";
import {
  isValidVarRef,
  parseConditionPredicate,
} from "./predicate.js";
import {
  expandSystemToolArgs,
  isBlockedSystemdTargetUnit,
  isCriticalProcess,
  isCriticalService,
  isCryptsvcService,
  isDeniedOrSensitivePath,
  isTransientStopExemptService,
  isUnconditionallyCriticalService,
  normalizeServiceNameForPolicy,
  validateMutatingWindowsRegistryPath,
  validatePackageOperand,
  validatePackageVersionOperand,
  validatePathArg,
  validatePathAscii,
  validatePathLength,
  validateProcessName,
  validateReadonlyPathArg,
  validateServiceOperand,
  validateSystemTool,
  validateSystemToolArgs,
  validateUnixOctalMode,
  validateWindowsRegistryPath,
} from "./platform/validate.js";

// Re-export config loader and sensitive-path helper so consumers keep the same public API
export {
  isSensitivePath,
  loadDeniedPathsConfig,
  resetDeniedPathsConfig,
} from "./config/denied-paths.js";
export type { DeniedPathsConfig } from "./config/denied-paths.js";

// ─── Constants ───────────────────────────────────────────────────

/** Maximum UTF-8 byte length of a single JFX operation string (matches Rust validator). */
export const MAX_OPERATION_LENGTH = 65_536;

/** Minimum valid `WAIT` duration in seconds (inclusive). */
export const MIN_WAIT_SECONDS = 1;

/** Maximum valid `WAIT` / `WAIT_FOR_PROCESS` duration in seconds (inclusive). */
export const MAX_WAIT_SECONDS = 3600;

/** Valid `ON_FAIL` clauses (exact 6-value parity with Rust `VALID_ON_FAIL`). */
export const VALID_ON_FAIL = [
  "CONTINUE",
  "ABORT",
  "ROLLBACK",
  "LOG_WARNING",
  "RETRY",
  "SKIP",
] as const;

const utf8Encoder = new TextEncoder();

function utf8ByteLength(value: string): number {
  return utf8Encoder.encode(value).byteLength;
}

// ─── Types ───────────────────────────────────────────────────────

export type OnFail = (typeof VALID_ON_FAIL)[number];

export interface JFXOperation {
  /** Operation type (e.g. "CHECK_SERVICE", "KILL_PROCESS"). */
  type: string;
  /** Parsed positional arguments. */
  args: string[];
  /** Raw argument substring captured during parsing (preserves quoting for IF/VERIFY). */
  rawArgs?: string;
  /** Target variable name when using → assignment syntax. */
  variable?: string;
  /** What to do when this operation fails. */
  onFail?: OnFail;
  /** Platform constraint (undefined means all platforms). */
  platform?: Platform | "all";
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

export interface ValidateOperationOptions {
  /** Target platforms declared by an enclosing JFX package. */
  platforms?: readonly Platform[];
  /**
   * Allows `STOP_SERVICE cryptsvc` ONLY when the enclosing package validator
   * confirmed a matching `START_SERVICE cryptsvc` in both execution and rollback.
   * Defaults to `false` (fail-closed).
   */
  allowPairedCryptsvcStop?: boolean;
  /**
   * Transient-stop-exempt critical services (e.g. `cryptsvc`, `wuauserv`)
   * confirmed to have unconditional `START_SERVICE` pairing in both execution
   * and rollback of the enclosing package.
   */
  allowedTransientStopServices?: ReadonlySet<string>;
}

// ─── Validation helpers ──────────────────────────────────────────

/**
 * Validate a mutating/target filesystem path operand against length/ASCII
 * homoglyph rules, base/exact denied roots, traversal, and sensitive-path policies.
 */
function validateFilePathOperand(
  opType: string,
  target: string | undefined,
  errors: string[],
): void {
  if (typeof target !== "string" || target.length === 0) {
    errors.push(`${opType}: missing required path argument`);
    return;
  }
  try {
    validatePathLength(target);
    validatePathAscii(target);
  } catch (e: unknown) {
    errors.push(`${opType}: ${e instanceof Error ? e.message : String(e)}`);
    return;
  }
  if (isDeniedOrSensitivePath(target)) {
    errors.push(`${opType}: path "${target}" is on the deny-list`);
    return;
  }
  try {
    validatePathArg(target);
  } catch (e: unknown) {
    errors.push(`${opType}: ${e instanceof Error ? e.message : String(e)}`);
  }
}

/**
 * Validate a read-only stat filesystem path operand (`CHECK_FILE`, `CHECK_DISK`,
 * `CHECK_PERMISSION`) for ASCII/length/control-chars/traversal and credential
 * stat files without blocking benign OS roots or standard system binaries.
 */
function validateStatPathOperand(
  opType: string,
  target: string | undefined,
  errors: string[],
): void {
  if (typeof target !== "string" || target.length === 0) {
    errors.push(`${opType}: missing required path argument`);
    return;
  }
  try {
    validateReadonlyPathArg(target);
  } catch (e: unknown) {
    errors.push(`${opType}: ${e instanceof Error ? e.message : String(e)}`);
    return;
  }
  const segments = target.split(/[/\\]/);
  if (segments.some((seg) => seg === "..")) {
    errors.push(`${opType}: path traversal not allowed: "${target}"`);
    return;
  }
  if (isSensitiveStatPath(target)) {
    errors.push(
      `${opType}: path "${target}" is blocked by security policy (sensitive file)`,
    );
  }
}

/**
 * Reconstructs a condition expression from a parsed `IF` / `VERIFY` operation,
 * preferring `rawArgs` when captured by `parseOperation`.
 */
function reconstructConditionExpr(op: JFXOperation): string {
  if (typeof op.rawArgs === "string" && op.rawArgs.trim().length > 0) {
    return op.rawArgs.trim();
  }
  return op.args
    .map((arg) => (/\s/.test(arg) && !/^['"].*['"]$/.test(arg) ? `'${arg}'` : arg))
    .join(" ")
    .trim();
}

/**
 * Validates a read-only condition or verification expression (`IF`, `VERIFY`,
 * `prerequisites`, `diagnostics.detection_rules`, `verification.success_criteria`).
 *
 * Permits `$var` existence checks, `$var` comparisons (`==`, `!=`, `in`, `not in`,
 * `>`, `>=`, `<`, `<=`), or a valid read-only diagnostic operation
 * (`category === "diagnostic"`), optionally followed by a safe comparison predicate.
 * Mutating or privileged inner operations are rejected fail-closed.
 */
export function validateConditionExpression(
  expr: string,
  options: ValidateOperationOptions = {},
): ValidationResult {
  const errors: string[] = [];
  if (typeof expr !== "string") {
    return { valid: false, errors: ["Condition/verify expression must be a string"] };
  }
  const trimmed = expr.trim();
  if (trimmed.length === 0) {
    return { valid: false, errors: ["Empty condition/verify expression"] };
  }
  if (utf8ByteLength(trimmed) > MAX_OPERATION_LENGTH) {
    return {
      valid: false,
      errors: [
        `Condition/verify expression exceeds maximum length of ${MAX_OPERATION_LENGTH} bytes`,
      ],
    };
  }

  const parsedPredicate = parseConditionPredicate(trimmed);
  if (!parsedPredicate.ok) {
    return {
      valid: false,
      errors: [`Invalid condition/verify expression: ${parsedPredicate.reason}`],
    };
  }

  const { lhs } = parsedPredicate.predicate;
  if (isValidVarRef(lhs)) {
    return { valid: true, errors };
  }

  let innerOp: JFXOperation;
  try {
    innerOp = parseOperation(lhs);
  } catch (e: unknown) {
    return {
      valid: false,
      errors: [
        `Unparseable condition/verify expression: ${e instanceof Error ? e.message : String(e)}`,
      ],
    };
  }

  const innerDef = getOperation(innerOp.type);
  if (!innerDef || innerDef.category !== "diagnostic") {
    errors.push(
      `Condition/verify operation "${innerOp.type}" must be read-only (mutating operations are forbidden in IF/VERIFY)`,
    );
    return { valid: false, errors };
  }

  const innerResult = validateOperation(innerOp, options);
  if (!innerResult.valid) {
    errors.push(...innerResult.errors);
  }

  return { valid: errors.length === 0, errors };
}

// ─── Tokenizer helpers ──────────────────────────────────────────

/**
 * Parse a raw argument string respecting quoted strings.
 * "foo bar" baz → ["foo bar", "baz"]
 */
function tokenizeArgs(raw: string): string[] {
  const tokens: string[] = [];
  let current = "";
  let inQuote: string | null = null;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];

    if (inQuote) {
      if (ch === inQuote) {
        inQuote = null;
        // push the completed token
        tokens.push(current);
        current = "";
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      inQuote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }

  if (current.length > 0) {
    tokens.push(current);
  }

  return tokens;
}

// ─── Parser ──────────────────────────────────────────────────────

/**
 * Parse a single JFX operation line into a typed AST node.
 *
 * Syntax:
 *   OPERATION_NAME [args...] [→ $variable] [ON_FAIL action]
 *
 * @param line - Raw JFX operation line.
 * @param platform - Optional target platform constraint to attach to the AST node.
 * @returns Parsed `JFXOperation` AST node.
 * @throws {Error} If empty, exceeds `MAX_OPERATION_LENGTH`, or references an unknown operation.
 */
export function parseOperation(
  line: string,
  platform?: Platform | "all",
): JFXOperation {
  if (typeof line !== "string") {
    throw new Error("Operation must be a non-empty string");
  }
  if (utf8ByteLength(line) > MAX_OPERATION_LENGTH) {
    throw new Error(
      `Operation string exceeds maximum length of ${MAX_OPERATION_LENGTH} bytes`,
    );
  }
  const trimmed = line.trim();

  if (!trimmed) {
    throw new Error("Empty operation string");
  }

  // Extract ON_FAIL clause (may appear at the very end)
  let onFail: OnFail | undefined;
  let working = trimmed;

  const onFailMatch = working.match(
    /\s+ON_FAIL\s+(CONTINUE|ROLLBACK|LOG_WARNING|ABORT|RETRY|SKIP)\s*$/,
  );
  if (onFailMatch) {
    onFail = onFailMatch[1] as OnFail;
    working = working.slice(0, working.length - onFailMatch[0].length);
  }

  // Extract variable assignment (→ $variable) — may appear before or after ON_FAIL
  let variable: string | undefined;
  const arrowMatch = working.match(/\s*→\s*\$(\w+)\s*$/);
  if (arrowMatch) {
    variable = arrowMatch[1];
    working = working.slice(0, working.length - arrowMatch[0].length);
  }

  // Split into operation name and remaining args
  const firstSpace = working.indexOf(" ");
  const opName = firstSpace === -1 ? working : working.slice(0, firstSpace);
  const rawArgs = firstSpace === -1 ? "" : working.slice(firstSpace + 1).trim();

  // Validate operation is in vocabulary
  if (!isKnownOperation(opName)) {
    throw new Error(`Unknown operation: ${opName}`);
  }

  const args = rawArgs.length > 0 ? tokenizeArgs(rawArgs) : [];

  return {
    type: opName,
    args,
    rawArgs,
    variable,
    onFail,
    platform,
  };
}

// ─── Validator ──────────────────────────────────────────────────

/**
 * Validate a parsed JFX operation against safety constraints, argument schemas,
 * platform compatibility, and per-tool security policies.
 *
 * @param op - Parsed JFX operation AST node.
 * @param options - Optional enclosing package platforms and paired-service context.
 * @returns Structured `ValidationResult` listing all violations.
 */
export function validateOperation(
  op: JFXOperation,
  options: ValidateOperationOptions = {},
): ValidationResult {
  const errors: string[] = [];

  // 1. Must be in the vocabulary
  const def = getOperation(op.type);
  if (!def) {
    errors.push(`Unknown operation: ${op.type}`);
    return { valid: false, errors };
  }

  // 1b. Enforce MAX_OPERATION_LENGTH on rawArgs / reconstructed length
  if (
    typeof op.rawArgs === "string" &&
    utf8ByteLength(op.rawArgs) > MAX_OPERATION_LENGTH
  ) {
    errors.push(
      `${op.type}: operation arguments exceed maximum length of ${MAX_OPERATION_LENGTH} bytes`,
    );
  }

  // 1c. Validate onFail clause if provided on AST
  if (
    op.onFail !== undefined &&
    !(VALID_ON_FAIL as readonly string[]).includes(op.onFail)
  ) {
    errors.push(
      `${op.type}: invalid ON_FAIL action "${String(op.onFail)}" (allowed: ${VALID_ON_FAIL.join(", ")})`,
    );
  }

  // 2. Variable assignment must match definition
  if (op.variable && !def.producesVariable) {
    errors.push(`Operation ${op.type} does not produce a variable`);
  }

  // 2b. Collect effective platform constraints (AST node + enclosing package)
  const effectivePlatforms: Platform[] = [];
  if (op.platform && op.platform !== "all") {
    effectivePlatforms.push(op.platform);
  }
  if (options.platforms) {
    for (const p of options.platforms) {
      if (!effectivePlatforms.includes(p)) {
        effectivePlatforms.push(p);
      }
    }
  }

  // 2c. Enforce operation argSchema (minArgs / maxArgs / pattern)
  const { minArgs, maxArgs, pattern } = def.argSchema;
  if (op.args.length < minArgs || op.args.length > maxArgs) {
    // Preserve clear tool-whitelist message when RUN_SYSTEM_TOOL has zero args
    if (op.type === "RUN_SYSTEM_TOOL" && op.args.length === 0) {
      errors.push(
        `RUN_SYSTEM_TOOL: "" is not a whitelisted tool. ` +
          `Allowed: ${WHITELISTED_SYSTEM_TOOLS.join(", ")}`,
      );
    } else {
      errors.push(
        `${op.type}: expected between ${minArgs} and ${maxArgs} argument(s), got ${op.args.length}`,
      );
    }
  } else {
    const joinedArgs = op.args.join(" ");
    if (!pattern.test(joinedArgs)) {
      errors.push(
        `${op.type}: arguments "${joinedArgs}" do not match expected syntax`,
      );
    }
  }

  // 2d. Enforce WAIT and WAIT_FOR_PROCESS bounded duration (`1..=3600`)
  if (op.type === "WAIT" && op.args.length === 1) {
    const rawSec = op.args[0];
    if (!/^\d+$/.test(rawSec)) {
      errors.push(`WAIT: duration "${rawSec}" must be an integer between ${MIN_WAIT_SECONDS} and ${MAX_WAIT_SECONDS}`);
    } else {
      const secs = Number(rawSec);
      if (!Number.isSafeInteger(secs) || secs < MIN_WAIT_SECONDS || secs > MAX_WAIT_SECONDS) {
        errors.push(
          `WAIT: duration ${rawSec} is out of bounds (must be ${MIN_WAIT_SECONDS}..=${MAX_WAIT_SECONDS} seconds)`,
        );
      }
    }
  }
  if (op.type === "WAIT_FOR_PROCESS" && op.args.length === 2) {
    const rawSec = op.args[1];
    const secs = Number(rawSec);
    if (!/^\d+$/.test(rawSec) || !Number.isSafeInteger(secs) || secs < MIN_WAIT_SECONDS || secs > MAX_WAIT_SECONDS) {
      errors.push(
        `WAIT_FOR_PROCESS: timeout "${rawSec}" must be ${MIN_WAIT_SECONDS}..=${MAX_WAIT_SECONDS} seconds`,
      );
    }
  }

  // 2e. Enforce read-only condition/criteria inside IF and VERIFY
  if (op.type === "IF" || op.type === "VERIFY") {
    const condExpr = reconstructConditionExpr(op);
    const condResult = validateConditionExpression(condExpr, {
      platforms: effectivePlatforms,
    });
    if (!condResult.valid) {
      for (const err of condResult.errors) {
        errors.push(`${op.type}: ${err}`);
      }
    }
  }

  // 3. Safety: RUN_SYSTEM_TOOL whitelist + platform scoping + per-tool argv allowlist
  if (op.type === "RUN_SYSTEM_TOOL" && op.args.length >= 1) {
    const rawTool = op.args[0];
    const toolName = rawTool?.toLowerCase().replace(/\.exe$/, "");
    if (
      !rawTool ||
      !toolName ||
      rawTool.includes("/") ||
      rawTool.includes("\\") ||
      rawTool.includes("..") ||
      /\s/.test(rawTool) ||
      !(WHITELISTED_SYSTEM_TOOLS as readonly string[]).includes(toolName)
    ) {
      errors.push(
        `RUN_SYSTEM_TOOL: "${toolName ?? ""}" is not a whitelisted tool. ` +
          `Allowed: ${WHITELISTED_SYSTEM_TOOLS.join(", ")}`,
      );
    } else {
      for (const p of effectivePlatforms) {
        try {
          validateSystemTool(rawTool, p);
        } catch (e: unknown) {
          errors.push(
            `RUN_SYSTEM_TOOL: ${e instanceof Error ? e.message : String(e)}`,
          );
        }
      }
      try {
        const expanded = expandSystemToolArgs(op.args.slice(1));
        validateSystemToolArgs(toolName, expanded);
      } catch (e: unknown) {
        errors.push(
          `RUN_SYSTEM_TOOL: ${e instanceof Error ? e.message : String(e)}`,
        );
      }
    }
  }

  // 3b. Safety: Systemd targets/slices/shutdown units, operand safety & security-critical service denylist
  if (
    op.type === "START_SERVICE" ||
    op.type === "RESTART_SERVICE" ||
    op.type === "ENABLE_SERVICE" ||
    op.type === "STOP_SERVICE" ||
    op.type === "DISABLE_SERVICE" ||
    op.type === "CHECK_SERVICE"
  ) {
    const rawSvc =
      op.type === "CHECK_SERVICE" && op.args.length >= 2 && op.args[0]?.toLowerCase() === "status"
        ? op.args[1]
        : op.args[0];
    if (rawSvc !== undefined) {
      try {
        validateServiceOperand(rawSvc);
      } catch (e: unknown) {
        errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }
  if (
    (op.type === "START_SERVICE" ||
      op.type === "RESTART_SERVICE" ||
      op.type === "ENABLE_SERVICE" ||
      op.type === "STOP_SERVICE" ||
      op.type === "DISABLE_SERVICE") &&
    op.args[0] &&
    isBlockedSystemdTargetUnit(op.args[0])
  ) {
    errors.push(`${op.type}: "${op.args[0]}" is a protected systemd target/unit`);
  }
  if (op.type === "STOP_SERVICE" && op.args[0]) {
    const svc = op.args[0];
    const normSvc = normalizeServiceNameForPolicy(svc);
    const isPairedAllowed =
      (options.allowPairedCryptsvcStop === true && isCryptsvcService(svc)) ||
      (options.allowedTransientStopServices?.has(normSvc) === true &&
        isTransientStopExemptService(svc));
    if (isUnconditionallyCriticalService(svc)) {
      errors.push(`STOP_SERVICE: "${svc}" is a protected critical service`);
    } else if (isTransientStopExemptService(svc) && !isPairedAllowed) {
      errors.push(
        `STOP_SERVICE: "${svc}" is a protected critical service (permitted only when paired with START_SERVICE in both execution and rollback)`,
      );
    }
  }
  if ((op.type === "RESTART_SERVICE" || op.type === "DISABLE_SERVICE") && op.args[0]) {
    const svc = op.args[0];
    if (isCriticalService(svc)) {
      errors.push(`${op.type}: "${svc}" is a protected critical service`);
    }
  }

  // 3c. Safety: Process operand safety & security-critical process denylist
  if (
    op.type === "KILL_PROCESS" ||
    op.type === "STOP_PROCESS" ||
    op.type === "CHECK_PROCESS" ||
    op.type === "WAIT_FOR_PROCESS"
  ) {
    const procArg =
      op.type === "CHECK_PROCESS" && op.args.length >= 2 ? op.args[1] : op.args[0];
    if (procArg !== undefined) {
      try {
        validateProcessName(procArg);
      } catch (e: unknown) {
        errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
      }
      if ((op.type === "KILL_PROCESS" || op.type === "STOP_PROCESS") && isCriticalProcess(procArg)) {
        errors.push(`${op.type}: "${procArg}" is a protected critical process`);
      }
    }
  }

  // 3d. Safety: Package manager operand validation (`INSTALL/UNINSTALL/UPDATE/REPAIR_PACKAGE`)
  if (
    op.type === "INSTALL_PACKAGE" ||
    op.type === "UNINSTALL_PACKAGE" ||
    op.type === "UPDATE_PACKAGE" ||
    op.type === "REPAIR_PACKAGE"
  ) {
    if (op.args[0] !== undefined) {
      try {
        validatePackageOperand(op.args[0]);
      } catch (e: unknown) {
        errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    if (op.args[1] !== undefined) {
      try {
        validatePackageVersionOperand(op.args[1]);
      } catch (e: unknown) {
        errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
  }

  // 4. Safety: No wildcard file deletion + deny-list / traversal / homoglyph checks
  if (op.type === "DELETE_FILE") {
    const target = op.args[0] ?? "";
    if (target.includes("*") || target.includes("?")) {
      errors.push("DELETE_FILE: wildcard characters are not allowed in paths");
    }
    validateFilePathOperand(op.type, target, errors);
  }

  // 5. Safety: File path deny-list / sensitive-path / traversal / homoglyph checks for mutating file ops
  if (op.type === "COPY_FILE" || op.type === "MOVE_FILE") {
    validateFilePathOperand(op.type, op.args[0], errors);
    validateFilePathOperand(op.type, op.args[1], errors);
  } else if (op.type === "BACKUP_FILE" || op.type === "RESTORE_FILE") {
    validateFilePathOperand(op.type, op.args[0], errors);
    if (op.args.length >= 2) {
      validateFilePathOperand(op.type, op.args[1], errors);
    }
  } else if (op.type === "CREATE_DIRECTORY" || op.type === "MODIFY_CONFIG") {
    validateFilePathOperand(op.type, op.args[0], errors);
  } else if (op.type === "SET_PERMISSIONS" || op.type === "SET_PERMISSION") {
    validateFilePathOperand(op.type, op.args[0], errors);
    try {
      validateUnixOctalMode(op.args[1]);
    } catch (e: unknown) {
      errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // 5b. Safety: READ_FILE_CONTENT gets full sensitive path + ASCII/length/traversal check
  if (op.type === "READ_FILE_CONTENT") {
    for (const arg of op.args) {
      try {
        validateReadonlyPathArg(arg);
      } catch (e: unknown) {
        const msg = e instanceof Error ? e.message : String(e);
        errors.push(
          msg.toLowerCase().includes("security policy")
            ? `${op.type}: ${msg}`
            : `${op.type}: path "${arg}" is blocked by security policy (${msg})`,
        );
        continue;
      }
      if (arg.split(/[/\\]/).some((seg) => seg === "..")) {
        errors.push(`${op.type}: path traversal not allowed: "${arg}"`);
        continue;
      }
      if (isSensitivePath(arg)) {
        errors.push(
          `${op.type}: path "${arg}" is blocked by security policy (sensitive file)`,
        );
      }
    }
  }

  // 5b2. Safety: Stat-only diagnostic path ops (`CHECK_FILE`, `CHECK_DISK`, `CHECK_PERMISSION`)
  if (op.type === "CHECK_FILE" && op.args.length >= 1) {
    const pathArg =
      op.args.length >= 2 && op.args[0].toLowerCase() === "exists"
        ? op.args[1]
        : op.args[0];
    validateStatPathOperand(op.type, pathArg, errors);
  } else if (op.type === "CHECK_DISK" && op.args.length >= 2) {
    validateStatPathOperand(op.type, op.args[1], errors);
  } else if (op.type === "CHECK_PERMISSION" && op.args.length >= 1) {
    const isLeadingMode =
      op.args.length >= 2 &&
      ["readable", "writable", "executable"].includes(op.args[0].toLowerCase());
    const pathArg = isLeadingMode ? op.args[1] : op.args[0];
    validateStatPathOperand(op.type, pathArg, errors);
  }

  // 5c. Safety: Windows registry operations (hive, ASCII/length, sensitive/persistence keys, DELETE depth >= 3/4)
  if (op.type === "SET_REGISTRY") {
    try {
      validateMutatingWindowsRegistryPath(op.args[0], {
        valueName: op.args[1],
        writeValue: op.args[2],
      });
    } catch (e: unknown) {
      errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
    }
  } else if (op.type === "DELETE_REGISTRY") {
    try {
      validateMutatingWindowsRegistryPath(op.args[0], { isDelete: true });
    } catch (e: unknown) {
      errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
    }
  } else if (op.type === "READ_REGISTRY" || op.type === "CHECK_REGISTRY") {
    const regPath =
      op.type === "CHECK_REGISTRY" && op.args[0]?.toLowerCase() === "exists"
        ? op.args[1]
        : op.args[0];
    try {
      validateWindowsRegistryPath(regPath);
    } catch (e: unknown) {
      errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // 6. Platform compatibility check
  for (const p of effectivePlatforms) {
    if (!def.platforms.includes(p)) {
      errors.push(
        `Operation ${op.type} is not supported on platform "${p}"`,
      );
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Convenience: parse + validate in one call.
 *
 * @param line - Raw JFX operation line.
 * @param platform - Optional target platform constraint.
 * @returns Both the parsed `JFXOperation` and its `ValidationResult`.
 */
export function parseAndValidate(
  line: string,
  platform?: Platform | "all",
): {
  operation: JFXOperation;
  validation: ValidationResult;
} {
  const operation = parseOperation(line, platform);
  const validation = validateOperation(operation);
  return { operation, validation };
}
