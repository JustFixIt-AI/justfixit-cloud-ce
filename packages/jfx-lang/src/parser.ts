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
  expandSystemToolArgs,
  isBlockedSystemdTargetUnit,
  isCriticalProcess,
  isCriticalService,
  isCryptsvcService,
  isDeniedOrSensitivePath,
  isUnconditionallyCriticalService,
  validateMutatingWindowsRegistryPath,
  validatePathArg,
  validatePathAscii,
  validatePathLength,
  validateReadonlyPathArg,
  validateSystemTool,
  validateSystemToolArgs,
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
   * confirmed a matching `START_SERVICE` / `RESTART_SERVICE cryptsvc` in both
   * execution and rollback. Defaults to `false` (fail-closed).
   */
  allowPairedCryptsvcStop?: boolean;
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

/** Returns true if `s` is a valid `$var_name` identifier reference. */
function isValidVarRef(s: string): boolean {
  return /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(s);
}

/**
 * Validates a single scalar RHS literal in a condition comparison (`==`, `!=`,
 * or an individual element of `in [...]`).
 *
 * Accepts either:
 *   - One matched single- or double-quoted literal (`'running'`, `"Windows 11"`)
 *     with no interior unescaped quote of the same kind and no trailing tokens, OR
 *   - One unquoted scalar token containing no whitespace (`true`, `running`, `0`).
 *
 * Blocks chained trailing commands such as `running THEN DELETE_FILE '/etc/passwd'`.
 */
function isSafeScalarConditionRhs(rhs: string): boolean {
  if (rhs.length === 0) {
    return false;
  }
  for (let i = 0; i < rhs.length; i++) {
    const code = rhs.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f) {
      return false;
    }
    const ch = rhs[i];
    if (";|&$`<>()".includes(ch)) {
      return false;
    }
  }
  if (
    (rhs.startsWith("'") && rhs.endsWith("'") && rhs.length >= 2) ||
    (rhs.startsWith('"') && rhs.endsWith('"') && rhs.length >= 2)
  ) {
    const quote = rhs[0];
    const inner = rhs.slice(1, -1);
    return !inner.includes(quote);
  }
  return !/\s/.test(rhs) && !rhs.includes("'") && !rhs.includes('"');
}

/** Validates an `in [...]` list RHS by checking every comma-separated scalar item. */
function isSafeInListConditionRhs(rhs: string): boolean {
  if (!rhs.startsWith("[") || !rhs.endsWith("]")) {
    return false;
  }
  const inner = rhs.slice(1, -1).trim();
  if (inner.length === 0) {
    return false;
  }
  const items = inner.split(",");
  return items.every((item) => isSafeScalarConditionRhs(item.trim()));
}

/**
 * Strips an optional safe trailing comparison predicate (`== val`, `!= val`,
 * `in [...]`) from a condition/verify expression and returns the LHS operation.
 */
function splitConditionPredicate(
  expr: string,
): { ok: true; lhs: string } | { ok: false; reason: string } {
  for (const sep of [" == ", " != "]) {
    const idx = expr.indexOf(sep);
    if (idx !== -1) {
      const lhs = expr.slice(0, idx).trim();
      const rhs = expr.slice(idx + sep.length).trim();
      if (!isSafeScalarConditionRhs(rhs)) {
        return { ok: false, reason: "unsafe, chained, or empty comparison right-hand side" };
      }
      return { ok: true, lhs };
    }
  }
  for (const sep of [" in ", " IN "]) {
    const idx = expr.indexOf(sep);
    if (idx !== -1) {
      const lhs = expr.slice(0, idx).trim();
      const rhs = expr.slice(idx + sep.length).trim();
      if (!isSafeInListConditionRhs(rhs)) {
        return { ok: false, reason: "unsafe or malformed `in [...]` list" };
      }
      return { ok: true, lhs };
    }
  }
  return { ok: true, lhs: expr };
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
 * Permits `$var` existence checks, `$var == val` / `$var != val` comparisons,
 * or a valid read-only diagnostic operation (`category === "diagnostic"`),
 * optionally followed by a safe `==`, `!=`, or `in [...]` predicate.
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
  if (Buffer.byteLength(trimmed, "utf8") > MAX_OPERATION_LENGTH) {
    return {
      valid: false,
      errors: [
        `Condition/verify expression exceeds maximum length of ${MAX_OPERATION_LENGTH} bytes`,
      ],
    };
  }

  if (isValidVarRef(trimmed)) {
    return { valid: true, errors };
  }

  for (const sep of ["==", "!="]) {
    const idx = trimmed.indexOf(sep);
    if (idx !== -1) {
      const lhs = trimmed.slice(0, idx).trim();
      const rhs = trimmed.slice(idx + sep.length).trim();
      if (isValidVarRef(lhs)) {
        if (isSafeScalarConditionRhs(rhs)) {
          return { valid: true, errors };
        }
        return {
          valid: false,
          errors: ["Invalid condition/verify expression: unsafe, chained, or empty comparison right-hand side"],
        };
      }
    }
  }

  const split = splitConditionPredicate(trimmed);
  if (!split.ok) {
    return {
      valid: false,
      errors: [`Invalid condition/verify expression: ${split.reason}`],
    };
  }

  let innerOp: JFXOperation;
  try {
    innerOp = parseOperation(split.lhs);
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
  if (Buffer.byteLength(line, "utf8") > MAX_OPERATION_LENGTH) {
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
    Buffer.byteLength(op.rawArgs, "utf8") > MAX_OPERATION_LENGTH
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

  // 3b. Safety: Systemd `.target` units & security-critical service denylist
  if (
    (op.type === "START_SERVICE" ||
      op.type === "RESTART_SERVICE" ||
      op.type === "ENABLE_SERVICE" ||
      op.type === "STOP_SERVICE" ||
      op.type === "DISABLE_SERVICE") &&
    op.args[0] &&
    isBlockedSystemdTargetUnit(op.args[0])
  ) {
    errors.push(`${op.type}: "${op.args[0]}" is a protected systemd .target unit`);
  }
  if (op.type === "STOP_SERVICE" && op.args[0]) {
    const svc = op.args[0];
    if (isUnconditionallyCriticalService(svc)) {
      errors.push(`STOP_SERVICE: "${svc}" is a protected critical service`);
    } else if (isCryptsvcService(svc) && !options.allowPairedCryptsvcStop) {
      errors.push(
        `STOP_SERVICE: "${svc}" is a protected critical service (permitted only when paired with START_SERVICE/RESTART_SERVICE in both execution and rollback)`,
      );
    }
  }
  if (op.type === "DISABLE_SERVICE" && op.args[0]) {
    const svc = op.args[0];
    if (isCriticalService(svc)) {
      errors.push(`DISABLE_SERVICE: "${svc}" is a protected critical service`);
    }
  }

  // 3c. Safety: Security-critical process denylist (`KILL_PROCESS` & `STOP_PROCESS`)
  if ((op.type === "KILL_PROCESS" || op.type === "STOP_PROCESS") && op.args[0]) {
    const proc = op.args[0];
    if (isCriticalProcess(proc)) {
      errors.push(`${op.type}: "${proc}" is a protected critical process`);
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
  } else if (
    op.type === "CREATE_DIRECTORY" ||
    op.type === "SET_PERMISSIONS" ||
    op.type === "SET_PERMISSION" ||
    op.type === "MODIFY_CONFIG"
  ) {
    validateFilePathOperand(op.type, op.args[0], errors);
  }

  // 5b. Safety: READ_FILE_CONTENT gets full sensitive path + ASCII/length/traversal check
  if (op.type === "READ_FILE_CONTENT") {
    for (const arg of op.args) {
      try {
        validateReadonlyPathArg(arg);
      } catch (e: unknown) {
        errors.push(`${op.type}: ${e instanceof Error ? e.message : String(e)}`);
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

  // 5c. Safety: Windows registry operations (hive, ASCII/length, sensitive/persistence keys, DELETE depth >= 3)
  if (op.type === "SET_REGISTRY") {
    try {
      validateMutatingWindowsRegistryPath(op.args[0], { valueName: op.args[1] });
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
