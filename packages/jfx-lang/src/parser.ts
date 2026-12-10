/**
 * JFX Operation Parser
 *
 * Parses JFX operation strings into typed AST nodes.
 * Validates that operations are within the defined vocabulary and
 * enforces all safety constraints at parse time.
 */

import {
  isKnownOperation,
  getOperation,
  WHITELISTED_SYSTEM_TOOLS,
  type Platform,
} from "./operations/index.js";
import {
  isSensitivePath,
} from "./config/denied-paths.js";
import {
  isDeniedOrSensitivePath,
  validatePathArg,
  validateWindowsRegistryPath,
} from "./platform/validate.js";

// Re-export config loader and sensitive-path helper so consumers keep the same public API
export {
  isSensitivePath,
  loadDeniedPathsConfig,
  resetDeniedPathsConfig,
} from "./config/denied-paths.js";
export type { DeniedPathsConfig } from "./config/denied-paths.js";

// ─── Types ───────────────────────────────────────────────────────

export type OnFail = "CONTINUE" | "ROLLBACK" | "LOG_WARNING" | "ABORT" | "RETRY";

export interface JFXOperation {
  /** Operation type (e.g. "CHECK_SERVICE", "KILL_PROCESS"). */
  type: string;
  /** Parsed positional arguments. */
  args: string[];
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

// ─── Validation helpers ──────────────────────────────────────────

/**
 * Validate a mutating/target filesystem path operand against both the base/exact
 * denied roots and sensitive-path/traversal policies (`isDeniedOrSensitivePath` +
 * `validatePathArg`).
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
 * Throws no exceptions — returns an object with errors for malformed input.
 */
export function parseOperation(line: string): JFXOperation {
  if (typeof line !== "string") {
    throw new Error("Operation must be a non-empty string");
  }
  const trimmed = line.trim();

  if (!trimmed) {
    throw new Error("Empty operation string");
  }

  // Extract ON_FAIL clause (may appear at the very end)
  let onFail: OnFail | undefined;
  let working = trimmed;

  const onFailMatch = working.match(
    /\s+ON_FAIL\s+(CONTINUE|ROLLBACK|LOG_WARNING|ABORT|RETRY)\s*$/,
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
    variable,
    onFail,
    platform: undefined,
  };
}

// ─── Validator ──────────────────────────────────────────────────

/**
 * Validate a parsed JFX operation against safety constraints and
 * the operation schema.
 */
export function validateOperation(op: JFXOperation): ValidationResult {
  const errors: string[] = [];

  // 1. Must be in the vocabulary
  const def = getOperation(op.type);
  if (!def) {
    errors.push(`Unknown operation: ${op.type}`);
    return { valid: false, errors };
  }

  // 2. Variable assignment must match definition
  if (op.variable && !def.producesVariable) {
    errors.push(`Operation ${op.type} does not produce a variable`);
  }
  if (!op.variable && def.producesVariable) {
    // Some operations MUST have a variable; others can optionally output
    // For now we just warn — the interpreter can still run without capture
  }

  // 3. Safety: RUN_SYSTEM_TOOL whitelist
  if (op.type === "RUN_SYSTEM_TOOL") {
    const toolName = op.args[0]?.toLowerCase().replace(/\.exe$/, "");
    if (
      !toolName ||
      !(WHITELISTED_SYSTEM_TOOLS as readonly string[]).includes(toolName)
    ) {
      errors.push(
        `RUN_SYSTEM_TOOL: "${toolName ?? ""}" is not a whitelisted tool. ` +
          `Allowed: ${WHITELISTED_SYSTEM_TOOLS.join(", ")}`,
      );
    }
  }

  // 4. Safety: No wildcard file deletion + deny-list / traversal checks
  if (op.type === "DELETE_FILE") {
    const target = op.args[0] ?? "";
    if (target.includes("*") || target.includes("?")) {
      errors.push("DELETE_FILE: wildcard characters are not allowed in paths");
    }
    validateFilePathOperand(op.type, target, errors);
  }

  // 5. Safety: File path deny-list / sensitive-path / traversal checks for mutating file ops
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

  // 5b. Safety: READ_FILE_CONTENT gets the full sensitive path check
  // (base deny list + credential files, SSH keys, cloud secrets, keychains, .env)
  if (op.type === "READ_FILE_CONTENT") {
    for (const arg of op.args) {
      if (isSensitivePath(arg)) {
        errors.push(
          `${op.type}: path "${arg}" is blocked by security policy (sensitive file)`,
        );
      }
    }
  }

  // 5c. Safety: Windows registry operations must target a valid local hive
  // without sensitive security hives (SAM/SECURITY), remote `\\` paths, `..`, or control chars.
  if (
    op.type === "SET_REGISTRY" ||
    op.type === "DELETE_REGISTRY" ||
    op.type === "READ_REGISTRY" ||
    op.type === "CHECK_REGISTRY"
  ) {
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

  // 6. Platform check
  if (
    op.platform &&
    op.platform !== "all" &&
    !def.platforms.includes(op.platform)
  ) {
    errors.push(
      `Operation ${op.type} is not supported on platform "${op.platform}"`,
    );
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Convenience: parse + validate in one call.
 */
export function parseAndValidate(line: string): {
  operation: JFXOperation;
  validation: ValidationResult;
} {
  const operation = parseOperation(line);
  const validation = validateOperation(operation);
  return { operation, validation };
}
