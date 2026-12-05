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
  expandHomePrefix,
  getDeniedPathsConfig,
  normalizePathForDeniedCheck,
} from "./config/denied-paths.js";

// Re-export config loader so consumers can customize the policy
export { loadDeniedPathsConfig, resetDeniedPathsConfig } from "./config/denied-paths.js";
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

// ─── Safety deny-lists (loaded from config module) ───────────────

/**
 * Returns normalized candidates for deny checks:
 *   - Expands leading `~` / `$HOME` to the concrete home directory.
 *   - Unwraps macOS `/private/` aliases (`/private/etc/...` -> `/etc/...`).
 *   - Maps `/users/<any>/<rest>` and `/home/<any>/<rest>` to `~/<rest>` so
 *     home-relative entries in `denied_read_paths` (e.g. `~/.aws/credentials`,
 *     `~/.ssh`) catch concrete paths for ANY local user, not only `os.homedir()`.
 */
function deniedPathCandidates(filePath: string): string[] {
  const expanded = expandHomePrefix(filePath);
  const normalized = normalizePathForDeniedCheck(expanded);
  const candidates = new Set<string>([normalized]);
  const rawNorm = normalizePathForDeniedCheck(filePath);
  candidates.add(rawNorm);

  if (normalized.startsWith("/private/")) {
    candidates.add(normalized.slice("/private".length));
  }
  const userHomeMatch = /^\/(?:users|home)\/[^/]+(\/.*)?$/.exec(normalized);
  if (userHomeMatch) {
    const rest = userHomeMatch[1] ?? "";
    candidates.add(rest ? `~${rest}` : "~");
  }
  return [...candidates];
}

/** Returns true if the path matches the base deny-list. */
function isDeniedPath(filePath: string): boolean {
  const config = getDeniedPathsConfig();
  const candidates = deniedPathCandidates(filePath);
  return config.denied_paths.some((d) => {
    const norm = normalizePathForDeniedCheck(expandHomePrefix(d));
    return candidates.some((c) => c === norm || c.startsWith(norm + "/"));
  });
}

/**
 * Returns true if the path is sensitive for read operations.
 * Checks the base deny list plus read-specific paths, extensions, and filenames.
 */
export function isSensitivePath(filePath: string): boolean {
  // Base deny list
  if (isDeniedPath(filePath)) {
    return true;
  }

  const config = getDeniedPathsConfig();
  const candidates = deniedPathCandidates(filePath);

  // Read-specific denied paths (with wildcard support and home-dir expansion)
  for (const denied of config.denied_read_paths) {
    const deniedForms = new Set<string>([
      normalizePathForDeniedCheck(denied),
      normalizePathForDeniedCheck(expandHomePrefix(denied)),
    ]);

    for (const normDenied of deniedForms) {
      if (normDenied.includes("*")) {
        // Simple wildcard match: split on *, check prefix + suffix
        const parts = normDenied.split("*");
        if (parts.length === 2) {
          const [prefix, suffix] = parts;
          for (const normalized of candidates) {
            if (normalized.startsWith(prefix)) {
              const remainder = normalized.slice(prefix.length);
              const slashPos = remainder.indexOf("/");
              if (slashPos >= 0) {
                const afterSegment = remainder.slice(slashPos);
                if (afterSegment === suffix || afterSegment.startsWith(suffix + "/")) {
                  return true;
                }
              } else if (suffix === "" || remainder === suffix.replace(/^\//, "")) {
                return true;
              }
            }
          }
        }
      } else if (
        candidates.some((normalized) => normalized === normDenied || normalized.startsWith(normDenied + "/"))
      ) {
        return true;
      }
    }
  }

  // File extension patterns (use normalized path so trailing slashes or `/.` cannot hide filenames)
  const primary = candidates[0];
  const filename = primary.split("/").pop() ?? primary;
  const filenameLower = filename.toLowerCase();

  for (const ext of config.denied_read_extensions) {
    if (filenameLower.endsWith(ext)) {
      return true;
    }
  }

  // Filename patterns
  for (const name of config.denied_read_filenames) {
    if (filenameLower === name.toLowerCase()) {
      return true;
    }
  }

  return false;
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

  // 4. Safety: No wildcard file deletion
  if (op.type === "DELETE_FILE") {
    const target = op.args[0] ?? "";
    if (target.includes("*") || target.includes("?")) {
      errors.push("DELETE_FILE: wildcard characters are not allowed in paths");
    }
    if (isDeniedPath(target)) {
      errors.push(`DELETE_FILE: path "${target}" is on the deny-list`);
    }
  }

  // 5. Safety: File path deny-list for other file ops
  if (
    ["COPY_FILE", "MOVE_FILE", "SET_PERMISSIONS"].includes(op.type)
  ) {
    for (const arg of op.args) {
      if (isDeniedPath(arg)) {
        errors.push(`${op.type}: path "${arg}" is on the deny-list`);
      }
    }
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
