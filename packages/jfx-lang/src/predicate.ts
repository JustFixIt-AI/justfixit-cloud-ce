/**
 * JFX Condition & Verification Predicate Parser and Evaluator
 *
 * Shared single source of truth for parsing, validating, normalizing, and
 * evaluating read-only condition predicates across `IF`, `VERIFY`,
 * `prerequisites`, `diagnostics.detection_rules`, and
 * `verification.success_criteria`.
 *
 * Supported predicate forms:
 *   - Bare `$var` existence check (non-empty string in variable store)
 *   - Bare read-only diagnostic operation (exit code 0)
 *   - Scalar equality / inequality: `<lhs> == <scalar>`, `<lhs> != <scalar>`
 *   - List membership: `<lhs> in [a, b, ...]`, `<lhs> not in [a, b, ...]`
 *   - Numeric comparisons: `<lhs> > <num>`, `<lhs> >= <num>`, `<lhs> < <num>`, `<lhs> <= <num>`
 *
 * Security invariants (fail-closed):
 *   - RHS literals reject control characters, shell metacharacters, and
 *     chained trailing commands (e.g. `running THEN DELETE_FILE ...`).
 *   - Numeric operators (`>`, `>=`, `<`, `<=`) accept ONLY finite numeric
 *     literals on the RHS and strictly parsed finite numbers on the LHS
 *     (never coercing empty/non-numeric output to `0`).
 *   - Missing variables, empty non-boolean diagnostic output, and execution
 *     errors always evaluate to `false` (even for `!=` / `not in`).
 */

// ─── Types ───────────────────────────────────────────────────────

/** Supported comparison operators in JFX condition/verification predicates. */
export type ComparisonOperator =
  | "=="
  | "!="
  | "in"
  | "not in"
  | ">"
  | ">="
  | "<"
  | "<=";

/** Structured representation of a parsed condition or verification predicate. */
export interface ParsedConditionPredicate {
  /** Left-hand side expression (`$var`, scalar literal, or diagnostic operation). */
  lhs: string;
  /** Optional comparison operator; `undefined` means existence / exit-code check. */
  operator?: ComparisonOperator;
  /** Unquoted scalar right-hand side for `==`, `!=`, `>`, `>=`, `<`, `<=`. */
  scalarRhs?: string;
  /** True when `scalarRhs` was enclosed in matching single or double quotes. */
  rhsQuoted?: boolean;
  /** Parsed finite numeric RHS for `>`, `>=`, `<`, `<=`. */
  numericRhs?: number;
  /** Unquoted item list for `in` and `not in`. */
  listRhs?: string[];
}

/** Result of parsing a condition/verification predicate expression. */
export type PredicateParseResult =
  | { ok: true; predicate: ParsedConditionPredicate }
  | { ok: false; reason: string };

/** Minimal command result shape needed for diagnostic output normalization. */
export interface DiagnosticCommandOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

// ─── Helpers ─────────────────────────────────────────────────────

const STRICT_NUMERIC_RE = /^-?\d+(?:\.\d+)?$/;
const SC_QUERY_STATE_RE = /STATE\s*:\s*(?:\d+\s+)?([A-Za-z_]+)/i;

const CANONICAL_FALSE_TOKENS = new Set([
  "false",
  "0",
  "stopped",
  "inactive",
  "dead",
  "failed",
  "missing",
  "disconnected",
  "not_found",
  "unresolved",
]);

const CANONICAL_TRUE_TOKENS = new Set([
  "true",
  "1",
  "running",
  "active",
  "exists",
  "connected",
  "resolved",
]);

/**
 * Diagnostic operations with an explicit process exit-code boolean contract
 * (0 => true, non-zero => false) when stdout does not carry an explicit token.
 *
 * Operations outside this set (e.g. `CHECK_DNS`, `CHECK_DISK`, `CHECK_SERVICE`)
 * MUST NEVER fall back to `exitCode === 0` on empty/unrecognized stdout because
 * tools such as `dig +short` (NXDOMAIN) and `df` exit 0 regardless of outcome.
 */
const EXIT_CODE_BOOLEAN_OPS = new Set([
  "CHECK_PROCESS",
  "CHECK_FILE",
  "CHECK_NETWORK",
  "CHECK_PORT",
]);

const DNS_FAILURE_INDICATORS = [
  "nxdomain",
  "servfail",
  "refused",
  "connection timed out",
  "no servers could be reached",
  "can't find",
  "non-existent domain",
  "server failed",
  "timed out",
];

const DNS_ANSWER_TOKEN_RE = /^[A-Za-z0-9.:_-]+$/;

function isAsciiWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\r" || ch === "\n";
}

/**
 * Returns `true` if `s` is a valid `$var_name` identifier reference.
 *
 * @param s - Candidate token.
 */
export function isValidVarRef(s: string): boolean {
  return /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(s);
}

/**
 * Parses and validates a single scalar RHS literal in a condition comparison
 * (`==`, `!=`, or an individual element of `in [...]` / `not in [...]`).
 *
 * Accepts either:
 *   - One matched single- or double-quoted literal (`'running'`, `"Windows 11"`)
 *     with no interior quote of the same kind and no trailing tokens, OR
 *   - One unquoted scalar token containing no whitespace or quotes (`true`, `running`, `0`).
 *
 * Rejects control characters, non-ASCII characters, shell metacharacters, and
 * chained trailing commands (e.g. `running THEN DELETE_FILE '/etc/passwd'`).
 */
export function parseSafeScalarLiteral(
  raw: string,
): { ok: true; value: string; quoted: boolean } | { ok: false; reason: string } {
  if (raw.length === 0) {
    return { ok: false, reason: "empty comparison right-hand side" };
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code >= 0x7f) {
      return { ok: false, reason: "non-ASCII or control character in comparison operand" };
    }
    const ch = raw[i];
    if (";|&$`<>()".includes(ch)) {
      return { ok: false, reason: "unsafe metacharacter in comparison operand" };
    }
  }
  if (
    (raw.startsWith("'") && raw.endsWith("'") && raw.length >= 2) ||
    (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2)
  ) {
    const quote = raw[0];
    const inner = raw.slice(1, -1);
    if (inner.includes(quote)) {
      return { ok: false, reason: "unmatched or chained quote in comparison operand" };
    }
    return { ok: true, value: inner, quoted: true };
  }
  if (/\s/.test(raw) || raw.includes("'") || raw.includes('"')) {
    return { ok: false, reason: "unsafe, chained, or whitespace-containing unquoted operand" };
  }
  return { ok: true, value: raw, quoted: false };
}

/**
 * Parses and validates an `in [...]` / `not in [...]` bracketed list RHS.
 * Splits items on commas outside quotes and validates every item as a safe scalar literal.
 */
function parseSafeInListRhs(
  raw: string,
): { ok: true; items: string[] } | { ok: false; reason: string } {
  if (!raw.startsWith("[") || !raw.endsWith("]")) {
    return { ok: false, reason: "unsafe or malformed `in [...]` list" };
  }
  const inner = raw.slice(1, -1).trim();
  if (inner.length === 0) {
    return { ok: false, reason: "empty `in [...]` list" };
  }

  const rawItems: string[] = [];
  let current = "";
  let inQuote: "'" | '"' | null = null;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inQuote !== null) {
      current += ch;
      if (ch === inQuote) {
        inQuote = null;
      }
    } else if (ch === "'" || ch === '"') {
      inQuote = ch;
      current += ch;
    } else if (ch === ",") {
      rawItems.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }

  if (inQuote !== null) {
    return { ok: false, reason: "unterminated quote in `in [...]` list" };
  }
  rawItems.push(current.trim());

  const items: string[] = [];
  for (const item of rawItems) {
    const parsed = parseSafeScalarLiteral(item);
    if (!parsed.ok) {
      return { ok: false, reason: "unsafe or malformed item in `in [...]` list" };
    }
    items.push(parsed.value);
  }
  return { ok: true, items };
}

/**
 * Parses a strict finite numeric literal (no coercion of empty/whitespace/hex/NaN/Infinity).
 */
export function parseStrictFiniteNumber(raw: string): number | null {
  const trimmed = raw.trim();
  if (!STRICT_NUMERIC_RE.test(trimmed)) {
    return null;
  }
  const value = Number(trimmed);
  return Number.isFinite(value) ? value : null;
}

// ─── Predicate parser ────────────────────────────────────────────

interface OperatorMatch {
  operator: ComparisonOperator;
  lhs: string;
  rhs: string;
}

/**
 * Quote-aware scanner locating the first top-level comparison operator in `expr`.
 *
 * Keyword operators (`not in`, `in`) require surrounding ASCII whitespace.
 * Symbolic operators (`==`, `!=`, `>=`, `<=`, `>`, `<`) require surrounding
 * whitespace, OR immediately follow a valid `$var` identifier on the LHS
 * (supporting compact forms like `$status==running` and `$free_gb>=10`).
 */
function findTopLevelOperator(
  expr: string,
): { ok: true; match: OperatorMatch | null } | { ok: false; reason: string } {
  let inQuote: "'" | '"' | null = null;
  const len = expr.length;

  for (let i = 0; i < len; i++) {
    const ch = expr[i];
    if (inQuote !== null) {
      if (ch === inQuote) {
        inQuote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      inQuote = ch;
      continue;
    }

    const precededByWs = i > 0 && isAsciiWhitespace(expr[i - 1]);
    const precededByWsOrStart = i === 0 || precededByWs;

    // 1. Keyword operators: `not in` (checked before `in`) and `in` (case-insensitive)
    if (precededByWs) {
      const restLower = expr.slice(i).toLowerCase();
      if (restLower.startsWith("not")) {
        let j = i + 3;
        if (j < len && isAsciiWhitespace(expr[j])) {
          while (j < len && isAsciiWhitespace(expr[j])) j++;
          if (
            expr.slice(j, j + 2).toLowerCase() === "in" &&
            (j + 2 === len || isAsciiWhitespace(expr[j + 2]))
          ) {
            return {
              ok: true,
              match: {
                operator: "not in",
                lhs: expr.slice(0, i).trim(),
                rhs: expr.slice(j + 2).trim(),
              },
            };
          }
        }
      }
      if (
        restLower.startsWith("in") &&
        (i + 2 === len || isAsciiWhitespace(expr[i + 2]))
      ) {
        return {
          ok: true,
          match: {
            operator: "in",
            lhs: expr.slice(0, i).trim(),
            rhs: expr.slice(i + 2).trim(),
          },
        };
      }
    }

    // 2. Two-character symbolic operators: `==`, `!=`, `>=`, `<=`
    const two = expr.slice(i, i + 2);
    if (two === "==" || two === "!=" || two === ">=" || two === "<=") {
      const followedByWsOrEnd = i + 2 === len || isAsciiWhitespace(expr[i + 2]);
      const lhsCandidate = expr.slice(0, i).trim();
      if ((precededByWsOrStart && followedByWsOrEnd) || isValidVarRef(lhsCandidate)) {
        return {
          ok: true,
          match: {
            operator: two,
            lhs: lhsCandidate,
            rhs: expr.slice(i + 2).trim(),
          },
        };
      }
    }

    // 3. Single-character symbolic operators: `>`, `<`
    if (ch === ">" || ch === "<") {
      // Avoid matching `->` variable capture arrow
      if (ch === ">" && i > 0 && expr[i - 1] === "-") {
        continue;
      }
      const followedByWsOrEnd = i + 1 === len || isAsciiWhitespace(expr[i + 1]);
      const lhsCandidate = expr.slice(0, i).trim();
      if ((precededByWsOrStart && followedByWsOrEnd) || isValidVarRef(lhsCandidate)) {
        return {
          ok: true,
          match: {
            operator: ch,
            lhs: lhsCandidate,
            rhs: expr.slice(i + 1).trim(),
          },
        };
      }
    }
  }

  if (inQuote !== null) {
    return { ok: false, reason: "unterminated quote in condition expression" };
  }

  return { ok: true, match: null };
}

/**
 * Parses a condition or verification expression into a structured predicate,
 * validating the comparison operator and right-hand side fail-closed.
 *
 * @param expr - Raw condition or verification expression.
 * @returns Parsed predicate or explicit validation failure reason.
 */
export function parseConditionPredicate(expr: string): PredicateParseResult {
  const trimmed = expr.trim();
  if (trimmed.length === 0) {
    return { ok: false, reason: "empty condition/verify expression" };
  }

  const found = findTopLevelOperator(trimmed);
  if (!found.ok) {
    return found;
  }

  if (found.match === null) {
    return { ok: true, predicate: { lhs: trimmed } };
  }

  const { operator, lhs, rhs } = found.match;
  if (lhs.length === 0) {
    return { ok: false, reason: "empty comparison left-hand side" };
  }

  if (operator === "==" || operator === "!=") {
    const parsedRhs = parseSafeScalarLiteral(rhs);
    if (!parsedRhs.ok) {
      return { ok: false, reason: parsedRhs.reason };
    }
    return {
      ok: true,
      predicate: {
        lhs,
        operator,
        scalarRhs: parsedRhs.value,
        rhsQuoted: parsedRhs.quoted,
      },
    };
  }

  if (operator === "in" || operator === "not in") {
    const parsedList = parseSafeInListRhs(rhs);
    if (!parsedList.ok) {
      return { ok: false, reason: parsedList.reason };
    }
    return {
      ok: true,
      predicate: {
        lhs,
        operator,
        listRhs: parsedList.items,
      },
    };
  }

  // Numeric operators: `>`, `>=`, `<`, `<=` — accept ONLY strict finite numbers
  const num = parseStrictFiniteNumber(rhs);
  if (num === null) {
    return {
      ok: false,
      reason: `numeric comparison "${operator}" requires a finite numeric right-hand side`,
    };
  }
  return {
    ok: true,
    predicate: {
      lhs,
      operator,
      scalarRhs: rhs.trim(),
      rhsQuoted: false,
      numericRhs: num,
    },
  };
}

// ─── Diagnostic output normalization & predicate evaluation ──────

/**
 * Parses available GiB from real POSIX `df -g` (macOS) or `df --block-size=G`
 * (Linux) multi-line table output.
 *
 * Returns `null` (fail closed) on malformed, header-only, or non-numeric tables.
 */
export function parseDfAvailableGb(raw: string): number | null {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    return null;
  }
  const headerLower = lines[0].toLowerCase();
  if (!headerLower.includes("filesystem") || !headerLower.includes("avail")) {
    return null;
  }

  // Combine remaining lines in case a long LVM/device path wrapped onto its own line.
  const dataTokens = lines.slice(1).join(" ").split(/\s+/).filter((t) => t.length > 0);
  const pctIndex = dataTokens.findIndex((tok) => /^\d+%$/.test(tok));
  if (pctIndex < 1) {
    return null;
  }
  const availToken = dataTokens[pctIndex - 1].replace(/[Gg]$/, "");
  return parseStrictFiniteNumber(availToken);
}

/**
 * Normalizes `CHECK_DNS` stdout/stderr into `"resolved"` or `"unresolved"` (fail-closed).
 *
 * Empty stdout (e.g. `dig +short bad.example` NXDOMAIN exiting 0), DNS error
 * tokens in stdout/stderr, comment-only output (`;; ...`), or non-zero exit
 * codes ALWAYS normalize to `"unresolved"`.
 */
function normalizeDnsOutput(result: DiagnosticCommandOutput): string {
  const raw = result.stdout.trim();
  const combinedLower = `${result.stdout}\n${result.stderr}`.toLowerCase();

  if (result.exitCode !== 0 || raw.length === 0) {
    return "unresolved";
  }
  if (DNS_FAILURE_INDICATORS.some((ind) => combinedLower.includes(ind))) {
    return "unresolved";
  }

  const lower = raw.toLowerCase();
  if (lower === "false" || lower === "0" || lower === "unresolved") {
    return "unresolved";
  }
  if (lower === "true" || lower === "1" || lower === "resolved") {
    return "resolved";
  }

  const answerLines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith(";;"));
  if (answerLines.length === 0) {
    return "unresolved";
  }

  // Windows `nslookup.exe` successful response includes `Name:` and `Address:` / `Addresses:`.
  const hasNslookupName = answerLines.some((l) => /^Name:\s+\S+/i.test(l));
  const hasNslookupAddr = answerLines.some((l) => /^Address(?:es)?:\s+\S+/i.test(l));
  if (hasNslookupName && hasNslookupAddr) {
    return "resolved";
  }

  // `dig +short` emits one IPv4, IPv6, or FQDN token per line (no prose spaces).
  if (answerLines.every((l) => DNS_ANSWER_TOKEN_RE.test(l))) {
    return "resolved";
  }

  return "unresolved";
}

/**
 * Normalizes a diagnostic command's stdout/exitCode into a canonical string
 * value suitable for predicate comparisons.
 *
 * Handles cross-platform service status outputs (`sc.exe query`, `systemctl is-active`,
 * `launchctl list`), `CHECK_DNS` (`dig +short`, `nslookup.exe`), `CHECK_DISK`
 * (`df -g`, `df --block-size=G`), `CHECK_REGISTRY` (`reg.exe query`), and
 * direct diagnostic outputs.
 *
 * @param opType - Canonical diagnostic operation name (e.g. `"CHECK_SERVICE"`).
 * @param result - Executed command result (`exitCode`, `stdout`, `stderr`).
 * @returns Normalized string value (may be empty if the command produced no usable value).
 */
export function normalizeDiagnosticValue(
  opType: string,
  result: DiagnosticCommandOutput,
): string {
  const raw = result.stdout.trim();

  if (opType === "CHECK_SERVICE") {
    const scMatch = SC_QUERY_STATE_RE.exec(raw);
    if (scMatch && scMatch[1]) {
      return scMatch[1].toLowerCase();
    }
    const lower = raw.toLowerCase();
    if (lower === "active" || lower === "running") {
      return "running";
    }
    if (lower === "inactive" || lower === "dead" || lower === "stopped") {
      return "stopped";
    }
    if (lower === "paused" || lower === "failed") {
      return lower;
    }
    // macOS `launchctl list <label>` dictionary output contains `"PID" = <num>;` when running.
    if (raw.includes('"Label"') || raw.includes('"PID"')) {
      return /"PID"\s*=\s*\d+/i.test(raw) ? "running" : "stopped";
    }
    return raw;
  }

  if (opType === "CHECK_DNS") {
    return normalizeDnsOutput(result);
  }

  if (opType === "CHECK_DISK") {
    if (result.exitCode !== 0) {
      return "";
    }
    const lower = raw.toLowerCase();
    if (lower === "true" || lower === "false") {
      return lower;
    }
    const directNum = parseStrictFiniteNumber(raw);
    if (directNum !== null) {
      return String(directNum);
    }
    const dfAvail = parseDfAvailableGb(raw);
    if (dfAvail !== null) {
      return String(dfAvail);
    }
    return "";
  }

  if (opType === "CHECK_REGISTRY") {
    if (result.exitCode !== 0) {
      return "missing";
    }
    const lower = raw.toLowerCase();
    if (lower === "true" || lower === "exists") {
      return "exists";
    }
    if (lower === "false" || lower === "missing") {
      return "missing";
    }
    if (
      raw.length > 0 &&
      !lower.includes("error:") &&
      /(?:HKEY_|HKLM\\|HKCU\\|HKCR\\|HKU\\|HKCC\\|REG_)/i.test(raw)
    ) {
      return "exists";
    }
    return "";
  }

  if (opType === "CHECK_FILE" && raw.length === 0) {
    return result.exitCode === 0 ? "exists" : "missing";
  }

  if (opType === "CHECK_NETWORK" && raw.length === 0) {
    return result.exitCode === 0 ? "connected" : "disconnected";
  }

  return raw;
}

/**
 * Resolves a diagnostic command's boolean truthiness for `== true` / `== false`
 * / `!= true` / `!= false` predicates.
 *
 * Returns `null` when stdout is empty or unrecognized for operations without an
 * explicit exit-code boolean contract so callers ALWAYS fail closed (even for
 * `== false` or `!= true`).
 */
function resolveDiagnosticBoolean(
  opType: string,
  normalizedValue: string,
  exitCode: number,
  diskMinGb?: number,
): boolean | null {
  const lower = normalizedValue.trim().toLowerCase();
  if (CANONICAL_FALSE_TOKENS.has(lower)) {
    return false;
  }
  if (CANONICAL_TRUE_TOKENS.has(lower)) {
    return true;
  }

  if (opType === "CHECK_DISK") {
    if (exitCode !== 0) {
      return false;
    }
    const availGb = parseStrictFiniteNumber(normalizedValue);
    if (availGb !== null && diskMinGb !== undefined) {
      return availGb >= diskMinGb;
    }
    return null;
  }

  // Windows `tasklist.exe /FI` exits 0 with an informational message when no process matches.
  if (opType === "CHECK_PROCESS" && lower.includes("no tasks are running")) {
    return false;
  }

  // Only operations with an explicit exit-code boolean contract may fall back to exitCode === 0.
  if (EXIT_CODE_BOOLEAN_OPS.has(opType)) {
    return exitCode === 0;
  }

  return null;
}

/**
 * Evaluates a parsed condition predicate against an observed value (from either
 * a stored `$var`, a literal, or an executed diagnostic operation).
 *
 * Fails closed (`false`) whenever:
 *   - A variable is unset (`hasValue === false`)
 *   - A boolean comparison on a non-exit-code diagnostic op has unrecognized/empty output
 *   - A non-boolean comparison on a diagnostic command has empty normalized output
 *   - A numeric comparison receives non-numeric or non-finite input
 *
 * @param opType - Diagnostic operation name, or `null` for variable/literal LHS.
 * @param actual - Observed value, presence flag, optional exit code, and optional `CHECK_DISK` threshold.
 * @param predicate - Parsed condition predicate.
 */
export function evaluatePredicateComparison(
  opType: string | null,
  actual: { value: string; hasValue: boolean; exitCode?: number; diskMinGb?: number },
  predicate: ParsedConditionPredicate,
): boolean {
  const { operator } = predicate;

  // Bare expression (no comparison operator)
  if (!operator) {
    if (opType === null) {
      return actual.hasValue && actual.value.length > 0;
    }
    if (actual.exitCode === undefined) {
      return false;
    }
    // Exit-code-contract ops (CHECK_PROCESS/CHECK_FILE/CHECK_NETWORK/CHECK_PORT)
    // honor exitCode === 0; non-exit-code ops (CHECK_DNS/CHECK_DISK/CHECK_SERVICE/
    // CHECK_REGISTRY/...) evaluate their normalized stdout/threshold and fail closed.
    return (
      resolveDiagnosticBoolean(opType, actual.value, actual.exitCode, actual.diskMinGb) === true
    );
  }

  // Equality / inequality
  if (operator === "==" || operator === "!=") {
    const rhs = predicate.scalarRhs;
    if (rhs === undefined) {
      return false;
    }

    // Boolean predicate on a diagnostic command (`CHECK_PROCESS ... == true/false`)
    if (
      opType !== null &&
      !predicate.rhsQuoted &&
      (rhs.toLowerCase() === "true" || rhs.toLowerCase() === "false")
    ) {
      if (actual.exitCode === undefined) {
        return false;
      }
      const actualBool = resolveDiagnosticBoolean(
        opType,
        actual.value,
        actual.exitCode,
        actual.diskMinGb,
      );
      if (actualBool === null) {
        return false;
      }
      const expectedBool = rhs.toLowerCase() === "true";
      return operator === "==" ? actualBool === expectedBool : actualBool !== expectedBool;
    }

    if (!actual.hasValue) {
      return false;
    }
    // Fail closed when a diagnostic command emitted no value for a string comparison
    // (prevents failed/empty command output from passing `!= 'stopped'`).
    if (opType !== null && actual.value.length === 0) {
      return false;
    }

    const matches = actual.value === rhs;
    return operator === "==" ? matches : !matches;
  }

  // List membership (`in` / `not in`)
  if (operator === "in" || operator === "not in") {
    if (!actual.hasValue || !predicate.listRhs) {
      return false;
    }
    if (opType !== null && actual.value.length === 0) {
      return false;
    }
    const matches = predicate.listRhs.includes(actual.value);
    return operator === "in" ? matches : !matches;
  }

  // Numeric comparisons (`>`, `>=`, `<`, `<=`)
  if (!actual.hasValue || predicate.numericRhs === undefined) {
    return false;
  }
  const actualNum = parseStrictFiniteNumber(actual.value);
  if (actualNum === null) {
    return false;
  }
  switch (operator) {
    case ">":
      return actualNum > predicate.numericRhs;
    case ">=":
      return actualNum >= predicate.numericRhs;
    case "<":
      return actualNum < predicate.numericRhs;
    case "<=":
      return actualNum <= predicate.numericRhs;
  }
}
