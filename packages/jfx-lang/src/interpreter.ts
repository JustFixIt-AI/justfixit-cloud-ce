/**
 * JFX Interpreter
 *
 * Executes JFX packages step-by-step with:
 *   - Platform-aware command translation
 *   - onFail handling (CONTINUE, ABORT, ROLLBACK, LOG_WARNING, RETRY)
 *   - Rollback support
 *   - Health monitoring via verification criteria
 *   - Maximum execution time per step (default 300s)
 *   - IF/END_IF conditional blocks with nested support
 *   - Variable capture (→ $var) and substitution ($var in args)
 */

import { existsSync } from "node:fs";
import { join } from "node:path";
import type {
  JfxPackage,
  JfxStep,
  ExecutionResult,
  ExecutionOutcome,
} from "@justfixit/shared-types";
import {
  getOperation,
  isKnownOperation,
} from "./operations/index.js";
import {
  parseOperation,
  validateOperation,
  type JFXOperation,
  type OnFail,
  type ValidateOperationOptions,
} from "./parser.js";
import {
  evaluatePredicateComparison,
  isValidVarRef,
  normalizeDiagnosticValue,
  parseConditionPredicate,
  parseSafeScalarLiteral,
} from "./predicate.js";
import { validateConfigValue, validateWindowsRegistryPath } from "./platform/validate.js";
import { getPackageAllowedPairedTransientStopServices } from "./validator.js";
import {
  attachSnapshotSession,
  createSnapshotSession,
  type CreateSnapshotOptions,
  type SnapshotProvider,
  type SnapshotSession,
} from "./snapshot.js";
import { translateToWindows, type PlatformCommand as WinCmd } from "./platform/windows.js";
import { translateToMacos, type PlatformCommand as MacCmd } from "./platform/macos.js";
import { translateToLinux, type PlatformCommand as LinuxCmd } from "./platform/linux.js";

// ─── Types ───────────────────────────────────────────────────────

export type Platform = "windows" | "macos" | "linux";

export type PlatformCommand = WinCmd | MacCmd | LinuxCmd;

/** Function that actually runs a translated command. */
export type CommandExecutor = (
  cmd: PlatformCommand,
  timeoutMs: number,
) => Promise<CommandResult>;

export interface CommandResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

/** Default poll interval (ms) between `sc.exe query` probes during Windows `RESTART_SERVICE`. */
export const DEFAULT_SERVICE_STOP_POLL_INTERVAL_MS = 250;

/** Default maximum wait (ms) for Windows `sc.exe stop` to transition from `STOP_PENDING` to `STOPPED`. */
export const DEFAULT_SERVICE_STOP_TIMEOUT_MS = 15_000;

/** Default poll attempt ceiling when `serviceStopPollIntervalMs` is `0` (bounded safety guard). */
export const DEFAULT_SERVICE_STOP_MAX_ATTEMPTS = 60;

/** Windows `sc.exe` exit code indicating the service is already stopped (`ERROR_SERVICE_NOT_ACTIVE`). */
const WINDOWS_SC_ERROR_SERVICE_NOT_ACTIVE = 1062;

export interface InterpreterOptions {
  /** Target platform. Defaults to auto-detect. */
  platform?: Platform;
  /** Default per-step timeout in seconds. */
  defaultTimeoutSeconds?: number;
  /** Function that executes a platform command. Supply a mock for testing. */
  executor?: CommandExecutor;
  /** Called for each step before and after execution. */
  onStep?: (event: StepEvent) => void;
  /**
   * Optional fail-closed pre-execution snapshot provider.
   * Defaults to {@link createPreExecutionSnapshot} unless `unsafeDisableSnapshot: true`
   * is explicitly set. Aborts with `outcome: "failure"` if snapshot creation fails.
   */
  createSnapshot?: SnapshotProvider;
  /**
   * Explicitly disable pre-execution snapshots (intended ONLY for unit/mock tests
   * that cannot inspect host state). Defaults to `false`.
   */
  unsafeDisableSnapshot?: boolean;
  /** Optional configuration forwarded to the default snapshot session. */
  snapshotOptions?: CreateSnapshotOptions;
  /**
   * Poll interval (ms) between `sc.exe query` checks while waiting for a Windows
   * service to reach `STOPPED` during `RESTART_SERVICE`. Defaults to `250` ms.
   */
  serviceStopPollIntervalMs?: number;
  /**
   * Maximum duration (ms) to wait for a Windows service to reach `STOPPED`
   * during `RESTART_SERVICE` before failing closed. Defaults to `15_000` ms.
   */
  serviceStopTimeoutMs?: number;
  /**
   * Optional upper bound on `sc.exe query` poll attempts during Windows
   * `RESTART_SERVICE` (primarily for deterministic `0ms`-interval tests).
   */
  serviceStopMaxAttempts?: number;
}

export interface StepEvent {
  kind: "start" | "success" | "fail" | "skip" | "rollback";
  stepNumber: number;
  op: string;
  error?: string;
}

// ─── Variable store ─────────────────────────────────────────────

/**
 * Characters forbidden inside runtime variable values substituted into
 * non-`LOG` operations (prevents second-order argument/command injection,
 * matching Rust `FORBIDDEN_SUBSTITUTION_CHARS`).
 */
const FORBIDDEN_SUBSTITUTION_CHARS = new Set([
  "\0",
  "\r",
  "\n",
  ";",
  "|",
  "&",
  "`",
  "$",
  "(",
  ")",
  "<",
  ">",
  "'",
  '"',
  "{",
  "}",
  "!",
  "^",
  "%",
  "→",
]);

function isTaintedVariableValue(value: string): boolean {
  if (value.includes("->")) {
    return true;
  }
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    const code = value.charCodeAt(i);
    if (
      code < 0x20 ||
      code === 0x7f ||
      /\s/.test(ch) ||
      FORBIDDEN_SUBSTITUTION_CHARS.has(ch)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts a single value datum from Windows `reg.exe query` stdout when the output
 * contains exactly one `REG_<TYPE>` row; returns trimmed stdout verbatim for bare test
 * mocks or multi-value key dumps.
 */
export function parseRegQueryValueStdout(rawStdout: string): string {
  const valueMatches: string[] = [];
  for (const rawLine of rawStdout.split(/\r?\n/)) {
    const line = rawLine.trimEnd();
    const match =
      /^\s+\S.*?(?:\s{2,}|\t+)REG_(?:SZ|EXPAND_SZ|MULTI_SZ|DWORD|QWORD|BINARY|NONE)(?:\s+(.*))?$/i.exec(
        line,
      );
    if (match) {
      const data = (match[1] ?? "").trim();
      valueMatches.push(data === "(value not set)" ? "" : data);
    }
  }
  if (valueMatches.length === 1) {
    return valueMatches[0];
  }
  return rawStdout.trim();
}

function substituteVariablesSegment(
  segment: string,
  vars: Map<string, string>,
  allowTainted: boolean,
): { ok: true; value: string; substituted: boolean } | { ok: false; error: string } {
  let out = "";
  let substituted = false;
  let i = 0;
  while (i < segment.length) {
    if (segment[i] === "$") {
      const start = i + 1;
      if (start < segment.length && /[A-Za-z_]/.test(segment[start])) {
        let end = start + 1;
        while (end < segment.length && /[A-Za-z0-9_]/.test(segment[end])) {
          end++;
        }
        const name = segment.slice(start, end);
        if (vars.has(name)) {
          const val = vars.get(name)!;
          if (!allowTainted && isTaintedVariableValue(val)) {
            return {
              ok: false,
              error: `Refusing to substitute tainted variable "$${name}" containing unsafe characters or whitespace`,
            };
          }
          out += val;
          substituted = true;
          i = end;
          continue;
        }
      }
    }
    out += segment[i];
    i++;
  }
  return { ok: true, value: out, substituted };
}

/**
 * Substitutes `$varName` references in the argument portion of an action string
 * in a single left-to-right pass with full identifier boundaries (`[A-Za-z_][A-Za-z0-9_]*`).
 *
 * Security invariants:
 *   - Never substitutes inside the leading operation name (token 0), so
 *     variables can never mutate opcodes.
 *   - For non-`LOG` operations, fails closed if any referenced variable contains
 *     control characters, whitespace, capture arrows (`->` / `→`), quotes, or
 *     shell metacharacters.
 */
function substituteVariablesChecked(
  action: string,
  vars: Map<string, string>,
): { ok: true; value: string } | { ok: false; error: string } {
  const leadingWsMatch = /^\s*/.exec(action);
  const leadingLen = leadingWsMatch ? leadingWsMatch[0].length : 0;
  let opEnd = leadingLen;
  while (opEnd < action.length && !/\s/.test(action[opEnd])) {
    opEnd++;
  }
  const opName = action.slice(leadingLen, opEnd);
  const isLog = opName.toUpperCase() === "LOG";

  // Keep leading whitespace + opcode untouched; substitute only inside arguments.
  const body = substituteVariablesSegment(action.slice(opEnd), vars, isLog);
  if (!body.ok) {
    return body;
  }

  return { ok: true, value: action.slice(0, opEnd) + body.value };
}

// ─── IF/END_IF block matching ───────────────────────────────────

/**
 * Pre-scan steps to build a map of IF → END_IF index pairs.
 * Supports nesting. Returns a map from IF step index → END_IF step index.
 */
function buildIfBlockMap(steps: JfxStep[]): Map<number, number> {
  const blockMap = new Map<number, number>();
  const stack: number[] = [];

  for (let i = 0; i < steps.length; i++) {
    const action = steps[i].op.trim();
    const opName = action.split(/\s/)[0];

    if (opName === "IF") {
      stack.push(i);
    } else if (opName === "END_IF") {
      if (stack.length === 0) {
        // Unmatched END_IF — ignore gracefully
        continue;
      }
      const ifIndex = stack.pop()!;
      blockMap.set(ifIndex, i);
    }
  }
  // Unmatched IFs left on stack — they have no END_IF, treat as running to end
  for (const ifIndex of stack) {
    blockMap.set(ifIndex, steps.length - 1);
  }

  return blockMap;
}

// ─── Default executor (dry-run / no-op) ─────────────────────────

const noopExecutor: CommandExecutor = async () => ({
  exitCode: 0,
  stdout: "",
  stderr: "",
});

// ─── Detect platform ────────────────────────────────────────────

function detectPlatform(): Platform {
  const p = process.platform;
  if (p === "win32") return "windows";
  if (p === "darwin") return "macos";
  return "linux";
}

// ─── Translate operation ────────────────────────────────────────

function translateOp(
  op: JFXOperation,
  platform: Platform,
  allowPairedCryptsvcStop = false,
  allowedTransientStopServices?: ReadonlySet<string>,
): PlatformCommand {
  switch (platform) {
    case "windows":
      return translateToWindows(op, {
        allowPairedCryptsvcStop,
        allowedTransientStopServices,
      });
    case "macos":
      return translateToMacos(op);
    case "linux":
      return translateToLinux(op);
  }
}

// ─── Interpreter ────────────────────────────────────────────────

export interface JFXInterpreter {
  execute(pkg: JfxPackage): Promise<ExecutionResult>;
}

export function createInterpreter(options: InterpreterOptions = {}): JFXInterpreter {
  const platform = options.platform ?? detectPlatform();
  const defaultTimeout = (options.defaultTimeoutSeconds ?? 300) * 1000;
  const executor = options.executor ?? noopExecutor;
  const onStep = options.onStep;
  const createSnapshot = options.createSnapshot;
  const unsafeDisableSnapshot = options.unsafeDisableSnapshot === true;
  const snapshotOptions = options.snapshotOptions;
  const serviceStopPollIntervalMs = Math.max(
    0,
    options.serviceStopPollIntervalMs ?? DEFAULT_SERVICE_STOP_POLL_INTERVAL_MS,
  );
  const serviceStopTimeoutMs = Math.max(
    0,
    options.serviceStopTimeoutMs ?? DEFAULT_SERVICE_STOP_TIMEOUT_MS,
  );
  const serviceStopMaxAttempts = Math.max(
    1,
    options.serviceStopMaxAttempts ??
      (serviceStopPollIntervalMs > 0
        ? Math.ceil(serviceStopTimeoutMs / serviceStopPollIntervalMs) + 1
        : DEFAULT_SERVICE_STOP_MAX_ATTEMPTS),
  );

  /**
   * Polls `sc.exe query <service>` until the service reaches `"stopped"` or the
   * bounded timeout / attempt limit expires (fail-closed).
   */
  async function waitForWindowsServiceStopped(
    serviceName: string,
    timeoutMs: number,
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    const queryCmd = translateOp(
      { type: "CHECK_SERVICE", args: ["status", serviceName] },
      "windows",
      false,
    );
    const deadline = Date.now() + Math.min(serviceStopTimeoutMs, timeoutMs);
    let lastState = "<unknown>";

    for (let attempt = 1; attempt <= serviceStopMaxAttempts; attempt++) {
      const queryResult = await executor(queryCmd, timeoutMs);
      if (queryResult.exitCode !== 0) {
        return {
          ok: false,
          error: `Failed to query Windows service "${serviceName}" during RESTART_SERVICE: exit code ${queryResult.exitCode}: ${queryResult.stderr || queryResult.stdout}`,
        };
      }
      const state = normalizeDiagnosticValue("CHECK_SERVICE", queryResult);
      lastState = state || "<empty>";
      if (state === "stopped") {
        return { ok: true };
      }
      if (attempt >= serviceStopMaxAttempts || Date.now() >= deadline) {
        break;
      }
      if (serviceStopPollIntervalMs > 0) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          break;
        }
        await new Promise((resolve) =>
          setTimeout(resolve, Math.min(serviceStopPollIntervalMs, remaining)),
        );
      }
    }

    return {
      ok: false,
      error: `Timed out waiting for Windows service "${serviceName}" to reach STOPPED state before restart (last state: ${JSON.stringify(lastState)})`,
    };
  }

  /**
   * Evaluates a read-only condition or verification expression (`IF`, `VERIFY`,
   * `verification.success_criteria`) with full comparison predicate support
   * (`==`, `!=`, `in`, `not in`, `>`, `>=`, `<`, `<=`).
   *
   * Security invariants:
   *   - `$var` LHS expressions are evaluated directly against `vars` before any
   *     substitution so captured text can never be executed as an operation.
   *   - Diagnostic LHS operations must be in the `"diagnostic"` (read-only)
   *     category and pass `validateOperation` + platform translation (zero shell).
   *   - Unrecognized/non-diagnostic ops, invalid predicates, tainted variables,
   *     and executor errors always fail closed (`ok: false`).
   */
  async function evaluateCondition(
    rawExpr: string,
    timeoutMs: number,
    vars: Map<string, string>,
  ): Promise<{ ok: boolean; error?: string; stdout?: string }> {
    const parsedPred = parseConditionPredicate(rawExpr);
    if (!parsedPred.ok) {
      return { ok: false, error: `Invalid condition/verify expression: ${parsedPred.reason}` };
    }
    const { predicate } = parsedPred;
    const { lhs } = predicate;

    // 1. Direct `$var` lookup (never parse/execute variable contents)
    if (lhs.startsWith("$")) {
      if (!isValidVarRef(lhs)) {
        return { ok: false, error: `Invalid variable reference in condition: "${lhs}"` };
      }
      const varName = lhs.slice(1);
      const hasValue = vars.has(varName);
      const val = hasValue ? vars.get(varName)!.trim() : "";
      const passed = evaluatePredicateComparison(null, { value: val, hasValue }, predicate);
      return passed
        ? { ok: true, stdout: hasValue ? vars.get(varName) : undefined }
        : {
            ok: false,
            error: `Condition failed: ${rawExpr} (variable $${varName} = ${hasValue ? JSON.stringify(val) : "<unset>"})`,
            stdout: hasValue ? vars.get(varName) : undefined,
          };
    }

    // 2. Read-only diagnostic JFX operation on LHS
    const firstToken = lhs.split(/\s/, 1)[0] ?? "";
    if (isKnownOperation(firstToken)) {
      const sub = substituteVariablesChecked(lhs, vars);
      if (!sub.ok) {
        return { ok: false, error: sub.error };
      }

      let innerOp: JFXOperation;
      try {
        innerOp = parseOperation(sub.value);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }

      const innerDef = getOperation(innerOp.type);
      if (!innerDef || innerDef.category !== "diagnostic") {
        return {
          ok: false,
          error: `Condition/verify operation "${innerOp.type}" must be read-only (mutating operations are forbidden in IF/VERIFY)`,
        };
      }

      const validation = validateOperation(innerOp, { platforms: [platform] });
      if (!validation.valid) {
        return { ok: false, error: validation.errors.join("; ") };
      }

      let cmd: PlatformCommand;
      try {
        cmd = translateOp(innerOp, platform, false);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }

      if (cmd.executable === "noop") {
        return {
          ok: false,
          error: `Diagnostic operation "${innerOp.type}" translated to noop; failing closed`,
        };
      }

      let result: CommandResult;
      try {
        result = await executor(cmd, timeoutMs);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }

      const normalized = normalizeDiagnosticValue(innerOp.type, result);
      let diskMinGb: number | undefined;
      if (innerOp.type === "CHECK_DISK") {
        const leadingDiskMode =
          innerOp.args.length >= 2 &&
          ["space", "free", "used", "total", "usage"].includes(innerOp.args[0].toLowerCase());
        const rawMin = leadingDiskMode ? innerOp.args[2] : innerOp.args[1];
        if (rawMin !== undefined && /^\d+$/.test(rawMin)) {
          diskMinGb = Number(rawMin);
        }
      }
      const passed = evaluatePredicateComparison(
        innerOp.type,
        { value: normalized, hasValue: true, exitCode: result.exitCode, diskMinGb },
        predicate,
      );

      if (!passed) {
        const detail = predicate.operator
          ? `Predicate failed: ${rawExpr} (actual: ${JSON.stringify(normalized)}, exitCode: ${result.exitCode})`
          : `Exit code ${result.exitCode}: ${result.stderr || result.stdout}`;
        return { ok: false, error: detail, stdout: result.stdout };
      }
      return { ok: true, stdout: result.stdout };
    }

    // 3. Simple scalar literal comparison (e.g. `'ok' == 'ok'`, `10 > 5`); unrecognized ops fail closed
    if (predicate.operator !== undefined) {
      const parsedLhs = parseSafeScalarLiteral(lhs);
      if (parsedLhs.ok) {
        const passed = evaluatePredicateComparison(
          null,
          { value: parsedLhs.value, hasValue: true },
          predicate,
        );
        return passed
          ? { ok: true }
          : { ok: false, error: `Predicate failed: ${rawExpr}` };
      }
    }

    return {
      ok: false,
      error: `Unrecognized or non-diagnostic condition/verify expression: "${rawExpr}"`,
    };
  }

  /**
   * Execute a single operation. Returns ok/error plus stdout for variable capture
   * and any inline `ON_FAIL` policy parsed from the operation string.
   * IF block skipping is handled in `runSteps`, which delegates condition
   * evaluation here.
   */
  async function runOperation(
    action: string,
    timeoutMs: number,
    vars: Map<string, string>,
    validationOptions: ValidateOperationOptions = {},
    snapshotSession: SnapshotSession | null = null,
  ): Promise<{
    ok: boolean;
    error?: string;
    stdout?: string;
    variable?: string;
    onFail?: OnFail;
  }> {
    const trimmedAction = action.trim();
    const leadingOp = trimmedAction.split(/\s/, 1)[0] ?? "";

    // Handle IF and VERIFY BEFORE whole-line variable substitution so `$var`
    // predicates are evaluated directly without mangling or executing captured values.
    if (leadingOp === "IF" || leadingOp === "VERIFY") {
      let op: JFXOperation;
      try {
        op = parseOperation(trimmedAction);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }

      const rawCondition =
        typeof op.rawArgs === "string" && op.rawArgs.trim().length > 0
          ? op.rawArgs.trim()
          : op.args.join(" ");
      const condResult = await evaluateCondition(rawCondition, timeoutMs, vars);
      return {
        ok: condResult.ok,
        error: condResult.error,
        stdout: condResult.stdout,
        onFail: op.onFail,
      };
    }

    // Resolve SET_REGISTRY value-data slot after parsing so single `$var` registry
    // values containing printable spaces (e.g. `"Program Files"`) are bound into
    // `args[2]` without tripping token-splitting taint checks, while still validating
    // value safety via `validateConfigValue` and keeping `path`/`key` strict.
    let op: JFXOperation;
    let resolvedAction = action;
    let hasDynamicSubstitution = false;
    if (leadingOp.toUpperCase() === "SET_REGISTRY") {
      try {
        op = parseOperation(trimmedAction);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }
      if (op.type === "SET_REGISTRY" && op.args.length === 3) {
        const pathSub = substituteVariablesSegment(op.args[0], vars, false);
        if (!pathSub.ok) {
          return { ok: false, error: pathSub.error, onFail: op.onFail };
        }
        const keySub = substituteVariablesSegment(op.args[1], vars, false);
        if (!keySub.ok) {
          return { ok: false, error: keySub.error, onFail: op.onFail };
        }
        const rawValueArg = op.args[2];
        const pureVarMatch = /^\$([A-Za-z_][A-Za-z0-9_]*)$/.exec(rawValueArg);
        let resolvedVal: string;
        if (pureVarMatch && vars.has(pureVarMatch[1])) {
          const capturedVal = vars.get(pureVarMatch[1])!;
          try {
            resolvedVal = validateConfigValue(capturedVal);
          } catch (e: unknown) {
            return {
              ok: false,
              error: e instanceof Error ? e.message : String(e),
              onFail: op.onFail,
            };
          }
          hasDynamicSubstitution = true;
        } else {
          const valSub = substituteVariablesSegment(rawValueArg, vars, false);
          if (!valSub.ok) {
            return { ok: false, error: valSub.error, onFail: op.onFail };
          }
          resolvedVal = valSub.value;
          hasDynamicSubstitution = valSub.substituted;
        }
        hasDynamicSubstitution =
          hasDynamicSubstitution || pathSub.substituted || keySub.substituted;
        op = {
          ...op,
          args: [pathSub.value, keySub.value, resolvedVal],
        };
        resolvedAction = `SET_REGISTRY '${pathSub.value}' '${keySub.value}' '${resolvedVal}'`;
      } else {
        const sub = substituteVariablesChecked(action, vars);
        if (!sub.ok) {
          return { ok: false, error: sub.error };
        }
        resolvedAction = sub.value;
        hasDynamicSubstitution = resolvedAction !== action;
        try {
          op = parseOperation(resolvedAction);
        } catch (e: unknown) {
          return { ok: false, error: e instanceof Error ? e.message : String(e) };
        }
      }
    } else {
      // Substitute variables safely into arguments (never mutating opcode)
      const sub = substituteVariablesChecked(action, vars);
      if (!sub.ok) {
        return { ok: false, error: sub.error };
      }
      resolvedAction = sub.value;
      hasDynamicSubstitution = resolvedAction !== action;

      // Parse
      try {
        op = parseOperation(resolvedAction);
      } catch (e: unknown) {
        return { ok: false, error: e instanceof Error ? e.message : String(e) };
      }
    }

    // Validate
    const validation = validateOperation(op, validationOptions);
    if (!validation.valid) {
      return { ok: false, error: validation.errors.join("; "), onFail: op.onFail };
    }

    // END_IF is a no-op marker (block boundaries handled in runSteps)
    if (op.type === "END_IF") {
      return { ok: true, onFail: op.onFail };
    }

    // WAIT: sleep for specified seconds
    if (op.type === "WAIT") {
      const seconds = parseInt(op.args[0], 10);
      if (!isNaN(seconds) && seconds > 0) {
        await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
      }
      return { ok: true, onFail: op.onFail };
    }

    // LOG: no-op in terms of platform execution, just fires events
    if (op.type === "LOG") {
      return { ok: true, stdout: op.args.join(" "), onFail: op.onFail };
    }

    // Just-in-time capture for `$var`-resolved targets before executing platform command
    if (snapshotSession && hasDynamicSubstitution) {
      try {
        await snapshotSession.captureDynamicTarget(op, resolvedAction);
      } catch (err: unknown) {
        return {
          ok: false,
          error: `Dynamic pre-operation snapshot failed: ${err instanceof Error ? err.message : String(err)}`,
          onFail: op.onFail,
        };
      }
    }

    // Translate
    let cmd: PlatformCommand;
    try {
      cmd = translateOp(
        op,
        platform,
        validationOptions.allowPairedCryptsvcStop === true,
        validationOptions.allowedTransientStopServices,
      );
    } catch (e: unknown) {
      return { ok: false, error: e instanceof Error ? e.message : String(e), onFail: op.onFail };
    }

    // Fail closed if any executable operation unexpectedly translates to noop
    // (flow-control ops IF/END_IF/VERIFY/WAIT/LOG are handled above).
    if (cmd.executable === "noop") {
      return {
        ok: false,
        error: `Operation "${op.type}" translated to unexpected noop; failing closed`,
        onFail: op.onFail,
      };
    }

    try {
      const result = await executor(cmd, timeoutMs);
      // On Windows, `sc.exe` has no single-command `restart` verb, so
      // `translateToWindows(RESTART_SERVICE)` emits the stop phase (`sc.exe stop <svc>`).
      // Because `sc.exe stop` is asynchronous (returning while `STOP_PENDING`),
      // poll `sc.exe query <svc>` until `"stopped"` (bounded, fail-closed) before
      // issuing `sc.exe start <svc>`. Exit code 1062 means already stopped.
      if (platform === "windows" && op.type === "RESTART_SERVICE") {
        if (
          result.exitCode !== 0 &&
          result.exitCode !== WINDOWS_SC_ERROR_SERVICE_NOT_ACTIVE
        ) {
          return {
            ok: false,
            error: `Exit code ${result.exitCode}: ${result.stderr || result.stdout}`,
            stdout: result.stdout,
            variable: op.variable,
            onFail: op.onFail,
          };
        }
        const stoppedCheck = await waitForWindowsServiceStopped(op.args[0], timeoutMs);
        if (!stoppedCheck.ok) {
          return {
            ok: false,
            error: stoppedCheck.error,
            stdout: result.stdout,
            variable: op.variable,
            onFail: op.onFail,
          };
        }
        const startCmd = translateOp({ ...op, type: "START_SERVICE" }, platform, false);
        const startResult = await executor(startCmd, timeoutMs);
        if (startResult.exitCode !== 0) {
          return {
            ok: false,
            error: `Exit code ${startResult.exitCode}: ${startResult.stderr || startResult.stdout}`,
            stdout: startResult.stdout,
            variable: op.variable,
            onFail: op.onFail,
          };
        }
        return { ok: true, stdout: startResult.stdout, variable: op.variable, onFail: op.onFail };
      }
      if (platform === "windows" && op.type === "READ_REGISTRY") {
        if (result.exitCode === 0) {
          return {
            ok: true,
            stdout: parseRegQueryValueStdout(result.stdout),
            variable: op.variable,
            onFail: op.onFail,
          };
        }
        const rawTarget = op.args[0] ?? "";
        const lastSep = rawTarget.lastIndexOf("\\");
        if (lastSep > 0 && lastSep < rawTarget.length - 1) {
          const parentKey = rawTarget.slice(0, lastSep);
          const valueName = rawTarget.slice(lastSep + 1);
          try {
            const validParent = validateWindowsRegistryPath(parentKey);
            if (
              valueName.length > 0 &&
              !valueName.startsWith("-") &&
              !valueName.startsWith("/")
            ) {
              const validValueName = validateConfigValue(valueName);
              const fallbackResult = await executor(
                {
                  executable: "reg.exe",
                  args: ["query", validParent, "/v", validValueName],
                  elevated: false,
                },
                timeoutMs,
              );
              if (fallbackResult.exitCode === 0) {
                return {
                  ok: true,
                  stdout: parseRegQueryValueStdout(fallbackResult.stdout),
                  variable: op.variable,
                  onFail: op.onFail,
                };
              }
            }
          } catch {
            // Fall through to fail closed with the original reg.exe error.
          }
        }
      }
      if (result.exitCode !== 0) {
        return {
          ok: false,
          error: `Exit code ${result.exitCode}: ${result.stderr || result.stdout}`,
          stdout: result.stdout,
          variable: op.variable,
          onFail: op.onFail,
        };
      }
      return { ok: true, stdout: result.stdout, variable: op.variable, onFail: op.onFail };
    } catch (e: unknown) {
      return { ok: false, error: e instanceof Error ? e.message : String(e), onFail: op.onFail };
    }
  }

  async function runSteps(
    steps: JfxStep[],
    rollbackSteps: JfxStep[],
    vars: Map<string, string>,
    execValidationOptions: ValidateOperationOptions,
    rollbackValidationOptions: ValidateOperationOptions,
    snapshotSession: SnapshotSession | null,
  ): Promise<{
    completed: number;
    outcome: ExecutionOutcome;
    rollbackPerformed: boolean;
    error?: string;
  }> {
    let completed = 0;
    let rollbackPerformed = false;

    // Pre-scan IF/END_IF block boundaries
    const ifBlockMap = buildIfBlockMap(steps);

    let i = 0;
    while (i < steps.length) {
      const step = steps[i];
      const timeoutMs = step.timeout_seconds
        ? step.timeout_seconds * 1000
        : defaultTimeout;

      const actionTrimmed = step.op.trim();
      const opName = actionTrimmed.split(/\s/)[0];

      // ── IF: evaluate condition, skip block if false ──
      if (opName === "IF") {
        onStep?.({
          kind: "start",
          stepNumber: step.step,
          op: step.op,
        });

        const condResult = await runOperation(
          step.op,
          timeoutMs,
          vars,
          execValidationOptions,
          snapshotSession,
        );
        const endIfIndex = ifBlockMap.get(i);

        if (!condResult.ok) {
          // Condition is false — skip to END_IF
          onStep?.({
            kind: "skip",
            stepNumber: step.step,
            op: step.op,
          });

          if (endIfIndex !== undefined) {
            i = endIfIndex + 1; // Jump past END_IF
          } else {
            i++; // No matching END_IF, just advance
          }
          continue;
        }

        // Condition is true — continue into block
        completed++;
        onStep?.({
          kind: "success",
          stepNumber: step.step,
          op: step.op,
        });
        i++;
        continue;
      }

      // ── END_IF: just a marker, skip ──
      if (opName === "END_IF") {
        onStep?.({
          kind: "success",
          stepNumber: step.step,
          op: step.op,
        });
        completed++;
        i++;
        continue;
      }

      // ── Normal step execution ──
      onStep?.({
        kind: "start",
        stepNumber: step.step,
        op: step.op,
      });

      const result = await runOperation(
        step.op,
        timeoutMs,
        vars,
        execValidationOptions,
        snapshotSession,
      );

      if (result.ok) {
        completed++;
        // Capture variable if the operation produces one
        if (result.variable && result.stdout !== undefined) {
          vars.set(result.variable, result.stdout.trim());
        }
        onStep?.({
          kind: "success",
          stepNumber: step.step,
          op: step.op,
        });
        i++;
        continue;
      }

      // Handle failure based on on_fail policy (prefer step.on_fail, fall back to inline ON_FAIL)
      const failPolicy = (step.on_fail ?? result.onFail ?? "ABORT") as OnFail;

      onStep?.({
        kind: "fail",
        stepNumber: step.step,
        op: step.op,
        error: result.error,
      });

      switch (failPolicy) {
        case "CONTINUE":
        case "LOG_WARNING":
          completed++;
          i++;
          continue;

        case "SKIP":
          onStep?.({
            kind: "skip",
            stepNumber: step.step,
            op: step.op,
            error: result.error,
          });
          i++;
          continue;

        case "RETRY": {
          // One retry attempt
          const retry = await runOperation(
            step.op,
            timeoutMs,
            vars,
            execValidationOptions,
            snapshotSession,
          );
          if (retry.ok) {
            completed++;
            if (retry.variable && retry.stdout !== undefined) {
              vars.set(retry.variable, retry.stdout.trim());
            }
            onStep?.({
              kind: "success",
              stepNumber: step.step,
              op: step.op,
            });
            i++;
            continue;
          }
          // Retry failed — treat as ABORT
          return {
            completed,
            outcome: "failure",
            rollbackPerformed: false,
            error: result.error,
          };
        }

        case "ROLLBACK": {
          // Execute rollback steps honoring IF/END_IF guards (paired cryptsvc stop is NEVER allowed in rollback)
          const rollbackIfMap = buildIfBlockMap(rollbackSteps);
          let ri = 0;
          while (ri < rollbackSteps.length) {
            const rStep = rollbackSteps[ri];
            const rTrimmed = rStep.op.trim();
            const rOpName = rTrimmed.split(/\s/, 1)[0]?.toUpperCase() ?? "";
            if (rOpName === "END_IF") {
              ri++;
              continue;
            }
            if (rOpName === "IF") {
              const cond = rTrimmed.slice(2).trim();
              const condResult = await evaluateCondition(cond, defaultTimeout, vars);
              if (!condResult.ok) {
                const endIdx = rollbackIfMap.get(ri);
                ri = endIdx !== undefined ? endIdx + 1 : ri + 1;
              } else {
                ri++;
              }
              continue;
            }
            onStep?.({
              kind: "rollback",
              stepNumber: rStep.step,
              op: rStep.op,
            });
            await runOperation(
              rStep.op,
              rStep.timeout_seconds
                ? rStep.timeout_seconds * 1000
                : defaultTimeout,
              vars,
              rollbackValidationOptions,
              snapshotSession,
            );
            ri++;
          }
          rollbackPerformed = true;
          return {
            completed,
            outcome: "rollback",
            rollbackPerformed: true,
            error: result.error,
          };
        }

        case "ABORT":
        default:
          return {
            completed,
            outcome: "failure",
            rollbackPerformed: false,
            error: result.error,
          };
      }
    }

    return { completed, outcome: "success", rollbackPerformed };
  }

  async function execute(pkg: JfxPackage): Promise<ExecutionResult> {
    const startTime = Date.now();
    const fixId = `fix-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    // Shared variable store for the entire package execution
    const vars = new Map<string, string>();

    // Fail-closed pre-execution snapshot gate (default-ON unless unsafeDisableSnapshot: true)
    let snapshotSession: SnapshotSession | null = null;
    if (!unsafeDisableSnapshot) {
      try {
        if (createSnapshot) {
          const snapshot = await createSnapshot(pkg);
          if (
            !snapshot ||
            typeof snapshot.id !== "string" ||
            snapshot.id.trim().length === 0 ||
            typeof snapshot.backupDir !== "string" ||
            snapshot.backupDir.trim().length === 0
          ) {
            return {
              fix_id: fixId,
              package_id: pkg.package_id,
              outcome: "failure",
              steps_completed: 0,
              steps_total: pkg.execution.steps.length,
              execution_time_seconds: (Date.now() - startTime) / 1000,
              health_score_before: 0,
              health_score_after: 0,
              rollback_performed: false,
              error: "Pre-execution snapshot failed: provider returned an invalid snapshot record",
            };
          }
          if (existsSync(join(snapshot.backupDir, "manifest.json"))) {
            snapshotSession = attachSnapshotSession(snapshot.backupDir, {
              platform,
              ...snapshotOptions,
            });
          }
        } else {
          snapshotSession = await createSnapshotSession(pkg, {
            platform,
            ...snapshotOptions,
          });
        }
      } catch (err: unknown) {
        return {
          fix_id: fixId,
          package_id: pkg.package_id,
          outcome: "failure",
          steps_completed: 0,
          steps_total: pkg.execution.steps.length,
          execution_time_seconds: (Date.now() - startTime) / 1000,
          health_score_before: 0,
          health_score_after: 0,
          rollback_performed: false,
          error: `Pre-execution snapshot failed: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
    }

    // Compute paired transient stop allowances once using the hardened validator helper
    const allowedTransientStopServices = getPackageAllowedPairedTransientStopServices(pkg);
    const allowPairedCryptsvcStop = allowedTransientStopServices.has("cryptsvc");
    const execValidationOptions: ValidateOperationOptions = {
      platforms: [platform],
      allowPairedCryptsvcStop,
      allowedTransientStopServices,
    };
    const rollbackValidationOptions: ValidateOperationOptions = {
      platforms: [platform],
      allowPairedCryptsvcStop: false,
      allowedTransientStopServices: new Set(),
    };

    // Pre-flight checks (supports IF/END_IF block skipping, $var capture, and on_fail policies)
    const rawPreFlight = (pkg.execution.pre_flight ?? []) as Array<string | JfxStep>;
    if (rawPreFlight.length > 0) {
      const preFlightSteps: JfxStep[] = rawPreFlight.map((check, idx): JfxStep =>
        typeof check === "string"
          ? { step: idx + 1, op: check, on_fail: "ABORT" }
          : { ...check, step: check.step ?? idx + 1 },
      );
      const preIfBlockMap = buildIfBlockMap(preFlightSteps);
      let pi = 0;
      while (pi < preFlightSteps.length) {
        const checkStep = preFlightSteps[pi];
        const checkTimeout = checkStep.timeout_seconds
          ? checkStep.timeout_seconds * 1000
          : defaultTimeout;
        const checkTrimmed = checkStep.op.trim();
        const checkOpName = checkTrimmed.split(/\s/)[0];

        if (checkOpName === "IF") {
          const condResult = await runOperation(
            checkStep.op,
            checkTimeout,
            vars,
            execValidationOptions,
            snapshotSession,
          );
          const endIfIndex = preIfBlockMap.get(pi);
          if (!condResult.ok) {
            pi = endIfIndex !== undefined ? endIfIndex + 1 : pi + 1;
            continue;
          }
          pi++;
          continue;
        }

        if (checkOpName === "END_IF") {
          pi++;
          continue;
        }

        const result = await runOperation(
          checkStep.op,
          checkTimeout,
          vars,
          execValidationOptions,
          snapshotSession,
        );
        if (result.ok) {
          if (result.variable && result.stdout !== undefined) {
            vars.set(result.variable, result.stdout.trim());
          }
          pi++;
          continue;
        }

        const failPolicy = (checkStep.on_fail ?? result.onFail ?? "ABORT") as OnFail;
        if (
          failPolicy === "CONTINUE" ||
          failPolicy === "LOG_WARNING" ||
          failPolicy === "SKIP"
        ) {
          pi++;
          continue;
        }

        return {
          fix_id: fixId,
          package_id: pkg.package_id,
          outcome: "failure",
          steps_completed: 0,
          steps_total: pkg.execution.steps.length,
          execution_time_seconds: (Date.now() - startTime) / 1000,
          health_score_before: 0,
          health_score_after: 0,
          rollback_performed: false,
          error: `Pre-flight check failed: ${result.error}`,
        };
      }
    }

    // Execute main steps
    const {
      completed,
      outcome,
      rollbackPerformed,
      error,
    } = await runSteps(
      pkg.execution.steps,
      pkg.rollback.steps,
      vars,
      execValidationOptions,
      rollbackValidationOptions,
      snapshotSession,
    );

    // Post-flight (only on success or partial)
    if (outcome === "success") {
      for (const check of pkg.execution.post_flight ?? []) {
        // Support legacy string format and new JfxStep object format
        const opStr = typeof check === "string" ? check : check.op;
        await runOperation(
          opStr,
          defaultTimeout,
          vars,
          execValidationOptions,
          snapshotSession,
        );
      }
    }

    // Verification
    let finalOutcome: ExecutionOutcome = outcome;
    if (outcome === "success" && pkg.verification.success_criteria.length > 0) {
      let allPassed = true;
      for (const criterion of pkg.verification.success_criteria) {
        const result = await evaluateCondition(criterion, defaultTimeout, vars);
        if (!result.ok) {
          allPassed = false;
          break;
        }
      }
      if (!allPassed) {
        finalOutcome = "partial";
      }
    }

    return {
      fix_id: fixId,
      package_id: pkg.package_id,
      outcome: finalOutcome,
      steps_completed: completed,
      steps_total: pkg.execution.steps.length,
      execution_time_seconds: (Date.now() - startTime) / 1000,
      health_score_before: 0,
      health_score_after: 0,
      rollback_performed: rollbackPerformed,
      error,
    };
  }

  return { execute };
}
