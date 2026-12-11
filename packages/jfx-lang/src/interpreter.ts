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

import type {
  JfxPackage,
  JfxStep,
  ExecutionResult,
  ExecutionOutcome,
} from "@justfixit/shared-types";
import {
  parseOperation,
  validateConditionExpression,
  validateOperation,
  type JFXOperation,
  type OnFail,
  type ValidateOperationOptions,
} from "./parser.js";
import { isPackagePairedCryptsvcStopAllowed } from "./validator.js";
import type { SnapshotProvider } from "./snapshot.js";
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
   * When provided, `execute()` awaits this hook before any pre-flight check or
   * step and aborts with `outcome: "failure"` if snapshot creation fails.
   */
  createSnapshot?: SnapshotProvider;
}

export interface StepEvent {
  kind: "start" | "success" | "fail" | "skip" | "rollback";
  stepNumber: number;
  op: string;
  error?: string;
}

/** Strips an optional safe trailing comparison suffix (`==`, `!=`, `in [...]`) from a condition/verify expression. */
function stripConditionPredicateForExec(expr: string): string {
  const trimmed = expr.trim();
  for (const sep of [" == ", " != ", " in ", " IN "]) {
    const idx = trimmed.indexOf(sep);
    if (idx !== -1) {
      return trimmed.slice(0, idx).trim();
    }
  }
  return trimmed;
}

// ─── Variable store ─────────────────────────────────────────────

/** Substitutes $varName references in an action string with stored values. */
function substituteVariables(action: string, vars: Map<string, string>): string {
  return action.replace(/\$(\w+)/g, (match, name) => {
    return vars.has(name) ? vars.get(name)! : match;
  });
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
): PlatformCommand {
  switch (platform) {
    case "windows":
      return translateToWindows(op, { allowPairedCryptsvcStop });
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

  /**
   * Execute a single operation. Returns ok/error plus stdout for variable capture.
   * IF and END_IF are NOT handled here — they're handled in runSteps.
   */
  async function runOperation(
    action: string,
    timeoutMs: number,
    vars: Map<string, string>,
    validationOptions: ValidateOperationOptions = {},
  ): Promise<{ ok: boolean; error?: string; stdout?: string; variable?: string }> {
    // Substitute variables before parsing
    const resolvedAction = substituteVariables(action, vars);

    // Parse
    let op: JFXOperation;
    try {
      op = parseOperation(resolvedAction);
    } catch (e: unknown) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }

    // Validate
    const validation = validateOperation(op, validationOptions);
    if (!validation.valid) {
      return { ok: false, error: validation.errors.join("; ") };
    }

    // END_IF is a no-op marker (block boundaries handled in runSteps)
    if (op.type === "END_IF") {
      return { ok: true };
    }

    // IF condition: evaluate the condition (everything after "IF ") as a command
    if (op.type === "IF") {
      // Preserve quoting from rawArgs and strip any trailing comparison predicate
      const rawCondition =
        typeof op.rawArgs === "string" && op.rawArgs.trim().length > 0
          ? op.rawArgs.trim()
          : op.args.join(" ");
      const conditionStr = stripConditionPredicateForExec(rawCondition);
      const condResult = await runOperation(conditionStr, timeoutMs, vars, {
        platforms: [platform],
      });
      // Return ok=true if condition passes, ok=false if it doesn't
      return { ok: condResult.ok, stdout: condResult.stdout };
    }

    // WAIT: sleep for specified seconds
    if (op.type === "WAIT") {
      const seconds = parseInt(op.args[0], 10);
      if (!isNaN(seconds) && seconds > 0) {
        await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
      }
      return { ok: true };
    }

    // LOG: no-op in terms of platform execution, just fires events
    if (op.type === "LOG") {
      return { ok: true, stdout: op.args.join(" ") };
    }

    // Translate
    let cmd: PlatformCommand;
    try {
      cmd = translateOp(op, platform, validationOptions.allowPairedCryptsvcStop === true);
    } catch (e: unknown) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }

    // Execute (noop commands skip)
    if (cmd.executable === "noop") {
      return { ok: true, stdout: "", variable: op.variable };
    }

    try {
      const result = await executor(cmd, timeoutMs);
      if (result.exitCode !== 0) {
        return {
          ok: false,
          error: `Exit code ${result.exitCode}: ${result.stderr || result.stdout}`,
          stdout: result.stdout,
          variable: op.variable,
        };
      }
      return { ok: true, stdout: result.stdout, variable: op.variable };
    } catch (e: unknown) {
      return { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
  }

  async function runSteps(
    steps: JfxStep[],
    rollbackSteps: JfxStep[],
    vars: Map<string, string>,
    execValidationOptions: ValidateOperationOptions,
    rollbackValidationOptions: ValidateOperationOptions,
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

      // Handle failure based on on_fail policy
      const failPolicy = step.on_fail as OnFail;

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

        case "ROLLBACK":
          // Execute rollback steps (paired cryptsvc stop is NEVER allowed in rollback)
          for (const rStep of rollbackSteps) {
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
            );
          }
          rollbackPerformed = true;
          return {
            completed,
            outcome: "rollback",
            rollbackPerformed: true,
            error: result.error,
          };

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

    // Optional fail-closed pre-execution snapshot gate (runs before any pre-flight or step)
    if (createSnapshot) {
      try {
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

    // Compute paired cryptsvc stop allowance once using the hardened validator helper
    const allowPairedCryptsvcStop = isPackagePairedCryptsvcStopAllowed(pkg);
    const execValidationOptions: ValidateOperationOptions = {
      platforms: [platform],
      allowPairedCryptsvcStop,
    };
    const rollbackValidationOptions: ValidateOperationOptions = {
      platforms: [platform],
      allowPairedCryptsvcStop: false,
    };

    // Pre-flight checks
    for (const check of pkg.execution.pre_flight ?? []) {
      // Support legacy string format and new JfxStep object format
      const opStr = typeof check === "string" ? check : check.op;
      const result = await runOperation(opStr, defaultTimeout, vars, execValidationOptions);
      if (!result.ok) {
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
    );

    // Post-flight (only on success or partial)
    if (outcome === "success") {
      for (const check of pkg.execution.post_flight ?? []) {
        // Support legacy string format and new JfxStep object format
        const opStr = typeof check === "string" ? check : check.op;
        await runOperation(opStr, defaultTimeout, vars, execValidationOptions);
      }
    }

    // Verification
    let finalOutcome: ExecutionOutcome = outcome;
    if (outcome === "success" && pkg.verification.success_criteria.length > 0) {
      let allPassed = true;
      for (const criterion of pkg.verification.success_criteria) {
        const condValidation = validateConditionExpression(criterion, {
          platforms: [platform],
        });
        if (!condValidation.valid) {
          allPassed = false;
          break;
        }
        const opToRun = stripConditionPredicateForExec(criterion);
        const result = await runOperation(opToRun, defaultTimeout, vars, rollbackValidationOptions);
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
