/**
 * Dry-Run Mode
 *
 * Parses, validates, and translates a JFX package into a human-readable
 * execution plan WITHOUT executing anything. Users can preview exactly
 * what a fix will do before clicking "Approve".
 */

import type { JfxPackage, JfxStep } from "@justfixit/shared-types";
import { parseOperation, validateOperation, type JFXOperation } from "./parser.js";
import {
  getPackageAllowedPairedTransientStopServices,
  validatePackage,
} from "./validator.js";
import { getOperation, type RiskLevel } from "./operations/index.js";
import { translateToWindows } from "./platform/windows.js";
import { translateToMacos } from "./platform/macos.js";
import { translateToLinux } from "./platform/linux.js";

// ─── Types ───────────────────────────────────────────────────────

export type DryRunPlatform = "windows" | "macos" | "linux";

export interface DryRunResult {
  /** Whether the package passed all validation checks. */
  valid: boolean;
  /** Validation errors (if any). */
  validation_errors: string[];
  /** Human-readable execution plan. */
  plan: DryRunStep[];
  /** Aggregate risk score (0-100). */
  risk_score: number;
  /** Estimated total execution time in seconds. */
  estimated_time_seconds: number;
}

export interface DryRunStep {
  /** Step number from the package. */
  step_number: number;
  /** Raw JFX action string. */
  action_raw: string;
  /** Operation name (e.g., "RESTART_SERVICE"). */
  operation_name: string;
  /** Translated platform command that would be executed. */
  platform_command: { executable: string; args: string[] };
  /** Human-readable description of what this step would do. */
  human_description: string;
  /** Risk level of this operation. */
  risk_level: RiskLevel;
  /** What happens if this step fails. */
  on_fail: string;
}

// ─── Risk score weights ──────────────────────────────────────────

const RISK_WEIGHTS: Record<RiskLevel, number> = {
  low: 5,
  medium: 15,
  high: 30,
  critical: 50,
};

// ─── Human description generators ────────────────────────────────

function describeOperation(op: JFXOperation, platform: DryRunPlatform): string {
  const platformLabel =
    platform === "windows" ? "Windows" : platform === "macos" ? "macOS" : "Linux";

  switch (op.type) {
    case "RESTART_SERVICE":
      return `Would restart ${platformLabel} service '${op.args[0]}'`;
    case "START_SERVICE":
      return `Would start ${platformLabel} service '${op.args[0]}'`;
    case "STOP_SERVICE":
      return `Would stop ${platformLabel} service '${op.args[0]}'`;
    case "ENABLE_SERVICE":
      return `Would enable ${platformLabel} service '${op.args[0]}'`;
    case "DISABLE_SERVICE":
      return `Would disable ${platformLabel} service '${op.args[0]}'`;
    case "KILL_PROCESS":
      return `Would terminate process '${op.args[0]}'`;
    case "DELETE_FILE":
      return `Would delete file '${op.args[0]}'`;
    case "COPY_FILE":
      return `Would copy '${op.args[0]}' to '${op.args[1]}'`;
    case "MOVE_FILE":
      return `Would move '${op.args[0]}' to '${op.args[1]}'`;
    case "CREATE_DIRECTORY":
      return `Would create directory '${op.args[0]}'`;
    case "SET_PERMISSIONS":
      return `Would set permissions '${op.args[1]}' on '${op.args[0]}'`;
    case "FLUSH_DNS":
      return `Would flush the DNS cache`;
    case "RESET_NETWORK_ADAPTER":
      return `Would reset network adapter '${op.args[0]}'`;
    case "SET_DNS_SERVER":
      return `Would set DNS server for '${op.args[0]}' to '${op.args[1]}'`;
    case "INSTALL_PACKAGE":
      return `Would install package '${op.args[0]}'`;
    case "UNINSTALL_PACKAGE":
      return `Would uninstall package '${op.args[0]}'`;
    case "UPDATE_PACKAGE":
      return `Would update package '${op.args[0]}'`;
    case "REPAIR_PACKAGE":
      return `Would repair/reinstall package '${op.args[0]}'`;
    case "CLEAR_BROWSER_CACHE":
      return `Would clear browser cache for '${op.args[0]}'`;
    case "CLEAR_TEMP_FILES":
      return `Would clear temporary files`;
    case "CLEAR_THUMBNAIL_CACHE":
      return `Would clear thumbnail cache`;
    case "RESET_WINDOWS_UPDATE_CACHE":
      return `Would reset Windows Update cache (SoftwareDistribution\\Download and catroot2)`;
    case "CLEAR_PRINT_QUEUE":
      return `Would clear pending print jobs from Windows Print Spooler queue`;
    case "REBOOT":
      return `Would reboot the system`;
    case "RUN_SYSTEM_TOOL":
      return `Would run system tool '${op.args[0]}' with args: ${op.args.slice(1).join(" ")}`;
    case "CHECK_SERVICE":
      return `Would check service '${op.args[1]}' ${op.args[0]}`;
    case "CHECK_PROCESS":
      return `Would check if process '${op.args[1]}' is ${op.args[0]}`;
    case "CHECK_FILE":
      return `Would check if file '${op.args[1]}' ${op.args[0]}`;
    case "CHECK_DISK":
      return `Would check disk '${op.args[1]}' ${op.args[0]}`;
    case "CHECK_NETWORK":
      return `Would check network connectivity to '${op.args[1]}'`;
    case "READ_FILE_CONTENT":
      return `Would read contents of '${op.args[0]}'`;
    case "WAIT":
      return `Would wait ${op.args[0]} seconds`;
    case "LOG":
      return `Would log: ${op.args.join(" ")}`;
    case "VERIFY":
      return `Would verify: ${op.args.join(" ")}`;
    case "IF":
      return `Would evaluate condition: ${op.args.join(" ")}`;
    case "END_IF":
      return `End of conditional block`;
    default:
      return `Would execute ${op.type} ${op.args.join(" ")}`;
  }
}

// ─── Translate operation ─────────────────────────────────────────

function translateOp(
  op: JFXOperation,
  platform: DryRunPlatform,
  allowedTransientStopServices: ReadonlySet<string> = new Set(),
): { executable: string; args: string[] } {
  const allowPairedCryptsvcStop = allowedTransientStopServices.has("cryptsvc");
  try {
    let cmd;
    switch (platform) {
      case "windows":
        cmd = translateToWindows(op, {
          allowPairedCryptsvcStop,
          allowedTransientStopServices,
        });
        break;
      case "macos":
        cmd = translateToMacos(op);
        break;
      case "linux":
        cmd = translateToLinux(op);
        break;
    }
    return { executable: cmd.executable, args: cmd.args };
  } catch {
    return { executable: "noop", args: [] };
  }
}

// ─── Main dry-run function ───────────────────────────────────────

/**
 * Dry-run a JFX package: parse, validate, translate, and describe
 * every step WITHOUT executing anything.
 */
export function dryRunPackage(
  pkg: JfxPackage,
  platform: DryRunPlatform,
): DryRunResult {
  const validationErrors: string[] = [];
  const plan: DryRunStep[] = [];
  let totalRisk = 0;
  let totalTime = 0;

  // Never plan a package that fails validation: legacy or malformed steps
  // (no string `op`) would otherwise crash the planner.
  const packageValidation = validatePackage(pkg);
  if (!packageValidation.valid) {
    return {
      valid: false,
      validation_errors: packageValidation.errors.map((e) => `[${e.path}] ${e.message}`),
      plan: [],
      risk_score: 0,
      estimated_time_seconds: 0,
    };
  }

  const allSteps: JfxStep[] = pkg.execution.steps;
  const allowedTransientStopServices = getPackageAllowedPairedTransientStopServices(pkg);
  const allowPairedCryptsvcStop = allowedTransientStopServices.has("cryptsvc");

  for (const step of allSteps) {
    const actionRaw = step.op.trim();

    // Parse
    let op: JFXOperation;
    try {
      op = parseOperation(actionRaw);
    } catch (e: unknown) {
      validationErrors.push(
        `Step ${step.step}: parse error — ${e instanceof Error ? e.message : String(e)}`,
      );
      continue;
    }

    // Validate
    const validation = validateOperation(op, {
      platforms: [platform],
      allowPairedCryptsvcStop,
      allowedTransientStopServices,
    });
    if (!validation.valid) {
      for (const err of validation.errors) {
        validationErrors.push(`Step ${step.step}: ${err}`);
      }
    }

    // Get operation definition for risk level
    const opDef = getOperation(op.type);
    const riskLevel: RiskLevel = opDef?.riskLevel ?? "medium";

    // Translate to platform command
    const platformCmd = translateOp(op, platform, allowedTransientStopServices);

    // Generate human description
    const description = describeOperation(op, platform);

    // Accumulate risk and time
    totalRisk += RISK_WEIGHTS[riskLevel];
    totalTime += step.timeout_seconds ?? 30;

    plan.push({
      step_number: step.step,
      action_raw: actionRaw,
      operation_name: op.type,
      platform_command: platformCmd,
      human_description: description,
      risk_level: riskLevel,
      on_fail: step.on_fail,
    });
  }

  // Normalize risk score to 0-100
  const riskScore = Math.min(100, Math.round(totalRisk));

  return {
    valid: validationErrors.length === 0,
    validation_errors: validationErrors,
    plan,
    risk_score: riskScore,
    estimated_time_seconds: totalTime,
  };
}
