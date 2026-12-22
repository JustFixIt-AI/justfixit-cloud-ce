#!/usr/bin/env node
/**
 * justfix CLI — Describe your problem, AI matches a JFX fixture, previews by
 * default, and only executes when explicitly authorized and verified.
 *
 * Security invariants (fail-closed, parity with `cli.ts`):
 *   1. Dry-run is the DEFAULT mode (`dryRun = true`). Running
 *      `justfix "my printer isn't working"` or `justfix --dry-run "..."`
 *      displays the diagnosis and execution plan with zero system mutations
 *      and verifies any declared `signatures.content_hash` against the body.
 *   2. Real execution requires ALL FIVE gates in order BEFORE printing
 *      `Mode: REAL` or constructing an executor:
 *      (a) explicit `--execute` flag (cannot be combined with `--dry-run`;
 *          `--auto-approve` is removed and rejected fail-closed),
 *      (b) schema & zero-shell JFX validation (`validatePackage` + step-level
 *          `dryRunPackage`),
 *      (c) cryptographic signature + canonical content-hash verification
 *          against an explicit/bundled trust anchor (`--trusted-key <hex|path>`,
 *          `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled
 *          `config/trust/jfx-production-public-key.hex`) — ZERO fallback to
 *          `fixtures/dev-trusted-pubkey.hex`,
 *      (d) explicit interactive human confirmation typing `"yes"` on a TTY
 *          (no default-yes `[Y/n]`; non-interactive stdin fails closed), AND
 *      (e) a verified pre-execution system snapshot (`createPreExecutionSnapshot`,
 *          or an injected `createSnapshot` hook in tests) — if snapshot creation
 *          fails, execution aborts fail-closed with zero executor calls.
 *
 * Usage:
 *   justfix [--dry-run] "describe your problem"
 *   justfix --execute [--trusted-key <hex|path>] [--no-sudo] [--verbose] "describe your problem"
 */

import { realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import type { JfxPackage } from "@justfixit/shared-types";
import { diagnoseWithAI } from "./ai-diagnose.js";
import type { DiagnoseComplete, Diagnosis } from "./ai-diagnose.js";
import { loadFixtureCatalog, loadFixtureById } from "./fixture-catalog.js";
import type { FixtureSummary } from "./fixture-catalog.js";
import { validatePackage } from "./validator.js";
import { dryRunPackage } from "./dry-run.js";
import type { DryRunPlatform } from "./dry-run.js";
import { createInterpreter } from "./interpreter.js";
import type { CommandExecutor, StepEvent } from "./interpreter.js";
import { createRealExecutor } from "./executor.js";
import { computeContentHash } from "./signature.js";
import {
  resolveTrustAnchor,
  verifyPackageForExecution,
  type ResolvedTrustAnchor,
} from "./cli.js";
import {
  createPreExecutionSnapshot,
  type PreExecutionSnapshot,
  type SnapshotProvider,
} from "./snapshot.js";

// ── Types ────────────────────────────────────────────────────────

/** Parsed CLI arguments for `justfix`. */
export interface ParsedJustfixArgs {
  dryRun: boolean;
  execute: boolean;
  noSudo: boolean;
  verbose: boolean;
  trustedKey?: string;
  problemDescription: string;
}

/** Injectable runtime dependencies for deterministic testing of {@link runJustfix}. */
export interface JustfixDeps {
  env?: NodeJS.ProcessEnv;
  platform?: DryRunPlatform;
  fixturesDir?: string;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  /** Optional custom diagnosis function for deterministic unit tests. */
  diagnose?: (
    problemDescription: string,
    platform: DryRunPlatform,
    catalog: FixtureSummary[],
  ) => Promise<Diagnosis>;
  /** Optional AI completion override passed to `diagnoseWithAI`. */
  complete?: DiagnoseComplete;
  /**
   * Explicit confirmation hook for testing or embedding.
   * When omitted, {@link promptStrictConfirmation} prompts on a TTY for
   * literal `"yes"` and fails closed when `stdin` is non-interactive.
   */
  confirm?: (pkg: JfxPackage) => Promise<boolean> | boolean;
  /** Executor factory override for deterministic unit testing. */
  createExecutor?: (opts: { verbose: boolean; skipElevated: boolean }) => CommandExecutor;
  /**
   * Pre-execution snapshot provider override for deterministic testing or custom
   * OS snapshot integration. Defaults to {@link createPreExecutionSnapshot}.
   */
  createSnapshot?: SnapshotProvider;
  /** Override bundled trust root lookup paths for deterministic unit testing. */
  defaultTrustRootPaths?: readonly string[];
}

// ── Constants & Helpers ──────────────────────────────────────────

const JUSTFIX_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_FIXTURES_DIR = resolve(JUSTFIX_DIR, "../../../fixtures/packages");

function detectPlatform(): DryRunPlatform {
  const p = process.platform;
  if (p === "win32") return "windows";
  if (p === "darwin") return "macos";
  return "linux";
}

function printUsage(write: (line: string) => void): void {
  write('Usage: justfix [--dry-run] [--execute] [--trusted-key <hex|path>] [--no-sudo] [--verbose] "describe your problem"');
  write("");
  write("Default mode is dry-run (no changes made). Real execution requires --execute,");
  write("a valid cryptographic signature under a trusted key (never the dev test key by default),");
  write('and interactive TTY confirmation typing "yes".');
  write("");
  write("Flags:");
  write("  --dry-run                  Show fix plan without executing (default)");
  write("  --execute                  Execute a verified fix package after confirmation");
  write("  --trusted-key <hex|path>   Trusted 64-hex Ed25519 key or key file (.hex, SPKI .pem, or hybrid v2 .json)");
  write("  --no-sudo                  Skip commands requiring elevation");
  write("  --verbose, -v              Print diagnostic reasoning and each command");
  write("  --help, -h                 Show this usage message");
}

/**
 * Parse and validate `justfix` CLI arguments fail-closed.
 *
 * Defaults to dry-run (`dryRun: true`, `execute: false`) unless `--execute` is
 * explicitly passed. Rejects `--auto-approve`, unknown flags, conflicting
 * `--dry-run` + `--execute`, missing `--trusted-key` values, and missing
 * problem descriptions.
 */
export function parseJustfixArgs(argv: readonly string[]): ParsedJustfixArgs {
  let explicitDryRun = false;
  let execute = false;
  let noSudo = false;
  let verbose = false;
  let trustedKey: string | undefined;
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--dry-run") {
      explicitDryRun = true;
    } else if (arg === "--execute") {
      execute = true;
    } else if (arg === "--no-sudo") {
      noSudo = true;
    } else if (arg === "--verbose" || arg === "-v") {
      verbose = true;
    } else if (arg === "--trusted-key") {
      const next = argv[i + 1];
      if (!next || !next.trim() || next.startsWith("-")) {
        throw new Error("--trusted-key requires a 64-hex public key or file path");
      }
      trustedKey = next.trim();
      i += 1;
    } else if (arg.startsWith("--trusted-key=")) {
      const val = arg.slice("--trusted-key=".length).trim();
      if (!val) {
        throw new Error("--trusted-key requires a non-empty 64-hex public key or file path");
      }
      trustedKey = val;
    } else if (arg === "--auto-approve") {
      throw new Error(
        "--auto-approve is not supported: explicit interactive TTY confirmation is required for --execute",
      );
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      positional.push(arg);
    }
  }

  if (explicitDryRun && execute) {
    throw new Error("Conflicting flags: --dry-run and --execute cannot be combined");
  }

  const problemDescription = positional.join(" ").trim();
  if (!problemDescription) {
    throw new Error("Missing required problem description");
  }

  return {
    dryRun: !execute,
    execute,
    noSudo,
    verbose,
    trustedKey,
    problemDescription,
  };
}

/**
 * Prompt a human operator on an interactive TTY to explicitly type `"yes"`.
 * Fails closed when stdin is not a TTY or when the user enters anything other
 * than literal `"yes"` (never defaults to yes on Enter or `"y"`).
 */
async function promptStrictConfirmation(
  pkg: JfxPackage,
  stderr: (line: string) => void,
): Promise<boolean> {
  if (!process.stdin.isTTY) {
    stderr(
      "Execution rejected: interactive TTY confirmation is required to run with --execute (stdin is not a TTY).",
    );
    return false;
  }

  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    const answer = await rl.question(
      `Type "yes" to execute ${pkg.package_id} v${pkg.version} (risk: ${pkg.metadata.risk_level}, ${pkg.execution.steps.length} step(s)): `,
    );
    return answer.trim().toLowerCase() === "yes";
  } finally {
    rl.close();
  }
}

// ── Main Runner ──────────────────────────────────────────────────

/**
 * Execute the `justfix` CLI workflow and return the process exit code (`0` or `1`).
 */
export async function runJustfix(
  argv: readonly string[],
  deps: JustfixDeps = {},
): Promise<number> {
  const stdout = deps.stdout ?? ((line: string) => console.log(line));
  const stderr = deps.stderr ?? ((line: string) => console.error(line));
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? detectPlatform();
  const fixturesDir = deps.fixturesDir ?? DEFAULT_FIXTURES_DIR;

  if (argv[0] === "--help" || argv[0] === "-h") {
    printUsage(stdout);
    return 0;
  }

  let parsedArgs: ParsedJustfixArgs;
  try {
    parsedArgs = parseJustfixArgs(argv);
  } catch (err) {
    stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
    stderr("");
    printUsage(stderr);
    return 1;
  }

  const { dryRun, noSudo, verbose, trustedKey, problemDescription } = parsedArgs;
  const platformLabel =
    platform === "windows" ? "Windows" : platform === "macos" ? "macOS" : "Linux";

  stdout("");
  stdout("Analyzing your problem...");
  stdout(`  Platform: ${platformLabel}`);
  stdout("");

  const catalog = loadFixtureCatalog(fixturesDir, platform);
  if (verbose) {
    stdout(`  Loaded ${catalog.length} fixtures for ${platform}`);
  }

  let diagnosis: Diagnosis;
  try {
    diagnosis = deps.diagnose
      ? await deps.diagnose(problemDescription, platform, catalog)
      : await diagnoseWithAI(problemDescription, platform, catalog, deps.complete);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${msg}`);
    return 1;
  }

  stdout("Diagnosis:");
  stdout(`  ${diagnosis.problem}`);
  stdout(`  Confidence: ${Math.round(diagnosis.confidence * 100)}%`);
  if (verbose) {
    stdout(`  Reasoning: ${diagnosis.reasoning}`);
  }
  stdout("");

  if (!diagnosis.suggested_fixture_id) {
    stdout("No certified fix available for this problem yet.");
    stdout(`Category: ${diagnosis.category}`);
    stdout("");
    stdout("This problem may require manual intervention or a custom fix.");
    return 0;
  }

  const pkg = loadFixtureById(fixturesDir, diagnosis.suggested_fixture_id);
  if (!pkg) {
    stderr(`Error: Fixture '${diagnosis.suggested_fixture_id}' not found in catalog.`);
    return 1;
  }

  // Validate schema & JFX vocabulary constraints
  const validation = validatePackage(pkg);
  if (!validation.valid) {
    stderr("Fixture validation failed:");
    for (const err of validation.errors) {
      stderr(`  - [${err.path}] ${err.message}`);
    }
    return 1;
  }

  const plan = dryRunPackage(pkg, platform);

  // Display matched fix & plan
  stdout(`Matched fix: ${pkg.metadata.name} (${pkg.package_id})`);
  stdout(
    `  Risk: ${pkg.metadata.risk_level} | Time: ~${pkg.metadata.estimated_time_minutes} min | Steps: ${pkg.execution.steps.length}`,
  );
  stdout("");
  stdout("Plan:");
  for (const step of plan.plan) {
    stdout(`  ${step.step_number}. ${step.human_description}`);
  }
  stdout("");

  // ── Dry-run mode (default) ──

  if (dryRun) {
    stdout("Mode: DRY RUN");
    stdout(`Risk score: ${plan.risk_score}/100`);
    stdout(`Estimated time: ${plan.estimated_time_seconds}s`);
    stdout("");

    const declaredHash = pkg.signatures?.content_hash;
    if (typeof declaredHash === "string" && declaredHash.length > 0) {
      const computedHash = computeContentHash(pkg);
      if (computedHash !== declaredHash) {
        stderr(
          "Error: signatures.content_hash mismatch (package body was modified after hashing).",
        );
        stderr(`  Declared: ${declaredHash}`);
        stderr(`  Computed: ${computedHash}`);
        return 1;
      }
    }

    stdout("(dry run — nothing was executed; pass --execute with a trusted key to run)");
    return 0;
  }

  // ── Real execution gate 1: Step-level validation ──

  if (!plan.valid) {
    stderr("Execution rejected: package failed step validation:");
    for (const err of plan.validation_errors) {
      stderr(`  - ${err}`);
    }
    return 1;
  }

  // ── Real execution gate 2: Cryptographic signature verification (fail-closed, NO dev key fallback) ──

  let trustAnchor: ResolvedTrustAnchor;
  try {
    trustAnchor = resolveTrustAnchor({
      trustedKeyArg: trustedKey,
      env,
      defaultTrustRootPaths: deps.defaultTrustRootPaths,
    });
  } catch (err) {
    stderr(
      `Signature verification failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return 1;
  }

  const verification = verifyPackageForExecution(pkg, trustAnchor);
  if (!verification.valid) {
    stderr(
      `Execution rejected: cryptographic signature verification failed (${verification.scheme}): ${verification.error ?? "unverified package"}`,
    );
    stderr("Refusing to execute unsigned or improperly signed package.");
    return 1;
  }

  stdout(`Signature verified: ${verification.detail ?? verification.scheme}`);
  stdout("");

  // ── Real execution gate 3: Explicit human confirmation (fail-closed) ──

  let confirmed = false;
  try {
    confirmed = deps.confirm
      ? Boolean(await deps.confirm(pkg))
      : await promptStrictConfirmation(pkg, stderr);
  } catch (err) {
    stderr(
      `Execution rejected: confirmation prompt failed (${err instanceof Error ? err.message : "unknown error"})`,
    );
    return 1;
  }

  if (!confirmed) {
    stderr("Execution cancelled: explicit human confirmation was not granted.");
    return 1;
  }

  // ── Real execution gate 4: Mandatory pre-execution snapshot (fail-closed) ──

  const snapshotProvider: SnapshotProvider =
    deps.createSnapshot ??
    ((targetPkg: JfxPackage) => createPreExecutionSnapshot(targetPkg, { platform }));

  let snapshot: PreExecutionSnapshot;
  try {
    snapshot = await snapshotProvider(pkg);
  } catch (err) {
    stderr(
      `Execution rejected: pre-execution snapshot failed (${err instanceof Error ? err.message : String(err)})`,
    );
    return 1;
  }

  if (
    !snapshot ||
    typeof snapshot.id !== "string" ||
    snapshot.id.trim().length === 0 ||
    typeof snapshot.backupDir !== "string" ||
    snapshot.backupDir.trim().length === 0
  ) {
    stderr("Execution rejected: pre-execution snapshot returned an invalid snapshot record.");
    return 1;
  }

  stdout(`Snapshot created: ${snapshot.id} (${snapshot.method}, ${snapshot.backupDir})`);
  stdout("");

  // ── Real execution (print Mode: REAL only after all gates pass) ──

  stdout(`Mode: ${noSudo ? "REAL (no sudo)" : "REAL"}`);
  stdout("Executing...");
  stdout("");

  const executor = deps.createExecutor
    ? deps.createExecutor({ verbose, skipElevated: noSudo })
    : createRealExecutor({ verbose, skipElevated: noSudo });

  const totalSteps = pkg.execution.steps.length;
  const interpreter = createInterpreter({
    platform,
    executor,
    createSnapshot: async () => snapshot,
    onStep: (event: StepEvent) => {
      const icon = {
        start: "->",
        success: "OK",
        fail: "FAIL",
        skip: "SKIP",
        rollback: "ROLLBACK",
      }[event.kind];

      if (event.kind === "start") {
        stdout(`  [${icon.padEnd(4)}] Step ${event.stepNumber}/${totalSteps}: ${event.op}`);
      } else if (event.kind === "success") {
        stdout(`  [${icon.padEnd(4)}] Step ${event.stepNumber}/${totalSteps}: done`);
      } else if (event.kind === "fail") {
        stdout(`  [${icon}] Step ${event.stepNumber}/${totalSteps}: ${event.error}`);
      } else if (event.kind === "skip") {
        stdout(`  [${icon}] Step ${event.stepNumber}/${totalSteps}: skipped`);
      } else if (event.kind === "rollback") {
        stdout(`  [${icon}] Rolling back: ${event.op}`);
      }
    },
  });

  const result = await interpreter.execute(pkg);

  stdout("");
  if (result.outcome === "success") {
    stdout(
      `Fixed! ${result.steps_completed}/${result.steps_total} steps completed in ${result.execution_time_seconds.toFixed(1)}s`,
    );
  } else {
    stdout(`Result: ${result.outcome.toUpperCase()}`);
    stdout(`Steps completed: ${result.steps_completed}/${result.steps_total}`);
    stdout(`Time: ${result.execution_time_seconds.toFixed(1)}s`);
    if (result.rollback_performed) {
      stdout("Rollback: performed");
    }
    if (result.error) {
      stdout(`Error: ${result.error}`);
    }
  }
  stdout("");

  return result.outcome === "success" ? 0 : 1;
}

// ── Direct CLI Entrypoint Guard ──────────────────────────────────

function isMainModule(argv1: string | undefined, metaUrl: string): boolean {
  if (!argv1) {
    return false;
  }
  const canonical = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const a = canonical(argv1);
  const b = canonical(fileURLToPath(metaUrl));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

if (isMainModule(process.argv[1], import.meta.url)) {
  runJustfix(process.argv.slice(2)).then(
    (code) => {
      process.exit(code);
    },
    (err) => {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    },
  );
}
