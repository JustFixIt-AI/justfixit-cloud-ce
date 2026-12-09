#!/usr/bin/env node
/**
 * JFX CLI — Safe dry-run preview (default) and verified execution of a JFX package.
 *
 * Security invariants (fail-closed):
 *   1. Dry-run is the DEFAULT mode (`dryRun = true`). Running `jfx <fixture.json>`
 *      or `jfx --dry-run <fixture.json>` prints the execution plan and performs
 *      zero system mutations.
 *   2. Real execution requires ALL THREE gates in order:
 *      (a) explicit `--execute` flag (cannot be combined with `--dry-run`),
 *      (b) schema & zero-shell JFX vocabulary validation (`validatePackage`),
 *      (c) cryptographic signature + canonical content-hash verification against
 *          a trusted public key (`--trusted-key <hex|path>`,
 *          `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX`, or bundled trust root
 *          `config/trust/jfx-production-public-key.hex`), supporting both
 *          Hybrid v2 (`ML-DSA-87 + ECDSA P-384` via `@justfixit/signing`) and
 *          Ed25519 v1 (`verifyPackage`), AND
 *      (d) explicit interactive human confirmation (`"yes"` on a TTY, or an
 *          injected confirmation hook in tests). Non-interactive stdin fails
 *          closed without executing.
 *
 * Usage:
 *   jfx <fixture.json>
 *   jfx --dry-run <fixture.json>
 *   jfx --execute [--trusted-key <hex|path>] [--no-sudo] [--verbose] <fixture.json>
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { fileURLToPath } from "node:url";
import type { HybridPublicKeyV2, JfxPackage } from "@justfixit/shared-types";
import { validatePackage } from "./validator.js";
import { createInterpreter } from "./interpreter.js";
import type { CommandExecutor, StepEvent } from "./interpreter.js";
import { dryRunPackage } from "./dry-run.js";
import type { DryRunPlatform } from "./dry-run.js";
import { createRealExecutor } from "./executor.js";
import { verifyPackage, verifyPackageHybridV2 } from "./signature.js";

// ── Constants & Types ────────────────────────────────────────────

const HEX64_RE = /^[0-9a-f]{64}$/i;
const MAX_TRUSTED_KEY_FILE_BYTES = 64 * 1024;

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_TRUST_ROOT_CANDIDATES: readonly string[] = [
  resolve(CLI_DIR, "../../../config/trust/jfx-production-public-key.hex"),
  resolve(CLI_DIR, "../../config/trust/jfx-production-public-key.hex"),
];

/** Parsed CLI arguments for `jfx`. */
export interface ParsedCliArgs {
  dryRun: boolean;
  execute: boolean;
  noSudo: boolean;
  verbose: boolean;
  trustedKey?: string;
  fixturePath: string;
}

/** Resolved trust anchor used to cryptographically verify a package prior to execution. */
export type ResolvedTrustAnchor =
  | { kind: "ed25519"; publicKeyHex: string; source: string }
  | { kind: "hybrid-v2"; publicKeys: HybridPublicKeyV2[]; source: string };

/** Outcome of cryptographic signature verification before execution. */
export interface ExecutionSignatureVerification {
  valid: boolean;
  scheme: "ed25519-v1" | "hybrid-v2";
  detail?: string;
  error?: string;
}

/** Injectable runtime dependencies for deterministic testing of {@link runCli}. */
export interface CliDeps {
  env?: NodeJS.ProcessEnv;
  platform?: DryRunPlatform;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  /**
   * Explicit confirmation hook for testing or embedding.
   * When omitted, {@link promptInteractiveConfirmation} prompts on a TTY and
   * fails closed when `stdin` is non-interactive.
   */
  confirm?: (pkg: JfxPackage) => Promise<boolean> | boolean;
  /** Executor factory override for deterministic unit testing. */
  createExecutor?: (opts: { verbose: boolean; skipElevated: boolean }) => CommandExecutor;
  /** Override bundled trust root lookup paths for deterministic unit testing. */
  defaultTrustRootPaths?: readonly string[];
}

// ── Usage & Arg Parsing ──────────────────────────────────────────

function printUsage(stderr: (line: string) => void): void {
  stderr("Usage: jfx [--dry-run] [--execute] [--trusted-key <hex|path>] [--no-sudo] [--verbose] <fixture.json>");
  stderr("");
  stderr("Default mode is dry-run (no changes made). Real execution requires --execute,");
  stderr("a valid cryptographic signature under a trusted key, and interactive confirmation.");
  stderr("");
  stderr("Flags:");
  stderr("  --dry-run                  Show execution plan without running anything (default)");
  stderr("  --execute                  Execute a verified JFX package after confirmation");
  stderr("  --trusted-key <hex|path>   Trusted 64-hex Ed25519 key or key file (.hex or hybrid v2 .json)");
  stderr("  --no-sudo                  Skip commands that require elevation");
  stderr("  --verbose, -v              Print each command before execution");
}

/**
 * Parse and validate CLI arguments fail-closed.
 *
 * Defaults to dry-run (`dryRun: true`, `execute: false`) unless `--execute` is
 * explicitly passed. Rejects unknown flags, conflicting `--dry-run` + `--execute`,
 * missing `--trusted-key` values, and missing or extra positional file arguments.
 *
 * @param argv CLI arguments excluding `node` and script path.
 * @returns Validated {@link ParsedCliArgs}.
 * @throws Error with an actionable message when arguments are invalid.
 */
export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  let explicitDryRun = false;
  let execute = false;
  let noSudo = false;
  let verbose = false;
  let trustedKey: string | undefined;
  const files: string[] = [];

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
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      files.push(arg);
    }
  }

  if (explicitDryRun && execute) {
    throw new Error("Conflicting flags: --dry-run and --execute cannot be combined");
  }
  if (files.length === 0) {
    throw new Error("Missing required <fixture.json> path");
  }
  if (files.length > 1) {
    throw new Error(`Expected a single fixture path, received ${files.length}`);
  }

  return {
    dryRun: !execute,
    execute,
    noSudo,
    verbose,
    trustedKey,
    fixturePath: files[0],
  };
}

// ── Trust Root Resolution & Signature Verification ───────────────

function isHybridPublicKeyV2(value: unknown): value is HybridPublicKeyV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    typeof obj["key_id"] === "string" &&
    obj["key_id"].length > 0 &&
    typeof obj["p384_spki_b64"] === "string" &&
    obj["p384_spki_b64"].length > 0 &&
    typeof obj["ml_dsa_87_pub_b64"] === "string" &&
    obj["ml_dsa_87_pub_b64"].length > 0
  );
}

function parseHybridKeyJson(raw: string, source: string): HybridPublicKeyV2[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Trusted key file '${source}' is neither 64-hex Ed25519 nor valid JSON`);
  }

  if (isHybridPublicKeyV2(parsed)) {
    return [parsed];
  }
  if (Array.isArray(parsed) && parsed.length > 0 && parsed.every(isHybridPublicKeyV2)) {
    return parsed;
  }
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    if (isHybridPublicKeyV2(obj["public_key"])) {
      return [obj["public_key"]];
    }
    if (Array.isArray(obj["keys"]) && obj["keys"].length > 0 && obj["keys"].every(isHybridPublicKeyV2)) {
      return obj["keys"];
    }
  }

  throw new Error(
    `Trusted key JSON file '${source}' does not contain a valid HybridPublicKeyV2 object or array`,
  );
}

/**
 * Resolve the cryptographic trust anchor fail-closed.
 *
 * Precedence (strict — never silently falls back from an invalid explicit source):
 *   1. `--trusted-key <hex|path>` (inline 64-hex Ed25519, `.hex` key file, or Hybrid v2 JSON key file)
 *   2. `JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX` environment variable (64-hex Ed25519)
 *   3. Bundled trust root (`config/trust/jfx-production-public-key.hex`)
 *
 * @throws Error when no valid trusted public key can be loaded.
 */
export function resolveTrustAnchor(options: {
  trustedKeyArg?: string;
  env?: NodeJS.ProcessEnv;
  defaultTrustRootPaths?: readonly string[];
}): ResolvedTrustAnchor {
  const { trustedKeyArg, env = process.env, defaultTrustRootPaths = DEFAULT_TRUST_ROOT_CANDIDATES } = options;

  if (trustedKeyArg !== undefined) {
    const trimmed = trustedKeyArg.trim();
    if (HEX64_RE.test(trimmed)) {
      return {
        kind: "ed25519",
        publicKeyHex: trimmed.toLowerCase(),
        source: "--trusted-key (hex)",
      };
    }

    const keyPath = resolve(trimmed);
    let stats;
    try {
      // Guard against FIFOs, device nodes, directories, or unbounded files before reading.
      stats = statSync(keyPath);
    } catch {
      throw new Error(
        `Cannot read trusted public key from '${trustedKeyArg}' (expected 64-hex Ed25519 key or readable key file)`,
      );
    }
    if (!stats.isFile()) {
      throw new Error(`Trusted key path '${trustedKeyArg}' is not a regular file`);
    }
    if (stats.size > MAX_TRUSTED_KEY_FILE_BYTES) {
      throw new Error(
        `Trusted key file '${trustedKeyArg}' exceeds maximum allowed size of ${MAX_TRUSTED_KEY_FILE_BYTES} bytes`,
      );
    }
    let content: string;
    try {
      content = readFileSync(keyPath, "utf-8").trim();
    } catch {
      throw new Error(
        `Cannot read trusted public key from '${trustedKeyArg}' (expected 64-hex Ed25519 key or readable key file)`,
      );
    }

    if (HEX64_RE.test(content)) {
      return {
        kind: "ed25519",
        publicKeyHex: content.toLowerCase(),
        source: keyPath,
      };
    }

    const hybridKeys = parseHybridKeyJson(content, keyPath);
    return {
      kind: "hybrid-v2",
      publicKeys: hybridKeys,
      source: keyPath,
    };
  }

  const envHex = env.JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX?.trim();
  if (envHex !== undefined && envHex.length > 0) {
    if (!HEX64_RE.test(envHex)) {
      throw new Error(
        "Invalid JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX: expected exactly 64 hex characters (32-byte Ed25519 public key)",
      );
    }
    return {
      kind: "ed25519",
      publicKeyHex: envHex.toLowerCase(),
      source: "JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX",
    };
  }

  for (const candidate of defaultTrustRootPaths) {
    if (!existsSync(candidate)) {
      continue;
    }
    let content: string;
    try {
      content = readFileSync(candidate, "utf-8").trim();
    } catch {
      continue;
    }
    if (!HEX64_RE.test(content)) {
      throw new Error(
        `Bundled trust root '${candidate}' is malformed (expected 64-hex Ed25519 public key)`,
      );
    }
    return {
      kind: "ed25519",
      publicKeyHex: content.toLowerCase(),
      source: candidate,
    };
  }

  throw new Error(
    "No trusted public key available for package signature verification. Supply --trusted-key <hex|path> or set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX.",
  );
}

/**
 * Cryptographically verify a JFX package against the resolved trust anchor.
 *
 * Rejects unsigned packages, tampered package bodies/metadata, mismatched
 * content hashes, and signatures under untrusted keys fail-closed.
 */
export function verifyPackageForExecution(
  pkg: JfxPackage,
  trustAnchor: ResolvedTrustAnchor,
): ExecutionSignatureVerification {
  if (trustAnchor.kind === "hybrid-v2") {
    const res = verifyPackageHybridV2(pkg, trustAnchor.publicKeys);
    if (!res.valid) {
      return {
        valid: false,
        scheme: "hybrid-v2",
        error: res.error ?? "Hybrid v2 signature verification failed",
      };
    }
    return {
      valid: true,
      scheme: "hybrid-v2",
      detail: `Hybrid v2 (${res.key_id ?? "verified"})`,
    };
  }

  const res = verifyPackage(pkg, trustAnchor.publicKeyHex);
  if (!res.valid) {
    return {
      valid: false,
      scheme: "ed25519-v1",
      error: res.error ?? "Ed25519 signature verification failed",
    };
  }
  return {
    valid: true,
    scheme: "ed25519-v1",
    detail: `Ed25519 v1 (${res.contentHash ?? "verified"})`,
  };
}

// ── Interactive Confirmation ─────────────────────────────────────

/**
 * Prompt a human operator on an interactive TTY to explicitly type `"yes"`.
 * Fails closed when stdin is not a TTY so non-interactive invocations can
 * never silently execute system-mutating fixes.
 */
async function promptInteractiveConfirmation(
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

// ── Main CLI Runner ──────────────────────────────────────────────

function detectPlatform(): DryRunPlatform {
  return process.platform === "win32"
    ? "windows"
    : process.platform === "darwin"
      ? "macos"
      : "linux";
}

/**
 * Execute the JFX CLI workflow and return the process exit code (`0` or `1`).
 *
 * Dry-run is the default mode and never mutates the host. Real execution
 * (`--execute`) enforces package validation, fail-closed signature verification,
 * and explicit interactive human confirmation before invoking any executor.
 */
export async function runCli(
  argv: readonly string[],
  deps: CliDeps = {},
): Promise<number> {
  const stdout = deps.stdout ?? ((line: string) => console.log(line));
  const stderr = deps.stderr ?? ((line: string) => console.error(line));
  const env = deps.env ?? process.env;
  const detectedPlatform = deps.platform ?? detectPlatform();

  let parsedArgs: ParsedCliArgs;
  try {
    parsedArgs = parseCliArgs(argv);
  } catch (err) {
    stderr(`Error: ${err instanceof Error ? err.message : String(err)}`);
    stderr("");
    printUsage(stderr);
    return 1;
  }

  const { dryRun, noSudo, verbose, trustedKey } = parsedArgs;
  const fixturePath = resolve(parsedArgs.fixturePath);

  // ── Load fixture ──

  let raw: string;
  try {
    raw = readFileSync(fixturePath, "utf-8");
  } catch {
    stderr(`Error: Cannot read file: ${fixturePath}`);
    return 1;
  }

  let pkg: JfxPackage;
  try {
    pkg = JSON.parse(raw) as JfxPackage;
  } catch {
    stderr(`Error: Invalid JSON in ${fixturePath}`);
    return 1;
  }

  // ── Validate schema & zero-shell JFX constraints ──

  const validation = validatePackage(pkg);
  if (!validation.valid) {
    stderr("Validation errors:");
    for (const err of validation.errors) {
      stderr(`  - [${err.path}] ${err.message}`);
    }
    return 1;
  }

  // ── Header ──

  stdout("");
  stdout("=".repeat(60));
  stdout("  justfixit.AI — JFX Executor");
  stdout("=".repeat(60));
  stdout(`  Package:  ${pkg.package_id}`);
  stdout(`  Name:     ${pkg.metadata.name}`);
  stdout(`  Version:  ${pkg.version}`);
  stdout(`  Platform: ${pkg.metadata.platform.join(", ")}`);
  stdout(`  Risk:     ${pkg.metadata.risk_level}`);
  stdout(`  Steps:    ${pkg.execution.steps.length}`);
  stdout(`  Mode:     ${dryRun ? "DRY RUN" : noSudo ? "REAL (no sudo)" : "REAL"}`);
  stdout("=".repeat(60));
  stdout("");

  // ── Dry-run mode (default) ──

  const dryRunResult = dryRunPackage(pkg, detectedPlatform);

  if (dryRun) {
    if (dryRunResult.validation_errors.length > 0) {
      stdout("Validation warnings:");
      for (const err of dryRunResult.validation_errors) {
        stdout(`  ! ${err}`);
      }
      stdout("");
    }
    stdout("Execution Plan:");
    stdout("-".repeat(40));
    for (const step of dryRunResult.plan) {
      const risk = step.risk_level.toUpperCase().padEnd(8);
      stdout(`  Step ${step.step_number}: [${risk}] ${step.action_raw}`);
      stdout(`           -> ${step.platform_command.executable} ${step.platform_command.args.join(" ")}`);
      stdout(`           -> ${step.human_description}`);
    }
    stdout("-".repeat(40));
    stdout(`Total steps: ${dryRunResult.plan.length}`);
    stdout(`Risk score: ${dryRunResult.risk_score}/100`);
    stdout(`Estimated time: ${dryRunResult.estimated_time_seconds}s`);
    stdout("");
    return 0;
  }

  // ── Real execution gate 1: Step-level validation ──

  if (!dryRunResult.valid) {
    stderr("Execution rejected: package failed step validation:");
    for (const err of dryRunResult.validation_errors) {
      stderr(`  - ${err}`);
    }
    return 1;
  }

  // ── Real execution gate 2: Cryptographic signature verification (fail-closed) ──

  let trustAnchor: ResolvedTrustAnchor;
  try {
    trustAnchor = resolveTrustAnchor({
      trustedKeyArg: trustedKey,
      env,
      defaultTrustRootPaths: deps.defaultTrustRootPaths,
    });
  } catch (err) {
    stderr(`Signature verification failed: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }

  const verification = verifyPackageForExecution(pkg, trustAnchor);
  if (!verification.valid) {
    stderr(
      `Execution rejected: cryptographic signature verification failed (${verification.scheme}): ${verification.error ?? "unverified package"}`,
    );
    return 1;
  }

  stdout(`Signature verified: ${verification.detail ?? verification.scheme}`);
  stdout("");

  // ── Real execution gate 3: Explicit human confirmation (fail-closed) ──

  let confirmed = false;
  try {
    confirmed = deps.confirm
      ? Boolean(await deps.confirm(pkg))
      : await promptInteractiveConfirmation(pkg, stderr);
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

  // ── Real execution ──

  const executor = deps.createExecutor
    ? deps.createExecutor({ verbose, skipElevated: noSudo })
    : createRealExecutor({ verbose, skipElevated: noSudo });

  const interpreter = createInterpreter({
    platform: detectedPlatform,
    executor,
    onStep: (event: StepEvent) => {
      const icon = {
        start: "->",
        success: "OK",
        fail: "FAIL",
        skip: "SKIP",
        rollback: "ROLLBACK",
      }[event.kind];

      const prefix = `  [${icon.padEnd(8)}]`;

      if (event.kind === "start") {
        stdout(`${prefix} Step ${event.stepNumber}: ${event.op}`);
      } else if (event.kind === "success") {
        stdout(`${prefix} Step ${event.stepNumber}: done`);
      } else if (event.kind === "fail") {
        stdout(`${prefix} Step ${event.stepNumber}: ${event.error}`);
      } else if (event.kind === "skip") {
        stdout(`${prefix} Step ${event.stepNumber}: skipped`);
      } else if (event.kind === "rollback") {
        stdout(`${prefix} Rolling back: ${event.op}`);
      }
    },
  });

  stdout("Executing...");
  stdout("");

  const result = await interpreter.execute(pkg);

  stdout("");
  stdout("=".repeat(60));
  stdout(`  Result: ${result.outcome.toUpperCase()}`);
  stdout(`  Steps completed: ${result.steps_completed}/${result.steps_total}`);
  stdout(`  Time: ${result.execution_time_seconds.toFixed(1)}s`);
  if (result.rollback_performed) {
    stdout("  Rollback: performed");
  }
  if (result.error) {
    stdout(`  Error: ${result.error}`);
  }
  stdout("=".repeat(60));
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
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exit(code);
    },
    (err) => {
      console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    },
  );
}
