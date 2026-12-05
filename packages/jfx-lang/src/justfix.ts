#!/usr/bin/env node
/**
 * justfix CLI — Describe your problem, AI diagnoses it, executes a certified fix.
 *
 * Usage:
 *   pnpm --filter @justfixit/jfx-lang justfix "my printer isn't working"
 *   pnpm --filter @justfixit/jfx-lang justfix --dry-run "dns is slow"
 *   pnpm --filter @justfixit/jfx-lang justfix --auto-approve "wifi keeps dropping"
 */

import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { JfxPackage } from "@justfixit/shared-types";
import { verifyPackage } from "./signature-contract.js";
import { diagnoseWithAI } from "./ai-diagnose.js";
import { loadFixtureCatalog, loadFixtureById } from "./fixture-catalog.js";
import { validatePackage } from "./validator.js";
import { dryRunPackage } from "./dry-run.js";
import { createInterpreter } from "./interpreter.js";
import { createRealExecutor } from "./executor.js";
import type { StepEvent } from "./interpreter.js";

// ── Platform detection ──

type Platform = "windows" | "macos" | "linux";

function detectPlatform(): Platform {
  const p = process.platform;
  if (p === "win32") return "windows";
  if (p === "darwin") return "macos";
  return "linux";
}

// ── Parse CLI args ──

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
const positional = args.filter((a) => !a.startsWith("--"));

const dryRun = flags.has("--dry-run");
const noSudo = flags.has("--no-sudo");
const verbose = flags.has("--verbose") || flags.has("-v");
const autoApprove = flags.has("--auto-approve");

const problemDescription = positional.join(" ").trim();

if (!problemDescription) {
  console.error("Usage: justfix [flags] \"describe your problem\"");
  console.error("");
  console.error("Flags:");
  console.error("  --dry-run       Show fix plan without executing");
  console.error("  --no-sudo       Skip commands requiring elevation");
  console.error("  --verbose       Print each command before execution");
  console.error("  --auto-approve  Skip confirmation prompt");
  console.error("");
  console.error("Examples:");
  console.error("  justfix \"my printer isn't working\"");
  console.error("  justfix --dry-run \"dns is slow\"");
  console.error("  justfix \"wifi keeps dropping\"");
  process.exit(1);
}

// ── Locate fixtures ──

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const fixturesDir = resolve(__dirname, "../../../fixtures/packages");

// ── Signature verification ──

function trustedPubKeyHex(): string | undefined {
  const env = process.env.JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX?.trim();
  if (env) return env;
  try {
    return readFileSync(resolve(__dirname, "../../../fixtures/dev-trusted-pubkey.hex"), "utf8").trim();
  } catch {
    return undefined;
  }
}

function verifySignature(pkg: JfxPackage): { valid: boolean; reason?: string } {
  const pub = trustedPubKeyHex();
  if (!pub) return { valid: false, reason: "no trusted public key (set JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX)" };
  const res = verifyPackage(pkg, pub);
  return res.valid ? { valid: true } : { valid: false, reason: res.error };
}

// ── Main ──

async function main() {
  const platform = detectPlatform();
  const platformLabel = platform === "windows" ? "Windows" : platform === "macos" ? "macOS" : "Linux";

  console.log("");
  console.log(`Analyzing your problem...`);
  console.log(`  Platform: ${platformLabel}`);
  console.log("");

  // Load fixture catalog for this platform
  const catalog = loadFixtureCatalog(fixturesDir, platform);
  if (verbose) {
    console.log(`  Loaded ${catalog.length} fixtures for ${platform}`);
  }

  // Call Claude for diagnosis
  let diagnosis;
  try {
    diagnosis = await diagnoseWithAI(problemDescription, platform, catalog);
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${msg}`);
    process.exit(1);
  }

  // Display diagnosis
  console.log("Diagnosis:");
  console.log(`  ${diagnosis.problem}`);
  console.log(`  Confidence: ${Math.round(diagnosis.confidence * 100)}%`);
  if (verbose) {
    console.log(`  Reasoning: ${diagnosis.reasoning}`);
  }
  console.log("");

  // Check if we have a matching fixture
  if (!diagnosis.suggested_fixture_id) {
    console.log("No certified fix available for this problem yet.");
    console.log("Category: " + diagnosis.category);
    console.log("");
    console.log("This problem may require manual intervention or a custom fix.");
    process.exit(0);
  }

  // Load the matched fixture
  const pkg = loadFixtureById(fixturesDir, diagnosis.suggested_fixture_id);
  if (!pkg) {
    console.error(`Error: Fixture '${diagnosis.suggested_fixture_id}' not found in catalog.`);
    process.exit(1);
  }

  // Validate the package
  const validation = validatePackage(pkg);
  if (!validation.valid) {
    console.error("Fixture validation failed:");
    for (const err of validation.errors) {
      console.error(`  - [${err.path}] ${err.message}`);
    }
    process.exit(1);
  }

  // *** SIGNATURE VERIFICATION GATE ***
  // This is THE gate. Failed signature = no execution.
  const sigResult = verifySignature(pkg);
  if (!sigResult.valid) {
    console.error(`Signature verification failed: ${sigResult.reason}`);
    console.error("Refusing to execute unsigned or improperly signed package.");
    process.exit(1);
  }
  if (verbose) {
    console.log("  Signature verification: PASS");
  }

  // Display matched fix
  console.log(`Matched fix: ${pkg.metadata.name} (${pkg.package_id})`);
  console.log(`  Risk: ${pkg.metadata.risk_level} | Time: ~${pkg.metadata.estimated_time_minutes} min | Steps: ${pkg.execution.steps.length}`);
  console.log("");

  // Generate and display plan
  const plan = dryRunPackage(pkg, platform);
  console.log("Plan:");
  for (const step of plan.plan) {
    console.log(`  ${step.step_number}. ${step.human_description}`);
  }
  console.log("");

  // Dry-run mode stops here
  if (dryRun) {
    console.log(`Risk score: ${plan.risk_score}/100`);
    console.log(`Estimated time: ${plan.estimated_time_seconds}s`);
    console.log("");
    console.log("(dry run — nothing was executed)");
    process.exit(0);
  }

  // Confirmation
  if (!autoApprove) {
    const confirmed = await askConfirmation("Execute this fix? [Y/n] ");
    if (!confirmed) {
      console.log("Cancelled.");
      process.exit(0);
    }
    console.log("");
  }

  // Execute for real
  const executor = createRealExecutor({ verbose, skipElevated: noSudo });

  const totalSteps = pkg.execution.steps.length;
  const interpreter = createInterpreter({
    platform,
    executor,
    onStep: (event: StepEvent) => {
      const icon = {
        start: "->",
        success: "OK",
        fail: "FAIL",
        skip: "SKIP",
        rollback: "ROLLBACK",
      }[event.kind];

      if (event.kind === "start") {
        process.stdout.write(`  [${icon.padEnd(4)}] Step ${event.stepNumber}/${totalSteps}: ${event.op}`);
      } else if (event.kind === "success") {
        // Overwrite the line
        process.stdout.write(`\r  [${icon.padEnd(4)}] Step ${event.stepNumber}/${totalSteps}: done\n`);
      } else if (event.kind === "fail") {
        process.stdout.write(`\r  [${icon}] Step ${event.stepNumber}/${totalSteps}: ${event.error}\n`);
      } else if (event.kind === "skip") {
        process.stdout.write(`\r  [${icon}] Step ${event.stepNumber}/${totalSteps}: skipped\n`);
      } else if (event.kind === "rollback") {
        console.log(`  [${icon}] Rolling back: ${event.op}`);
      }
    },
  });

  console.log("Running...");
  const result = await interpreter.execute(pkg);

  console.log("");
  if (result.outcome === "success") {
    console.log(`Fixed! ${result.steps_completed}/${result.steps_total} steps completed in ${result.execution_time_seconds.toFixed(1)}s`);
  } else {
    console.log(`Result: ${result.outcome.toUpperCase()}`);
    console.log(`Steps completed: ${result.steps_completed}/${result.steps_total}`);
    console.log(`Time: ${result.execution_time_seconds.toFixed(1)}s`);
    if (result.rollback_performed) {
      console.log("Rollback: performed");
    }
    if (result.error) {
      console.log(`Error: ${result.error}`);
    }
  }
  console.log("");

  process.exit(result.outcome === "success" ? 0 : 1);
}

// ── Confirmation prompt ──

function askConfirmation(prompt: string): Promise<boolean> {
  return new Promise((resolve) => {
    const rl = createInterface({
      input: process.stdin,
      output: process.stdout,
    });

    rl.question(prompt, (answer) => {
      rl.close();
      const a = answer.trim().toLowerCase();
      resolve(a === "" || a === "y" || a === "yes");
    });
  });
}

main();
