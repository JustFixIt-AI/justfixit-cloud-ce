#!/usr/bin/env node
/**
 * JFX CLI — Execute or dry-run a JFX fixture package.
 *
 * Usage:
 *   pnpm --filter @justfixit/jfx-lang cli fixtures/packages/com.generic.macos-dns.flush.json
 *   pnpm --filter @justfixit/jfx-lang cli --dry-run fixtures/packages/com.generic.macos-dns.flush.json
 *   pnpm --filter @justfixit/jfx-lang cli --no-sudo fixtures/packages/com.generic.macos-dns.flush.json
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { validatePackage } from "./validator.js";
import { createInterpreter } from "./interpreter.js";
import { dryRunPackage } from "./dry-run.js";
import { createRealExecutor } from "./executor.js";
import type { StepEvent } from "./interpreter.js";

// ── Parse CLI args ──

const args = process.argv.slice(2);
const flags = new Set(args.filter((a) => a.startsWith("--")));
const files = args.filter((a) => !a.startsWith("--"));

const dryRun = flags.has("--dry-run");
const noSudo = flags.has("--no-sudo");
const verbose = flags.has("--verbose") || flags.has("-v");

if (files.length === 0) {
  console.error("Usage: jfx-cli [--dry-run] [--no-sudo] [--verbose] <fixture.json>");
  console.error("");
  console.error("Flags:");
  console.error("  --dry-run    Show execution plan without running anything");
  console.error("  --no-sudo    Skip commands that require elevation");
  console.error("  --verbose    Print each command before execution");
  process.exit(1);
}

// ── Load fixture ──

const fixturePath = resolve(files[0]);
let raw: string;
try {
  raw = readFileSync(fixturePath, "utf-8");
} catch {
  console.error(`Error: Cannot read file: ${fixturePath}`);
  process.exit(1);
}

let pkg: JfxPackage;
try {
  pkg = JSON.parse(raw);
} catch {
  console.error(`Error: Invalid JSON in ${fixturePath}`);
  process.exit(1);
}

// ── Validate ──

const validation = validatePackage(pkg);
if (!validation.valid) {
  console.error("Validation errors:");
  for (const err of validation.errors) {
    console.error(`  - [${err.path}] ${err.message}`);
  }
  process.exit(1);
}

// ── Header ──

console.log("");
console.log("=".repeat(60));
console.log(`  justfixit.AI — JFX Executor`);
console.log("=".repeat(60));
console.log(`  Package:  ${pkg.package_id}`);
console.log(`  Name:     ${pkg.metadata.name}`);
console.log(`  Version:  ${pkg.version}`);
console.log(`  Platform: ${pkg.metadata.platform.join(", ")}`);
console.log(`  Risk:     ${pkg.metadata.risk_level}`);
console.log(`  Steps:    ${pkg.execution.steps.length}`);
console.log(`  Mode:     ${dryRun ? "DRY RUN" : noSudo ? "REAL (no sudo)" : "REAL"}`);
console.log("=".repeat(60));
console.log("");

// ── Dry-run mode ──

const detectedPlatform = process.platform === "win32" ? "windows" : process.platform === "darwin" ? "macos" : "linux";

if (dryRun) {
  const result = dryRunPackage(pkg, detectedPlatform as "windows" | "macos" | "linux");
  if (result.validation_errors.length > 0) {
    console.log("Validation warnings:");
    for (const err of result.validation_errors) {
      console.log(`  ! ${err}`);
    }
    console.log("");
  }
  console.log("Execution Plan:");
  console.log("-".repeat(40));
  for (const step of result.plan) {
    const risk = step.risk_level.toUpperCase().padEnd(8);
    console.log(`  Step ${step.step_number}: [${risk}] ${step.action_raw}`);
    console.log(`           -> ${step.platform_command.executable} ${step.platform_command.args.join(" ")}`);
    console.log(`           -> ${step.human_description}`);
  }
  console.log("-".repeat(40));
  console.log(`Total steps: ${result.plan.length}`);
  console.log(`Risk score: ${result.risk_score}/100`);
  console.log(`Estimated time: ${result.estimated_time_seconds}s`);
  console.log("");
  process.exit(0);
}

// ── Real execution ──

const executor = createRealExecutor({
  verbose,
  skipElevated: noSudo,
});

const interpreter = createInterpreter({
  platform: detectedPlatform as "windows" | "macos" | "linux",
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
      console.log(`${prefix} Step ${event.stepNumber}: ${event.op}`);
    } else if (event.kind === "success") {
      console.log(`${prefix} Step ${event.stepNumber}: done`);
    } else if (event.kind === "fail") {
      console.log(`${prefix} Step ${event.stepNumber}: ${event.error}`);
    } else if (event.kind === "skip") {
      console.log(`${prefix} Step ${event.stepNumber}: skipped`);
    } else if (event.kind === "rollback") {
      console.log(`${prefix} Rolling back: ${event.op}`);
    }
  },
});

console.log("Executing...");
console.log("");

const result = await interpreter.execute(pkg);

console.log("");
console.log("=".repeat(60));
console.log(`  Result: ${result.outcome.toUpperCase()}`);
console.log(`  Steps completed: ${result.steps_completed}/${result.steps_total}`);
console.log(`  Time: ${result.execution_time_seconds.toFixed(1)}s`);
if (result.rollback_performed) {
  console.log(`  Rollback: performed`);
}
if (result.error) {
  console.log(`  Error: ${result.error}`);
}
console.log("=".repeat(60));
console.log("");

process.exit(result.outcome === "success" ? 0 : 1);
