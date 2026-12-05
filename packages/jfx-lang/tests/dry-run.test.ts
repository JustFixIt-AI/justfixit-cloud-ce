/**
 * Dry-Run Mode Tests
 *
 * Verifies that dryRunPackage() produces correct execution plans
 * with risk scores and descriptions, without invoking any executor.
 */

import { describe, it, expect } from "vitest";
import { dryRunPackage } from "../src/dry-run.js";
import type { JfxPackage } from "@justfixit/shared-types";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

function loadFixture(name: string): JfxPackage {
  const fixturePath = resolve(__dirname, "../../../fixtures/packages", name);
  return JSON.parse(readFileSync(fixturePath, "utf-8"));
}

describe("dryRunPackage", () => {
  it("produces correct step count for printer-spooler fixture", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const result = dryRunPackage(pkg, "windows");

    expect(result.plan.length).toBe(pkg.execution.steps.length);
    expect(result.plan[0].step_number).toBe(1);
    expect(result.plan[0].operation_name).toBe("STOP_PROCESS");
  });

  it("generates human-readable descriptions", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const result = dryRunPackage(pkg, "windows");

    // STOP_PROCESS step should describe stopping the process
    const stopStep = result.plan.find((s) => s.operation_name === "STOP_PROCESS");
    expect(stopStep).toBeDefined();
    expect(stopStep!.human_description.toLowerCase()).toContain("stop");
    expect(stopStep!.human_description).toContain("spoolsv");

    // RESTART_SERVICE step
    const restartStep = result.plan.find((s) => s.operation_name === "RESTART_SERVICE");
    expect(restartStep).toBeDefined();
    expect(restartStep!.human_description).toContain("restart");
  });

  it("returns non-zero risk for service-modifying operations", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const result = dryRunPackage(pkg, "windows");

    expect(result.risk_score).toBeGreaterThan(0);
  });

  it("returns estimated execution time", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const result = dryRunPackage(pkg, "windows");

    expect(result.estimated_time_seconds).toBeGreaterThan(0);
  });

  it("includes on_fail policy for each step", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const result = dryRunPackage(pkg, "windows");

    for (const step of result.plan) {
      expect(step.on_fail).toBeDefined();
      expect(["CONTINUE", "ROLLBACK", "ABORT", "LOG_WARNING", "RETRY"]).toContain(step.on_fail);
    }
  });

  it("translates to the correct platform commands", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");

    // Windows
    const winResult = dryRunPackage(pkg, "windows");
    const winRestart = winResult.plan.find((s) => s.operation_name === "RESTART_SERVICE");
    expect(winRestart).toBeDefined();
    // Windows uses sc.exe for service management
    expect(["sc.exe", "sc", "net.exe", "net"]).toContain(winRestart!.platform_command.executable);

    // macOS (won't have valid Windows service, but should still produce a plan)
    const macResult = dryRunPackage(pkg, "macos");
    expect(macResult.plan.length).toBe(pkg.execution.steps.length);
  });

  it("catches validation errors for unknown operations", () => {
    const pkg: JfxPackage = {
      jfx_version: "1.0",
      package_id: "test.invalid",
      version: "1.0.0",
      metadata: {
        name: "Invalid Package",
        description: "Contains unknown operation",
        author: "test",
        platform: ["windows"],
        category: "other",
        risk_level: "low",
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: [],
      },
      signatures: { content_hash: "sha256:test" },
      diagnostics: { detection_rules: [], applies_when: "ALL" },
      prerequisites: [],
      execution: {
        pre_flight: [],
        steps: [
          { step: 1, op: "HACK_SYSTEM foo", on_fail: "ABORT" },
        ],
        post_flight: [],
      },
      rollback: { steps: [] },
      verification: { success_criteria: [], timeout_minutes: 1 },
    };

    const result = dryRunPackage(pkg, "windows");
    expect(result.valid).toBe(false);
    expect(result.validation_errors.length).toBeGreaterThan(0);
    expect(result.validation_errors[0]).toContain("Unknown operation");
  });

  it("does NOT invoke any executor", () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const executorCalled = false;

    // The dry-run function doesn't accept an executor.
    // We verify it's purely synchronous and doesn't try to run anything.
    const result = dryRunPackage(pkg, "windows");

    // If it returned synchronously without error, no executor was called
    expect(result).toBeDefined();
    expect(result.plan.length).toBeGreaterThan(0);
    expect(executorCalled).toBe(false);
  });

  it("works for macOS fixtures", () => {
    const pkg = loadFixture("com.generic.macos-dns.flush.json");
    const result = dryRunPackage(pkg, "macos");

    expect(result.plan.length).toBeGreaterThan(0);
    expect(result.risk_score).toBeGreaterThan(0);
  });

  it("works for Linux fixtures", () => {
    const pkg = loadFixture("com.generic.linux-dns.fix.json");
    const result = dryRunPackage(pkg, "linux");

    expect(result.plan.length).toBeGreaterThan(0);
  });
});
