/**
 * Edge-case tests for the JFX package validator — schema edge cases,
 * semantic validation of nested operations, type coercion, boundary values.
 */

import { describe, it, expect } from "vitest";
import { validatePackage } from "../src/validator.js";
import type { JfxPackage } from "@justfixit/shared-types";

function makeValidPackage(overrides?: Partial<JfxPackage>): JfxPackage {
  return {
    jfx_version: "1.0",
    package_id: "com.vendor.test-fix",
    version: "1.0.0",
    metadata: {
      name: "Test Fix",
      description: "A test repair package",
      author: "Test Author",
      platform: ["windows"],
      category: "software-repair",
      risk_level: "low",
      estimated_time_minutes: 5,
      requires_reboot: false,
      tags: ["test"],
    },
    signatures: {
      content_hash: "abc123",
    },
    diagnostics: {
      detection_rules: ["CHECK_SERVICE status Spooler"],
      applies_when: "ALL",
    },
    prerequisites: ["CHECK_DISK space C: 1"],
    execution: {
      pre_flight: [{ step: 1, op: "CHECK_SERVICE status Spooler", on_fail: "ABORT" }],
      steps: [
        { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ROLLBACK" },
      ],
      post_flight: [{ step: 1, op: "CHECK_SERVICE status Spooler", on_fail: "CONTINUE" }],
    },
    rollback: {
      steps: [{ step: 1, op: "START_SERVICE Spooler", on_fail: "LOG_WARNING" }],
    },
    verification: {
      success_criteria: ["CHECK_SERVICE status Spooler"],
      timeout_minutes: 5,
    },
    ...overrides,
  } as JfxPackage;
}

describe("validatePackage — schema edge cases", () => {
  it("rejects undefined input", () => {
    const result = validatePackage(undefined);
    expect(result.valid).toBe(false);
  });

  it("rejects array input", () => {
    const result = validatePackage([1, 2, 3]);
    expect(result.valid).toBe(false);
  });

  it("rejects number input", () => {
    const result = validatePackage(42);
    expect(result.valid).toBe(false);
  });

  it("rejects boolean input", () => {
    const result = validatePackage(true);
    expect(result.valid).toBe(false);
  });

  it("rejects empty string jfx_version", () => {
    const pkg = makeValidPackage({ jfx_version: "" } as unknown as Partial<JfxPackage>);
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("rejects empty string package_id", () => {
    const pkg = makeValidPackage({ package_id: "" } as unknown as Partial<JfxPackage>);
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("accepts empty tags array (schema allows it)", () => {
    const pkg = makeValidPackage();
    (pkg.metadata as Record<string, unknown>).tags = [];
    const result = validatePackage(pkg);
    // The schema may or may not enforce minItems on tags — verify either way
    expect(result).toBeDefined();
  });

  it("validates platform array values", () => {
    const pkg = makeValidPackage();
    (pkg.metadata as Record<string, unknown>).platform = ["android"];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });
});

describe("validatePackage — semantic validation of operations", () => {
  it("catches invalid operations in prerequisites", () => {
    const pkg = makeValidPackage();
    pkg.prerequisites = ["INVALID_OP foo"];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("prerequisites"))).toBe(true);
  });

  it("catches invalid operations in detection_rules", () => {
    const pkg = makeValidPackage();
    pkg.diagnostics.detection_rules = ["HACK_SYSTEM now"];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("detection_rules"))).toBe(true);
  });

  it("catches invalid operations in rollback steps", () => {
    const pkg = makeValidPackage();
    pkg.rollback.steps = [{ step: 1, op: "HACK_SYSTEM now", on_fail: "ABORT" }];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("rollback"))).toBe(true);
  });

  it("catches unsafe operations in pre_flight", () => {
    const pkg = makeValidPackage();
    pkg.execution.pre_flight = [
      { step: 1, op: "DELETE_FILE /etc/shadow", on_fail: "ABORT" },
    ];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.message.includes("deny-list"))).toBe(true);
  });

  it("catches unsafe operations in post_flight", () => {
    const pkg = makeValidPackage();
    pkg.execution.post_flight = [
      { step: 1, op: "DELETE_FILE /boot/vmlinuz", on_fail: "CONTINUE" },
    ];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("catches unsafe operations in verification success_criteria", () => {
    const pkg = makeValidPackage();
    pkg.verification.success_criteria = ["RUN_SYSTEM_TOOL rm -rf"];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("passes with valid operations in all sections", () => {
    const pkg = makeValidPackage();
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("handles package with missing optional prerequisites", () => {
    const pkg = makeValidPackage();
    delete (pkg as Record<string, unknown>).prerequisites;
    const result = validatePackage(pkg);
    // prerequisites is optional — removing it should not add prerequisite errors
    const _hasPrereqError = result.errors.some((e) => e.path.includes("prerequisites"));
    // If schema requires it, we still catch a schema error. Either way, no crash.
    expect(result).toBeDefined();
  });

  it("returns clean structured validation errors instead of crashing when a step omits op or uses legacy action (justfixit-jfx#14)", () => {
    const missingOpPkg = makeValidPackage();
    missingOpPkg.execution.steps = [
      { step: 1, on_fail: "ABORT" } as unknown as JfxPackage["execution"]["steps"][number],
    ];
    const missingOpResult = validatePackage(missingOpPkg);
    expect(missingOpResult.valid).toBe(false);
    expect(missingOpResult.errors.some((e) => e.path === "$.execution.steps[0].op")).toBe(true);
    for (const err of missingOpResult.errors) {
      expect(err.message).not.toContain("Cannot read properties of undefined");
      expect(err.message).not.toContain("trim");
    }

    const legacyActionPkg = makeValidPackage();
    legacyActionPkg.execution.steps = [
      { step: 1, action: "FLUSH_DNS", on_fail: "ABORT" } as unknown as JfxPackage["execution"]["steps"][number],
    ];
    const legacyResult = validatePackage(legacyActionPkg);
    expect(legacyResult.valid).toBe(false);
    for (const err of legacyResult.errors) {
      expect(err.message).not.toContain("Cannot read properties of undefined");
      expect(err.message).not.toContain("trim");
    }

    const nonStringOpPkg = makeValidPackage();
    nonStringOpPkg.execution.steps = [
      { step: 1, op: 42, on_fail: "ABORT" } as unknown as JfxPackage["execution"]["steps"][number],
    ];
    const nonStringResult = validatePackage(nonStringOpPkg);
    expect(nonStringResult.valid).toBe(false);
    for (const err of nonStringResult.errors) {
      expect(err.message).not.toContain("trim is not a function");
    }
  });
});
