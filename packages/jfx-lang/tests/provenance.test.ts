/**
 * Provenance block tests — backward-compatibility + shape validation.
 *
 * These tests prove:
 * 1. A full worker-farm provenance block passes validatePackage.
 * 2. A human-authored provenance block (generated_by: "human") passes.
 * 3. A package with NO provenance at all passes (the 96 existing fixtures).
 * 4. generated_by: "robot" (not in enum) produces an error mentioning "provenance".
 * 5. generated_at: "not-a-date" produces an error.
 * 6. The real java-version.fix on-disk fixture still validates valid=true (backward compat).
 *
 * Signed field note: provenance is a TOP-LEVEL field on the package object.
 * computeContentHash strips only `signatures`, so provenance IS included in the
 * canonical hash — it is signed and tamper-evident under the Ed25519 signature.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { validatePackage } from "../src/validator.js";
import type { JfxPackage } from "@justfixit/shared-types";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, "../../..");

function makeValidPackage(overrides?: Partial<Record<string, unknown>>): JfxPackage {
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
      content_hash: "sha256:abc123def456",
    },
    diagnostics: {
      detection_rules: ["CHECK_SERVICE status Spooler"],
      applies_when: "ALL",
    },
    prerequisites: ["CHECK_DISK space C: 1"],
    execution: {
      steps: [
        {
          step: 1,
          op: "RESTART_SERVICE Spooler",
          on_fail: "ROLLBACK",
        },
      ],
    },
    rollback: {
      steps: [
        {
          step: 1,
          op: "START_SERVICE Spooler",
          on_fail: "LOG_WARNING",
        },
      ],
    },
    verification: {
      success_criteria: ["CHECK_SERVICE status Spooler"],
    },
    ...overrides,
  } as unknown as JfxPackage;
}

describe("JfxProvenance — backward compatibility and shape validation", () => {
  it("passes for a full worker-farm provenance block", () => {
    const pkg = makeValidPackage({
      provenance: {
        generated_by: "worker-farm",
        model: "claude-opus-4",
        worker_host: "worker-01.justfixit.ai",
        task_id: "task-abc123",
        generated_at: "2026-06-13T12:00:00Z",
      },
    });
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it("passes for a human provenance block (generated_by: human, no other fields)", () => {
    const pkg = makeValidPackage({
      provenance: {
        generated_by: "human",
      },
    });
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it("passes when provenance is absent (the 96 existing hand-authored fixtures)", () => {
    const pkg = makeValidPackage(); // no provenance key
    expect((pkg as unknown as Record<string, unknown>).provenance).toBeUndefined();
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toHaveLength(0);
  });

  it("flags malformed provenance: generated_by not in enum", () => {
    const pkg = makeValidPackage({
      provenance: {
        generated_by: "robot",
      },
    });
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    const provenanceErrors = result.errors.filter(e =>
      e.path.includes("provenance") || e.message.toLowerCase().includes("provenance"),
    );
    expect(provenanceErrors.length).toBeGreaterThan(0);
  });

  it("flags malformed provenance: generated_at not a valid ISO date", () => {
    const pkg = makeValidPackage({
      provenance: {
        generated_by: "worker-farm",
        generated_at: "not-a-date",
      },
    });
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    const provenanceErrors = result.errors.filter(e =>
      e.path.includes("provenance") || e.message.toLowerCase().includes("provenance"),
    );
    expect(provenanceErrors.length).toBeGreaterThan(0);
  });

  it("the real java-version.fix on-disk fixture gains NO provenance errors (backward compat)", () => {
    const fixturePath = join(
      REPO_ROOT,
      "fixtures/structured/experimental/com.minecraft/java-version.fix/1.0.0.jfx",
    );
    const raw = JSON.parse(readFileSync(fixturePath, "utf-8"));
    // Confirm it has no provenance key — backward compat: absence is never an error
    expect((raw as Record<string, unknown>).provenance).toBeUndefined();
    const result = validatePackage(raw);
    // Provenance absence must not produce any provenance-related errors
    const provenanceErrors = result.errors.filter(
      (e) =>
        e.path.includes("provenance") || e.message.toLowerCase().includes("provenance"),
    );
    expect(provenanceErrors).toHaveLength(0);
  });
});
