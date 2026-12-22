import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import { validatePackage } from "../src/validator.js";
import type { JfxPackage } from "@justfixit/shared-types";

/** Minimal valid JFX package for testing. */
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
        {
          step: 1,
          op: "RESTART_SERVICE Spooler",
          on_fail: "ROLLBACK",
        },
      ],
      post_flight: [{ step: 1, op: "CHECK_SERVICE status Spooler", on_fail: "CONTINUE" }],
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
      timeout_minutes: 5,
    },
    ...overrides,
  } as JfxPackage;
}

describe("validatePackage", () => {
  it("passes for a valid package", () => {
    const result = validatePackage(makeValidPackage());
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("rejects null input", () => {
    const result = validatePackage(null);
    expect(result.valid).toBe(false);
  });

  it("rejects non-object input", () => {
    const result = validatePackage("not a package");
    expect(result.valid).toBe(false);
  });

  it("rejects missing required fields", () => {
    const result = validatePackage({});
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.message.includes("Required property"))).toBe(true);
  });

  it("rejects invalid jfx_version format", () => {
    const result = validatePackage(
      makeValidPackage({ jfx_version: "abc" } as unknown as Partial<JfxPackage>),
    );
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("jfx_version"))).toBe(
      true,
    );
  });

  it("rejects invalid package_id format", () => {
    const result = validatePackage(
      makeValidPackage({ package_id: "INVALID CAPS!" } as unknown as Partial<JfxPackage>),
    );
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("package_id"))).toBe(
      true,
    );
  });

  it("rejects invalid version format", () => {
    const result = validatePackage(
      makeValidPackage({ version: "1.0" } as unknown as Partial<JfxPackage>),
    );
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("version"))).toBe(true);
  });

  it("rejects invalid risk_level", () => {
    const pkg = makeValidPackage();
    (pkg.metadata as Record<string, unknown>).risk_level = "extreme";
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("rejects invalid platform values", () => {
    const pkg = makeValidPackage();
    (pkg.metadata as Record<string, unknown>).platform = ["android"];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("rejects steps with invalid operations", () => {
    const pkg = makeValidPackage();
    pkg.execution.steps = [
      {
        step: 1,
        op: "HACK_SYSTEM now",
        on_fail: "ABORT",
      },
    ];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.message.includes("Unknown operation")),
    ).toBe(true);
  });

  it("rejects steps with unsafe operations", () => {
    const pkg = makeValidPackage();
    pkg.execution.steps = [
      {
        step: 1,
        op: "DELETE_FILE /etc/shadow",
        on_fail: "ABORT",
      },
    ];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.message.includes("deny-list"))).toBe(
      true,
    );
  });

  it("rejects steps with wildcard deletion", () => {
    const pkg = makeValidPackage();
    pkg.execution.steps = [
      {
        step: 1,
        op: "DELETE_FILE C:\\temp\\*.tmp",
        on_fail: "ABORT",
      },
    ];
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("validates the full Office repair sample package", () => {
    const officeRepair = makeValidPackage({
      package_id: "com.microsoft.office-repair",
      metadata: {
        name: "Microsoft Office Repair",
        description: "Repairs common Microsoft Office issues",
        author: "Microsoft",
        platform: ["windows"],
        category: "software-repair",
        risk_level: "medium",
        estimated_time_minutes: 15,
        requires_reboot: true,
        tags: ["office", "repair", "microsoft"],
      },
      diagnostics: {
        detection_rules: [
          "CHECK_PROCESS running WINWORD.EXE",
          "CHECK_REGISTRY exists HKLM\\Software\\Microsoft\\Office",
        ],
        applies_when: "ANY",
      },
      prerequisites: [
        "CHECK_DISK space C: 5",
      ],
      execution: {
        pre_flight: [
          { step: 1, op: "CHECK_SERVICE status wuauserv", on_fail: "ABORT" },
        ],
        steps: [
          { step: 1, op: "KILL_PROCESS WINWORD.EXE", on_fail: "CONTINUE" },
          { step: 2, op: "KILL_PROCESS EXCEL.EXE", on_fail: "CONTINUE" },
          { step: 3, op: "REPAIR_PACKAGE MicrosoftOffice", on_fail: "ROLLBACK" },
          { step: 4, op: "RESTART_SERVICE ClickToRunSvc", on_fail: "LOG_WARNING" },
        ],
        post_flight: [
          { step: 1, op: "CHECK_SERVICE status ClickToRunSvc", on_fail: "CONTINUE" },
        ],
      },
      rollback: {
        steps: [
          { step: 1, op: "START_SERVICE ClickToRunSvc", on_fail: "LOG_WARNING" },
        ],
      },
      verification: {
        success_criteria: [
          "CHECK_SERVICE status ClickToRunSvc",
        ],
        timeout_minutes: 10,
      },
    } as unknown as Partial<JfxPackage>);

    const result = validatePackage(officeRepair);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("rejects additional properties at the top level", () => {
    const pkg = { ...makeValidPackage(), unknownField: "bad" };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.message.includes("Additional property")),
    ).toBe(true);
  });
});

// ─── VAL-01: signature integrity is a hard error, not a warning ──────
//
// Interpretation:
//   • No vendor/platform signature (only content_hash) → ALLOWED. The
//     package may still be submitted for server-side signing at ingest.
//   • A vendor/platform signature that is PRESENT but malformed (missing /
//     empty field, or a `signature` value that is not valid hex and so
//     could never cryptographically verify) → HARD ERROR (fail-closed).
//   • Missing signatures block / missing content_hash → HARD ERROR.
//
// Wire format is lowercase hex per docs/architecture/SIGNATURE_CONTRACT.md.
// Base64 values (containing `+` or `/`) are now rejected — hex only.
describe("validatePackage — signature integrity (VAL-01)", () => {
  it("allows a well-formed package with no vendor/platform signature (unsigned, eligible for server-side signing)", () => {
    const pkg = makeValidPackage();
    // Only content_hash present — no vendor/platform block.
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("passes for a structurally well-formed vendor signature (128-hex Ed25519 wire format)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "acme-corp",
      // 128-hex Ed25519 signature (wire format per SIGNATURE_CONTRACT.md)
      signature: "ab".repeat(64),
      certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("passes for a 128-hex signature using uppercase hex chars", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "acme-corp",
      signature: "AB".repeat(64),
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("HARD-rejects a vendor signature missing its signer field", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signature: "a".repeat(128),
      certificate: "cert",
    } as never;
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path.includes("signatures.vendor"))).toBe(
      true,
    );
  });

  it("HARD-rejects a vendor signature with an empty signature value", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "acme-corp",
      signature: "",
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("HARD-rejects a vendor signature whose value is not valid hex (tampered/garbage — can never verify)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "acme-corp",
      signature: "!!!not hex!!! @@@",
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.message.toLowerCase().includes("hex")),
    ).toBe(true);
  });

  it("HARD-rejects a vendor signature value that is base64 (contains + or /) — hex only", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "acme-corp",
      // base64 value with + and / characters — must be rejected now (hex only)
      signature: Buffer.from("a-valid-signature-payload").toString("base64"),
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.message.toLowerCase().includes("hex")),
    ).toBe(true);
  });

  it("HARD-rejects a platform signature whose value is not valid hex", () => {
    const pkg = makeValidPackage();
    pkg.signatures.platform = {
      signer: "justfixit.ai",
      signature: "###clearly-not-hex###",
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.path.includes("signatures.platform")),
    ).toBe(true);
  });

  it("HARD-rejects a platform signature whose value is base64 (not hex)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.platform = {
      signer: "justfixit.ai",
      // base64 value — must be rejected (hex only)
      signature: Buffer.from("platform-signature-payload").toString("base64"),
      certificate: "cert",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.message.toLowerCase().includes("hex")),
    ).toBe(true);
  });

  it("HARD-rejects a missing signatures block", () => {
    const pkg = makeValidPackage();
    delete (pkg as Record<string, unknown>).signatures;
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("HARD-rejects an empty content_hash", () => {
    const pkg = makeValidPackage();
    pkg.signatures.content_hash = "";
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
  });

  it("passes when optional reserved certificate is absent on vendor and platform signatures (#157)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "justfixit.ai",
      signature: "ab".repeat(64),
    };
    pkg.signatures.platform = {
      signer: "justfixit.ai",
      signature: "cd".repeat(64),
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("passes when optional reserved certificate is an empty string (#157)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "justfixit.ai",
      signature: "ab".repeat(64),
      certificate: "",
    };
    pkg.signatures.platform = {
      signer: "justfixit.ai",
      signature: "cd".repeat(64),
      certificate: "",
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("validates fixtures/packages/com.generic.macos-dns.flush.json with empty reserved certificates (#157)", () => {
    const fixtureUrl = new URL(
      "../../../fixtures/packages/com.generic.macos-dns.flush.json",
      import.meta.url,
    );
    const fixture = JSON.parse(readFileSync(fixtureUrl, "utf8")) as unknown;
    const result = validatePackage(fixture);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("HARD-rejects a non-string certificate value (#157)", () => {
    const pkg = makeValidPackage();
    pkg.signatures.vendor = {
      signer: "justfixit.ai",
      signature: "ab".repeat(64),
      certificate: 12345 as unknown as string,
    };
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(
      result.errors.some((e) => e.path.endsWith("signatures.vendor.certificate")),
    ).toBe(true);
  });
});

describe("validatePackage — metadata.license and signature block shape", () => {
  const withLicense = (license: unknown): JfxPackage => {
    const pkg = makeValidPackage();
    (pkg.metadata as unknown as Record<string, unknown>)["license"] = license;
    return pkg;
  };

  it("accepts the SPDX identifiers named by the catalog license policy", () => {
    for (const license of ["CC-BY-SA-4.0", "Apache-2.0"]) {
      const result = validatePackage(withLicense(license));
      expect(result.errors).toEqual([]);
      expect(result.valid).toBe(true);
    }
  });

  it("still accepts a package without metadata.license", () => {
    expect(validatePackage(makeValidPackage()).valid).toBe(true);
  });

  it("rejects an empty or non-SPDX-shaped metadata.license", () => {
    for (const license of ["", "CC BY-SA 4.0", 42]) {
      const result = validatePackage(withLicense(license));
      expect(result.valid).toBe(false);
      expect(result.errors.some((e) => e.path === "$.metadata.license")).toBe(true);
    }
  });

  it("rejects fields outside the signature contract (signer, signature, certificate) such as timestamp", () => {
    const result = validatePackage(
      makeValidPackage({
        signatures: {
          content_hash: "abc123",
          vendor: {
            signer: "local-dev",
            signature: "ab".repeat(64),
            timestamp: "2026-12-10T00:00:00.000Z",
          },
        },
      } as unknown as Partial<JfxPackage>),
    );
    expect(result.valid).toBe(false);
    expect(result.errors.some((e) => e.path === "$.signatures.vendor.timestamp")).toBe(true);
  });
});

describe("validatePackage — empty rollback", () => {
  const withSteps = (op: string): JfxPackage =>
    makeValidPackage({
      execution: { steps: [{ step: 1, op, on_fail: "ABORT" }] },
      rollback: { steps: [] },
    } as Partial<JfxPackage>);

  const emptyRollbackError = {
    path: "$.rollback.steps",
    message:
      "rollback steps must not be empty when the package contains a destructive operation (file, registry, software, system, STOP_SERVICE, DISABLE_SERVICE, or SET_DNS_SERVER)",
  };

  it("rejects an empty rollback when a step is destructive", () => {
    for (const op of [
      "DELETE_FILE '/tmp/justfixit-example.log'",
      "INSTALL_PACKAGE 'Example.Tool'",
      "STOP_SERVICE 'Spooler'",
    ]) {
      const result = validatePackage(withSteps(op));
      expect(result.valid).toBe(false);
      expect(result.errors).toContainEqual(emptyRollbackError);
    }
  });

  it("rejects an empty rollback when only pre_flight or post_flight is destructive", () => {
    for (const section of ["pre_flight", "post_flight"]) {
      const pkg = withSteps("GET_OS_VERSION");
      (pkg.execution as unknown as Record<string, unknown>)[section] = [
        { step: 1, op: "INSTALL_PACKAGE 'Example.Tool'", on_fail: "CONTINUE" },
      ];
      expect(validatePackage(pkg).errors).toContainEqual(emptyRollbackError);
    }
  });

  it("still accepts an empty rollback for read-only and self-recovering packages", () => {
    for (const op of ["GET_OS_VERSION", "FLUSH_DNS"]) {
      expect(validatePackage(withSteps(op)).errors).toEqual([]);
    }
  });

  it("the public authoring example declares a rollback step so it passes both validators", () => {
    const pkg = JSON.parse(
      readFileSync(
        new URL("../../../docs/public/examples/preview.jfx.json", import.meta.url),
        "utf8",
      ),
    );
    expect(validatePackage(pkg)).toEqual({ valid: true, errors: [] });
    expect(pkg.rollback.steps.length).toBeGreaterThan(0);
  });
});

describe("validatePackage — category enum and legacy step forms", () => {
  it("accepts every category the Rust validator recognises (26 categories)", () => {
    for (const category of [
      "software-repair",
      "system-update",
      "network",
      "disk",
      "storage",
      "performance",
      "driver",
      "security",
      "printer",
      "printing",
      "browser",
      "audio",
      "display",
      "apps",
      "application",
      "system",
      "software",
      "hardware",
      "gaming",
      "privacy",
      "power",
      "peripherals",
      "update",
      "updates",
      "maintenance",
      "other",
    ]) {
      const pkg = makeValidPackage();
      (pkg.metadata as unknown as Record<string, unknown>)["category"] = category;
      expect(validatePackage(pkg).errors, category).toEqual([]);
    }
  });

  it("still rejects a category outside the enum", () => {
    const pkg = makeValidPackage();
    (pkg.metadata as unknown as Record<string, unknown>)["category"] = "roblox";
    expect(validatePackage(pkg).errors.some((e) => e.path === "$.metadata.category")).toBe(true);
  });

  it("reports legacy `action` steps and string pre_flight entries with a clear message, without throwing", () => {
    const pkg = makeValidPackage({
      execution: {
        pre_flight: ["LOG 'starting'"],
        steps: [{ step: 1, action: "FLUSH_DNS", on_fail: "CONTINUE" }],
      },
    } as unknown as Partial<JfxPackage>);
    const result = validatePackage(pkg);
    expect(result.valid).toBe(false);
    expect(result.errors).toContainEqual({
      path: "$.execution.steps[0].op",
      message:
        'Step is missing required string property "op" (legacy "action" field is not supported)',
    });
    expect(result.errors).toContainEqual({
      path: "$.execution.pre_flight[0]",
      message:
        'Legacy string step is not supported; use an object with "step", "op" and "on_fail"',
    });
  });
});
