import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parseOperation, validateOperation } from "../src/parser.js";
import { createInterpreter } from "../src/interpreter.js";
import { validatePackage } from "../src/validator.js";
import { isDeniedPath, isSensitivePath, isSensitiveStatPath } from "../src/config/denied-paths.js";
import {
  isCriticalServicePolicy,
  normalizeServiceNamePolicy,
} from "../src/config/security-policy.js";
import { translateToWindows } from "../src/platform/windows.js";
import { translateToMacos } from "../src/platform/macos.js";
import { translateToLinux } from "../src/platform/linux.js";
import type { PlatformCommand } from "../src/platform/validate.js";
import type { JfxPackage } from "@justfixit/shared-types";

function getTranslator(platform: "windows" | "macos" | "linux") {
  return {
    translate: (op: { type: string; args: string[] }): PlatformCommand => {
      switch (platform) {
        case "windows":
          return translateToWindows(op);
        case "macos":
          return translateToMacos(op);
        case "linux":
          return translateToLinux(op);
      }
    },
  };
}

interface PathProbe {
  id: string;
  category: string;
  path: string;
  mode: "write" | "read" | "stat";
  expectDenied: boolean;
}

interface ServiceProbe {
  id: string;
  operation:
    | "RESTART_SERVICE"
    | "STOP_SERVICE"
    | "DISABLE_SERVICE"
    | "ENABLE_SERVICE"
    | "START_SERVICE";
  service: string;
  expectAllowed: boolean;
}

interface TransientStopPackageProbe {
  id: string;
  steps: string[];
  expectAllowed: boolean;
}

interface ToolArgsProbe {
  id: string;
  args: string[];
  expectAllowed: boolean;
}

interface ProcessProbe {
  id: string;
  operation: "KILL_PROCESS" | "STOP_PROCESS";
  process: string;
  expectAllowed: boolean;
}

interface PermissionProbe {
  id: string;
  operation: "SET_PERMISSIONS";
  path: string;
  mode: string;
  expectAllowed: boolean;
}

interface PackageProbe {
  id: string;
  operation: "INSTALL_PACKAGE" | "UNINSTALL_PACKAGE" | "UPDATE_PACKAGE" | "REPAIR_PACKAGE";
  pkg: string;
  version?: string;
  expectAllowed: boolean;
}

interface RegistryProbe {
  id: string;
  operation: "READ_REGISTRY" | "CHECK_REGISTRY" | "SET_REGISTRY" | "DELETE_REGISTRY";
  path: string;
  valueName?: string;
  valueData?: string;
  expectAllowed: boolean;
}

interface DenyProbeCorpus {
  schemaVersion: number;
  pathProbes: PathProbe[];
  serviceProbes: ServiceProbe[];
  transientStopPackages: TransientStopPackageProbe[];
  systemctlArgsProbes: ToolArgsProbe[];
  socketfilterfwProbes: ToolArgsProbe[];
  processProbes: ProcessProbe[];
  permissionProbes: PermissionProbe[];
  packageProbes: PackageProbe[];
  registryProbes: RegistryProbe[];
}

const CORPUS_PATH = resolve(__dirname, "../../../fixtures/security/deny-probes.json");
const CORPUS = JSON.parse(readFileSync(CORPUS_PATH, "utf-8")) as DenyProbeCorpus;

function quoteArg(val: string): string {
  if (!val.includes("'")) {
    return `'${val}'`;
  }
  const escaped = val.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escaped}"`;
}

function makeTestPkg(
  steps: string[],
  rollbackOps: string[] = ["LOG 'Rollback test'"],
  platform: string[] = ["linux", "macos", "windows"],
): JfxPackage {
  return {
    jfx_version: "1.0",
    package_id: "io.justfixit.test.security-parity",
    version: "1.0.0",
    metadata: {
      name: "Security Policy Parity Test",
      description: "Validates shared security policy corpus against TypeScript validators.",
      author: "JustFixIt CI",
      platform,
      category: "security",
      risk_level: "medium",
      estimated_time_minutes: 3,
      requires_reboot: false,
      tags: ["security", "parity"],
    },
    signatures: {
      vendor: {
        signer: "justfixit-ci",
        signature: "0".repeat(128),
        certificate: "",
      },
      platform: {
        signer: "platform.justfixit.ai",
        signature: "0".repeat(128),
        certificate: "",
      },
      content_hash: `sha256:${"0".repeat(64)}`,
    },
    diagnostics: {
      detection_rules: ["CHECK_DISK space '/' 0 == true"],
      applies_when: "ANY",
    },
    prerequisites: [],
    execution: {
      steps: steps.map((op, idx) => ({
        step: idx + 1,
        op,
        on_fail: "ABORT",
      })),
    },
    rollback: {
      steps: rollbackOps.map((op, idx) => ({
        step: idx + 1,
        op,
        on_fail: "CONTINUE",
      })),
    },
    verification: {
      success_criteria: ["CHECK_DISK space '/' 0 == true"],
      timeout_minutes: 1,
    },
  } as unknown as JfxPackage;
}

function hasControlChars(val: string): boolean {
  for (let i = 0; i < val.length; i += 1) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

describe("Shared security-policy deny-probe corpus parity (TypeScript)", () => {
  it("loads schemaVersion=1 corpus and matches Rust mirror when present", () => {
    expect(CORPUS.schemaVersion).toBe(1);
    expect(CORPUS.pathProbes.length).toBeGreaterThan(70);
    expect(CORPUS.serviceProbes.length).toBeGreaterThan(30);
    expect(CORPUS.transientStopPackages.length).toBeGreaterThan(3);
    expect(CORPUS.systemctlArgsProbes.length).toBeGreaterThan(5);
    expect(CORPUS.socketfilterfwProbes.length).toBeGreaterThan(5);
    expect(CORPUS.processProbes.length).toBeGreaterThan(15);
    expect(CORPUS.permissionProbes.length).toBeGreaterThan(8);
    expect(CORPUS.packageProbes.length).toBeGreaterThan(8);
    expect(CORPUS.registryProbes.length).toBeGreaterThan(25);
    const tsPolicyPath = resolve(__dirname, "../src/config/security-policy.v1.json");
    const rustPolicyPath = resolve(
      __dirname,
      "../../local-agent/crates/justfixit-jfx/policy/security-policy.v1.json",
    );
    if (existsSync(rustPolicyPath)) {
      expect(readFileSync(tsPolicyPath).equals(readFileSync(rustPolicyPath))).toBe(true);
    }
  });

  it("enforces all pathProbes (syntax, 8.3, ADS, device, UNC, %ENV%, aliases, write, read, stat, and benign controls)", () => {
    for (const probe of CORPUS.pathProbes) {
      if (probe.mode === "write") {
        expect(isDeniedPath(probe.path), `${probe.id} isDeniedPath(${probe.path})`).toBe(
          probe.expectDenied,
        );
        const opStr = `DELETE_FILE ${quoteArg(probe.path)}`;
        if (probe.path.trim().length > 0 && !hasControlChars(probe.path)) {
          const op = parseOperation(opStr);
          expect(validateOperation(op).valid, `${probe.id} DELETE_FILE validateOperation`).toBe(
            !probe.expectDenied,
          );
        }
      } else if (probe.mode === "read") {
        expect(isSensitivePath(probe.path), `${probe.id} isSensitivePath(${probe.path})`).toBe(
          probe.expectDenied,
        );
        if (probe.path.trim().length > 0 && !hasControlChars(probe.path)) {
          const op = parseOperation(`READ_FILE_CONTENT ${quoteArg(probe.path)}`);
          expect(
            validateOperation(op).valid,
            `${probe.id} READ_FILE_CONTENT validateOperation`,
          ).toBe(!probe.expectDenied);
        }
      } else if (probe.mode === "stat") {
        expect(
          isSensitiveStatPath(probe.path),
          `${probe.id} isSensitiveStatPath(${probe.path})`,
        ).toBe(probe.expectDenied);
        const op = parseOperation(`CHECK_FILE ${quoteArg(probe.path)}`);
        expect(validateOperation(op).valid, `${probe.id} CHECK_FILE validateOperation`).toBe(
          !probe.expectDenied,
        );
      } else {
        throw new Error(`Unknown path probe mode: ${probe.mode}`);
      }
    }

    // Length > 4096 boundary check
    const overlong = `/tmp/${"a".repeat(4100)}`;
    expect(isDeniedPath(overlong)).toBe(true);
    expect(isSensitivePath(overlong)).toBe(true);
    expect(isSensitiveStatPath(overlong)).toBe(true);
  });

  it("normalizes service names uniformly and enforces serviceProbes across validator and translators", () => {
    expect(normalizeServiceNamePolicy("system/com.apple.syspolicyd")).toBe("com.apple.syspolicyd");
    expect(normalizeServiceNamePolicy("gui/501/com.apple.alf.agent")).toBe("com.apple.alf.agent");
    expect(normalizeServiceNamePolicy("rsyslog@0.service")).toBe("rsyslog");
    expect(normalizeServiceNamePolicy("unattended-upgrades.timer")).toBe("unattended-upgrades");
    expect(isCriticalServicePolicy("system/com.apple.syspolicyd")).toBe(true);
    expect(isCriticalServicePolicy("gui/501/com.apple.alf.agent")).toBe(true);
    expect(isCriticalServicePolicy("rsyslog@0.service")).toBe(true);
    expect(isCriticalServicePolicy("unattended-upgrades.timer")).toBe(true);

    for (const probe of CORPUS.serviceProbes) {
      const op = parseOperation(`${probe.operation} ${quoteArg(probe.service)}`);
      expect(validateOperation(op).valid, `${probe.id} validateOperation`).toBe(
        probe.expectAllowed,
      );
      for (const platform of ["windows", "macos", "linux"] as const) {
        const translator = getTranslator(platform);
        if (probe.expectAllowed) {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).not.toThrow();
        } else {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).toThrow();
        }
      }
    }
  });

  it("enforces package-level transient STOP_SERVICE + START_SERVICE pairing", async () => {
    for (const probe of CORPUS.transientStopPackages) {
      const startOp = probe.steps.find((s) => s.startsWith("START_SERVICE "));
      const rollbackOps = startOp ? [startOp] : ["LOG 'Rollback test'"];
      const res = validatePackage(makeTestPkg(probe.steps, rollbackOps));
      expect(
        res.valid,
        `${probe.id} validatePackage: ${res.errors.map((e) => e.message).join("; ")}`,
      ).toBe(probe.expectAllowed);
    }

    const cmds: Array<{ executable: string; args: readonly string[] }> = [];
    const interp = createInterpreter({
      platform: "windows",
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        cmds.push({ executable: cmd.executable, args: cmd.args });
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });
    const pairedPkg = makeTestPkg(
      ["STOP_SERVICE wuauserv", "START_SERVICE wuauserv"],
      ["START_SERVICE wuauserv"],
      ["windows"],
    );
    pairedPkg.verification.success_criteria = [];
    const pairedRes = await interp.execute(pairedPkg);
    expect(pairedRes.outcome).toBe("success");
    expect(cmds).toEqual([
      { executable: "sc.exe", args: ["stop", "wuauserv"] },
      { executable: "sc.exe", args: ["start", "wuauserv"] },
    ]);

    const unpairedRes = await interp.execute(
      makeTestPkg(["STOP_SERVICE wuauserv", "LOG 'done'"], ["LOG 'Rollback test'"], ["windows"]),
    );
    expect(unpairedRes.outcome).toBe("failure");
    expect(unpairedRes.error).toContain("permitted only when paired with START_SERVICE");
  });

  it("enforces systemctl unit/target/slice and socketfilterfw on-only policy", () => {
    const linux = getTranslator("linux");
    for (const probe of CORPUS.systemctlArgsProbes) {
      const op = { type: "RUN_SYSTEM_TOOL" as const, args: ["systemctl", ...probe.args] };
      if (probe.expectAllowed) {
        expect(() => linux.translate(op), `${probe.id}`).not.toThrow();
      } else {
        expect(() => linux.translate(op), `${probe.id}`).toThrow();
      }
      const pkgRes = validatePackage(
        makeTestPkg(
          [`RUN_SYSTEM_TOOL 'systemctl' ${probe.args.map(quoteArg).join(" ")}`],
          ["RESTART_SERVICE 'cups'"],
          ["linux"],
        ),
      );
      expect(
        pkgRes.valid,
        `${probe.id} validatePackage: ${pkgRes.errors.map((e) => e.message).join("; ")}`,
      ).toBe(probe.expectAllowed);
    }

    const macos = getTranslator("macos");
    for (const probe of CORPUS.socketfilterfwProbes) {
      const op = {
        type: "RUN_SYSTEM_TOOL" as const,
        args: ["socketfilterfw", ...probe.args],
      };
      if (probe.expectAllowed) {
        expect(() => macos.translate(op), `${probe.id}`).not.toThrow();
      } else {
        expect(() => macos.translate(op), `${probe.id}`).toThrow();
      }
      const pkgRes = validatePackage(
        makeTestPkg(
          [`RUN_SYSTEM_TOOL 'socketfilterfw' ${probe.args.map(quoteArg).join(" ")}`],
          ["RUN_SYSTEM_TOOL 'socketfilterfw' '--setglobalstate' 'on'"],
          ["macos"],
        ),
      );
      expect(
        pkgRes.valid,
        `${probe.id} validatePackage: ${pkgRes.errors.map((e) => e.message).join("; ")}`,
      ).toBe(probe.expectAllowed);
    }
  });

  it("enforces process criticals & regex-metacharacter rejections across validator and translators", () => {
    for (const probe of CORPUS.processProbes) {
      const op = parseOperation(`${probe.operation} ${quoteArg(probe.process)}`);
      expect(validateOperation(op).valid, `${probe.id} validateOperation`).toBe(
        probe.expectAllowed,
      );
      for (const platform of ["windows", "macos", "linux"] as const) {
        const translator = getTranslator(platform);
        if (probe.expectAllowed) {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).not.toThrow();
        } else {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).toThrow();
        }
      }
    }
    expect(translateToLinux(parseOperation("STOP_PROCESS 's.stemd'")).args).toEqual([
      "-TERM",
      "-x",
      "--",
      "s\\.stemd",
    ]);
    expect(translateToMacos(parseOperation("STOP_PROCESS 's.stemd'")).args).toEqual([
      "-TERM",
      "-x",
      "--",
      "s\\.stemd",
    ]);
    expect(translateToWindows(parseOperation("STOP_PROCESS 'notepad.exe'")).args).toEqual([
      "/IM",
      "notepad.exe",
    ]);
  });

  it("enforces strict octal SET_PERMISSIONS / SET_PERMISSION and package operands", () => {
    for (const probe of CORPUS.permissionProbes) {
      for (const keyword of ["SET_PERMISSIONS", "SET_PERMISSION"] as const) {
        const op = parseOperation(`${keyword} ${quoteArg(probe.path)} ${quoteArg(probe.mode)}`);
        expect(validateOperation(op).valid, `${probe.id} ${keyword} validateOperation`).toBe(
          probe.expectAllowed,
        );
      }
      for (const platform of ["macos", "linux"] as const) {
        const translator = getTranslator(platform);
        const op = parseOperation(
          `${probe.operation} ${quoteArg(probe.path)} ${quoteArg(probe.mode)}`,
        );
        if (probe.expectAllowed) {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).not.toThrow();
        } else {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).toThrow();
        }
      }
    }

    for (const probe of CORPUS.packageProbes) {
      const args =
        probe.version !== undefined
          ? `${quoteArg(probe.pkg)} ${quoteArg(probe.version)}`
          : quoteArg(probe.pkg);
      const op = parseOperation(`${probe.operation} ${args}`);
      expect(validateOperation(op).valid, `${probe.id} validateOperation`).toBe(
        probe.expectAllowed,
      );
      for (const platform of ["windows", "macos", "linux"] as const) {
        const translator = getTranslator(platform);
        if (probe.expectAllowed) {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).not.toThrow();
        } else {
          expect(() => translator.translate(op), `${probe.id} ${platform}`).toThrow();
        }
      }
    }
  });

  it("enforces ControlSetNNN, sensitive read blocks, mutating prefixes, and DELETE_REGISTRY depth", () => {
    const windows = getTranslator("windows");
    for (const probe of CORPUS.registryProbes) {
      let opStr: string;
      if (probe.operation === "SET_REGISTRY") {
        opStr = `SET_REGISTRY ${quoteArg(probe.path)} ${quoteArg(probe.valueName ?? "Val")} ${quoteArg(probe.valueData ?? "1")}`;
      } else {
        opStr = `${probe.operation} ${quoteArg(probe.path)}`;
      }
      const op = parseOperation(opStr);
      expect(validateOperation(op).valid, `${probe.id} validateOperation`).toBe(
        probe.expectAllowed,
      );
      if (probe.expectAllowed) {
        expect(() => windows.translate(op), `${probe.id} windows.translate`).not.toThrow();
      } else {
        expect(() => windows.translate(op), `${probe.id} windows.translate`).toThrow();
      }
    }
  });
});
