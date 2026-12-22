/**
 * Adversarial security & Rust-parity test suite for `@justfixit/jfx-lang`.
 *
 * Covers:
 *   1. `RUN_SYSTEM_TOOL` per-tool argv allowlists in `parseAndValidate` and
 *      `validatePackage`, plus `journalctl` forensic retention floors.
 *   2. Prefix-denied system roots, non-ASCII homoglyph paths, and `> 4096`
 *      character path length limits across file and registry operations.
 *   3. Rust-parity validator rules: `IF`/`VERIFY`/condition read-only checks,
 *      `argSchema` arity & pattern enforcement, `WAIT` `1..=3600` bounds,
 *      package-level `metadata.platform` scoping, `MAX_STEPS` /
 *      `MAX_OPERATION_LENGTH`, 6-value `on_fail` parity, structured
 *      `metadata.category` enum, and VAL-02 destructive rollback coverage.
 *   4. Security-critical service, process, and persistence/security registry
 *      denylists (including paired `cryptsvc` stop/start rules and
 *      `DELETE_REGISTRY` minimum 3-segment depth).
 *   5. RFC 8785 (JCS) canonicalization edge cases and fail-closed provenance
 *      validation (`worker_host` and non-allowlisted `generated_by` rejected).
 */

import { describe, it, expect } from "vitest";
import type { JfxPackage } from "@justfixit/shared-types";
import {
  MAX_OPERATION_LENGTH,
  MAX_PATH_LENGTH,
  MAX_STEPS,
  computeCanonicalPackageBytes,
  parseAndValidate,
  parseOperation,
  validateOperation,
  validatePackage,
} from "../src/index.js";
import { translateToWindows } from "../src/platform/windows.js";
import { translateToMacos } from "../src/platform/macos.js";
import { translateToLinux } from "../src/platform/linux.js";

function makePkg(overrides: {
  platform?: Array<"windows" | "macos" | "linux">;
  category?: string;
  steps?: Array<{ step: number; op: string; on_fail: string }>;
  rollbackSteps?: Array<{ step: number; op: string; on_fail: string }>;
  prerequisites?: string[];
  detectionRules?: string[];
  successCriteria?: string[];
  provenance?: Record<string, unknown>;
} = {}): JfxPackage {
  const base: Record<string, unknown> = {
    jfx_version: "1.0",
    package_id: "com.example.adversarial-test",
    version: "1.0.0",
    metadata: {
      name: "Adversarial Parity Test",
      description: "Synthetic test package for validator security gates",
      author: "test-author",
      platform: overrides.platform ?? ["windows"],
      category: overrides.category ?? "network",
      risk_level: "low",
      estimated_time_minutes: 2,
      requires_reboot: false,
      tags: ["test"],
    },
    signatures: {
      content_hash: "sha256:" + "a".repeat(64),
    },
    diagnostics: {
      detection_rules: overrides.detectionRules ?? ["CHECK_DNS resolves example.com"],
      applies_when: "ALL",
    },
    prerequisites: overrides.prerequisites ?? ["GET_OS_VERSION"],
    execution: {
      steps: overrides.steps ?? [{ step: 1, op: "FLUSH_DNS", on_fail: "CONTINUE" }],
    },
    rollback: {
      steps: overrides.rollbackSteps ?? [
        { step: 1, op: "LOG 'No rollback needed'", on_fail: "LOG_WARNING" },
      ],
    },
    verification: {
      success_criteria: overrides.successCriteria ?? ["CHECK_DNS resolves example.com"],
    },
  };
  if (overrides.provenance !== undefined) {
    base.provenance = overrides.provenance;
  }
  return base as unknown as JfxPackage;
}

describe("1. RUN_SYSTEM_TOOL per-tool argv allowlist & journalctl retention floor", () => {
  const adversarialToolOps: Array<[string, "windows" | "macos" | "linux"]> = [
    ["RUN_SYSTEM_TOOL 'diskutil' 'eraseDisk' 'APFS' 'x' 'disk0'", "macos"],
    ["RUN_SYSTEM_TOOL 'spctl' '--master-disable'", "macos"],
    ["RUN_SYSTEM_TOOL 'nvram' '-c'", "macos"],
    ["RUN_SYSTEM_TOOL 'netsh' 'advfirewall' 'set' 'allprofiles' 'state' 'off'", "windows"],
    ["RUN_SYSTEM_TOOL 'systemctl' 'mask' '--now' 'ssh.service'", "linux"],
    ["RUN_SYSTEM_TOOL 'tmutil' 'deletelocalsnapshots' '/'", "macos"],
    ["RUN_SYSTEM_TOOL 'dism' '/online' '/disable-feature' '/featurename:Windows-Defender'", "windows"],
    ["RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=1K'", "linux"],
    ["RUN_SYSTEM_TOOL 'diskutil' 'info' '$(id -u)'", "macos"],
  ];

  it("rejects all 9 adversarial RUN_SYSTEM_TOOL ops in both parseAndValidate and validatePackage", () => {
    for (const [opLine, platform] of adversarialToolOps) {
      const { validation } = parseAndValidate(opLine);
      expect(validation.valid, `parseAndValidate should reject: ${opLine}`).toBe(false);

      const pkg = makePkg({
        platform: [platform],
        steps: [{ step: 1, op: opLine, on_fail: "ABORT" }],
        rollbackSteps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }],
      });
      const pkgRes = validatePackage(pkg);
      expect(pkgRes.valid, `validatePackage should reject: ${opLine}`).toBe(false);
    }
  });

  it("enforces journalctl forensic retention floor (>= 7d, >= 100M, inline '=' only, no log-wiping flags)", () => {
    const blockedJournalctl = [
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=1K'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=99M'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-time=6d'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-time=12h'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-files=1'",
      "RUN_SYSTEM_TOOL 'journalctl' '--rotate'",
      "RUN_SYSTEM_TOOL 'journalctl' '--flush'",
      "RUN_SYSTEM_TOOL 'journalctl' '--relinquish-var'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size' '500M'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-time' '7d'",
    ];
    for (const line of blockedJournalctl) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }

    const allowedJournalctl = [
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-time=7d'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=100M'",
      "RUN_SYSTEM_TOOL 'journalctl' '--vacuum-size=500M'",
      "RUN_SYSTEM_TOOL 'journalctl' '-u' 'nginx' '-n' '50' '--no-pager'",
      "RUN_SYSTEM_TOOL 'journalctl' '--disk-usage'",
      "RUN_SYSTEM_TOOL 'journalctl' '-b' '-p' 'err' '--since' '2026-01-01'",
    ];
    for (const line of allowedJournalctl) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `should accept: ${line} (${validation.errors.join("; ")})`).toBe(true);
    }
  });

  it("blocks stopping or disabling critical services via RUN_SYSTEM_TOOL systemctl", () => {
    for (const line of [
      "RUN_SYSTEM_TOOL 'systemctl' 'stop' 'sshd.service'",
      "RUN_SYSTEM_TOOL 'systemctl' 'disable' 'firewalld'",
      "RUN_SYSTEM_TOOL 'systemctl' 'stop' 'auditd'",
    ]) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
  });
});

describe("2. Prefix-denied system roots, non-ASCII homoglyphs & path length", () => {
  it("blocks mutating file operations under prefix-denied system roots", () => {
    const blockedPaths = [
      "/usr/bin/sudo",
      "c:/WINDOWS/system32/drivers/etc/hosts",
      "C:\\Windows\\System32\\cmd.exe",
      "C:\\Program Files\\Vendor\\app.exe",
      "C:\\Program Files (x86)\\Vendor\\app.exe",
      "/bin/sh",
      "/sbin/mount",
      "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
      "/var/db/dslocal/nodes/Default/users/root.plist",
      "/private/var/db/sudo/ts",
      "/System/Volumes/Data/etc/shadow",
      "C:\\Windows\\System32\\config\\SAM::$DATA",
    ];
    for (const p of blockedPaths) {
      const { validation } = parseAndValidate(`DELETE_FILE '${p}'`);
      expect(validation.valid, `DELETE_FILE should reject: ${p}`).toBe(false);
    }
  });

  it("rejects non-ASCII homoglyph paths in file and registry operations", () => {
    // Cyrillic small letter 'е' (U+0435) replacing ASCII 'e'
    const cyrillicPath = "/\u0435tc/passwd";
    const cyrillicTmp = "/tmp/fil\u0435.txt";
    const cyrillicReg = "HKCU\\Softwar\u0435\\Example\\Key";

    expect(parseAndValidate(`DELETE_FILE '${cyrillicPath}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`DELETE_FILE '${cyrillicTmp}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`READ_FILE_CONTENT '${cyrillicTmp}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`CHECK_FILE exists '${cyrillicTmp}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`SET_REGISTRY '${cyrillicReg}' 'Val' '1'`).validation.valid).toBe(false);
    expect(parseAndValidate(`DELETE_REGISTRY '${cyrillicReg}'`).validation.valid).toBe(false);
  });

  it("rejects overlong paths exceeding 4096 characters", () => {
    const overlongFile = `/tmp/${"a".repeat(MAX_PATH_LENGTH)}`;
    const overlongReg = `HKCU\\Software\\${"a".repeat(MAX_PATH_LENGTH)}`;
    expect(parseAndValidate(`DELETE_FILE '${overlongFile}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`CHECK_FILE exists '${overlongFile}'`).validation.valid).toBe(false);
    expect(parseAndValidate(`DELETE_REGISTRY '${overlongReg}'`).validation.valid).toBe(false);
  });
});

describe("3. Full Rust-parity validator rules", () => {
  it("rejects mutating or non-read-only operations inside IF, VERIFY, prerequisites, diagnostics, and verification", () => {
    for (const line of [
      "IF DELETE_FILE '/tmp/x'",
      "VERIFY REBOOT",
      "IF RESTART_SERVICE Spooler",
      "VERIFY RUN_SYSTEM_TOOL 'sfc' '/scannow'",
      "IF SET_REGISTRY 'HKCU\\Software\\App' 'K' '1'",
    ]) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `should reject: ${line}`).toBe(false);
      expect(validation.errors.join(" ")).toMatch(/read-only/i);
    }

    // Valid read-only conditions pass
    for (const line of [
      "IF $flag == true",
      "IF $status != stopped",
      "VERIFY $ok",
      "IF CHECK_SERVICE status Spooler",
      "VERIFY CHECK_DNS resolves 'example.com' == true",
    ]) {
      const { validation } = parseAndValidate(line);
      expect(validation.valid, `should accept: ${line} (${validation.errors.join("; ")})`).toBe(true);
    }

    // Mutating op in prerequisites / detection_rules / success_criteria fails validatePackage
    expect(validatePackage(makePkg({ prerequisites: ["DELETE_FILE '/tmp/x'"] })).valid).toBe(false);
    expect(validatePackage(makePkg({ detectionRules: ["REBOOT"] })).valid).toBe(false);
    expect(validatePackage(makePkg({ successCriteria: ["FLUSH_DNS"] })).valid).toBe(false);
  });

  it("enforces argSchema arity and syntax patterns", () => {
    for (const line of [
      "REBOOT 0",
      "FLUSH_DNS 'x' 'y' 'z'",
      "CLEAR_TEMP_FILES extra",
      "DELETE_FILE",
      "DELETE_FILE /tmp/a /tmp/b",
      "COPY_FILE /tmp/a",
      "SET_REGISTRY HKCU\\Software\\App OnlyKey",
    ]) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
  });

  it("enforces WAIT duration bounds (1..=3600)", () => {
    for (const line of ["WAIT 0", "WAIT 3601", "WAIT 99999999", "WAIT -5", "WAIT abc"]) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
    for (const line of ["WAIT 1", "WAIT 30", "WAIT 3600"]) {
      expect(parseAndValidate(line).validation.valid, `should accept: ${line}`).toBe(true);
    }
  });

  it("wires package-level metadata.platform into operation and RUN_SYSTEM_TOOL validation", () => {
    // macOS package with Windows-only registry op -> rejected
    const macWithReg = makePkg({
      platform: ["macos"],
      steps: [{ step: 1, op: "SET_REGISTRY 'HKCU\\Software\\Test' 'Val' '1'", on_fail: "ABORT" }],
      rollbackSteps: [{ step: 1, op: "DELETE_REGISTRY 'HKCU\\Software\\Test'", on_fail: "LOG_WARNING" }],
    });
    expect(validatePackage(macWithReg).valid).toBe(false);

    // Linux package with Windows-only system tool -> rejected
    const linuxWithSfc = makePkg({
      platform: ["linux"],
      steps: [{ step: 1, op: "RUN_SYSTEM_TOOL 'sfc' '/scannow'", on_fail: "ABORT" }],
      rollbackSteps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }],
    });
    expect(validatePackage(linuxWithSfc).valid).toBe(false);

    // Multi-platform package containing Windows-only op -> rejected
    const multiWithWinOnly = makePkg({
      platform: ["windows", "macos"],
      steps: [{ step: 1, op: "CLEAR_PRINT_QUEUE", on_fail: "ABORT" }],
    });
    expect(validatePackage(multiWithWinOnly).valid).toBe(false);

    // Direct parseOperation / parseAndValidate with explicit platform parameter
    const direct = parseAndValidate("SET_REGISTRY 'HKCU\\Software\\Test' 'Val' '1'", "linux");
    expect(direct.operation.platform).toBe("linux");
    expect(direct.validation.valid).toBe(false);
  });

  it("enforces MAX_STEPS (10_000) and MAX_OPERATION_LENGTH (65_536)", () => {
    const oversizedOp = `LOG '${"a".repeat(MAX_OPERATION_LENGTH + 1)}'`;
    expect(() => parseOperation(oversizedOp)).toThrow(/maximum length/i);

    const tooManySteps = Array.from({ length: MAX_STEPS + 1 }, (_, i) => ({
      step: i + 1,
      op: "FLUSH_DNS",
      on_fail: "CONTINUE",
    }));
    const res = validatePackage(makePkg({ steps: tooManySteps }));
    expect(res.valid).toBe(false);
    expect(res.errors.some((e) => e.message.includes(String(MAX_STEPS)))).toBe(true);
  });

  it("supports 6-value on_fail parity including SKIP and rejects unknown values", () => {
    for (const onFail of ["CONTINUE", "ABORT", "ROLLBACK", "LOG_WARNING", "RETRY", "SKIP"]) {
      const res = validatePackage(
        makePkg({ steps: [{ step: 1, op: "FLUSH_DNS", on_fail: onFail }] }),
      );
      expect(res.valid, `on_fail=${onFail} should pass`).toBe(true);
    }
    const invalidRes = validatePackage(
      makePkg({ steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "IGNORE" }] }),
    );
    expect(invalidRes.valid).toBe(false);
  });

  it("accepts all structured catalog metadata.category values and rejects unknown categories", () => {
    const categories = [
      "network",
      "storage",
      "performance",
      "security",
      "audio",
      "display",
      "apps",
      "system",
      "software",
      "hardware",
      "gaming",
      "privacy",
      "power",
      "peripherals",
      "printing",
      "updates",
      "maintenance",
      "other",
    ];
    for (const category of categories) {
      expect(validatePackage(makePkg({ category })).valid, `category=${category}`).toBe(true);
    }
    expect(validatePackage(makePkg({ category: "nonexistent-category" })).valid).toBe(false);
  });

  it("enforces VAL-02 destructive rollback coverage (requiring restorative rollback for destructive ops, keeping KILL_PROCESS and idempotent scan/repair RUN_SYSTEM_TOOL non-destructive)", () => {
    const destructiveOps = [
      "DELETE_FILE 'C:\\Temp\\stale.tmp'",
      "SET_REGISTRY 'HKCU\\Software\\Example' 'Flag' '1'",
      "INSTALL_PACKAGE 'Mozilla.Firefox'",
      "RUN_SYSTEM_TOOL 'netsh' 'winsock' 'reset'",
      "RUN_SYSTEM_TOOL 'chkdsk' 'C:' '/f'",
      "RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /StartComponentCleanup'",
      "STOP_SERVICE 'Spooler'",
      "DISABLE_SERVICE 'SysMain'",
      "SET_DNS_SERVER 'Ethernet' '1.1.1.1'",
    ];

    for (const op of destructiveOps) {
      const logOnlyRes = validatePackage(
        makePkg({
          steps: [{ step: 1, op, on_fail: "ROLLBACK" }],
          rollbackSteps: [{ step: 1, op: "LOG 'not restorative'", on_fail: "LOG_WARNING" }],
        }),
      );
      expect(logOnlyRes.valid, `VAL-02 should reject LOG-only rollback for: ${op}`).toBe(false);
      expect(logOnlyRes.errors.some((e) => e.path === "$.rollback")).toBe(true);

      const restorativeRes = validatePackage(
        makePkg({
          steps: [{ step: 1, op, on_fail: "ROLLBACK" }],
          rollbackSteps: [{ step: 1, op: "START_SERVICE 'Spooler'", on_fail: "LOG_WARNING" }],
        }),
      );
      expect(
        restorativeRes.valid,
        `VAL-02 should accept restorative rollback for: ${op} (${restorativeRes.errors.map((e) => e.message).join("; ")})`,
      ).toBe(true);
    }

    // KILL_PROCESS, ephemeral DNS/cache flushes, and idempotent scan/repair RUN_SYSTEM_TOOL ops remain non-destructive for VAL-02
    const nonDestructiveOps = [
      "KILL_PROCESS 'chrome.exe'",
      "RUN_SYSTEM_TOOL 'sfc' '/scannow'",
      "RUN_SYSTEM_TOOL 'sfc' '/verifyonly'",
      "RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /CheckHealth'",
      "RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /ScanHealth'",
      "RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /RestoreHealth'",
      "RUN_SYSTEM_TOOL 'chkdsk' '/scan'",
      "RUN_SYSTEM_TOOL 'ipconfig' '/flushdns'",
    ];
    for (const op of nonDestructiveOps) {
      const res = validatePackage(
        makePkg({
          steps: [{ step: 1, op, on_fail: "CONTINUE" }],
          rollbackSteps: [{ step: 1, op: "LOG 'idempotent operation; no rollback needed'", on_fail: "LOG_WARNING" }],
        }),
      );
      expect(res.valid, `expected idempotent op '${op}' to pass VAL-02 with LOG rollback`).toBe(true);
    }
  });
});

describe("4. Security-critical service, process, and registry denylists", () => {
  it("blocks STOP_SERVICE and DISABLE_SERVICE on all unconditionally critical services", () => {
    const criticalServices = [
      "WinDefend",
      "mpssvc",
      "wscsvc",
      "SecurityHealthService",
      "SENSE",
      "bdefender",
      "SamSs",
      "lsass",
      "EventLog",
      "RpcSs",
      "DcomLaunch",
      "PlugPlay",
      "LSM",
      "TrustedInstaller",
      "com.apple.endpointsecurity",
      "com.apple.securityd",
      "com.apple.trustd",
      "sshd",
      "sshd.service",
      "systemd-journald",
      "auditd",
      "firewalld",
      "ufw",
      "apparmor",
    ];
    for (const svc of criticalServices) {
      expect(parseAndValidate(`STOP_SERVICE '${svc}'`).validation.valid, `STOP ${svc}`).toBe(false);
      expect(parseAndValidate(`DISABLE_SERVICE '${svc}'`).validation.valid, `DISABLE ${svc}`).toBe(false);
    }
  });

  it("unconditionally blocks DISABLE_SERVICE cryptsvc and allows STOP_SERVICE cryptsvc ONLY when paired in both execution and rollback", () => {
    // Standalone STOP_SERVICE / DISABLE_SERVICE cryptsvc -> rejected
    expect(parseAndValidate("STOP_SERVICE 'cryptsvc'").validation.valid).toBe(false);
    expect(parseAndValidate("DISABLE_SERVICE 'cryptsvc'").validation.valid).toBe(false);

    // Package with DISABLE_SERVICE cryptsvc even with ENABLE_SERVICE -> rejected
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "DISABLE_SERVICE 'cryptsvc'", on_fail: "ABORT" },
            { step: 2, op: "ENABLE_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
          ],
          rollbackSteps: [{ step: 1, op: "ENABLE_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" }],
        }),
      ).valid,
    ).toBe(false);

    // Package with STOP_SERVICE cryptsvc missing START in rollback -> rejected
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "STOP_SERVICE 'cryptSvc'", on_fail: "ABORT" },
            { step: 2, op: "START_SERVICE 'cryptSvc'", on_fail: "CONTINUE" },
          ],
          rollbackSteps: [{ step: 1, op: "START_SERVICE 'wuauserv'", on_fail: "LOG_WARNING" }],
        }),
      ).valid,
    ).toBe(false);

    // Package with STOP_SERVICE cryptsvc paired with START in BOTH execution and rollback -> accepted
    const pairedRes = validatePackage(
      makePkg({
        steps: [
          { step: 1, op: "STOP_SERVICE 'cryptSvc'", on_fail: "ABORT" },
          { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
        ],
        rollbackSteps: [{ step: 1, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" }],
      }),
    );
    expect(pairedRes.valid, pairedRes.errors.map((e) => e.message).join("; ")).toBe(true);
  });

  it("blocks KILL_PROCESS and STOP_PROCESS on all security-critical processes (with or without .exe)", () => {
    const criticalProcs = [
      "csrss",
      "CSRSS.EXE",
      "lsass.exe",
      "smss",
      "wininit.exe",
      "winlogon",
      "services.exe",
      "svchost.exe",
      "System",
      "ntoskrnl.exe",
      "MsMpEng.exe",
      "NisSrv.exe",
      "SecurityHealthService.exe",
      "launchd",
      "kernel_task",
      "WindowServer",
      "securityd",
      "systemd",
      "init",
      "sshd",
      "auditd",
    ];
    for (const proc of criticalProcs) {
      expect(parseAndValidate(`KILL_PROCESS '${proc}'`).validation.valid, `KILL ${proc}`).toBe(false);
      expect(parseAndValidate(`STOP_PROCESS '${proc}'`).validation.valid, `STOP ${proc}`).toBe(false);
    }
  });

  it("blocks SET_REGISTRY and DELETE_REGISTRY on persistence and security-critical keys", () => {
    const blockedKeys = [
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServices",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe",
      "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows\\AppInit_DLLs",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
      "HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend",
      "HKLM\\SYSTEM\\CurrentControlSet\\Services\\mpssvc",
      "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SecurityHealthService",
      "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
      "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA",
      "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\ConsentPromptBehaviorAdmin",
      "HKLM\\SAM\\Domains\\Account",
      "HKLM\\SECURITY\\Policy\\Secrets",
      "HKLM\\BCD00000000\\Objects",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
      "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal",
    ];
    for (const key of blockedKeys) {
      expect(
        parseAndValidate(`SET_REGISTRY '${key}' 'Evil' '1'`).validation.valid,
        `SET_REGISTRY should block: ${key}`,
      ).toBe(false);
      expect(
        parseAndValidate(`DELETE_REGISTRY '${key}'`).validation.valid,
        `DELETE_REGISTRY should block: ${key}`,
      ).toBe(false);
    }

    // AppInit_DLLs and EnableLUA passed as the value name are also blocked
    expect(
      parseAndValidate(
        "SET_REGISTRY 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows' 'AppInit_DLLs' 'evil.dll'",
      ).validation.valid,
    ).toBe(false);
    expect(
      parseAndValidate(
        "SET_REGISTRY 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' 'EnableLUA' '0'",
      ).validation.valid,
    ).toBe(false);
    // Benign Policies\System value remains allowed
    expect(
      parseAndValidate(
        "SET_REGISTRY 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' 'VerboseStatus' '1'",
      ).validation.valid,
    ).toBe(true);
  });

  it("enforces DELETE_REGISTRY minimum path depth >= 3 segments (HIVE\\Sub1\\Sub2)", () => {
    for (const shallow of ["HKLM\\SYSTEM", "HKLM\\SOFTWARE", "HKCU\\Software", "HKCR\\Classes"]) {
      expect(
        parseAndValidate(`DELETE_REGISTRY '${shallow}'`).validation.valid,
        `DELETE_REGISTRY should block shallow key: ${shallow}`,
      ).toBe(false);
    }
    expect(parseAndValidate("DELETE_REGISTRY 'HKCU\\Software\\MyApp'").validation.valid).toBe(true);
    expect(
      validateOperation({ type: "DELETE_REGISTRY", args: ["HKLM\\SYSTEM\\ControlSet001\\SafeSubkey"] })
        .valid,
    ).toBe(true);
  });
});

describe("5. JCS canonicalization and provenance fail-closed gates", () => {
  it("enforces RFC 8785 UTF-16 key ordering and rejects unsafe integers and lone surrogates", () => {
    expect(
      computeCanonicalPackageBytes({ "\ud800\udc00": 1, "\uffff": 2, a: 3 }).toString("utf8"),
    ).toBe('{"a":3,"\ud800\udc00":1,"\uffff":2}');
    expect(() => computeCanonicalPackageBytes('{"n":9007199254740993}')).toThrow(/unsafe integer/i);
    expect(() => computeCanonicalPackageBytes({ s: "\ud800" })).toThrow(/lone UTF-16 surrogate/i);
  });

  it("rejects worker_host and unknown provenance sources while accepting pipeline and human", () => {
    expect(
      validatePackage(makePkg({ provenance: { generated_by: "pipeline", task_id: "t-1" } })).valid,
    ).toBe(true);
    expect(validatePackage(makePkg({ provenance: { generated_by: "human" } })).valid).toBe(true);
    expect(
      validatePackage(
        makePkg({ provenance: { generated_by: "pipeline", worker_host: "internal-node" } }),
      ).valid,
    ).toBe(false);
    expect(validatePackage(makePkg({ provenance: { generated_by: "legacy" } })).valid).toBe(false);
  });
});

describe("6. Hardened regression checks (cryptsvc ordering/IF, registry slashes/blank segs, ADS/drive-relative/chained APFS, chained THEN, J2 parity)", () => {
  it("blocks cryptsvc ordering bypasses, IF-gated START bypasses, and rollback STOP_SERVICE cryptsvc", () => {
    // Bypass 1: START before STOP (leaves cryptsvc stopped at end of execution)
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "START_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
            { step: 2, op: "STOP_SERVICE 'cryptsvc'", on_fail: "ABORT" },
          ],
          rollbackSteps: [{ step: 1, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" }],
        }),
      ).valid,
    ).toBe(false);

    // Bypass 2: START inside IF block (conditional restart does not guarantee recovery)
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "STOP_SERVICE 'cryptsvc'", on_fail: "ABORT" },
            { step: 2, op: "IF $should_restart == true", on_fail: "CONTINUE" },
            { step: 3, op: "START_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
            { step: 4, op: "END_IF", on_fail: "CONTINUE" },
          ],
          rollbackSteps: [{ step: 1, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" }],
        }),
      ).valid,
    ).toBe(false);

    // Bypass 3: rollback START inside IF block
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "STOP_SERVICE 'cryptsvc'", on_fail: "ABORT" },
            { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
          ],
          rollbackSteps: [
            { step: 1, op: "IF $x == true", on_fail: "CONTINUE" },
            { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" },
            { step: 3, op: "END_IF", on_fail: "CONTINUE" },
          ],
        }),
      ).valid,
    ).toBe(false);

    // Bypass 4: rollback itself attempts STOP_SERVICE cryptsvc
    expect(
      validatePackage(
        makePkg({
          steps: [
            { step: 1, op: "STOP_SERVICE 'cryptsvc'", on_fail: "ABORT" },
            { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "CONTINUE" },
          ],
          rollbackSteps: [
            { step: 1, op: "STOP_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" },
            { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" },
          ],
        }),
      ).valid,
    ).toBe(false);
  });

  it("blocks registry forward-slash, double-slash, mixed-slash, and whitespace-segment bypasses", () => {
    const bypassOps = [
      "READ_REGISTRY 'HKLM\\SAM/Domains'",
      "SET_REGISTRY 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion/\\Run' 'Evil' '1'",
      "SET_REGISTRY 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion//Run' 'Evil' '1'",
      "DELETE_REGISTRY 'HKLM\\ \\SYSTEM'",
      "SET_REGISTRY 'HKCU\\Software\\ \\Test' 'Val' '1'",
    ];
    for (const line of bypassOps) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
  });

  it("blocks non-drive ADS/trailing-dot paths, drive-relative Windows paths, chained APFS /System/Volumes/Data, and non-C/UNC Windows roots", () => {
    const blockedOps = [
      "READ_FILE_CONTENT 'secret.pem::$DATA'",
      "READ_FILE_CONTENT '/tmp/secret.pem::$DATA'",
      "READ_FILE_CONTENT 'id_rsa.'",
      "DELETE_FILE 'C:Windows\\System32\\cmd.exe'",
      "DELETE_FILE 'D:\\Windows\\System32\\cmd.exe'",
      "DELETE_FILE 'E:\\Program Files\\Vendor\\app.exe'",
      "DELETE_FILE '\\\\server\\c$\\Windows\\System32\\cmd.exe'",
      "CHECK_FILE exists '/System/Volumes/Data/private/etc/shadow'",
      "CHECK_FILE exists '/System/Volumes/Data/Users/alice/.ssh/known_hosts'",
    ];
    for (const line of blockedOps) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
  });

  it("blocks chained THEN mutating commands in IF/VERIFY condition RHS", () => {
    const chainedOps = [
      "IF CHECK_SERVICE status Spooler == running THEN DELETE_FILE '/etc/passwd'",
      "IF $x == true THEN DELETE_FILE '/etc/passwd'",
      "VERIFY CHECK_SERVICE status Spooler == 'running' THEN REBOOT",
      "IF GET_OS_VERSION in ['macos-15'] THEN DELETE_FILE '/etc/passwd'",
      "IF GET_OS_VERSION in ['macos-15' DELETE_FILE '/etc/passwd']",
    ];
    for (const line of chainedOps) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
  });

  it("enforces systemd .target blocking, expanded critical services/processes across parser and all translators, and pinned tmutil args", () => {
    // Systemd .target units blocked on mutating systemctl & typed Linux service ops
    for (const line of [
      "RUN_SYSTEM_TOOL 'systemctl' 'start' 'poweroff.target'",
      "RUN_SYSTEM_TOOL 'systemctl' 'restart' 'reboot.target'",
      "RUN_SYSTEM_TOOL 'systemctl' 'enable' 'rescue.target'",
      "START_SERVICE 'poweroff.target'",
      "RESTART_SERVICE 'reboot.target'",
      "ENABLE_SERVICE 'emergency.target'",
    ]) {
      expect(parseAndValidate(line).validation.valid, `should reject: ${line}`).toBe(false);
    }
    expect(() => translateToLinux({ type: "START_SERVICE", args: ["poweroff.target"] })).toThrow();
    expect(() => translateToLinux({ type: "RESTART_SERVICE", args: ["reboot.target"] })).toThrow();
    expect(() => translateToLinux({ type: "ENABLE_SERVICE", args: ["rescue.target"] })).toThrow();

    // Expanded critical services blocked in parser and all 3 translators
    for (const svc of ["justfixit-agent", "justfixit-helper", "iptables", "nftables", "dbus"]) {
      expect(parseAndValidate(`STOP_SERVICE '${svc}'`).validation.valid).toBe(false);
      expect(parseAndValidate(`DISABLE_SERVICE '${svc}'`).validation.valid).toBe(false);
      expect(() => translateToLinux({ type: "STOP_SERVICE", args: [svc] })).toThrow();
      expect(() => translateToMacos({ type: "DISABLE_SERVICE", args: [svc] })).toThrow();
      expect(() => translateToWindows({ type: "STOP_SERVICE", args: [svc] })).toThrow();
    }

    // Critical processes blocked in all 3 translators for both KILL_PROCESS and STOP_PROCESS
    expect(() => translateToWindows({ type: "KILL_PROCESS", args: ["lsass.exe"] })).toThrow();
    expect(() => translateToWindows({ type: "STOP_PROCESS", args: ["MsMpEng.exe"] })).toThrow();
    expect(() => translateToMacos({ type: "KILL_PROCESS", args: ["launchd"] })).toThrow();
    expect(() => translateToMacos({ type: "STOP_PROCESS", args: ["securityd"] })).toThrow();
    expect(() => translateToLinux({ type: "KILL_PROCESS", args: ["systemd"] })).toThrow();
    expect(() => translateToLinux({ type: "STOP_PROCESS", args: ["sshd"] })).toThrow();

    // Unpaired cryptsvc stop blocked in Windows translator unless explicitly paired
    expect(() => translateToWindows({ type: "STOP_SERVICE", args: ["cryptsvc"] })).toThrow();
    expect(() =>
      translateToWindows({ type: "STOP_SERVICE", args: ["cryptsvc"] }, { allowPairedCryptsvcStop: true }),
    ).not.toThrow();
    expect(() => translateToWindows({ type: "DISABLE_SERVICE", args: ["cryptsvc"] })).toThrow();

    // Pinned tmutil trailing arguments
    for (const badTmutil of [
      "RUN_SYSTEM_TOOL 'tmutil' 'status' '--extra'",
      "RUN_SYSTEM_TOOL 'tmutil' 'localsnapshot' '/tmp'",
      "RUN_SYSTEM_TOOL 'tmutil' 'stopbackup' 'now'",
      "RUN_SYSTEM_TOOL 'tmutil' 'listlocalsnapshots' '/etc'",
      "RUN_SYSTEM_TOOL 'tmutil' 'listlocalsnapshots' '/' 'extra'",
      "RUN_SYSTEM_TOOL 'tmutil' 'startbackup' '--destination' '/tmp/evil'",
      "RUN_SYSTEM_TOOL 'tmutil' 'startbackup' '--auto' '--auto'",
    ]) {
      expect(parseAndValidate(badTmutil).validation.valid, `should reject: ${badTmutil}`).toBe(false);
    }
    for (const goodTmutil of [
      "RUN_SYSTEM_TOOL 'tmutil' 'status'",
      "RUN_SYSTEM_TOOL 'tmutil' 'localsnapshot'",
      "RUN_SYSTEM_TOOL 'tmutil' 'stopbackup'",
      "RUN_SYSTEM_TOOL 'tmutil' 'listlocalsnapshots' '/'",
      "RUN_SYSTEM_TOOL 'tmutil' 'listlocalsnapshots' '/Volumes/Macintosh HD'",
      "RUN_SYSTEM_TOOL 'tmutil' 'startbackup' '--auto' '--block'",
    ]) {
      expect(parseAndValidate(goodTmutil).validation.valid, `should accept: ${goodTmutil}`).toBe(true);
    }
  });
});
