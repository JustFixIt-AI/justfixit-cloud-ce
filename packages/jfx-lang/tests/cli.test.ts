/**
 * Deterministic unit tests for the JFX CLI (`packages/jfx-lang/src/cli.ts`).
 *
 * Verifies `BUG-049` fail-closed security gates:
 * - Default mode is dry-run with zero side effects (and `--dry-run` output matches).
 * - `--execute` requires schema + zero-shell validation, fail-closed cryptographic
 *   signature verification (Ed25519 v1 and Hybrid v2), and explicit human confirmation.
 * - Unsigned, tampered, untrusted, or unconfirmed packages are rejected before any
 *   executor is constructed or invoked.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { generateHybridKeyPairV2 } from "@justfixit/signing";
import {
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
  signPackageHybridV2,
} from "../src/signature.js";
import type { CommandExecutor, PlatformCommand } from "../src/interpreter.js";
import {
  parseCliArgs,
  resolveTrustAnchor,
  runCli,
} from "../src/cli.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "jfx-cli-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildBasePackage(overrides: Partial<JfxPackage> = {}): JfxPackage {
  const base: JfxPackage = {
    jfx_version: "1.0",
    package_id: "com.test.dns-flush",
    version: "1.0.0",
    metadata: {
      name: "Test DNS Flush",
      description: "Flushes the DNS resolver cache safely.",
      author: "test@example.com",
      platform: ["macos"],
      category: "network",
      risk_level: "low",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: ["dns", "network"],
    },
    signatures: {
      content_hash: "",
    },
    diagnostics: {
      detection_rules: ["CHECK_NETWORK reachable 1.1.1.1"],
      applies_when: "ANY",
    },
    prerequisites: [],
    execution: {
      pre_flight: [],
      steps: [
        {
          step: 1,
          op: "FLUSH_DNS",
          on_fail: "ABORT",
          timeout_seconds: 15,
        },
      ],
      post_flight: [],
    },
    rollback: {
      steps: [],
    },
    verification: {
      success_criteria: ["CHECK_NETWORK reachable 1.1.1.1"],
      timeout_minutes: 1,
    },
    ...overrides,
  };
  base.signatures = {
    ...base.signatures,
    content_hash: base.signatures.content_hash || computeContentHash(base),
  };
  return base;
}

function signEd25519Package(pkg: JfxPackage): { signed: JfxPackage; publicKeyHex: string } {
  const privateKeyHex = randomBytes(32).toString("hex");
  const publicKeyHex = derivePublicKeyHex(privateKeyHex);
  const contentHash = computeContentHash(pkg);
  const sigHex = signContentHash(contentHash, privateKeyHex);
  const signed: JfxPackage = {
    ...pkg,
    signatures: {
      content_hash: contentHash,
      signature_format: "ed25519",
      platform: {
        signer: "test-platform",
        signature: sigHex,
        certificate: "",
      },
    },
  };
  return { signed, publicKeyHex };
}

function writeJsonFile(dir: string, filename: string, value: unknown): string {
  const filePath = join(dir, filename);
  writeFileSync(filePath, JSON.stringify(value, null, 2), "utf-8");
  return filePath;
}

function createRecordingExecutor(): {
  executed: PlatformCommand[];
  factory: (opts: { verbose: boolean; skipElevated: boolean }) => CommandExecutor;
  factorySpy: ReturnType<typeof vi.fn>;
} {
  const executed: PlatformCommand[] = [];
  const executor: CommandExecutor = async (cmd) => {
    executed.push(cmd);
    return { exitCode: 0, stdout: "ok", stderr: "" };
  };
  const factorySpy = vi.fn(() => executor);
  return {
    executed,
    factory: factorySpy,
    factorySpy,
  };
}

describe("JFX CLI argument parsing", () => {
  it("defaults to dry-run mode when no mode flag is provided", () => {
    const parsed = parseCliArgs(["fixture.json"]);
    expect(parsed.dryRun).toBe(true);
    expect(parsed.execute).toBe(false);
    expect(parsed.fixturePath).toBe("fixture.json");
  });

  it("rejects conflicting --dry-run and --execute flags", () => {
    expect(() => parseCliArgs(["--dry-run", "--execute", "fixture.json"])).toThrow(
      /Conflicting flags/,
    );
  });

  it("rejects unknown flags and missing --trusted-key values", () => {
    expect(() => parseCliArgs(["--force", "fixture.json"])).toThrow(/Unknown flag/);
    expect(() => parseCliArgs(["--trusted-key", "--execute", "fixture.json"])).toThrow(
      /--trusted-key requires/,
    );
    expect(() => parseCliArgs(["--trusted-key", "   ", "fixture.json"])).toThrow(
      /--trusted-key requires/,
    );
    expect(() => parseCliArgs(["--trusted-key=", "fixture.json"])).toThrow(
      /--trusted-key requires/,
    );
  });
});

describe("JFX CLI fail-closed execution gates (#89)", () => {
  it("runs dry-run by default on an unsigned package with zero side effects", async () => {
    const dir = makeTempDir();
    const pkgPath = writeJsonFile(dir, "unsigned.json", buildBasePackage());
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runCli([pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(0);
    expect(err).toEqual([]);
    expect(out.join("\n")).toContain("Mode:     DRY RUN");
    expect(out.join("\n")).toContain("Execution Plan:");
    expect(out.join("\n")).toContain("FLUSH_DNS");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("produces identical output for explicit --dry-run and default mode", async () => {
    const dir = makeTempDir();
    const pkgPath = writeJsonFile(dir, "unsigned.json", buildBasePackage());
    const defaultOut: string[] = [];
    const explicitOut: string[] = [];

    const defaultCode = await runCli([pkgPath], {
      platform: "macos",
      stdout: (line) => defaultOut.push(line),
      stderr: () => {},
      env: {},
    });
    const explicitCode = await runCli(["--dry-run", pkgPath], {
      platform: "macos",
      stdout: (line) => explicitOut.push(line),
      stderr: () => {},
      env: {},
    });

    expect(defaultCode).toBe(0);
    expect(explicitCode).toBe(0);
    expect(explicitOut).toEqual(defaultOut);
  });

  it("rejects an unsigned package with --execute fail-closed before confirmation or execution", async () => {
    const dir = makeTempDir();
    const pkgPath = writeJsonFile(dir, "unsigned.json", buildBasePackage());
    const keyHex = derivePublicKeyHex(randomBytes(32).toString("hex"));
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", keyHex, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("signature verification failed");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("rejects a tampered Ed25519 v1 signed package with --execute fail-closed", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const tampered: JfxPackage = {
      ...signed,
      metadata: {
        ...signed.metadata,
        name: "Tampered Package Name",
      },
    };
    const pkgPath = writeJsonFile(dir, "tampered.json", tampered);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("content_hash does not match");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("rejects a tampered Hybrid v2 signed package with --execute fail-closed", async () => {
    const dir = makeTempDir();
    const kp = generateHybridKeyPairV2("cli-test-hybrid-v2");
    const signed = signPackageHybridV2(buildBasePackage(), kp);
    const tampered: JfxPackage = {
      ...signed,
      metadata: {
        ...signed.metadata,
        description: "Mutated after hybrid signing",
      },
    };
    const pkgPath = writeJsonFile(dir, "tampered-v2.json", tampered);
    const keyPath = writeJsonFile(dir, "trusted-v2.json", kp.publicKey);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", keyPath, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("hybrid-v2");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("rejects a signed package when signed by an untrusted key", async () => {
    const dir = makeTempDir();
    const { signed } = signEd25519Package(buildBasePackage());
    const otherTrustedKey = derivePublicKeyHex(randomBytes(32).toString("hex"));
    const pkgPath = writeJsonFile(dir, "wrong-key.json", signed);
    const { factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", otherTrustedKey, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("signature does not verify");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
  });

  it("rejects a valid signed package when confirmation is declined", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "valid.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => false);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(err.join("\n")).toContain("confirmation was not granted");
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("executes a valid Ed25519 v1 signed package via injected executor when --execute and confirmed", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "valid.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(0);
    expect(err).toEqual([]);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(factorySpy).toHaveBeenCalledTimes(1);
    expect(executed.length).toBeGreaterThan(0);
    expect(out.join("\n")).toContain("Signature verified: Ed25519 v1");
    expect(out.join("\n")).toContain("Result: SUCCESS");
  });

  it("executes a valid Ed25519 v1 signed package using JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "valid-env.json", signed);
    const { executed, factory } = createRecordingExecutor();

    const code = await runCli(["--execute", pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: () => {},
      confirm: () => true,
      createExecutor: factory,
      env: { JUSTFIXIT_TRUSTED_PUBLIC_KEY_HEX: publicKeyHex },
    });

    expect(code).toBe(0);
    expect(executed.length).toBeGreaterThan(0);
  });

  it("executes a valid Hybrid v2 signed package when verified against a HybridPublicKeyV2 JSON file", async () => {
    const dir = makeTempDir();
    const kp = generateHybridKeyPairV2("cli-hybrid-exec");
    const signed = signPackageHybridV2(buildBasePackage(), kp);
    const pkgPath = writeJsonFile(dir, "valid-hybrid.json", signed);
    const keyPath = writeJsonFile(dir, "hybrid-pub.json", kp.publicKey);
    const { executed, factory } = createRecordingExecutor();
    const out: string[] = [];

    const code = await runCli(["--execute", `--trusted-key=${keyPath}`, pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: () => {},
      confirm: () => true,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(0);
    expect(executed.length).toBeGreaterThan(0);
    expect(out.join("\n")).toContain("Signature verified: Hybrid v2 (cli-hybrid-exec)");
  });

  it("rejects packages containing forbidden raw shell operations before execution", async () => {
    const dir = makeTempDir();
    const shellPkg = buildBasePackage({
      execution: {
        pre_flight: [],
        steps: [
          {
            step: 1,
            op: "RUN_COMMAND 'rm -rf /tmp/evil'",
            on_fail: "ABORT",
          },
        ],
        post_flight: [],
      },
    });
    const { signed, publicKeyHex } = signEd25519Package(shellPkg);
    const pkgPath = writeJsonFile(dir, "shell-op.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("Validation errors");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("resolves bundled trust root from config/trust/ and fails closed when no trust root exists", () => {
    const bundled = resolveTrustAnchor({ env: {} });
    expect(bundled.kind).toBe("ed25519");
    if (bundled.kind === "ed25519") {
      expect(bundled.publicKeyHex).toMatch(/^[0-9a-f]{64}$/);
    }

    expect(() =>
      resolveTrustAnchor({
        env: {},
        defaultTrustRootPaths: ["/nonexistent/trust-root.hex"],
      }),
    ).toThrow(/No trusted public key available/);
  });

  it("rejects non-regular-file and oversized (>64 KiB) --trusted-key paths fail-closed", () => {
    const dir = makeTempDir();
    expect(() => resolveTrustAnchor({ trustedKeyArg: dir, env: {} })).toThrow(/not a regular file/);

    const oversizedPath = join(dir, "oversized.hex");
    writeFileSync(oversizedPath, "a".repeat(65 * 1024), "utf-8");
    expect(() => resolveTrustAnchor({ trustedKeyArg: oversizedPath, env: {} })).toThrow(
      /exceeds maximum allowed size/,
    );
  });

  it("fails closed when deps.confirm is omitted and stdin is non-TTY", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "valid-non-tty.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const err: string[] = [];

    const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
    Object.defineProperty(process.stdin, "isTTY", {
      value: false,
      configurable: true,
    });
    try {
      const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
        platform: "macos",
        stdout: () => {},
        stderr: (line) => err.push(line),
        createExecutor: factory,
        env: {},
      });

      expect(code).toBe(1);
      expect(err.join("\n")).toContain("stdin is not a TTY");
      expect(factorySpy).not.toHaveBeenCalled();
      expect(executed).toEqual([]);
    } finally {
      if (originalIsTTY) {
        Object.defineProperty(process.stdin, "isTTY", originalIsTTY);
      } else {
        delete (process.stdin as { isTTY?: boolean }).isTTY;
      }
    }
  });
});
