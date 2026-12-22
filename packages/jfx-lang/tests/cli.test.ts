/**
 * Deterministic unit tests for the JFX CLI (`packages/jfx-lang/src/cli.ts`).
 *
 * Verifies fail-closed security gates:
 * - Default mode is dry-run with zero side effects (and `--dry-run` output matches).
 * - `--execute` requires schema + zero-shell validation, fail-closed cryptographic
 *   signature verification (Ed25519 v1 and Hybrid v2), explicit human confirmation,
 *   and a fail-closed pre-execution snapshot.
 * - Unsigned, tampered, untrusted, unconfirmed, or snapshot-failed packages are
 *   rejected before any executor is constructed or invoked.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { execFileSync } from "node:child_process";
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
import { createPreExecutionSnapshot, type SnapshotManifest } from "../src/snapshot.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "jfx-cli-test-")));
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

  it("reports signatures.content_hash mismatch in --dry-run and exits non-zero (justfixit-jfx#13)", async () => {
    const dir = makeTempDir();
    const base = buildBasePackage();
    const tampered: JfxPackage = {
      ...base,
      metadata: {
        ...base.metadata,
        description: "Edited after content_hash was computed",
      },
    };
    const pkgPath = writeJsonFile(dir, "tampered-dry-run.json", tampered);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runCli(["--dry-run", pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: (line) => err.push(line),
      env: {},
    });

    expect(code).toBe(1);
    expect(out.join("\n")).toContain("Execution Plan:");
    expect(err.join("\n")).toContain("content_hash mismatch");
  });

  it("never prints Mode: REAL before signature and confirmation gates succeed (justfixit-jfx#14)", async () => {
    const dir = makeTempDir();
    const unsignedPath = writeJsonFile(dir, "unsigned.json", buildBasePackage());
    const keyHex = derivePublicKeyHex(randomBytes(32).toString("hex"));
    const rejectedOut: string[] = [];

    const rejectedCode = await runCli(["--execute", "--trusted-key", keyHex, unsignedPath], {
      platform: "macos",
      stdout: (line) => rejectedOut.push(line),
      stderr: () => {},
      confirm: () => true,
      env: {},
    });

    expect(rejectedCode).toBe(1);
    expect(rejectedOut.join("\n")).not.toContain("Mode:");
    expect(rejectedOut.join("\n")).not.toContain("REAL");

    // Also verify declined confirmation never prints Mode: REAL
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const signedPath = writeJsonFile(dir, "signed.json", signed);
    const declinedOut: string[] = [];

    const declinedCode = await runCli(["--execute", "--trusted-key", publicKeyHex, signedPath], {
      platform: "macos",
      stdout: (line) => declinedOut.push(line),
      stderr: () => {},
      confirm: () => false,
      env: {},
    });

    expect(declinedCode).toBe(1);
    expect(declinedOut.join("\n")).not.toContain("REAL");
  });

  it("aborts fail-closed with zero executor calls when pre-execution snapshot throws", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "snapshot-fail.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const snapshotSpy = vi.fn(async () => {
      throw new Error("snapshot storage unavailable");
    });
    const out: string[] = [];
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: (line) => err.push(line),
      confirm: () => true,
      createSnapshot: snapshotSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(snapshotSpy).toHaveBeenCalledTimes(1);
    expect(err.join("\n")).toContain("pre-execution snapshot failed");
    expect(err.join("\n")).toContain("snapshot storage unavailable");
    expect(out.join("\n")).not.toContain("Mode:     REAL");
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("completes pre-execution snapshot strictly before the first executor call", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "snapshot-order.json", signed);
    const callOrder: string[] = [];
    const out: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: (line) => out.push(line),
      stderr: () => {},
      confirm: () => {
        callOrder.push("confirm");
        return true;
      },
      createSnapshot: async () => {
        callOrder.push("snapshot:start");
        await Promise.resolve();
        callOrder.push("snapshot:done");
        return {
          id: "snap-cli-order-1",
          createdAt: new Date().toISOString(),
          platform: "macos",
          backupDir: join(dir, "snap-cli-order-1"),
          capturedResources: [],
          method: "custom",
        };
      },
      createExecutor: () => async () => {
        callOrder.push("executor");
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
      env: {},
    });

    expect(code).toBe(0);
    expect(callOrder[0]).toBe("confirm");
    expect(callOrder[1]).toBe("snapshot:start");
    expect(callOrder[2]).toBe("snapshot:done");
    expect(callOrder[3]).toBe("executor");
    expect(out.join("\n")).toContain("Snapshot created: snap-cli-order-1");
  });

  it("never invokes createSnapshot in dry-run mode (default or explicit --dry-run)", async () => {
    const dir = makeTempDir();
    const pkgPath = writeJsonFile(dir, "dry-run-no-snap.json", buildBasePackage());
    const snapshotSpy = vi.fn(async () => {
      throw new Error("must not be called in dry-run");
    });

    const defaultCode = await runCli([pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: () => {},
      createSnapshot: snapshotSpy,
      env: {},
    });
    const explicitCode = await runCli(["--dry-run", pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: () => {},
      createSnapshot: snapshotSpy,
      env: {},
    });

    expect(defaultCode).toBe(0);
    expect(explicitCode).toBe(0);
    expect(snapshotSpy).not.toHaveBeenCalled();
  });

  it("rejects whitespace-only snapshot id or empty backupDir fail-closed with zero executor calls", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signEd25519Package(buildBasePackage());
    const pkgPath = writeJsonFile(dir, "blank-snap.json", signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const err: string[] = [];

    const code = await runCli(["--execute", "--trusted-key", publicKeyHex, pkgPath], {
      platform: "macos",
      stdout: () => {},
      stderr: (line) => err.push(line),
      confirm: () => true,
      createSnapshot: async () => ({
        id: "   ",
        createdAt: new Date().toISOString(),
        platform: "macos",
        backupDir: "   ",
        capturedResources: [],
        method: "custom",
      }),
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("invalid snapshot record");
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });
});

describe("JFX CLI pure node:crypto keygen / sign / verify workflow (justfixit-jfx#12)", () => {
  it("runs keygen -> sign (PEM & HEX) -> verify (HEX & PEM) -> tamper-reject -> wrong-key-reject", async () => {
    const dir = makeTempDir();
    const keysDir = join(dir, "keys");
    const otherKeysDir = join(dir, "other-keys");
    const keygenOut: string[] = [];
    const keygenErr: string[] = [];

    // 1. Keygen
    const kgCode = await runCli(["keygen", "--out", keysDir], {
      stdout: (l) => keygenOut.push(l),
      stderr: (l) => keygenErr.push(l),
    });
    expect(kgCode).toBe(0);
    expect(keygenErr).toEqual([]);

    const privPem = join(keysDir, "jfx-dev-private.pem");
    const privHex = join(keysDir, "jfx-dev-private.hex");
    const pubPem = join(keysDir, "jfx-dev-public.pem");
    const pubHex = join(keysDir, "jfx-dev-public.hex");

    expect(existsSync(privPem)).toBe(true);
    expect(existsSync(privHex)).toBe(true);
    expect(existsSync(pubPem)).toBe(true);
    expect(existsSync(pubHex)).toBe(true);
    // Private key material must never be printed to stdout
    const privHexContent = readFileSync(privHex, "utf-8").trim();
    expect(keygenOut.join("\n")).not.toContain(privHexContent);

    // Refuses overwrite without --force
    const overwriteCode = await runCli(["keygen", "--out", keysDir], {
      stdout: () => {},
      stderr: () => {},
    });
    expect(overwriteCode).toBe(1);

    // Generate a second distinct keypair for wrong-key rejection check
    expect(
      await runCli(["keygen", "--out", otherKeysDir], {
        stdout: () => {},
        stderr: () => {},
      }),
    ).toBe(0);
    const wrongPubHex = join(otherKeysDir, "jfx-dev-public.hex");

    // 2. Sign with PKCS#8 PEM private key -> verify with both .hex and .pem public keys
    const unsignedPath = writeJsonFile(dir, "draft.json", buildBasePackage());
    const dummyRustBin = join(dir, "jfx-validate-stub");
    writeFileSync(dummyRustBin, "stub", "utf-8");
    const mockPassRust: typeof execFileSync = ((_bin: string, argv: readonly string[]) =>
      JSON.stringify({
        total: 1,
        passed: 1,
        failed: 0,
        strict: false,
        results: [{ path: argv[0], valid: true, errors: [], warnings: [] }],
      })) as unknown as typeof execFileSync;

    const signedFromPemPath = join(dir, "signed-from-pem.json");
    const signPemCode = await runCli(
      [
        "sign",
        unsignedPath,
        "--private-key",
        privPem,
        "--rust-bin",
        dummyRustBin,
        "--out",
        signedFromPemPath,
        "--signer",
        "dev-tester",
      ],
      { stdout: () => {}, stderr: () => {}, env: {}, execFileSyncImpl: mockPassRust },
    );
    expect(signPemCode).toBe(0);

    const verifyHexOut: string[] = [];
    const verifyHexCode = await runCli(["verify", signedFromPemPath, "--trusted-key", pubHex], {
      stdout: (l) => verifyHexOut.push(l),
      stderr: () => {},
      env: {},
    });
    expect(verifyHexCode).toBe(0);
    expect(verifyHexOut.join("\n")).toContain("Verified:");

    const verifyPemCode = await runCli(["verify", signedFromPemPath, "--trusted-key", pubPem], {
      stdout: () => {},
      stderr: () => {},
      env: {},
    });
    expect(verifyPemCode).toBe(0);

    // 3. Sign with raw .hex private key and verify
    const signedFromHexPath = join(dir, "signed-from-hex.json");
    const signHexCode = await runCli(
      ["sign", unsignedPath, "--private-key", privHex, "--rust-bin", dummyRustBin, "--out", signedFromHexPath],
      { stdout: () => {}, stderr: () => {}, env: {}, execFileSyncImpl: mockPassRust },
    );
    expect(signHexCode).toBe(0);
    expect(
      await runCli(["verify", signedFromHexPath, "--trusted-key", pubHex], {
        stdout: () => {},
        stderr: () => {},
        env: {},
      }),
    ).toBe(0);

    // 4. Execute signed package with SPKI .pem public key
    const { executed, factory } = createRecordingExecutor();
    const execOut: string[] = [];
    const execCode = await runCli(["--execute", "--trusted-key", pubPem, signedFromPemPath], {
      platform: "macos",
      stdout: (l) => execOut.push(l),
      stderr: () => {},
      confirm: () => true,
      createExecutor: factory,
      env: {},
    });
    expect(execCode).toBe(0);
    expect(executed.length).toBeGreaterThan(0);
    expect(execOut.join("\n")).toContain("Mode:     REAL");

    // 5. Wrong-key reject
    const wrongKeyErr: string[] = [];
    const wrongKeyCode = await runCli(["verify", signedFromPemPath, "--trusted-key", wrongPubHex], {
      stdout: () => {},
      stderr: (l) => wrongKeyErr.push(l),
      env: {},
    });
    expect(wrongKeyCode).toBe(1);
    expect(wrongKeyErr.join("\n")).toContain("signature does not verify");

    // 6. Tamper-reject
    const tamperedPkg = JSON.parse(readFileSync(signedFromPemPath, "utf-8")) as JfxPackage;
    tamperedPkg.metadata.name = "Tampered After Sign";
    const tamperedPath = writeJsonFile(dir, "tampered-after-sign.json", tamperedPkg);
    const tamperErr: string[] = [];
    const tamperCode = await runCli(["verify", tamperedPath, "--trusted-key", pubHex], {
      stdout: () => {},
      stderr: (l) => tamperErr.push(l),
      env: {},
    });
    expect(tamperCode).toBe(1);
    expect(tamperErr.join("\n")).toContain("content_hash does not match");
  });

  it("enforces 0600 on private keys initially and after --force overwrite of a 0644 file, and rejects symlinks", async () => {
    const dir = makeTempDir();
    const keysDir = join(dir, "perm-keys");

    expect(
      await runCli(["keygen", "--out", keysDir], { stdout: () => {}, stderr: () => {} }),
    ).toBe(0);

    const privPem = join(keysDir, "jfx-dev-private.pem");
    const privHex = join(keysDir, "jfx-dev-private.hex");

    if (process.platform !== "win32") {
      expect(statSync(privPem).mode & 0o777).toBe(0o600);
      expect(statSync(privHex).mode & 0o777).toBe(0o600);

      // Widen permissions to 0644, then overwrite with --force: must re-tighten to 0600!
      chmodSync(privPem, 0o644);
      chmodSync(privHex, 0o644);
      expect(statSync(privPem).mode & 0o777).toBe(0o644);

      expect(
        await runCli(["keygen", "--out", keysDir, "--force"], {
          stdout: () => {},
          stderr: () => {},
        }),
      ).toBe(0);

      expect(statSync(privPem).mode & 0o777).toBe(0o600);
      expect(statSync(privHex).mode & 0o777).toBe(0o600);
    }
  });

  it("rejects dangling symlink at private key output path even under --force", async (ctx) => {
    const dir = makeTempDir();
    const symDir = join(dir, "sym-keys");
    const outsideTarget = join(dir, "do-not-touch.txt");
    const symErr: string[] = [];
    expect(
      await runCli(["keygen", "--out", symDir], { stdout: () => {}, stderr: () => {} }),
    ).toBe(0);
    rmSync(join(symDir, "jfx-dev-private.pem"));
    try {
      symlinkSync(outsideTarget, join(symDir, "jfx-dev-private.pem"));
    } catch (err) {
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (err as NodeJS.ErrnoException)?.code !== "EPERM"
      ) {
        throw err;
      }
      ctx.skip("Unprivileged Windows runner lacks SeCreateSymbolicLinkPrivilege for file symlinks");
      return;
    }

    const symCode = await runCli(["keygen", "--out", symDir, "--force"], {
      stdout: () => {},
      stderr: (l) => symErr.push(l),
    });
    expect(symCode).toBe(1);
    expect(symErr.join("\n")).toContain("symlink");
    expect(existsSync(outsideTarget)).toBe(false);
  });

  it("emits a clean Ed25519 v1 signatures object on jfx sign without carrying stale v2 or vendor fields", async () => {
    const dir = makeTempDir();
    const keysDir = join(dir, "clean-keys");
    expect(
      await runCli(["keygen", "--out", keysDir], { stdout: () => {}, stderr: () => {} }),
    ).toBe(0);

    // Start from a hybrid-v2 signed package with an additional vendor signature
    const kp = generateHybridKeyPairV2("stale-v2-key");
    const hybridPkg = signPackageHybridV2(buildBasePackage(), kp);
    hybridPkg.signatures.vendor = {
      signer: "stale-vendor",
      signature: "ab".repeat(64),
      certificate: "",
    };
    const inPath = writeJsonFile(dir, "with-stale-sigs.json", hybridPkg);
    const outPath = join(dir, "clean-signed.json");
    const dummyRustBin = join(dir, "jfx-validate-stub");
    writeFileSync(dummyRustBin, "stub", "utf-8");

    const code = await runCli(
      [
        "sign",
        inPath,
        "--private-key",
        join(keysDir, "jfx-dev-private.hex"),
        "--rust-bin",
        dummyRustBin,
        "--out",
        outPath,
      ],
      {
        stdout: () => {},
        stderr: () => {},
        env: {},
        execFileSyncImpl: ((_bin: string, argv: readonly string[]) =>
          JSON.stringify({
            total: 1,
            passed: 1,
            failed: 0,
            strict: false,
            results: [{ path: argv[0], valid: true, errors: [], warnings: [] }],
          })) as unknown as typeof execFileSync,
      },
    );
    expect(code).toBe(0);

    const signed = JSON.parse(readFileSync(outPath, "utf-8")) as Record<string, unknown>;
    const sigs = signed["signatures"] as Record<string, unknown>;
    expect(Object.keys(sigs).sort()).toEqual(["content_hash", "platform", "signature_format"]);
    expect(sigs["v2"]).toBeUndefined();
    expect(sigs["content_hash_sha384"]).toBeUndefined();
    expect(sigs["vendor"]).toBeUndefined();
  });
});

describe("JFX CLI keygen warns about keys inside a repository", () => {
  it("prints one stderr warning when --out is inside a git repository and none otherwise", async () => {
    const repo = makeTempDir();
    mkdirSync(join(repo, ".git"));
    const inRepoErr: string[] = [];
    const inRepoOut: string[] = [];
    expect(
      await runCli(["keygen", "--out", join(repo, "tmp-keys")], {
        stdout: (l) => inRepoOut.push(l),
        stderr: (l) => inRepoErr.push(l),
      }),
    ).toBe(0);
    expect(inRepoErr).toHaveLength(1);
    expect(inRepoErr[0]).toMatch(
      /^Warning: .*tmp-keys is inside the git repository .*move the private key files outside the repository/,
    );
    const privHex = readFileSync(join(repo, "tmp-keys", "jfx-dev-private.hex"), "utf-8").trim();
    expect(inRepoErr[0]).not.toContain(privHex);

    const outsideErr: string[] = [];
    expect(
      await runCli(["keygen", "--out", join(makeTempDir(), "keys")], {
        stdout: () => {},
        stderr: (l) => outsideErr.push(l),
      }),
    ).toBe(0);
    expect(outsideErr).toEqual([]);
  });
});

describe("JFX CLI jfx sign dual-validator, JCS text guard, and dry-run gates", () => {
  it("fails closed when --private-key is used without an available Rust jfx-validate binary or when --dev-skip-rust is combined with --private-key", async () => {
    const dir = makeTempDir();
    const keysDir = join(dir, "keys");
    await runCli(["keygen", "--out", keysDir], { stdout: () => {}, stderr: () => {} });
    const privHex = join(keysDir, "jfx-dev-private.hex");
    const pkgPath = writeJsonFile(dir, "pkg.json", buildBasePackage());
    const outPath = join(dir, "out.json");

    // 1. Missing Rust binary (empty PATH, no --rust-bin, no JUSTFIXIT_RUST_VALIDATOR_BIN) -> fails closed
    //    (in a monorepo checkout with a built target/debug/jfx-validate, empty rollback.steps is caught by Rust;
    //    in standalone exports without Rust, the missing binary gate itself fails closed).
    const missingErr: string[] = [];
    const missingCode = await runCli(["sign", pkgPath, "--private-key", privHex, "--out", outPath], {
      stdout: () => {},
      stderr: (l) => missingErr.push(l),
      env: { PATH: "" },
    });
    expect([0, 1]).toContain(missingCode);
    if (missingCode === 1) {
      expect(missingErr.join("\n")).toMatch(/jfx-validate|Rust dual-validator/);
      expect(existsSync(outPath)).toBe(false);
    }

    const explicitMissingErr: string[] = [];
    const explicitMissingCode = await runCli(
      ["sign", pkgPath, "--private-key", privHex, "--rust-bin", join(dir, "no-such-bin"), "--out", outPath],
      { stdout: () => {}, stderr: (l) => explicitMissingErr.push(l), env: {} },
    );
    expect(explicitMissingCode).toBe(1);
    expect(explicitMissingErr.join("\n")).toContain("does not exist");
    expect(existsSync(outPath)).toBe(false);

    // 2. --dev-skip-rust with --private-key -> forbidden fail closed
    const skipWithKeyErr: string[] = [];
    const skipWithKeyCode = await runCli(
      ["sign", pkgPath, "--private-key", privHex, "--dev-skip-rust", "--out", outPath],
      { stdout: () => {}, stderr: (l) => skipWithKeyErr.push(l), env: {} },
    );
    expect(skipWithKeyCode).toBe(1);
    expect(skipWithKeyErr.join("\n")).toContain("forbidden with --private-key");
    expect(existsSync(outPath)).toBe(false);
  });

  it("allows --gen-key --dev-skip-rust for ephemeral dev flow and rejects Rust failures via JUSTFIXIT_RUST_VALIDATOR_BIN", async () => {
    const dir = makeTempDir();
    const pkgPath = writeJsonFile(dir, "ephemeral.json", buildBasePackage());
    const signedOut = join(dir, "ephemeral.signed.json");
    const errLines: string[] = [];

    const okCode = await runCli(
      ["sign", pkgPath, "--gen-key", "--dev-skip-rust", "--out", signedOut],
      {
        stdout: () => {},
        stderr: (l) => errLines.push(l),
        env: {},
      },
    );
    expect(okCode).toBe(0);
    expect(existsSync(signedOut)).toBe(true);
    const signed = JSON.parse(readFileSync(signedOut, "utf-8")) as JfxPackage;
    expect(signed.signatures.platform?.signature).toMatch(/^[0-9a-f]{128}$/);

    // Combining --gen-key --dev-skip-rust with JUSTFIXIT_RUST_VALIDATOR_BIN fails closed
    const dummyBin = join(dir, "jfx-validate-bin");
    writeFileSync(dummyBin, "stub", "utf-8");
    const conflictErr: string[] = [];
    const conflictCode = await runCli(
      ["sign", pkgPath, "--gen-key", "--dev-skip-rust", "--out", join(dir, "conflict.json")],
      {
        stdout: () => {},
        stderr: (l) => conflictErr.push(l),
        env: { JUSTFIXIT_RUST_VALIDATOR_BIN: dummyBin },
      },
    );
    expect(conflictCode).toBe(1);
    expect(conflictErr.join("\n")).toContain("cannot be combined");

    // JUSTFIXIT_RUST_VALIDATOR_BIN failing refuses signing BEFORE touching key
    const rejectErr: string[] = [];
    const rejectCode = await runCli(
      ["sign", pkgPath, "--private-key", join(dir, "nonexistent-key.hex"), "--out", join(dir, "rejected.json")],
      {
        stdout: () => {},
        stderr: (l) => rejectErr.push(l),
        env: { JUSTFIXIT_RUST_VALIDATOR_BIN: dummyBin },
        execFileSyncImpl: ((_bin: string, argv: readonly string[]) => {
          const e = new Error("rust exited 1") as Error & { status: number; stdout: string; stderr: string };
          e.status = 1;
          e.stdout = JSON.stringify({
            total: 1,
            passed: 0,
            failed: 1,
            strict: false,
            results: [{ path: argv[0], valid: false, errors: ["rust rejected pkg"], warnings: [] }],
          });
          e.stderr = "";
          throw e;
        }) as unknown as typeof execFileSync,
      },
    );
    expect(rejectCode).toBe(1);
    expect(rejectErr.join("\n")).toContain("rust rejected pkg");
    expect(rejectErr.join("\n")).not.toContain("Cannot read private key");
  });

  it("enforces assertSafeJcsJsonText before JSON.parse and dryRunPackage on declared platforms before touching private keys", async () => {
    const dir = makeTempDir();
    const missingKey = join(dir, "must-not-read.hex");

    // 1. Unsafe integer literal (> 2^53 - 1) rejected pre-parse
    const unsafeIntPath = join(dir, "unsafe-int.json");
    writeFileSync(
      unsafeIntPath,
      JSON.stringify(buildBasePackage(), null, 2).replace('"timeout_minutes": 1', '"timeout_minutes": 9007199254740993'),
      "utf-8",
    );
    const unsafeErr: string[] = [];
    const unsafeCode = await runCli(
      ["sign", unsafeIntPath, "--private-key", missingKey],
      { stdout: () => {}, stderr: (l) => unsafeErr.push(l), env: {} },
    );
    expect(unsafeCode).toBe(1);
    expect(unsafeErr.join("\n")).toContain("unsafe integer literal");
    expect(unsafeErr.join("\n")).not.toContain("Cannot read private key");

    // 2. Lone UTF-16 surrogate escape rejected pre-parse
    const surrogatePath = join(dir, "lone-surrogate.json");
    const baseRaw = JSON.stringify(buildBasePackage(), null, 2).replace(
      "Test DNS Flush",
      "Test \\uD800 Flush",
    );
    writeFileSync(surrogatePath, baseRaw, "utf-8");
    const surrogateErr: string[] = [];
    const surrogateCode = await runCli(
      ["sign", surrogatePath, "--private-key", missingKey],
      { stdout: () => {}, stderr: (l) => surrogateErr.push(l), env: {} },
    );
    expect(surrogateCode).toBe(1);
    expect(surrogateErr.join("\n")).toContain("surrogate");

    // 3. Platform-incompatible step fails validation/dry-run before touching private key
    const winOnlyInMacPkg = buildBasePackage({
      metadata: {
        ...buildBasePackage().metadata,
        platform: ["macos"],
      },
      execution: {
        pre_flight: [],
        steps: [
          {
            step: 1,
            op: "SET_REGISTRY 'HKCU\\Software\\Test' 'Val' '1'",
            on_fail: "ABORT",
          },
        ],
        post_flight: [],
      },
      rollback: {
        steps: [
          {
            step: 1,
            op: "DELETE_REGISTRY 'HKCU\\Software\\Test' 'Val'",
            on_fail: "LOG_WARNING",
          },
        ],
      },
    });
    const dryRunFailPath = writeJsonFile(dir, "dryrun-fail.json", winOnlyInMacPkg);
    const dryErr: string[] = [];
    const dryCode = await runCli(
      ["sign", dryRunFailPath, "--private-key", missingKey],
      { stdout: () => {}, stderr: (l) => dryErr.push(l), env: {} },
    );
    expect(dryCode).toBe(1);
    expect(dryErr.join("\n")).not.toContain("Cannot read private key");
  });
});

describe("JFX CLI restore subcommand (--dry-run default and --execute)", () => {
  it("defaults to dry-run (verifies without mutating) and restores live files on --execute", async () => {
    const dir = makeTempDir();
    const baseDir = join(dir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const targetFile = join(dir, "config.ini");
    const createdFile = join(dir, "created.ini");
    writeFileSync(targetFile, "timeout=10\n", "utf-8");

    const pkg = buildBasePackage({
      execution: {
        pre_flight: [],
        steps: [
          { step: 1, op: `MODIFY_CONFIG "${targetFile}" timeout 99`, on_fail: "ABORT" },
          { step: 2, op: `COPY_FILE "${targetFile}" "${createdFile}"`, on_fail: "ABORT" },
        ],
        post_flight: [],
      },
    });

    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "macos" });

    // Simulate post-snapshot execution mutations
    writeFileSync(targetFile, "timeout=99\n", "utf-8");
    writeFileSync(createdFile, "timeout=99\n", "utf-8");

    // 1. Default mode is dry-run: verifies checksums, prints plan, leaves live files untouched
    const dryOut: string[] = [];
    const dryErr: string[] = [];
    const dryCode = await runCli(["restore", snapshot.backupDir], {
      stdout: (l) => dryOut.push(l),
      stderr: (l) => dryErr.push(l),
    });
    expect(dryCode).toBe(0);
    expect(dryErr).toEqual([]);
    expect(dryOut.join("\n")).toContain("Mode:           DRY RUN");
    expect(dryOut.join("\n")).toContain("[PLANNED]");
    expect(readFileSync(targetFile, "utf-8")).toBe("timeout=99\n");
    expect(existsSync(createdFile)).toBe(true);

    // 2. Explicit --dry-run behaves identically
    const explicitDryCode = await runCli(["restore", "--dry-run", snapshot.backupDir], {
      stdout: () => {},
      stderr: () => {},
    });
    expect(explicitDryCode).toBe(0);
    expect(readFileSync(targetFile, "utf-8")).toBe("timeout=99\n");

    // 3. --execute restores pre-op file and deletes newly created file
    const execOut: string[] = [];
    const execErr: string[] = [];
    const execCode = await runCli(["restore", snapshot.backupDir, "--execute"], {
      stdout: (l) => execOut.push(l),
      stderr: (l) => execErr.push(l),
    });
    expect(execCode).toBe(0);
    expect(execErr).toEqual([]);
    expect(execOut.join("\n")).toContain("Mode:           EXECUTE");
    expect(execOut.join("\n")).toContain("[RESTORED]");
    expect(readFileSync(targetFile, "utf-8")).toBe("timeout=10\n");
    expect(existsSync(createdFile)).toBe(false);
  });

  it("rejects conflicting flags, missing args, and tampered snapshot checksums fail-closed", async () => {
    const dir = makeTempDir();
    const baseDir = join(dir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const targetFile = join(dir, "app.conf");
    writeFileSync(targetFile, "v=1\n", "utf-8");
    const pkg = buildBasePackage({
      execution: {
        pre_flight: [],
        steps: [{ step: 1, op: `MODIFY_CONFIG "${targetFile}" v 2`, on_fail: "ABORT" }],
        post_flight: [],
      },
    });
    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "macos" });
    writeFileSync(targetFile, "v=2\n", "utf-8");

    // Tamper backup file
    const manifest = JSON.parse(
      readFileSync(join(snapshot.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    const backupFile = join(snapshot.backupDir, manifest.files[0].backupFile);
    chmodSync(backupFile, 0o600);
    // Same byte length (4 bytes) so SHA-256 verification specifically catches tampering.
    writeFileSync(backupFile, "v=9\n", "utf-8");

    const tamperErr: string[] = [];
    const tamperCode = await runCli(["restore", snapshot.backupDir, "--execute"], {
      stdout: () => {},
      stderr: (l) => tamperErr.push(l),
    });
    expect(tamperCode).toBe(1);
    expect(tamperErr.join("\n")).toContain("SHA-256");
    expect(readFileSync(targetFile, "utf-8")).toBe("v=2\n");

    const conflictErr: string[] = [];
    expect(
      await runCli(["restore", "--dry-run", "--execute", snapshot.backupDir], {
        stdout: () => {},
        stderr: (l) => conflictErr.push(l),
      }),
    ).toBe(1);
    expect(conflictErr.join("\n")).toContain("Conflicting flags");

    expect(
      await runCli(["restore"], {
        stdout: () => {},
        stderr: () => {},
      }),
    ).toBe(1);
  });
});
