/**
 * Deterministic unit tests for the `justfix` CLI (`packages/jfx-lang/src/justfix.ts`).
 *
 * Verifies fail-closed parity with `cli.ts`:
 * - Dry-run by default (`dryRun = true`) with zero side effects.
 * - Rejects `--auto-approve`, conflicting `--dry-run --execute`, and unknown flags.
 * - Never falls back to `fixtures/dev-trusted-pubkey.hex` outside explicit `--trusted-key`.
 * - Enforces schema validation, cryptographic signature verification, explicit
 *   interactive confirmation (`"yes"` on a TTY; fails closed non-interactively),
 *   and a fail-closed pre-execution snapshot before printing `Mode: REAL` or
 *   constructing an executor.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import {
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
} from "../src/signature.js";
import type { CommandExecutor, PlatformCommand } from "../src/interpreter.js";
import type { Diagnosis } from "../src/ai-diagnose.js";
import { parseJustfixArgs, runJustfix } from "../src/justfix.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "justfix-cli-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildFixturePackage(overrides: Partial<JfxPackage> = {}): JfxPackage {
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
    rollback: { steps: [] },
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

function signFixture(pkg: JfxPackage): { signed: JfxPackage; publicKeyHex: string } {
  const priv = randomBytes(32).toString("hex");
  const publicKeyHex = derivePublicKeyHex(priv);
  const contentHash = computeContentHash(pkg);
  const sigHex = signContentHash(contentHash, priv);
  return {
    publicKeyHex,
    signed: {
      ...pkg,
      signatures: {
        content_hash: contentHash,
        signature_format: "ed25519",
        platform: {
          signer: "test-signer",
          signature: sigHex,
          certificate: "",
        },
      },
    },
  };
}

function writeFixture(dir: string, pkg: JfxPackage): void {
  writeFileSync(join(dir, `${pkg.package_id}.json`), JSON.stringify(pkg, null, 2), "utf-8");
}

function mockDiagnosis(fixtureId: string | null): () => Promise<Diagnosis> {
  return async () => ({
    problem: "DNS cache stale",
    category: "network",
    confidence: 0.95,
    suggested_fixture_id: fixtureId,
    reasoning: "Test stub diagnosis",
  });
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
  return { executed, factory: factorySpy, factorySpy };
}

describe("justfix CLI argument parsing (#116)", () => {
  it("defaults to dry-run mode when --execute is omitted", () => {
    const parsed = parseJustfixArgs(["dns is slow"]);
    expect(parsed.dryRun).toBe(true);
    expect(parsed.execute).toBe(false);
    expect(parsed.problemDescription).toBe("dns is slow");
  });

  it("rejects --auto-approve fail-closed", () => {
    expect(() => parseJustfixArgs(["--auto-approve", "wifi keeps dropping"])).toThrow(
      /--auto-approve is not supported/,
    );
  });

  it("rejects conflicting --dry-run and --execute flags", () => {
    expect(() => parseJustfixArgs(["--dry-run", "--execute", "dns is slow"])).toThrow(
      /Conflicting flags/,
    );
  });

  it("rejects unknown flags and missing problem description", () => {
    expect(() => parseJustfixArgs(["--yes", "dns is slow"])).toThrow(/Unknown flag/);
    expect(() => parseJustfixArgs(["--execute"])).toThrow(/Missing required problem description/);
  });
});

describe("justfix CLI fail-closed execution gates (#116)", () => {
  it("runs dry-run by default with zero side effects and no confirmation prompt", async () => {
    const dir = makeTempDir();
    const pkg = buildFixturePackage();
    writeFixture(dir, pkg);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runJustfix(["dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(pkg.package_id),
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(0);
    expect(err).toEqual([]);
    expect(out.join("\n")).toContain("Mode: DRY RUN");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("does NOT fall back to fixtures/dev-trusted-pubkey.hex on --execute against a real dev-signed fixture", async () => {
    // Use the repository's real fixtures/packages directory (all signed with the dev key, NOT production key).
    const repoFixturesDir = resolve(process.cwd(), "../../fixtures/packages");
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runJustfix(["--execute", "dns is slow"], {
      platform: "macos",
      fixturesDir: repoFixturesDir,
      diagnose: mockDiagnosis("com.generic.macos-dns.flush"),
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
      confirm: confirmSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("signature verification failed");
    expect(out.join("\n")).not.toContain("Mode: REAL");
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("rejects tampered content_hash in dry-run mode fail-closed", async () => {
    const dir = makeTempDir();
    const pkg = buildFixturePackage();
    pkg.metadata.description = "Tampered after hashing";
    writeFixture(dir, pkg);
    const err: string[] = [];

    const code = await runJustfix(["dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(pkg.package_id),
      stdout: () => {},
      stderr: (l) => err.push(l),
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("content_hash mismatch");
  });

  it("fails closed non-interactively on --execute when stdin is not a TTY", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const out: string[] = [];
    const err: string[] = [];

    const originalIsTTY = Object.getOwnPropertyDescriptor(process.stdin, "isTTY");
    Object.defineProperty(process.stdin, "isTTY", { value: false, configurable: true });
    try {
      const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
        platform: "macos",
        fixturesDir: dir,
        diagnose: mockDiagnosis(signed.package_id),
        stdout: (l) => out.push(l),
        stderr: (l) => err.push(l),
        createExecutor: factory,
        env: {},
      });

      expect(code).toBe(1);
      expect(err.join("\n")).toContain("stdin is not a TTY");
      expect(out.join("\n")).not.toContain("Mode: REAL");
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

  it("rejects --execute when confirmation is declined", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const out: string[] = [];
    const err: string[] = [];

    const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(signed.package_id),
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
      confirm: () => false,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(err.join("\n")).toContain("confirmation was not granted");
    expect(out.join("\n")).not.toContain("Mode: REAL");
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("executes a verified signed package only when --execute, valid --trusted-key, and confirmation all pass", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const confirmSpy = vi.fn(() => true);
    const out: string[] = [];
    const err: string[] = [];

    const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(signed.package_id),
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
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
    expect(out.join("\n")).toContain("Mode: REAL");
    expect(out.join("\n")).toContain("Fixed!");
  });

  it("aborts fail-closed with zero executor calls when pre-execution snapshot throws", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const snapshotSpy = vi.fn(async () => {
      throw new Error("snapshot write denied");
    });
    const out: string[] = [];
    const err: string[] = [];

    const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(signed.package_id),
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
      confirm: () => true,
      createSnapshot: snapshotSpy,
      createExecutor: factory,
      env: {},
    });

    expect(code).toBe(1);
    expect(snapshotSpy).toHaveBeenCalledTimes(1);
    expect(err.join("\n")).toContain("pre-execution snapshot failed");
    expect(err.join("\n")).toContain("snapshot write denied");
    expect(out.join("\n")).not.toContain("Mode: REAL");
    expect(factorySpy).not.toHaveBeenCalled();
    expect(executed).toEqual([]);
  });

  it("completes pre-execution snapshot strictly before the first executor call", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const callOrder: string[] = [];
    const out: string[] = [];

    const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(signed.package_id),
      stdout: (l) => out.push(l),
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
          id: "snap-justfix-order-1",
          createdAt: new Date().toISOString(),
          platform: "macos",
          backupDir: join(dir, "snap-justfix-order-1"),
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
    expect(out.join("\n")).toContain("Snapshot created: snap-justfix-order-1");
  });

  it("never invokes createSnapshot in dry-run mode", async () => {
    const dir = makeTempDir();
    const pkg = buildFixturePackage();
    writeFixture(dir, pkg);
    const snapshotSpy = vi.fn(async () => {
      throw new Error("must not be called in dry-run");
    });

    const code = await runJustfix(["dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(pkg.package_id),
      stdout: () => {},
      stderr: () => {},
      createSnapshot: snapshotSpy,
      env: {},
    });

    expect(code).toBe(0);
    expect(snapshotSpy).not.toHaveBeenCalled();
  });

  it("rejects whitespace-only snapshot id or empty backupDir fail-closed with zero executor calls", async () => {
    const dir = makeTempDir();
    const { signed, publicKeyHex } = signFixture(buildFixturePackage());
    writeFixture(dir, signed);
    const { executed, factory, factorySpy } = createRecordingExecutor();
    const err: string[] = [];

    const code = await runJustfix(["--execute", "--trusted-key", publicKeyHex, "dns is slow"], {
      platform: "macos",
      fixturesDir: dir,
      diagnose: mockDiagnosis(signed.package_id),
      stdout: () => {},
      stderr: (l) => err.push(l),
      confirm: () => true,
      createSnapshot: async () => ({
        id: "   ",
        createdAt: new Date().toISOString(),
        platform: "macos",
        backupDir: "",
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
