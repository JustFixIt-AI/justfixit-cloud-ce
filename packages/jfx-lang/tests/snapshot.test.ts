/**
 * Deterministic unit tests for pre-execution snapshots (`packages/jfx-lang/src/snapshot.ts`)
 * and optional interpreter snapshot enforcement.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { computeContentHash } from "../src/signature.js";
import { expandHomePrefix } from "../src/config/denied-paths.js";
import { createInterpreter, type CommandExecutor } from "../src/interpreter.js";
import {
  createPreExecutionSnapshot,
  extractSnapshotTargetPaths,
  type SnapshotManifest,
} from "../src/snapshot.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "jfx-snapshot-test-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildPackage(steps: JfxPackage["execution"]["steps"]): JfxPackage {
  const pkg: JfxPackage = {
    jfx_version: "1.0",
    package_id: "com.test.snapshot-pkg",
    version: "1.0.0",
    metadata: {
      name: "Snapshot Test Package",
      description: "Verifies pre-execution snapshot capture.",
      author: "test@example.com",
      platform: ["macos", "linux", "windows"],
      category: "system",
      risk_level: "medium",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: ["snapshot"],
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
      steps,
      post_flight: [],
    },
    rollback: { steps: [] },
    verification: {
      success_criteria: [],
      timeout_minutes: 1,
    },
  };
  pkg.signatures.content_hash = computeContentHash(pkg);
  return pkg;
}

describe("extractSnapshotTargetPaths", () => {
  it("extracts deduplicated file targets, expands ~/$HOME/${HOME}, includes BACKUP_FILE destinations, and skips runtime vars/globs", () => {
    const fakeHome = "/tmp/fake-home-user";
    const pkg = buildPackage([
      { step: 1, op: "DELETE_FILE /tmp/a.conf", on_fail: "ABORT" },
      { step: 2, op: "MODIFY_CONFIG ~/app.conf key val", on_fail: "ABORT" },
      { step: 3, op: "MOVE_FILE $HOME/old.conf ${HOME}/new.conf", on_fail: "ABORT" },
      { step: 4, op: "COPY_FILE /tmp/src.conf /tmp/dst.conf", on_fail: "ABORT" },
      { step: 5, op: "BACKUP_FILE /tmp/orig.conf", on_fail: "ABORT" },
      { step: 6, op: "BACKUP_FILE /tmp/other.conf /tmp/other.custom.bak", on_fail: "ABORT" },
      { step: 7, op: "DELETE_FILE /tmp/$dynamic_file", on_fail: "ABORT" },
      { step: 8, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    expect(extractSnapshotTargetPaths(pkg, fakeHome)).toEqual([
      "/tmp/a.conf",
      `${fakeHome}/app.conf`,
      `${fakeHome}/old.conf`,
      `${fakeHome}/new.conf`,
      "/tmp/dst.conf",
      "/tmp/orig.conf",
      "/tmp/orig.conf.bak",
      "/tmp/other.conf",
      "/tmp/other.custom.bak",
    ]);
  });

  it("matches Windows homeDir backslash separators when expanding ~/ and $HOME/ prefixes", () => {
    const winHome = "C:\\Users\\Alice";
    const pkg = buildPackage([
      { step: 1, op: "MODIFY_CONFIG ~/sub/app.conf key val", on_fail: "ABORT" },
      { step: 2, op: "MOVE_FILE $HOME/old.conf ${HOME}/nested/new.conf", on_fail: "ABORT" },
    ]);

    expect(extractSnapshotTargetPaths(pkg, winHome)).toEqual([
      "C:\\Users\\Alice\\sub\\app.conf",
      "C:\\Users\\Alice\\old.conf",
      "C:\\Users\\Alice\\nested\\new.conf",
    ]);
  });

  it("handles expandHomePrefix edge cases across Windows, UNC, forward-slash Windows, and POSIX roots", () => {
    // Backslash suffix with both Windows and POSIX homeDir
    expect(expandHomePrefix("~\\sub\\app.conf", "C:\\Users\\Alice")).toBe(
      "C:\\Users\\Alice\\sub\\app.conf",
    );
    expect(expandHomePrefix("~\\sub\\app.conf", "/Users/alice")).toBe("/Users/alice/sub/app.conf");

    // Trailing separators on homeDir
    expect(expandHomePrefix("~/prefs.conf", "C:\\Users\\Alice\\")).toBe(
      "C:\\Users\\Alice\\prefs.conf",
    );
    expect(expandHomePrefix("~/prefs.conf", "/Users/alice/")).toBe("/Users/alice/prefs.conf");

    // Forward-slash Windows homeDir preserves forward slashes (no mixed separators)
    expect(expandHomePrefix("~/sub/app.conf", "C:/Users/Alice")).toBe("C:/Users/Alice/sub/app.conf");
    expect(expandHomePrefix("~/app.conf", "C:/")).toBe("C:/app.conf");
    expect(expandHomePrefix("~", "C:/")).toBe("C:/");

    // Drive-root Windows homeDir preserves root backslash
    expect(expandHomePrefix("~/prefs.conf", "C:\\")).toBe("C:\\prefs.conf");
    expect(expandHomePrefix("~", "C:\\")).toBe("C:\\");
    expect(expandHomePrefix("$HOME", "C:\\")).toBe("C:\\");

    // UNC Windows homeDir
    expect(expandHomePrefix("~/prefs.conf", "\\\\server\\share\\user")).toBe(
      "\\\\server\\share\\user\\prefs.conf",
    );
    expect(expandHomePrefix("~/prefs.conf", "\\\\server\\share\\")).toBe(
      "\\\\server\\share\\prefs.conf",
    );

    // POSIX root homeDir preserves "/" fail-closed for bare ~/$HOME/${HOME}
    expect(expandHomePrefix("~", "/")).toBe("/");
    expect(expandHomePrefix("$HOME", "/")).toBe("/");
    expect(expandHomePrefix("${HOME}", "/")).toBe("/");
    expect(expandHomePrefix("~/prefs.conf", "/")).toBe("/prefs.conf");
  });
});

describe("createPreExecutionSnapshot", () => {
  it("creates a 0700 backup dir, atomically copies existing target files (including ~ expansion and BACKUP_FILE destinations), and verifies manifest.json", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    const fakeHome = join(workDir, "fake-home");
    mkdirSync(fakeHome, { mode: 0o700 });
    const homeConf = join(fakeHome, "prefs.conf");
    const backupSrc = join(workDir, "service.conf");
    const backupDefaultDest = `${backupSrc}.bak`;
    const missingFile = join(workDir, "does-not-exist.conf");
    const targetDir = join(workDir, "perm-dir");
    mkdirSync(targetDir, { mode: 0o755 });

    const homeConfContent = "theme=dark\n";
    const srcContent = "port=8080\n";
    const priorBakContent = "port=8000\n";
    writeFileSync(homeConf, homeConfContent, "utf-8");
    writeFileSync(backupSrc, srcContent, "utf-8");
    writeFileSync(backupDefaultDest, priorBakContent, "utf-8");

    const pkg = buildPackage([
      { step: 1, op: "MODIFY_CONFIG ~/prefs.conf theme light", on_fail: "ABORT" },
      { step: 2, op: `BACKUP_FILE "${backupSrc}"`, on_fail: "ABORT" },
      { step: 3, op: `DELETE_FILE "${missingFile}"`, on_fail: "CONTINUE" },
      { step: 4, op: `SET_PERMISSIONS "${targetDir}" 0700`, on_fail: "ABORT" },
    ]);

    const snapshot = await createPreExecutionSnapshot(pkg, {
      baseDir,
      homeDir: fakeHome,
      platform: "macos",
    });

    expect(snapshot.id).toMatch(/^snap-com\.test\.snapshot-pkg-/);
    expect(snapshot.platform).toBe("macos");
    expect(snapshot.method).toBe("file-backup");
    expect(snapshot.backupDir.startsWith(resolve(baseDir))).toBe(true);
    expect(snapshot.capturedResources).toEqual([homeConf, backupSrc, backupDefaultDest, targetDir]);

    const manifestPath = join(snapshot.backupDir, "manifest.json");
    expect(existsSync(manifestPath)).toBe(true);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf-8")) as SnapshotManifest;
    expect(manifest.id).toBe(snapshot.id);
    expect(manifest.package_id).toBe(pkg.package_id);
    expect(manifest.files).toHaveLength(3);
    expect(manifest.files[0].originalPath).toBe(homeConf);
    expect(manifest.files[0].sha256).toBe(createHash("sha256").update(homeConfContent).digest("hex"));
    expect(manifest.files[2].originalPath).toBe(backupDefaultDest);
    expect(manifest.files[2].sha256).toBe(createHash("sha256").update(priorBakContent).digest("hex"));
    expect(manifest.directories).toHaveLength(1);
    expect(manifest.directories[0].originalPath).toBe(targetDir);

    const backupFilePath = join(snapshot.backupDir, manifest.files[0].backupFile);
    expect(readFileSync(backupFilePath, "utf-8")).toBe(homeConfContent);

    if (process.platform !== "win32") {
      expect(statSync(snapshot.backupDir).mode & 0o777).toBe(0o700);
      expect(statSync(manifestPath).mode & 0o777).toBe(0o600);
      expect(statSync(backupFilePath).mode & 0o777).toBe(0o600);
    }
  });

  it("fails closed on denied or sensitive paths and cleans up the partial snapshot directory", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const deniedPkg = buildPackage([
      { step: 1, op: "DELETE_FILE /etc/shadow", on_fail: "ABORT" },
    ]);
    await expect(createPreExecutionSnapshot(deniedPkg, { baseDir })).rejects.toThrow(
      /denied or sensitive/,
    );
    expect(readdirSync(baseDir)).toEqual([]);

    const sensitiveHomePkg = buildPackage([
      { step: 1, op: "DELETE_FILE ~/.ssh/id_rsa", on_fail: "ABORT" },
    ]);
    await expect(
      createPreExecutionSnapshot(sensitiveHomePkg, { baseDir, homeDir: join(workDir, "fake-home") }),
    ).rejects.toThrow(/denied or sensitive/);
    expect(readdirSync(baseDir)).toEqual([]);
  });

  it("fails closed when a target file is a symbolic link and removes partial snapshot directory", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });
    const realFile = join(workDir, "real.txt");
    const linkFile = join(workDir, "link.txt");
    writeFileSync(realFile, "secret", "utf-8");
    symlinkSync(realFile, linkFile);

    const pkg = buildPackage([
      { step: 1, op: `DELETE_FILE "${linkFile}"`, on_fail: "ABORT" },
    ]);

    await expect(createPreExecutionSnapshot(pkg, { baseDir })).rejects.toThrow(/symbolic link/);
    expect(readdirSync(baseDir)).toEqual([]);
  });

  it("fails closed when baseDir is a symbolic link", async () => {
    const workDir = makeTempDir();
    const realBase = join(workDir, "real-base");
    const linkBase = join(workDir, "link-base");
    mkdirSync(realBase, { mode: 0o700 });
    symlinkSync(realBase, linkBase, process.platform === "win32" ? "junction" : "dir");

    const pkg = buildPackage([{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }]);
    await expect(createPreExecutionSnapshot(pkg, { baseDir: linkBase })).rejects.toThrow(
      /symlink or not a directory/,
    );
  });

  it("rejects group- or world-writable explicit baseDir on POSIX", async () => {
    if (process.platform === "win32" || typeof process.getuid !== "function") {
      return;
    }
    const workDir = makeTempDir();
    const unsafeBase = join(workDir, "unsafe-base");
    mkdirSync(unsafeBase, { mode: 0o777 });
    chmodSync(unsafeBase, 0o777);

    const pkg = buildPackage([{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }]);
    await expect(createPreExecutionSnapshot(pkg, { baseDir: unsafeBase })).rejects.toThrow(
      /unsafe group\/world-writable permissions/,
    );
  });

  it("fails closed when a target file exceeds maxFileBytes or maxTotalBytes", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });
    const bigFile = join(workDir, "big.bin");
    writeFileSync(bigFile, Buffer.alloc(1024, 0x41));

    const pkg = buildPackage([
      { step: 1, op: `DELETE_FILE "${bigFile}"`, on_fail: "ABORT" },
    ]);

    await expect(
      createPreExecutionSnapshot(pkg, { baseDir, maxFileBytes: 256, maxTotalBytes: 512 }),
    ).rejects.toThrow(/exceeds per-file snapshot limit/);
    expect(readdirSync(baseDir)).toEqual([]);
  });

  it("writes under per-user os.tmpdir() root by default (never under $HOME) and enforces 0700 on POSIX", async () => {
    const pkg = buildPackage([{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }]);
    const snapshot = await createPreExecutionSnapshot(pkg, { platform: "linux" });
    tempDirs.push(snapshot.backupDir);

    const expectedRootName =
      process.platform !== "win32" && typeof process.getuid === "function"
        ? `justfixit-snapshots-${process.getuid()}`
        : "justfixit-snapshots";
    const expectedParent = resolve(join(tmpdir(), expectedRootName));
    expect(snapshot.backupDir.startsWith(expectedParent)).toBe(true);
    expect(existsSync(join(snapshot.backupDir, "manifest.json"))).toBe(true);

    if (process.platform !== "win32") {
      expect(statSync(expectedParent).mode & 0o077).toBe(0);
    }
  });
});

describe("createInterpreter pre-execution snapshot hook", () => {
  it("aborts fail-closed with zero executor calls when createSnapshot throws or returns blank id/backupDir", async () => {
    const executorSpy = vi.fn<CommandExecutor>(async () => ({
      exitCode: 0,
      stdout: "ok",
      stderr: "",
    }));
    const throwingInterpreter = createInterpreter({
      platform: "macos",
      executor: executorSpy,
      createSnapshot: async () => {
        throw new Error("disk full");
      },
    });

    const pkg = buildPackage([{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }]);
    const result = await throwingInterpreter.execute(pkg);

    expect(result.outcome).toBe("failure");
    expect(result.steps_completed).toBe(0);
    expect(result.error).toContain("Pre-execution snapshot failed: disk full");
    expect(executorSpy).not.toHaveBeenCalled();

    const blankIdInterpreter = createInterpreter({
      platform: "macos",
      executor: executorSpy,
      createSnapshot: async () => ({
        id: "   ",
        createdAt: new Date().toISOString(),
        platform: "macos",
        backupDir: "",
        capturedResources: [],
        method: "custom",
      }),
    });
    const blankResult = await blankIdInterpreter.execute(pkg);
    expect(blankResult.outcome).toBe("failure");
    expect(blankResult.error).toContain("invalid snapshot record");
    expect(executorSpy).not.toHaveBeenCalled();
  });

  it("completes createSnapshot strictly before the first executor call", async () => {
    const events: string[] = [];
    const executor: CommandExecutor = async () => {
      events.push("execute");
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };
    const interpreter = createInterpreter({
      platform: "macos",
      executor,
      createSnapshot: async () => {
        events.push("snapshot:start");
        await Promise.resolve();
        events.push("snapshot:done");
        return {
          id: "snap-test-1",
          createdAt: new Date().toISOString(),
          platform: "macos",
          backupDir: "/tmp/snap-test-1",
          capturedResources: [],
          method: "custom",
        };
      },
    });

    const pkg = buildPackage([{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }]);
    const result = await interpreter.execute(pkg);

    expect(result.outcome).toBe("success");
    expect(events).toEqual(["snapshot:start", "snapshot:done", "execute"]);
  });
});
