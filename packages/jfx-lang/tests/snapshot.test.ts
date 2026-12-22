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
  realpathSync,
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
  restorePreExecutionSnapshot,
  type SnapshotExecFileRunner,
  type SnapshotManifest,
  type SnapshotStateReader,
  type SnapshotStateRestorer,
} from "../src/snapshot.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "jfx-snapshot-test-"): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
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

  it("fails closed when a target file is a symbolic link and removes partial snapshot directory", async (ctx) => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });
    const realFile = join(workDir, "real.txt");
    const linkFile = join(workDir, "link.txt");
    writeFileSync(realFile, "secret", "utf-8");
    try {
      symlinkSync(realFile, linkFile);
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

describe("pre_flight / post_flight / directory / creation-target capture & restore engine", () => {
  it("captures and restores files referenced across pre_flight, steps, and post_flight", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const preFile = join(workDir, "pre.conf");
    const stepFile = join(workDir, "step.conf");
    const postFile = join(workDir, "post.conf");
    writeFileSync(preFile, "pre=original\n", { mode: 0o640 });
    writeFileSync(stepFile, "step=original\n", { mode: 0o600 });
    writeFileSync(postFile, "post=original\n", { mode: 0o644 });

    const pkg = buildPackage([{ step: 1, op: `MODIFY_CONFIG "${stepFile}" step mutated`, on_fail: "ABORT" }]);
    pkg.execution.pre_flight = [{ step: 1, op: `MODIFY_CONFIG "${preFile}" pre mutated`, on_fail: "ABORT" }];
    pkg.execution.post_flight = [{ step: 1, op: `MODIFY_CONFIG "${postFile}" post mutated`, on_fail: "ABORT" }];

    expect(extractSnapshotTargetPaths(pkg)).toEqual([preFile, stepFile, postFile]);

    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "linux" });
    expect(snapshot.capturedResources).toEqual([preFile, stepFile, postFile]);

    // Simulate mutations during execution
    writeFileSync(preFile, "pre=mutated\n");
    writeFileSync(stepFile, "step=mutated\n");
    writeFileSync(postFile, "post=mutated\n");

    const restoreRes = await restorePreExecutionSnapshot(snapshot.backupDir);
    expect(restoreRes.verifiedFiles).toBe(3);
    expect(readFileSync(preFile, "utf-8")).toBe("pre=original\n");
    expect(readFileSync(stepFile, "utf-8")).toBe("step=original\n");
    expect(readFileSync(postFile, "utf-8")).toBe("post=original\n");
    if (process.platform !== "win32") {
      expect(statSync(preFile).mode & 0o777).toBe(0o640);
      expect(statSync(stepFile).mode & 0o777).toBe(0o600);
    }
  });

  it("recursively captures bounded directories under MOVE_FILE, enforces maxFiles, and restores full tree", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const srcDir = join(workDir, "src-dir");
    const nestedDir = join(srcDir, "nested");
    const dstDir = join(workDir, "dst-dir");
    mkdirSync(nestedDir, { recursive: true, mode: 0o755 });
    writeFileSync(join(srcDir, "root.txt"), "root-content");
    writeFileSync(join(nestedDir, "child.txt"), "child-content");

    const pkg = buildPackage([
      { step: 1, op: `MOVE_FILE "${srcDir}" "${dstDir}"`, on_fail: "ABORT" },
    ]);

    // Enforce maxFiles bound
    await expect(
      createPreExecutionSnapshot(pkg, { baseDir, maxFiles: 1 }),
    ).rejects.toThrow(/maxFiles|maximum file count/);
    expect(readdirSync(baseDir)).toEqual([]);

    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "macos" });
    const manifest = JSON.parse(
      readFileSync(join(snapshot.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(manifest.files.filter((f) => f.existed !== false)).toHaveLength(2);
    expect(manifest.files.some((f) => f.originalPath === dstDir && f.existed === false)).toBe(true);
    expect(manifest.directories.map((d) => d.originalPath)).toEqual([srcDir, nestedDir]);

    // Simulate MOVE_FILE mutation: remove srcDir and populate dstDir
    rmSync(srcDir, { recursive: true, force: true });
    mkdirSync(join(dstDir, "nested"), { recursive: true });
    writeFileSync(join(dstDir, "root.txt"), "moved");

    const restored = await restorePreExecutionSnapshot(snapshot.backupDir);
    expect(restored.verifiedFiles).toBe(2);
    expect(existsSync(dstDir)).toBe(false);
    expect(readFileSync(join(srcDir, "root.txt"), "utf-8")).toBe("root-content");
    expect(readFileSync(join(nestedDir, "child.txt"), "utf-8")).toBe("child-content");
  });

  it("rejects symbolic links inside directories during recursive backup", async (ctx) => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const dirTarget = join(workDir, "dir-with-link");
    mkdirSync(dirTarget, { mode: 0o755 });
    const outsideFile = join(workDir, "outside.txt");
    writeFileSync(outsideFile, "outside");
    try {
      symlinkSync(outsideFile, join(dirTarget, "sneaky-link.txt"));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (code !== "EPERM" && code !== "EACCES")
      ) {
        throw err;
      }
      ctx.skip("Unprivileged Windows runner lacks SeCreateSymbolicLinkPrivilege for file symlinks");
      return;
    }

    const pkg = buildPackage([
      { step: 1, op: `MOVE_FILE "${dirTarget}" "${join(workDir, "moved")}"`, on_fail: "ABORT" },
    ]);

    await expect(createPreExecutionSnapshot(pkg, { baseDir })).rejects.toThrow(/symbolic link/);
    expect(readdirSync(baseDir)).toEqual([]);
  });

  it("records existed: false for newly created files and directories and removes them on restore", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const srcFile = join(workDir, "source.conf");
    const newCopyFile = join(workDir, "copied.conf");
    const newDir = join(workDir, "created-dir");
    writeFileSync(srcFile, "src=1\n");

    const pkg = buildPackage([
      { step: 1, op: `COPY_FILE "${srcFile}" "${newCopyFile}"`, on_fail: "ABORT" },
      { step: 2, op: `CREATE_DIRECTORY "${newDir}"`, on_fail: "ABORT" },
    ]);

    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "linux" });
    const manifest = JSON.parse(
      readFileSync(join(snapshot.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(manifest.files.find((f) => f.originalPath === newCopyFile)?.existed).toBe(false);
    expect(manifest.directories.find((d) => d.originalPath === newDir)?.existed).toBe(false);

    // Simulate execution creating both
    writeFileSync(newCopyFile, "src=1\n");
    mkdirSync(newDir, { recursive: true });
    writeFileSync(join(newDir, "inner.txt"), "temp");

    await restorePreExecutionSnapshot(snapshot.backupDir);
    expect(existsSync(newCopyFile)).toBe(false);
    expect(existsSync(newDir)).toBe(false);
  });

  it("captures and round-trip restores Registry, Service, DNS, and Package state via injectable readers/restorers", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const stateReader: SnapshotStateReader = {
      async readRegistry({ path, valueName }) {
        if (valueName === "NewVal") {
          return { path, valueName, existed: false };
        }
        if (valueName === "ExistingVal") {
          return { path, valueName, existed: true, regType: "REG_DWORD", data: "0x1" };
        }
        return {
          path,
          existed: true,
          regType: "KEY",
          values: [{ valueName: "Mode", regType: "REG_SZ", data: "safe" }],
        };
      },
      async readService({ name }) {
        return { name, activeState: "running", startMode: "auto", existed: true };
      },
      async readDns({ adapter }) {
        return { adapter, mode: "static", servers: ["1.1.1.1", "8.8.8.8"] };
      },
      async readPackage({ name }) {
        if (name === "NewTool.App") {
          return { name, installed: false };
        }
        return { name, installed: true, previousVersion: "2.3.4" };
      },
    };

    const pkg = buildPackage([
      { step: 1, op: "SET_REGISTRY HKCU\\Software\\TestApp ExistingVal 0", on_fail: "ABORT" },
      { step: 2, op: "SET_REGISTRY HKCU\\Software\\TestApp NewVal 1", on_fail: "ABORT" },
      { step: 3, op: "DELETE_REGISTRY HKCU\\Software\\TestApp\\OldKey", on_fail: "ABORT" },
      { step: 4, op: "STOP_SERVICE Spooler", on_fail: "ABORT" },
      { step: 5, op: "SET_DNS_SERVER Ethernet 9.9.9.9", on_fail: "ABORT" },
      { step: 6, op: "INSTALL_PACKAGE NewTool.App", on_fail: "ABORT" },
      { step: 7, op: "UPDATE_PACKAGE ExistingTool.App", on_fail: "ABORT" },
    ]);

    const snapshot = await createPreExecutionSnapshot(pkg, {
      baseDir,
      platform: "windows",
      stateReader,
    });

    const manifest = JSON.parse(
      readFileSync(join(snapshot.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(manifest.registry).toHaveLength(3);
    expect(manifest.registry?.[0].stateFile).toMatch(/^state[\\/]registry-0000\.json$/);
    expect(existsSync(join(snapshot.backupDir, manifest.registry![0].stateFile!))).toBe(true);
    expect(manifest.services).toEqual([
      { name: "Spooler", activeState: "running", startMode: "auto", existed: true, platform: "windows" },
    ]);
    expect(manifest.dns).toEqual([
      { adapter: "Ethernet", mode: "static", servers: ["1.1.1.1", "8.8.8.8"], platform: "windows" },
    ]);
    expect(manifest.packages).toEqual([
      { name: "NewTool.App", installed: false, opType: "INSTALL_PACKAGE", platform: "windows" },
      { name: "ExistingTool.App", installed: true, previousVersion: "2.3.4", opType: "UPDATE_PACKAGE", platform: "windows" },
    ]);

    const restoredCalls: string[] = [];
    const stateRestorer: SnapshotStateRestorer = {
      async restoreRegistry(entry) {
        restoredCalls.push(`reg:${entry.path}:${entry.valueName ?? "*"}:${entry.existed}`);
      },
      async restoreService(entry) {
        restoredCalls.push(`svc:${entry.name}:${entry.activeState}:${entry.startMode}`);
      },
      async restoreDns(entry) {
        restoredCalls.push(`dns:${entry.adapter}:${entry.mode}:${entry.servers.join(",")}`);
      },
      async restorePackage(entry) {
        restoredCalls.push(`pkg:${entry.name}:${entry.installed}:${entry.previousVersion ?? ""}`);
      },
    };

    const restoreRes = await restorePreExecutionSnapshot(snapshot.backupDir, { stateRestorer });
    expect(restoredCalls).toEqual([
      "reg:HKCU\\Software\\TestApp\\OldKey:*:true",
      "reg:HKCU\\Software\\TestApp:NewVal:false",
      "reg:HKCU\\Software\\TestApp:ExistingVal:true",
      "svc:Spooler:running:auto",
      "dns:Ethernet:static:1.1.1.1,8.8.8.8",
      "pkg:ExistingTool.App:true:2.3.4",
      "pkg:NewTool.App:false:",
    ]);
    expect(restoreRes.packageRestorePlan.map((p) => p.commandText)).toEqual([
      "winget.exe install --id ExistingTool.App --version 2.3.4 --exact --source winget --silent",
      "winget.exe uninstall --id NewTool.App --silent",
    ]);
  });

  it("parses OS command outputs via execFileFn for reg.exe, sc.exe, launchctl, systemctl, netsh, networksetup, resolvectl, brew, dpkg-query", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const invoked: string[] = [];
    const execFileFn: SnapshotExecFileRunner = (file, args, _opts, cb) => {
      invoked.push(`${file} ${args.join(" ")}`);
      if (file === "systemctl") {
        cb(null, "active\nenabled\n", "");
        return;
      }
      if (file === "resolvectl") {
        cb(null, "Link 2 (eth0): 1.1.1.1 9.9.9.9\n", "");
        return;
      }
      if (file === "dpkg-query") {
        cb(null, "install ok installed\t1.2.3-4\n", "");
        return;
      }
      cb(null, "", "");
    };

    const linuxPkg = buildPackage([
      { step: 1, op: "RESTART_SERVICE nginx", on_fail: "ABORT" },
      { step: 2, op: "SET_DNS_SERVER eth0 8.8.8.8", on_fail: "ABORT" },
      { step: 3, op: "UPDATE_PACKAGE curl", on_fail: "ABORT" },
    ]);

    const linuxSnap = await createPreExecutionSnapshot(linuxPkg, {
      baseDir,
      platform: "linux",
      execFileFn,
    });
    const linuxManifest = JSON.parse(
      readFileSync(join(linuxSnap.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(linuxManifest.services?.[0]).toMatchObject({ name: "nginx", activeState: "active", startMode: "enabled" });
    expect(linuxManifest.dns?.[0]).toMatchObject({ adapter: "eth0", mode: "static", servers: ["1.1.1.1", "9.9.9.9"] });
    expect(linuxManifest.packages?.[0]).toMatchObject({ name: "curl", installed: true, previousVersion: "1.2.3-4" });
    expect(invoked).toContain("systemctl show -p ActiveState,UnitFileState --value -- nginx");

    // macOS launchctl / networksetup / brew
    const macExec: SnapshotExecFileRunner = (file, args, _opts, cb) => {
      if (file === "launchctl" && args[0] === "print") {
        cb(null, "system/com.example.svc = {\n  state = running\n  disabled = false\n}\n", "");
        return;
      }
      if (file === "networksetup") {
        cb(null, "There aren't any DNS Servers set on Wi-Fi.\n", "");
        return;
      }
      if (file === "brew") {
        cb(null, "wget 1.24.5\n", "");
        return;
      }
      cb(null, "", "");
    };
    const macPkg = buildPackage([
      { step: 1, op: "STOP_SERVICE com.example.svc", on_fail: "ABORT" },
      { step: 2, op: "SET_DNS_SERVER Wi-Fi 1.1.1.1", on_fail: "ABORT" },
      { step: 3, op: "REPAIR_PACKAGE wget", on_fail: "ABORT" },
    ]);
    const macSnap = await createPreExecutionSnapshot(macPkg, {
      baseDir,
      platform: "macos",
      execFileFn: macExec,
    });
    const macManifest = JSON.parse(
      readFileSync(join(macSnap.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(macManifest.services?.[0]).toMatchObject({ name: "com.example.svc", activeState: "running", startMode: "enabled" });
    expect(macManifest.dns?.[0]).toMatchObject({ adapter: "Wi-Fi", mode: "dhcp", servers: [] });
    expect(macManifest.packages?.[0]).toMatchObject({ name: "wget", installed: true, previousVersion: "1.24.5" });

    // Windows reg.exe / sc.exe / netsh.exe / winget.exe
    const winExec: SnapshotExecFileRunner = (file, args, _opts, cb) => {
      if (file === "reg.exe") {
        cb(null, "\nHKEY_CURRENT_USER\\Software\\Demo\n    Val    REG_SZ    hello\n", "");
        return;
      }
      if (file === "sc.exe" && args[0] === "query") {
        cb(null, "STATE              : 4  RUNNING\n", "");
        return;
      }
      if (file === "sc.exe" && args[0] === "qc") {
        cb(null, "START_TYPE         : 2   AUTO_START\n", "");
        return;
      }
      if (file === "netsh.exe") {
        cb(null, "Configuration for interface \"Ethernet\"\n    DNS servers configured through DHCP:  None\n", "");
        return;
      }
      if (file === "winget.exe") {
        const err = Object.assign(new Error("not found"), { code: 1 });
        cb(err, "", "No installed package found");
        return;
      }
      cb(null, "", "");
    };
    const winPkg = buildPackage([
      { step: 1, op: "SET_REGISTRY HKCU\\Software\\Demo Val world", on_fail: "ABORT" },
      { step: 2, op: "STOP_SERVICE Spooler", on_fail: "ABORT" },
      { step: 3, op: "SET_DNS_SERVER Ethernet 1.1.1.1", on_fail: "ABORT" },
      { step: 4, op: "INSTALL_PACKAGE Git.Git", on_fail: "ABORT" },
    ]);
    const winSnap = await createPreExecutionSnapshot(winPkg, {
      baseDir,
      platform: "windows",
      execFileFn: winExec,
    });
    const winManifest = JSON.parse(
      readFileSync(join(winSnap.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(winManifest.registry?.[0]).toMatchObject({ existed: true, regType: "REG_SZ", data: "hello" });
    expect(winManifest.services?.[0]).toMatchObject({ activeState: "running", startMode: "auto" });
    expect(winManifest.dns?.[0]).toMatchObject({ mode: "dhcp", servers: [] });
    expect(winManifest.packages?.[0]).toMatchObject({ name: "Git.Git", installed: false });
  });

  it("explicitly records uncapturableOps and fails closed when zero state is captured without allowBestEffortCacheClear", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const uncapturableOnlyPkg = buildPackage([
      { step: 1, op: "CLEAR_TEMP_FILES", on_fail: "ABORT" },
      { step: 2, op: "CLEAR_BROWSER_CACHE chrome", on_fail: "ABORT" },
      { step: 3, op: "RUN_SYSTEM_TOOL sw_vers -productVersion", on_fail: "ABORT" },
    ]);

    await expect(
      createPreExecutionSnapshot(uncapturableOnlyPkg, { baseDir, platform: "macos" }),
    ).rejects.toThrow(/zero captured state.*allowBestEffortCacheClear/);
    expect(readdirSync(baseDir)).toEqual([]);

    // With allowBestEffortCacheClear: true, records uncapturableOps explicitly
    const acknowledged = await createPreExecutionSnapshot(uncapturableOnlyPkg, {
      baseDir,
      platform: "macos",
      allowBestEffortCacheClear: true,
    });
    const ackManifest = JSON.parse(
      readFileSync(join(acknowledged.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(ackManifest.capturedResources).toEqual([]);
    expect(ackManifest.uncapturableOps).toHaveLength(3);
    expect(ackManifest.uncapturableOps?.map((u) => u.opType)).toEqual([
      "CLEAR_TEMP_FILES",
      "CLEAR_BROWSER_CACHE",
      "RUN_SYSTEM_TOOL",
    ]);

    // Alongside a real captured target, succeeds without allowBestEffortCacheClear while recording uncapturableOps
    const cfgFile = join(workDir, "app.conf");
    writeFileSync(cfgFile, "k=v\n");
    const mixedPkg = buildPackage([
      { step: 1, op: "CLEAR_TEMP_FILES", on_fail: "ABORT" },
      { step: 2, op: `MODIFY_CONFIG "${cfgFile}" k v2`, on_fail: "ABORT" },
    ]);
    const mixedSnap = await createPreExecutionSnapshot(mixedPkg, { baseDir, platform: "macos" });
    const mixedManifest = JSON.parse(
      readFileSync(join(mixedSnap.backupDir, "manifest.json"), "utf-8"),
    ) as SnapshotManifest;
    expect(mixedManifest.capturedResources).toEqual([cfgFile]);
    expect(mixedManifest.uncapturableOps).toHaveLength(1);
  });

  it("refuses restore on tampered SHA-256, unsafe backupDir permissions, symlinked backupDir/target, or denied originalPath BEFORE touching live files", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const liveFile = join(workDir, "live.conf");
    writeFileSync(liveFile, "original-content");

    const pkg = buildPackage([
      { step: 1, op: `MODIFY_CONFIG "${liveFile}" key val`, on_fail: "ABORT" },
    ]);
    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir, platform: "linux" });
    writeFileSync(liveFile, "after-execution");

    // 1. Tampered backup file SHA-256
    const manifestPath = join(snapshot.backupDir, "manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf-8")) as SnapshotManifest;
    const backupFilePath = join(snapshot.backupDir, manifest.files[0].backupFile);
    chmodSync(backupFilePath, 0o600);
    writeFileSync(backupFilePath, "tampered-content");
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/SHA-256/);
    expect(readFileSync(liveFile, "utf-8")).toBe("after-execution");

    // Restore valid backup bytes for subsequent checks
    writeFileSync(backupFilePath, "original-content");

    // 2. Unsafe permissions on backupDir
    if (process.platform !== "win32") {
      chmodSync(snapshot.backupDir, 0o755);
      await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/unsafe permissions/);
      expect(readFileSync(liveFile, "utf-8")).toBe("after-execution");
      chmodSync(snapshot.backupDir, 0o700);
    }

    // 3. Symlinked backupDir
    const symBackupDir = join(workDir, "sym-backup");
    symlinkSync(snapshot.backupDir, symBackupDir, process.platform === "win32" ? "junction" : "dir");
    await expect(restorePreExecutionSnapshot(symBackupDir)).rejects.toThrow(/symlink/);

    // 4. Live target replaced by a symlink (skipped on unprivileged Windows)
    const outsideTarget = join(workDir, "do-not-overwrite.txt");
    writeFileSync(outsideTarget, "untouched");
    rmSync(liveFile);
    let liveSymlinkCreated = false;
    try {
      symlinkSync(outsideTarget, liveFile);
      liveSymlinkCreated = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (code !== "EPERM" && code !== "EACCES")
      ) {
        throw err;
      }
    }
    if (liveSymlinkCreated) {
      await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/symbolic link/);
      expect(readFileSync(outsideTarget, "utf-8")).toBe("untouched");
      rmSync(liveFile);
    }

    // 5. Tampered manifest pointing originalPath at a denied path
    writeFileSync(liveFile, "after-execution");
    const badManifest: SnapshotManifest = {
      ...manifest,
      files: [{ ...manifest.files[0], originalPath: "/etc/shadow" }],
    };
    writeFileSync(manifestPath, JSON.stringify(badManifest, null, 2));
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/denied or sensitive/);
  });

  it("rejects setuid/setgid/sticky modes, critical services, blocked systemd targets, disallowed regType/values, shallow deletes, and duplicate-key manifests on restore", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const liveFile = join(workDir, "safe.conf");
    writeFileSync(liveFile, "safe=1\n");
    const pkg = buildPackage([
      { step: 1, op: `MODIFY_CONFIG "${liveFile}" timeout 30`, on_fail: "ABORT" },
    ]);
    const snapshot = await createPreExecutionSnapshot(pkg, { baseDir });
    const manifestPath = join(snapshot.backupDir, "manifest.json");
    const rawManifest = readFileSync(manifestPath, "utf-8");
    const manifest = JSON.parse(rawManifest) as SnapshotManifest;

    // 1. Special permission bits (0o4755 / 0o2755 / 0o1777) rejected before live mutation
    for (const unsafeMode of [0o4755, 0o2755, 0o1777, -1]) {
      writeFileSync(
        manifestPath,
        JSON.stringify({
          ...manifest,
          files: [{ ...manifest.files[0], mode: unsafeMode }],
        }),
      );
      await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/unsafe permission mode/);
    }

    // 2. Critical service / disabled security service / blocked systemd unit rejected
    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        services: [{ name: "sshd", startMode: "disabled", activeState: "stopped" }],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/critical service/);

    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        services: [{ name: "poweroff.target", startMode: "enabled", activeState: "active" }],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/systemd unit/);

    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        services: [{ name: "WinDefend", startMode: "disabled", activeState: "stopped" }],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/critical service/);

    // 3. Disallowed regType, unsafe regEntry.values[] entries, and shallow DELETE_REGISTRY rejected
    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        registry: [
          {
            path: "HKCU\\Software\\JustFixItTest\\Demo",
            existed: true,
            valueName: "Timeout",
            regType: "REG_BAD;calc",
            data: "10",
          },
        ],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/disallowed registry type/);

    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        registry: [
          {
            path: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            existed: true,
            values: [{ valueName: "Evil", regType: "REG_SZ", data: "calc.exe" }],
          },
        ],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/Blocked protected Windows registry/);

    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        registry: [
          {
            path: "HKLM\\SOFTWARE\\Microsoft",
            existed: false,
          },
        ],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/at least 4 segments/);

    // 4. Duplicate JSON keys in manifest.json rejected fail-closed via JCS guard
    writeFileSync(manifestPath, rawManifest.replace('"platform":', '"id": "dup", "platform":'));
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(/duplicate.*key/i);

    // 5. Real captured Windows registry values (spaces/(Default), %ENV%, backslashes, semicolons)
    //    and absent named values under 3-segment HKLM\SOFTWARE\<Vendor> restore cleanly via reg.exe argv.
    const regCalls: string[][] = [];
    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        registry: [
          {
            path: "HKLM\\SOFTWARE\\ContosoApp",
            existed: false,
            valueName: "AbsentFlag",
          },
          {
            path: "HKCU\\Software\\ContosoApp\\AbsentDefault",
            existed: false,
            valueName: "(Default)",
          },
          {
            path: "HKCU\\Software\\ContosoApp\\Settings",
            existed: true,
            values: [
              {
                valueName: "(Default)",
                regType: "REG_EXPAND_SZ",
                data: '"%SystemRoot%\\System32\\tool.exe" /arg;v={1234}',
              },
              {
                valueName: "Display Name",
                regType: "REG_SZ",
                data: "C:\\Program Files\\Contoso App\\bin",
              },
            ],
          },
        ],
      }),
    );
    const restoreRegRes = await restorePreExecutionSnapshot(snapshot.backupDir, {
      platform: "windows",
      execFileFn: ((
        file: string,
        args: readonly string[],
        _opts: unknown,
        cb: (err: Error | null, stdout: string, stderr: string) => void,
      ) => {
        regCalls.push([file, ...args]);
        cb(null, "OK", "");
      }) as unknown as SnapshotExecFileRunner,
    });
    expect(restoreRegRes.actions.some((a) => a.kind === "registry")).toBe(true);
    expect(regCalls).toEqual([
      [
        "reg.exe",
        "add",
        "HKCU\\Software\\ContosoApp\\Settings",
        "/ve",
        "/t",
        "REG_EXPAND_SZ",
        "/d",
        '"%SystemRoot%\\System32\\tool.exe" /arg;v={1234}',
        "/f",
      ],
      [
        "reg.exe",
        "add",
        "HKCU\\Software\\ContosoApp\\Settings",
        "/v",
        "Display Name",
        "/t",
        "REG_SZ",
        "/d",
        "C:\\Program Files\\Contoso App\\bin",
        "/f",
      ],
      ["reg.exe", "delete", "HKCU\\Software\\ContosoApp\\AbsentDefault", "/ve", "/f"],
      ["reg.exe", "delete", "HKLM\\SOFTWARE\\ContosoApp", "/v", "AbsentFlag", "/f"],
    ]);

    // 6. Control characters / NUL bytes in registry data or flag-prefixed value names (/va, -f) remain rejected
    for (const smuggled of ["/va", " /f", "-ve"]) {
      writeFileSync(
        manifestPath,
        JSON.stringify({
          ...manifest,
          registry: [
            {
              path: "HKLM\\SOFTWARE",
              existed: false,
              valueName: smuggled,
            },
          ],
        }),
      );
      await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(
        /flag-prefix value name/,
      );
    }

    writeFileSync(
      manifestPath,
      JSON.stringify({
        ...manifest,
        registry: [
          {
            path: "HKCU\\Software\\ContosoApp\\Settings",
            existed: true,
            valueName: "Bad",
            regType: "REG_SZ",
            data: "line1\nline2",
          },
        ],
      }),
    );
    await expect(restorePreExecutionSnapshot(snapshot.backupDir)).rejects.toThrow(
      /invalid registry data/,
    );
  });
});
