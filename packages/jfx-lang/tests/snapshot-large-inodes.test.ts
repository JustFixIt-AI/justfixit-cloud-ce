import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import type { JfxPackage } from "@justfixit/shared-types";
import { computeContentHash } from "../src/signature.js";

// NTFS file IDs exceed 2^53: neighbouring directories get the same id once rounded to a number.
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const ids = new Map<string, bigint>();
  const lstatSync = (path: string, options?: { bigint?: boolean }) => {
    const stats = fs.lstatSync(path, options as never) as unknown as { ino: bigint | number };
    if (!ids.has(path)) ids.set(path, (40n << 48n) + BigInt(path.endsWith("nested") ? 1 : 0));
    const id = ids.get(path)!;
    stats.ino = options?.bigint ? id : Number(id);
    return stats;
  };
  return { ...fs, default: fs, lstatSync };
});

const { createPreExecutionSnapshot } = await import("../src/snapshot.js");

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));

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

it("captures nested directories whose 64-bit file ids round to the same number", async () => {
  // .native expands 8.3 short names such as RUNNER~1, which the path policy rejects
  const work = realpathSync.native(mkdtempSync(join(tmpdir(), "jfx-ino-")));
  dirs.push(work);
  const baseDir = join(work, "snapshots");
  const src = join(work, "src");
  mkdirSync(baseDir, { mode: 0o700 });
  mkdirSync(join(src, "nested"), { recursive: true });
  writeFileSync(join(src, "nested", "child.txt"), "child");

  const pkg = buildPackage([{ step: 1, op: `MOVE_FILE "${src}" "${join(work, "dst")}"`, on_fail: "ABORT" }]);
  const snapshot = await createPreExecutionSnapshot(pkg, { baseDir });
  const manifest = JSON.parse(readFileSync(join(snapshot.backupDir, "manifest.json"), "utf-8"));
  expect(manifest.directories.map((d: { originalPath: string }) => d.originalPath)).toEqual([src, join(src, "nested")]);
});
