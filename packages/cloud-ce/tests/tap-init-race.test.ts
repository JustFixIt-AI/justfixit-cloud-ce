import { linkSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// Swaps the watched path for a symlink right after it was inspected, as an attacker sharing the folder could.
const swap = vi.hoisted(() => ({ path: "", target: "" }));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const lstatSync = (path: string, options?: never) => {
    try {
      return fs.lstatSync(path, options);
    } finally {
      if (swap.path && path === swap.path) {
        swap.path = "";
        fs.rmSync(path, { force: true });
        fs.symlinkSync(swap.target, path);
      }
    }
  };
  return { ...fs, default: fs, lstatSync };
});

const dirs: string[] = [];
afterEach(() => dirs.splice(0).forEach((d) => rmSync(d, { recursive: true, force: true })));

const { runCatalogCli } = await import("../src/catalog-cli.js");

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "jfi-tap-race-"));
  dirs.push(dir);
  const outside = join(dir, "outside.txt");
  const out = join(dir, "justfixit-tap.json");
  writeFileSync(outside, "keep me");
  const run = (...extra: string[]) =>
    runCatalogCli(
      ["tap-init", "--tap-id", "homelab-fixes", "--name", "Homelab", "--url", "https://taps.example.org/x",
        "--public-key", "a".repeat(64), "--namespace", "org.homelab.", "--out", out, ...extra],
      { stdout: () => {}, stderr: () => {} },
    );
  return { outside, out, run };
}

describe("tap-init output races", () => {
  it.skipIf(process.platform === "win32")("--force does not write through a symlink planted after the check", () => {
    const { outside, out, run } = setup();
    writeFileSync(out, "old");
    Object.assign(swap, { path: out, target: outside });
    expect(run("--force")).toBe(0);
    expect(swap.path).toBe("");
    expect(readFileSync(outside, "utf8")).toBe("keep me");
    expect(readFileSync(out, "utf8")).toContain("homelab-fixes");
  });

  it("--force replaces a hard link without changing the other name", () => {
    const { outside, out, run } = setup();
    linkSync(outside, out);
    expect(run("--force")).toBe(0);
    expect(readFileSync(outside, "utf8")).toBe("keep me");
  });
});
