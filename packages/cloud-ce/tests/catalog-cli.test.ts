/**
 * Deterministic tests for `cloud-ce-catalog` CLI (`src/catalog-cli.ts`) and the
 * shipped sample fix directory (`examples/sample-fixes/`) (
 * `justfixit-cloud-ce#14`, `#115`).
 */
import { describe, it, expect, afterEach } from "vitest";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { AddressInfo } from "node:net";
import { validatePackage } from "@justfixit/jfx-lang";
import { isMainModule, runCatalogCli } from "../src/catalog-cli.js";
import { createCloudCeServer } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const cloudCeRoot = resolve(here, "..");
const sampleFixesDir = resolve(cloudCeRoot, "examples/sample-fixes");
const sampleFixPath = join(sampleFixesDir, "com.example.dns.flush.jfx.json");
const catalogGitkeepPath = resolve(cloudCeRoot, "catalog/.gitkeep");

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("packages/cloud-ce sample fixtures and catalog-cli", () => {
  it("ships a schema-valid sample fix package and catalog/.gitkeep for Docker Compose", () => {
    expect(existsSync(catalogGitkeepPath)).toBe(true);
    expect(existsSync(sampleFixPath)).toBe(true);

    const parsed = JSON.parse(readFileSync(sampleFixPath, "utf8")) as unknown;
    const validation = validatePackage(parsed);
    expect(validation.valid, JSON.stringify(validation.errors)).toBe(true);
  });

  it("runs keygen -> build -> verify end-to-end, enforces 0600 key perms, rejects tampering, and boots Cloud CE verified", async () => {
    const keyDir = makeTempDir("jfx-cli-keys-");
    const outDir = makeTempDir("jfx-cli-out-");
    const stdout: string[] = [];
    const stderr: string[] = [];
    const io = {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
    };

    // 1. keygen
    expect(runCatalogCli(["keygen", "--out-dir", keyDir], io)).toBe(0);
    const privPath = join(keyDir, "catalog-private.pem");
    const pubPath = join(keyDir, "catalog-public.hex");
    expect(existsSync(privPath)).toBe(true);
    expect(existsSync(pubPath)).toBe(true);
    // Private key must never be printed to stdout/stderr
    expect(stdout.join("\n")).not.toContain("BEGIN PRIVATE KEY");
    expect(stderr).toEqual([]);
    if (process.platform !== "win32") {
      expect(statSync(privPath).mode & 0o777).toBe(0o600);
    }

    // Refuses overwrite without --force
    expect(runCatalogCli(["keygen", "--out-dir", keyDir], io)).toBe(1);
    expect(stderr.at(-1)).toMatch(/already exist/);

    // 2. build from shipped sample-fixes
    stdout.length = 0;
    stderr.length = 0;
    expect(
      runCatalogCli(
        [
          "build",
          "--source",
          sampleFixesDir,
          "--out",
          outDir,
          "--private-key",
          privPath,
        ],
        io,
      ),
    ).toBe(0);
    const buildOutput = stdout.join("\n");
    expect(buildOutput).toContain("Built 1 package(s)");
    expect(buildOutput).toContain("sha384:");
    expect(buildOutput).not.toContain("sha256");
    expect(buildOutput).toContain("signed: true");
    expect(buildOutput).toContain("packages_signed: 1");

    // 3. verify passes with public key file AND raw hex
    const pubHex = readFileSync(pubPath, "utf8").trim();
    expect(pubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(
      runCatalogCli(["verify", "--catalog", outDir, "--public-key", pubPath], io),
    ).toBe(0);
    expect(
      runCatalogCli(["verify", "--catalog", outDir, "--public-key", pubHex], io),
    ).toBe(0);

    // 4. Server boots cleanly with CLI-built catalog + public key
    const apiKey = `jfx_${randomBytes(24).toString("hex")}`;
    const server = createCloudCeServer({
      catalogDir: outDir,
      catalogPublicKeyHex: pubHex,
      apiKey,
      confirmationSecret: randomBytes(48).toString("hex"),
    });
    await new Promise<void>((resolveListen) =>
      server.listen(0, "127.0.0.1", resolveListen),
    );
    const { port } = server.address() as AddressInfo;
    try {
      const health = (await (
        await fetch(`http://127.0.0.1:${port}/health`)
      ).json()) as { catalog_packages: number; catalog_verified: boolean };
      expect(health).toMatchObject({
        catalog_packages: 1,
        catalog_verified: true,
      });

      const fixResp = await fetch(
        `http://127.0.0.1:${port}/api/v1/fix/com.example.dns.flush?agent_id=cli-test`,
        { headers: { Authorization: `Bearer ${apiKey}` } },
      );
      expect(fixResp.status).toBe(200);
    } finally {
      await new Promise<void>((res, rej) =>
        server.close((err) => (err ? rej(err) : res())),
      );
    }

    // 5. Tampered package file fails verify fail-closed
    const pkgPath = join(outDir, "packages", "com.example.dns.flush", "1.0.0.jfx");
    const origPkg = readFileSync(pkgPath);
    writeFileSync(pkgPath, `${origPkg.toString("utf8")}\n`, "utf8");
    expect(
      runCatalogCli(["verify", "--catalog", outDir, "--public-key", pubPath], io),
    ).toBe(1);
    expect(stderr.at(-1)).toMatch(/SHA-384 hash mismatch/);
    writeFileSync(pkgPath, origPkg);

    // 6. Deleted signature fails verify fail-closed
    unlinkSync(join(outDir, "catalog.json.sig"));
    expect(
      runCatalogCli(["verify", "--catalog", outDir, "--public-key", pubPath], io),
    ).toBe(1);
    expect(stderr.at(-1)).toMatch(/catalog\.json\.sig is missing/);
  });

  it("tightens pre-existing 0644 key file permissions to 0600 on keygen --force and rejects whitespace-only flags", () => {
    const keyDir = makeTempDir("jfx-cli-force-");
    const privPath = join(keyDir, "catalog-private.pem");
    writeFileSync(privPath, "stale-content\n", { encoding: "utf8", mode: 0o644 });
    if (process.platform !== "win32") {
      chmodSync(privPath, 0o644);
      expect(statSync(privPath).mode & 0o777).toBe(0o644);
    }

    const stdout: string[] = [];
    const stderr: string[] = [];
    const io = {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
    };

    expect(runCatalogCli(["keygen", "--out-dir", keyDir, "--force"], io)).toBe(0);
    if (process.platform !== "win32") {
      expect(statSync(privPath).mode & 0o777).toBe(0o600);
    }

    // Whitespace-only flags fail closed
    expect(
      runCatalogCli(["build", "--source", "   ", "--out", keyDir], io),
    ).toBe(1);
    expect(
      runCatalogCli(
        ["build", "--source", sampleFixesDir, "--out", keyDir, "--private-key", "   "],
        io,
      ),
    ).toBe(1);
    expect(
      runCatalogCli(["verify", "--catalog", "   ", "--public-key", "   "], io),
    ).toBe(1);
  });

  it("returns false in isMainModule when argv[1] is undefined", () => {
    const cliSrc = resolve(cloudCeRoot, "src/catalog-cli.ts");
    expect(isMainModule(undefined, pathToFileURL(cliSrc).href)).toBe(false);
  });

  it("recognizes symlinked CLI invocation via isMainModule and executes dist/catalog-cli.js through a symlink", (ctx) => {
    const linkDir = makeTempDir("jfx-cli-symlink-");
    const cliSrc = resolve(cloudCeRoot, "src/catalog-cli.ts");
    const srcLink = join(linkDir, "cloud-ce-catalog-src-link");
    try {
      symlinkSync(cliSrc, srcLink);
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
    expect(isMainModule(srcLink, pathToFileURL(cliSrc).href)).toBe(true);

    // If dist/catalog-cli.js is built, verify real symlinked execution via node
    const cliDist = resolve(cloudCeRoot, "dist/catalog-cli.js");
    if (existsSync(cliDist)) {
      const distLink = join(linkDir, "cloud-ce-catalog");
      try {
        symlinkSync(cliDist, distLink);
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
      const helpOut = execFileSync(process.execPath, [distLink, "--help"], {
        encoding: "utf8",
      });
      expect(helpOut).toContain("cloud-ce-catalog keygen");
    }
  });

  it("warns when keygen writes the private key inside a git repository and stays silent outside", () => {
    const repo = makeTempDir("jfx-cli-inrepo-");
    mkdirSync(join(repo, ".git"));
    const stdout: string[] = [];
    const stderr: string[] = [];
    const io = {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
    };
    expect(runCatalogCli(["keygen", "--out-dir", join(repo, "tmp-keys")], io)).toBe(0);
    expect(stderr).toHaveLength(1);
    expect(stderr[0]).toMatch(
      /^warning: .*catalog-private\.pem is inside the git repository .*move it outside the repository/,
    );
    expect(stderr[0]).not.toContain("BEGIN PRIVATE KEY");

    const outsideErr: string[] = [];
    expect(
      runCatalogCli(["keygen", "--out-dir", join(makeTempDir("jfx-cli-outrepo-"), "keys")], {
        stdout: () => {},
        stderr: (line: string) => outsideErr.push(line),
      }),
    ).toBe(0);
    expect(outsideErr).toEqual([]);
  });

  it("emits monotonic sequence and RFC 3339 expires_at via defaults and --sequence / --expires-in-days flags", () => {
    const keyDir = makeTempDir("jfx-cli-seq-keys-");
    const defaultOut = makeTempDir("jfx-cli-seq-default-");
    const customOut = makeTempDir("jfx-cli-seq-custom-");
    const stdout: string[] = [];
    const stderr: string[] = [];
    const io = {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
    };

    expect(runCatalogCli(["keygen", "--out-dir", keyDir], io)).toBe(0);
    const privPath = join(keyDir, "catalog-private.pem");

    // 1. Default sequence=1 and expires_at=+30d
    stdout.length = 0;
    expect(
      runCatalogCli(
        ["build", "--source", sampleFixesDir, "--out", defaultOut, "--private-key", privPath],
        io,
      ),
    ).toBe(0);
    const defaultCat = JSON.parse(
      readFileSync(join(defaultOut, "catalog.json"), "utf8"),
    ) as { sequence: number; updated_at: string; expires_at: string };
    expect(defaultCat.sequence).toBe(1);
    const defaultDeltaDays =
      (Date.parse(defaultCat.expires_at) - Date.parse(defaultCat.updated_at)) /
      (24 * 60 * 60 * 1000);
    expect(defaultDeltaDays).toBeCloseTo(30, 3);
    expect(stdout.join("\n")).toContain("sequence: 1");

    // 2. Explicit --sequence 42 --expires-in-days 90
    stdout.length = 0;
    expect(
      runCatalogCli(
        [
          "build",
          "--source",
          sampleFixesDir,
          "--out",
          customOut,
          "--private-key",
          privPath,
          "--sequence",
          "42",
          "--expires-in-days",
          "90",
        ],
        io,
      ),
    ).toBe(0);
    const customCat = JSON.parse(
      readFileSync(join(customOut, "catalog.json"), "utf8"),
    ) as { sequence: number; updated_at: string; expires_at: string };
    expect(customCat.sequence).toBe(42);
    const customDeltaDays =
      (Date.parse(customCat.expires_at) - Date.parse(customCat.updated_at)) /
      (24 * 60 * 60 * 1000);
    expect(customDeltaDays).toBeCloseTo(90, 3);
    expect(stdout.join("\n")).toContain("sequence: 42");

    // 3. Invalid --sequence / --expires-in-days fail closed
    for (const badArgs of [
      ["build", "--source", sampleFixesDir, "--out", customOut, "--sequence", "0"],
      ["build", "--source", sampleFixesDir, "--out", customOut, "--sequence", "-1"],
      ["build", "--source", sampleFixesDir, "--out", customOut, "--sequence", "1.5"],
      ["build", "--source", sampleFixesDir, "--out", customOut, "--expires-in-days", "0"],
      ["build", "--source", sampleFixesDir, "--out", customOut, "--expires-in-days", "99999"],
    ]) {
      expect(runCatalogCli(badArgs, io)).toBe(1);
    }
  });

  it("supports --no-sign-packages opt-out on build and fails verify closed on unsigned packages", () => {
    const keyDir = makeTempDir("jfx-cli-nosign-keys-");
    const outDir = makeTempDir("jfx-cli-nosign-out-");
    const stdout: string[] = [];
    const stderr: string[] = [];
    const io = {
      stdout: (line: string) => stdout.push(line),
      stderr: (line: string) => stderr.push(line),
    };

    expect(runCatalogCli(["keygen", "--out-dir", keyDir], io)).toBe(0);
    const privPath = join(keyDir, "catalog-private.pem");
    const pubPath = join(keyDir, "catalog-public.hex");

    stdout.length = 0;
    stderr.length = 0;
    expect(
      runCatalogCli(
        [
          "build",
          "--source",
          sampleFixesDir,
          "--out",
          outDir,
          "--private-key",
          privPath,
          "--no-sign-packages",
        ],
        io,
      ),
    ).toBe(0);
    const buildOutput = stdout.join("\n");
    expect(buildOutput).toContain("signed: true");
    expect(buildOutput).toContain("packages_signed: 0");
    expect(
      readFileSync(
        join(outDir, "packages", "com.example.dns.flush", "1.0.0.jfx"),
      ),
    ).toEqual(readFileSync(sampleFixPath));

    expect(
      runCatalogCli(["verify", "--catalog", outDir, "--public-key", pubPath], io),
    ).toBe(1);
    expect(stderr.at(-1)).toMatch(/failed Ed25519 signature verification/);
  });
});
