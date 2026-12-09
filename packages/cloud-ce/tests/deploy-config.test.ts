/**
 * Deterministic contract tests for `packages/cloud-ce/Dockerfile` and
 * `packages/cloud-ce/docker-compose.yml` (`BUG-052`, `justfixit-cloud-ce#11`,
 * `justfixit-cloud-ce#12`).
 *
 * Ensures:
 * - `Dockerfile` copies `package.json` for every `cloud-ce` workspace package
 *   so `pnpm install --frozen-lockfile` succeeds from the curated repo root.
 * - `Dockerfile` copies `packages/signing` and builds `@justfixit/signing`
 *   before `@justfixit/jfx-lang`.
 * - `docker-compose.yml` defaults `OLLAMA_BASE_URL` to empty when the `ollama`
 *   profile is off, binds host port strictly to `127.0.0.1`, and requires
 *   `CLOUD_CE_CONFIRMATION_SECRET`.
 */
import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const cloudCeRoot = resolve(here, "..");
const repoRoot = resolve(cloudCeRoot, "../..");
const dockerfilePath = resolve(cloudCeRoot, "Dockerfile");
const composePath = resolve(cloudCeRoot, "docker-compose.yml");
const targetsJsonPath = resolve(repoRoot, "scripts/oss-export/targets.json");

const REQUIRED_CLOUD_CE_WORKSPACES = [
  "packages/shared-types",
  "packages/signing",
  "packages/ai-providers",
  "packages/jfx-lang",
  "packages/sdk/javascript",
  "packages/cloud-ce",
] as const;

describe("packages/cloud-ce/Dockerfile contract (BUG-052 / justfixit-cloud-ce#12)", () => {
  const dockerfile = readFileSync(dockerfilePath, "utf8");
  const lines = dockerfile
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));

  it("copies package.json for every cloud-ce workspace package before pnpm install --frozen-lockfile", () => {
    let expectedWorkspaces: string[] = [...REQUIRED_CLOUD_CE_WORKSPACES];
    // When running in the full monorepo, cross-check against the curated export target manifest.
    if (existsSync(targetsJsonPath)) {
      const manifest = JSON.parse(readFileSync(targetsJsonPath, "utf8")) as {
        targets?: { "cloud-ce"?: { workspace_packages?: string[] } };
      };
      const manifestWorkspaces = manifest.targets?.["cloud-ce"]?.workspace_packages;
      if (Array.isArray(manifestWorkspaces) && manifestWorkspaces.length > 0) {
        expectedWorkspaces = manifestWorkspaces;
      }
    }

    const installIdx = lines.findIndex((l) =>
      /^RUN\s+pnpm\s+install\b.*--frozen-lockfile/.test(l),
    );
    expect(installIdx, "Dockerfile must run pnpm install --frozen-lockfile").toBeGreaterThan(-1);
    expect(dockerfile).not.toContain("--no-frozen-lockfile");

    for (const wsPkg of expectedWorkspaces) {
      const copyPkgJsonRe = new RegExp(
        `^COPY\\s+${wsPkg.replaceAll("/", "\\/")}\\/package\\.json\\s+${wsPkg.replaceAll("/", "\\/")}\\/package\\.json$`,
      );
      const copyFullDirRe = new RegExp(
        `^COPY\\s+${wsPkg.replaceAll("/", "\\/")}\\/?\\s+${wsPkg.replaceAll("/", "\\/")}\\/?$`,
      );
      const idx = lines.findIndex(
        (l) => copyPkgJsonRe.test(l) || copyFullDirRe.test(l),
      );
      expect(
        idx,
        `Dockerfile must COPY ${wsPkg}/package.json (or ${wsPkg}) before pnpm install --frozen-lockfile`,
      ).toBeGreaterThan(-1);
      expect(
        idx,
        `${wsPkg} manifest COPY must appear before pnpm install --frozen-lockfile`,
      ).toBeLessThan(installIdx);
    }
  });

  it("copies packages/signing source and builds @justfixit/signing before @justfixit/jfx-lang and @justfixit/cloud-ce", () => {
    expect(
      lines.some((l) => /^COPY\s+packages\/signing\/?\s+packages\/signing\/?$/.test(l)),
      "Dockerfile must COPY packages/signing source",
    ).toBe(true);

    const sharedIdx = lines.findIndex((l) =>
      /^RUN\s+pnpm\s+--filter\s+@justfixit\/shared-types\s+build\b/.test(l),
    );
    const signingIdx = lines.findIndex((l) =>
      /^RUN\s+pnpm\s+--filter\s+@justfixit\/signing\s+build\b/.test(l),
    );
    const jfxIdx = lines.findIndex((l) =>
      /^RUN\s+pnpm\s+--filter\s+@justfixit\/jfx-lang\s+build\b/.test(l),
    );
    const cloudCeIdx = lines.findIndex((l) =>
      /^RUN\s+pnpm\s+--filter\s+@justfixit\/cloud-ce\s+build\b/.test(l),
    );

    expect(sharedIdx).toBeGreaterThan(-1);
    expect(signingIdx).toBeGreaterThan(sharedIdx);
    expect(jfxIdx).toBeGreaterThan(signingIdx);
    expect(cloudCeIdx).toBeGreaterThan(jfxIdx);
  });
});

describe("packages/cloud-ce/docker-compose.yml contract (BUG-052 / justfixit-cloud-ce#11)", () => {
  const compose = readFileSync(composePath, "utf8");

  it("defaults OLLAMA_BASE_URL to empty when the ollama profile is off", () => {
    expect(compose).toMatch(/OLLAMA_BASE_URL:\s*["']\$\{OLLAMA_BASE_URL:-\}["']/);
    expect(compose).not.toMatch(/OLLAMA_BASE_URL:\s*["']\$\{OLLAMA_BASE_URL:-http:\/\/ollama:11434\}["']/);
    expect(compose).toMatch(/profiles:\s*\["ollama"\]/);
  });

  it("binds host port to loopback 127.0.0.1 and requires CLOUD_CE_CONFIRMATION_SECRET", () => {
    expect(compose).toContain('"127.0.0.1:8080:8080"');
    expect(compose).toMatch(
      /CLOUD_CE_CONFIRMATION_SECRET:\s*["']\$\{CLOUD_CE_CONFIRMATION_SECRET:\?[^}]+\}["']/,
    );
  });
});
