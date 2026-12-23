/**
 * Deterministic contract tests for `packages/cloud-ce/Dockerfile`,
 * `packages/cloud-ce/docker-compose.yml`, and BYO-GCP deployment assets
 * (`packages/cloud-ce/infra/gcp-ce/{deploy-gcp-ce.sh,main.tf,variables.tf}`).
 */
import { afterEach, describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSignedCatalog, generateSigningKeypair } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const cloudCeRoot = resolve(here, "..");
const repoRoot = resolve(cloudCeRoot, "../..");
const dockerfilePath = resolve(cloudCeRoot, "Dockerfile");
const composePath = resolve(cloudCeRoot, "docker-compose.yml");
const catalogGitkeepPath = resolve(cloudCeRoot, "catalog/.gitkeep");
const deployScriptPath = resolve(cloudCeRoot, "infra/gcp-ce/deploy-gcp-ce.sh");
const mainTfPath = resolve(cloudCeRoot, "infra/gcp-ce/main.tf");
const variablesTfPath = resolve(cloudCeRoot, "infra/gcp-ce/variables.tf");
const targetsJsonPath = resolve(repoRoot, "scripts/oss-export/targets.json");

const REQUIRED_CLOUD_CE_WORKSPACES = [
  "packages/shared-types",
  "packages/signing",
  "packages/ai-providers",
  "packages/jfx-lang",
  "packages/sdk/javascript",
  "packages/cloud-ce",
] as const;

describe("packages/cloud-ce/Dockerfile contract", () => {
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

describe("packages/cloud-ce/docker-compose.yml contract", () => {
  const compose = readFileSync(composePath, "utf8");

  it("defaults OLLAMA_BASE_URL to empty when the ollama profile is off", () => {
    expect(compose).toMatch(/OLLAMA_BASE_URL:\s*["']\$\{OLLAMA_BASE_URL:-\}["']/);
    expect(compose).not.toMatch(/OLLAMA_BASE_URL:\s*["']\$\{OLLAMA_BASE_URL:-http:\/\/ollama:11434\}["']/);
    expect(compose).toMatch(/profiles:\s*\["ollama"\]/);
  });

  it("binds host port to loopback 127.0.0.1, requires CLOUD_CE_CONFIRMATION_SECRET, wires API key and catalog key envs, and mounts existing ./catalog", () => {
    expect(compose).toContain('"127.0.0.1:8080:8080"');
    expect(compose).toMatch(/CLOUD_CE_API_KEY:\s*["']\$\{CLOUD_CE_API_KEY:-\}["']/);
    expect(compose).toMatch(/CLOUD_CE_API_KEYS_JSON:\s*["']\$\{CLOUD_CE_API_KEYS_JSON:-\}["']/);
    expect(compose).toMatch(
      /CLOUD_CE_CONFIRMATION_SECRET:\s*["']\$\{CLOUD_CE_CONFIRMATION_SECRET:\?[^}]+\}["']/,
    );
    expect(compose).toMatch(/CLOUD_CE_CATALOG_PUBLIC_KEY_HEX:/);
    expect(compose).toMatch(
      /CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON:\s*["']\$\{CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON:-\}["']/,
    );
    expect(compose).toMatch(/CLOUD_CE_ALLOW_UNSIGNED_CATALOG:/);
    expect(existsSync(catalogGitkeepPath)).toBe(true);
  });
});

describe("BYO-GCP deploy-gcp-ce.sh & Terraform contract", () => {
  const script = readFileSync(deployScriptPath, "utf8");
  const mainTf = readFileSync(mainTfPath, "utf8");
  const variablesTf = readFileSync(variablesTfPath, "utf8");
  const tempRoots: string[] = [];

  afterEach(() => {
    while (tempRoots.length > 0) {
      rmSync(tempRoots.pop() as string, { recursive: true, force: true });
    }
  });

  /**
   * Copy the deploy script into a throwaway repository layout so its catalog checks
   * run against a catalog built for the test, never against the working tree.
   */
  function makeDeployLayout(withCatalog: boolean): { script: string; publicKeyHex: string; root: string } {
    const root = mkdtempSync(join(tmpdir(), "cloud-ce-deploy-"));
    tempRoots.push(root);
    const infraDir = join(root, "packages/cloud-ce/infra/gcp-ce");
    const catalogDir = join(root, "packages/cloud-ce/catalog");
    mkdirSync(infraDir, { recursive: true });
    mkdirSync(catalogDir, { recursive: true });
    writeFileSync(join(catalogDir, ".gitkeep"), "");
    const copied = join(infraDir, "deploy-gcp-ce.sh");
    copyFileSync(deployScriptPath, copied);
    const kp = generateSigningKeypair();
    if (withCatalog) {
      buildSignedCatalog(resolve(cloudCeRoot, "examples/sample-fixes"), catalogDir, kp.privateKeyPem);
    }
    return { script: copied, publicKeyHex: kp.publicKeyHex, root };
  }

  function runDeploy(layoutScript: string, env: Record<string, string>, args: string[] = []): string {
    return execFileSync("bash", [layoutScript, ...args], {
      env: { PATH: process.env.PATH, GCP_PROJECT: "my-byo-project-123", DRY_RUN: "1", ...env },
      encoding: "utf8",
      stdio: "pipe",
    });
  }

  function deployError(layoutScript: string, env: Record<string, string>): string {
    try {
      runDeploy(layoutScript, env);
    } catch (err) {
      return String((err as { stderr?: string }).stderr ?? "");
    }
    throw new Error("deploy-gcp-ce.sh unexpectedly succeeded");
  }

  it("fails fast before any build when no signed catalog is baked or the catalog key is unset", () => {
    if (process.platform === "win32") return;

    const empty = makeDeployLayout(false);
    expect(deployError(empty.script, { CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: empty.publicKeyHex })).toMatch(
      /No signed catalog to deploy: packages\/cloud-ce\/catalog\/catalog\.json is missing\. Build a signed catalog/,
    );

    const unsigned = makeDeployLayout(true);
    rmSync(join(unsigned.root, "packages/cloud-ce/catalog/catalog.json.sig"));
    expect(deployError(unsigned.script, { CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: unsigned.publicKeyHex })).toMatch(
      /catalog\.json\.sig is missing/,
    );

    const signed = makeDeployLayout(true);
    expect(deployError(signed.script, {})).toMatch(/CLOUD_CE_CATALOG_PUBLIC_KEY_HEX is required/);

    const out = runDeploy(signed.script, { CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: signed.publicKeyHex });
    expect(out).toContain("CLOUD_CE_CATALOG_DIR=/data/catalog");
    expect(out).toContain(`CLOUD_CE_CATALOG_PUBLIC_KEY_HEX=${signed.publicKeyHex}`);
    expect(out).toContain("packages/cloud-ce/catalog -> /data/catalog (present (not verified locally");
    // The real script must also stop on the working tree's placeholder-only catalog directory.
    if (!existsSync(resolve(cloudCeRoot, "catalog/catalog.json"))) {
      expect(deployError(deployScriptPath, { CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: signed.publicKeyHex })).toMatch(
        /No signed catalog to deploy/,
      );
    }
  });

  it.runIf(existsSync(resolve(cloudCeRoot, "dist/catalog-cli.js")) && process.platform !== "win32")(
    "verifies the catalog against the given key before deploying when the CLI is built",
    () => {
      const layout = makeDeployLayout(true);
      symlinkSync(resolve(cloudCeRoot, "dist"), join(layout.root, "packages/cloud-ce/dist"));
      expect(
        runDeploy(layout.script, { CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: layout.publicKeyHex }),
      ).toContain("(verified locally)");
      expect(
        deployError(layout.script, {
          CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: generateSigningKeypair().publicKeyHex,
        }),
      ).toMatch(/does not verify under CLOUD_CE_CATALOG_PUBLIC_KEY_HEX/);
    },
  );

  it("bakes packages/cloud-ce/catalog into the image and points the server at it", () => {
    const dockerfile = readFileSync(dockerfilePath, "utf8");
    expect(dockerfile).toMatch(
      /COPY --from=builder --chown=node:node \/app\/packages\/cloud-ce\/catalog \/data\/catalog/,
    );
    expect(dockerfile).toMatch(/ENV CLOUD_CE_CATALOG_DIR=\/data\/catalog/);
    expect(readFileSync(composePath, "utf8")).toMatch(/CLOUD_CE_CATALOG_DIR:\s*"\/data\/catalog"/);
    expect(script).toContain("CLOUD_CE_CATALOG_DIR=/data/catalog");
    expect(mainTf).toMatch(/name\s*=\s*"CLOUD_CE_CATALOG_DIR"\s*\n\s*value\s*=\s*"\/data\/catalog"/);
    expect(mainTf).toMatch(
      /env \{\s*\n\s*name\s*=\s*"CLOUD_CE_CATALOG_PUBLIC_KEY_HEX"\s*\n\s*value\s*=\s*var\.catalog_public_key_hex/,
    );
    const keyVariable = /variable\s+"catalog_public_key_hex"\s*\{[\s\S]*?\n\}/.exec(variablesTf)?.[0] ?? "";
    expect(keyVariable).not.toMatch(/default\s*=/);
    expect(keyVariable).not.toContain('== ""');
    expect(readFileSync(resolve(cloudCeRoot, "infra/gcp-ce/outputs.tf"), "utf8")).toMatch(
      /server does not read it/,
    );
  });

  it("configures CLOUD_CE_CONFIRMATION_SECRET from Secret Manager, CLOUD_CE_HOST=0.0.0.0, optional catalog key, and defaults to --no-allow-unauthenticated in deploy-gcp-ce.sh", () => {
    expect(script).toContain("CLOUD_CE_HOST=0.0.0.0");
    expect(script).toContain("CLOUD_CE_CONFIRMATION_SECRET=");
    expect(script).toContain("--set-secrets");
    expect(script).toContain("--set-env-vars");
    expect(script).toContain("CLOUD_CE_CATALOG_PUBLIC_KEY_HEX");
    expect(script).toContain('AUTH_FLAG="--no-allow-unauthenticated"');
    expect(script).toContain("--allow-unauthenticated");
    // Must not hardcode an unconditional --allow-unauthenticated flag on gcloud run deploy
    expect(script).not.toMatch(/gcloud run deploy[\s\S]*\n\s*--allow-unauthenticated\s*$/);
  });

  it("validates deploy-gcp-ce.sh DRY_RUN behavior for default authenticated mode, opt-in public mode, required catalog key, and fail-closed inputs", () => {
    if (process.platform === "win32") return;
    const layout = makeDeployLayout(true);
    const deployScriptPath = layout.script;
    const samplePubHex = layout.publicKeyHex;

    // Default DRY_RUN: --no-allow-unauthenticated, CLOUD_CE_HOST=0.0.0.0, both secrets wired
    const defaultOut = execFileSync("bash", [deployScriptPath], {
      env: {
        PATH: process.env.PATH,
        GCP_PROJECT: "my-byo-project-123",
        CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: samplePubHex,
        DRY_RUN: "1",
      },
      encoding: "utf8",
    });
    expect(defaultOut).toContain("CLOUD_CE_API_KEY=cloud-ce-api-key:latest");
    expect(defaultOut).toContain(
      "CLOUD_CE_CONFIRMATION_SECRET=cloud-ce-confirmation-secret:latest",
    );
    expect(defaultOut).toContain("CLOUD_CE_HOST=0.0.0.0");
    expect(defaultOut).toContain("--no-allow-unauthenticated");

    // Opt-in public access + 64-hex catalog public key
    const optInOut = execFileSync(
      "bash",
      [deployScriptPath, "--allow-unauthenticated"],
      {
        env: {
          PATH: process.env.PATH,
          GCP_PROJECT: "my-byo-project-123",
          CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: samplePubHex,
          DRY_RUN: "1",
        },
        encoding: "utf8",
      },
    );
    expect(optInOut).toContain("--allow-unauthenticated");
    expect(optInOut).toContain(`CLOUD_CE_CATALOG_PUBLIC_KEY_HEX=${samplePubHex}`);

    // Malformed catalog public key fails closed
    expect(() =>
      execFileSync("bash", [deployScriptPath], {
        env: {
          PATH: process.env.PATH,
          GCP_PROJECT: "my-byo-project-123",
          CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: "not-a-64-hex-key",
          DRY_RUN: "1",
        },
        encoding: "utf8",
        stdio: "pipe",
      }),
    ).toThrow();

    // Unknown CLI flag fails closed
    expect(() =>
      execFileSync("bash", [deployScriptPath, "--unknown-flag"], {
        env: {
          PATH: process.env.PATH,
          GCP_PROJECT: "my-byo-project-123",
          CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: samplePubHex,
          DRY_RUN: "1",
        },
        encoding: "utf8",
        stdio: "pipe",
      }),
    ).toThrow();

    // --help prints header comments cleanly without leaking set -euo pipefail
    const helpOut = execFileSync("bash", [deployScriptPath, "--help"], {
      env: { PATH: process.env.PATH },
      encoding: "utf8",
    });
    expect(helpOut).toContain("BYO-GCP Cloud Run Free-Tier deploy");
    expect(helpOut).not.toContain("set -euo pipefail");

    // Malformed GCP_REGION fails closed
    expect(() =>
      execFileSync("bash", [deployScriptPath], {
        env: {
          PATH: process.env.PATH,
          GCP_PROJECT: "my-byo-project-123",
          GCP_REGION: "us-central1; rm -rf /",
          CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: samplePubHex,
          DRY_RUN: "1",
        },
        encoding: "utf8",
        stdio: "pipe",
      }),
    ).toThrow();
  });

  it("configures Secret Manager CLOUD_CE_CONFIRMATION_SECRET, CLOUD_CE_HOST=0.0.0.0, optional catalog key, least-privilege IAM, and authenticated default in Terraform", () => {
    expect(mainTf).toContain('"secretmanager.googleapis.com"');
    expect(mainTf).toMatch(/name\s*=\s*"CLOUD_CE_HOST"[\s\S]*value\s*=\s*"0\.0\.0\.0"/);
    expect(mainTf).toMatch(
      /name\s*=\s*"CLOUD_CE_CONFIRMATION_SECRET"[\s\S]*secret\s*=\s*var\.confirmation_secret_id/,
    );
    expect(mainTf).toContain("CLOUD_CE_CATALOG_PUBLIC_KEY_HEX");
    expect(mainTf).toContain("roles/secretmanager.secretAccessor");
    expect(mainTf).toMatch(
      /resource\s+"google_cloud_run_v2_service_iam_member"\s+"public_invoker"[\s\S]*count\s*=\s*var\.allow_unauthenticated\s*\?\s*1\s*:\s*0/,
    );

    expect(variablesTf).toMatch(
      /variable\s+"api_key_secret_id"[\s\S]*default\s*=\s*"cloud-ce-api-key"/,
    );
    expect(variablesTf).toMatch(
      /variable\s+"confirmation_secret_id"[\s\S]*default\s*=\s*"cloud-ce-confirmation-secret"/,
    );
    expect(variablesTf).toMatch(
      /variable\s+"allow_unauthenticated"[\s\S]*default\s*=\s*false/,
    );
    expect(variablesTf).toMatch(
      /variable\s+"catalog_public_key_hex"[\s\S]*\^\[0-9a-fA-F\]\{64\}\$/,
    );
  });
});
