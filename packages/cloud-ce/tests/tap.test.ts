import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSignedCatalog,
  generateSigningKeypair,
  validateCommunityTapDescriptor,
  verifyTapCatalogCompliance,
} from "../src/index.js";
import { runCatalogCli } from "../src/catalog-cli.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeSamplePkg(dir: string, packageId: string): void {
  writeFileSync(
    join(dir, `${packageId}.jfx`),
    JSON.stringify({
      jfx_version: "1.0",
      package_id: packageId,
      version: "1.0.0",
      metadata: {
        name: "Homelab Sample Fix",
        description: "Sample read-only tap check.",
        author: "Homelab Group",
        platform: ["linux"],
        category: "other",
        risk_level: "low",
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: ["homelab"],
      },
      diagnostics: { detection_rules: [], applies_when: "ALL" },
      prerequisites: [],
      execution: { steps: [{ step: 1, op: "GET_OS_VERSION → $os", on_fail: "ABORT" }] },
      rollback: { steps: [{ step: 1, op: "LOG 'read-only'", on_fail: "CONTINUE" }] },
      verification: { success_criteria: [] },
      signatures: { content_hash: `sha256:${"0".repeat(64)}` },
    }),
    "utf8",
  );
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("OSS-4 Opt-In Community Catalog Taps", () => {
  it("validates valid descriptors and rejects reserved IDs, official namespace squatting, and non-HTTPS URLs", () => {
    const kp = generateSigningKeypair();
    const ok = validateCommunityTapDescriptor({
      tap_id: "homelab-fixes",
      display_name: "Homelab Community Fixes",
      catalog_url: "https://homelab-fixes.example.org/",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    });
    expect(ok.catalog_url).toBe("https://homelab-fixes.example.org");
    expect(ok.schema_version).toBe(1);
    expect(ok.enabled).toBe(true);

    expect(() =>
      validateCommunityTapDescriptor({ ...ok, tap_id: "official" }),
    ).toThrow(/Reserved tap_id/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com.justfixit."] }),
    ).toThrow(/official namespace/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com."] }),
    ).toThrow(/two reverse-DNS labels/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com.justfixit.sub."] }),
    ).toThrow(/official namespace/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, catalog_url: "http://homelab-fixes.example.org" }),
    ).toThrow(/https/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, catalog_url: "https://u:p@homelab-fixes.example.org" }),
    ).toThrow(/credentials/);
  });

  it("verifies signed tap catalogs inside declared namespace and rejects out-of-namespace packages", () => {
    const kp = generateSigningKeypair();
    const srcOk = makeTempDir("jfi-tap-src-ok-");
    const catOk = makeTempDir("jfi-tap-cat-ok-");
    writeSamplePkg(srcOk, "org.homelab.nas-check");
    buildSignedCatalog(srcOk, catOk, kp.privateKeyPem);

    const desc = validateCommunityTapDescriptor({
      tap_id: "homelab-fixes",
      display_name: "Homelab Fixes",
      catalog_url: "https://homelab-fixes.example.org",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    });
    const res = verifyTapCatalogCompliance(desc, catOk);
    expect(res.packageCount).toBe(1);

    // Out-of-namespace package MUST fail closed
    const srcBad = makeTempDir("jfi-tap-src-bad-");
    const catBad = makeTempDir("jfi-tap-cat-bad-");
    writeSamplePkg(srcBad, "org.other.unauthorized-fix");
    buildSignedCatalog(srcBad, catBad, kp.privateKeyPem);
    expect(() => verifyTapCatalogCompliance(desc, catBad)).toThrow(/outside allowed_namespace_prefixes/);

    // CLI tap-init + tap-verify roundtrip
    const outDir = makeTempDir("jfi-tap-cli-");
    const tapPath = join(outDir, "justfixit-tap.json");
    const errInit: string[] = [];
    const codeInit = runCatalogCli(
      [
        "tap-init",
        "--tap-id",
        "homelab-fixes",
        "--name",
        "Homelab Fixes",
        "--url",
        "https://homelab-fixes.example.org",
        "--public-key",
        kp.publicKeyHex,
        "--namespace",
        "org.homelab.",
        "--out",
        tapPath,
      ],
      { stdout: () => {}, stderr: (l) => errInit.push(l) },
    );
    expect(codeInit, errInit.join("\n")).toBe(0);
    expect(JSON.parse(readFileSync(tapPath, "utf8")).tap_id).toBe("homelab-fixes");

    const errVerify: string[] = [];
    const codeVerify = runCatalogCli(
      ["tap-verify", "--tap", tapPath, "--catalog", catOk],
      { stdout: () => {}, stderr: (l) => errVerify.push(l) },
    );
    expect(codeVerify, errVerify.join("\n")).toBe(0);
  });
});
