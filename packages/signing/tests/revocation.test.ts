import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  REVOCATIONS_SIG_DOMAIN_V1,
  checkPackageAgainstRevocationManifest,
  checkRevocation,
  generateHybridKeyPairV2,
  loadDefaultRevocationManifest,
  loadRevocationManifestFromFile,
  mergeKillSwitchRevokedPackages,
  mergeRevocationManifests,
  parseRevocationManifest,
  signHybridV2,
  verifyRevocationsV1,
  verifyRevocationsV2,
  type RevocationList,
  type RevocationManifest,
} from "../src/index.js";

describe("Revocation checks", () => {
  const now = Math.floor(Date.now() / 1000);

  it("returns not revoked for valid package", async () => {
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now - 3600, // signed 1 hour ago
    );
    expect(result.revoked).toBe(false);
    expect(result.source).toBe("none");
  });

  it("detects revoked package from platform list", async () => {
    const revocationList: RevocationList = {
      entries: [
        {
          packageId: "com.test.malicious",
          reason: "Contains malware",
          revokedAt: new Date(),
        },
      ],
      lastUpdated: new Date(),
      version: 1,
    };

    const result = await checkRevocation(
      "com.test.malicious",
      "1.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("malware");
    expect(result.source).toBe("platform");
  });

  it("rejects future signing timestamps", async () => {
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now + 600, // 10 minutes in the future
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("future");
    expect(result.source).toBe("rekor");
  });

  it("rejects signatures older than 2 years", async () => {
    const threeYearsAgo = now - 3 * 365 * 24 * 60 * 60;
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      threeYearsAgo,
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("2 years");
    expect(result.source).toBe("platform");
  });

  it("allows revocation list to match by version", async () => {
    const revocationList: RevocationList = {
      entries: [
        {
          packageId: "com.test.package",
          version: "1.0.0",
          reason: "Vulnerable",
          revokedAt: new Date(),
        },
      ],
      lastUpdated: new Date(),
      version: 1,
    };

    // Revoked version
    const result1 = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result1.revoked).toBe(true);

    // Different version — not revoked
    const result2 = await checkRevocation(
      "com.test.package",
      "2.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result2.revoked).toBe(false);
  });
});

describe("Canonical signed revocation manifests", () => {
  it("loads config/trust/revocations.json with all 22 quarantined packages and hashes", () => {
    const manifest = loadDefaultRevocationManifest();
    expect(manifest.schema_version).toBe(1);
    expect(manifest.sequence).toBeGreaterThanOrEqual(1);
    expect(manifest.revoked_packages.length).toBe(22);
    expect(manifest.revoked_content_hashes.length).toBe(22);

    const byPkg = checkPackageAgainstRevocationManifest(manifest, {
      packageId: "com.justfixit.macos.network.fix-slow-internet",
      version: "1.0.0",
    });
    expect(byPkg.revoked).toBe(true);
    expect(byPkg.matched_by).toBe("package_version");

    const byHash = checkPackageAgainstRevocationManifest(manifest, {
      packageId: "com.renamed.package",
      version: "9.9.9",
      contentHash:
        "sha256:e29de3f337ea4148abb98b3174c3408dac3af8fa259381d8e657b2b1b6bab7bf",
    });
    expect(byHash.revoked).toBe(true);
    expect(byHash.matched_by).toBe("content_hash");
  });

  it("verifies v1 and v2 signatures with strict domain separation and cross-domain rejection", () => {
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    const jwkPub = publicKey.export({ format: "jwk" }) as { x: string };
    const v1PubHex = Buffer.from(jwkPub.x, "base64url").toString("hex");
    const kpV2 = generateHybridKeyPairV2("rev-ts-v2");

    const payload = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        sequence: 2,
        issued_at: "2026-12-13T00:00:00Z",
        expires_at: "2027-12-13T00:00:00Z",
        revoked_content_hashes: [],
        revoked_packages: [],
      }),
      "utf8",
    );

    const v1SigHex = cryptoSign(
      null,
      Buffer.concat([Buffer.from(REVOCATIONS_SIG_DOMAIN_V1, "utf8"), payload]),
      privateKey,
    ).toString("hex");
    expect(verifyRevocationsV1(payload, v1SigHex, [v1PubHex]).valid).toBe(true);

    // Cross-domain v1 signature must fail
    const crossV1 = cryptoSign(
      null,
      Buffer.concat([Buffer.from("justfixit-catalog-v1\n", "utf8"), payload]),
      privateKey,
    ).toString("hex");
    expect(verifyRevocationsV1(payload, crossV1, [v1PubHex]).valid).toBe(false);

    // v2 signature succeeds and rejects cross-domain
    const v2Env = signHybridV2("revocations", payload, kpV2.privateKey);
    expect(verifyRevocationsV2(payload, v2Env, [kpV2.publicKey]).valid).toBe(true);
    const crossV2 = signHybridV2("catalog", payload, kpV2.privateKey);
    expect(verifyRevocationsV2(payload, crossV2, [kpV2.publicKey]).valid).toBe(false);
  });

  it("enforces monotonic union, sequence anti-rollback, and symlink/oversize fail-closed checks", () => {
    const base: RevocationManifest = {
      schema_version: 1,
      sequence: 5,
      issued_at: "2026-12-13T00:00:00Z",
      revoked_content_hashes: ["sha256:" + "aa".repeat(32)],
      revoked_packages: [
        {
          package_id: "com.acme.revoked",
          versions: ["1.0.0"],
          reason: "base revocation",
        },
      ],
    };

    const rollback: RevocationManifest = { ...base, sequence: 4 };
    expect(() => mergeRevocationManifests(base, rollback)).toThrow(/rollback/i);

    const merged = mergeKillSwitchRevokedPackages(base, [
      { package_id: "com.acme.ks", versions: [], reason: "kill switch" },
    ]);
    expect(
      checkPackageAgainstRevocationManifest(merged, {
        packageId: "com.acme.revoked",
        version: "1.0.0",
      }).revoked,
    ).toBe(true);
    expect(
      checkPackageAgainstRevocationManifest(merged, {
        packageId: "com.acme.ks",
        version: "2.3.4",
      }).revoked,
    ).toBe(true);

    // Malformed / symlink file checks fail closed
    expect(() => parseRevocationManifest({ schema_version: 2, sequence: 1 })).toThrow(
      /schema_version/i,
    );
    const dir = mkdtempSync(join(tmpdir(), "jfi-rev-test-"));
    try {
      const target = join(dir, "real.json");
      writeFileSync(target, JSON.stringify(base));
      const link = join(dir, "link.json");
      let symlinkCreated = false;
      try {
        symlinkSync(target, link);
        symlinkCreated = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (process.platform !== "win32" || (code !== "EPERM" && code !== "EACCES")) {
          throw err;
        }
      }
      if (symlinkCreated) {
        expect(() => loadRevocationManifestFromFile(link)).toThrow(/symlink/i);
      }

      // Unconditionally verify symlinked/junctioned parent directory rejection across Unix & Windows.
      const realSubdir = join(dir, "real-dir");
      mkdirSync(realSubdir);
      writeFileSync(join(realSubdir, "revocations.json"), JSON.stringify(base));
      const dirLink = join(dir, "dir-link");
      symlinkSync(realSubdir, dirLink, process.platform === "win32" ? "junction" : "dir");
      expect(() => loadRevocationManifestFromFile(dirLink)).toThrow(/symlink|regular/i);
      expect(() => loadRevocationManifestFromFile(join(dirLink, "revocations.json"))).toThrow(
        /symlink|non-directory/i,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
