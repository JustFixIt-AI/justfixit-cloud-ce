/**
 * Unit tests for package signing and fail-closed verification in
 * `src/catalog-tools.ts` (`buildSignedCatalog` and `verifyCatalogDirectory`).
 */
import { createHash, createPrivateKey, sign as cryptoSign } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  REVOCATIONS_SIG_DOMAIN_V1,
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
  signPackageHybridV2,
  verifyPackage,
} from "@justfixit/jfx-lang";
import {
  buildSignedCatalog,
  generateHybridSigningKeypairV2,
  generateSigningKeypair,
  signArtifactBytes,
  signArtifactHybridV2,
  verifyCatalogDirectory,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const cloudCeRoot = resolve(here, "..");
const sampleFixesDir = resolve(cloudCeRoot, "examples/sample-fixes");
const sampleFixPath = join(sampleFixesDir, "com.example.dns.flush.jfx.json");

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function resignCatalogManifest(
  catalogDir: string,
  pkgBytes: Buffer,
  privateKeyPem: string,
): void {
  const catalogPath = join(catalogDir, "catalog.json");
  const catalog = JSON.parse(readFileSync(catalogPath, "utf8")) as {
    packages: Record<
      string,
      { versions: Record<string, { hash: string; size_kb: number }> }
    >;
  };
  const sha384 = createHash("sha384").update(pkgBytes).digest("hex");
  catalog.packages["com.example.dns.flush"]!.versions["1.0.0"]!.hash =
    `sha384:${sha384}`;
  catalog.packages["com.example.dns.flush"]!.versions["1.0.0"]!.size_kb =
    Math.max(1, Math.ceil(pkgBytes.length / 1024));
  const catalogBytes = Buffer.from(
    `${JSON.stringify(catalog, null, 2)}\n`,
    "utf8",
  );
  writeFileSync(catalogPath, catalogBytes);
  const sig = signArtifactBytes(catalogBytes, privateKeyPem, "catalog");
  writeFileSync(join(catalogDir, "catalog.json.sig"), `${sig}\n`, "utf8");
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe("catalog-tools package signing and fail-closed verification", () => {
  it("signs unsigned sample packages by default when privateKeyPem is provided and verifies via verifyCatalogDirectory", () => {
    const outDir = makeTempDir("jfx-pkg-sign-default-");
    const kp = generateSigningKeypair();

    const built = buildSignedCatalog(sampleFixesDir, outDir, kp.privateKeyPem);
    expect(built.packageCount).toBe(1);
    expect(built.packagesSigned).toBe(1);
    expect(
      built.catalog.packages["com.example.dns.flush"]?.versions["1.0.0"]?.arch,
    ).toEqual(["x86_64", "aarch64", "x64", "arm64"]);

    const outPkgPath = join(
      outDir,
      "packages",
      "com.example.dns.flush",
      "1.0.0.jfx",
    );
    const signedPkg = JSON.parse(readFileSync(outPkgPath, "utf8")) as {
      signatures?: {
        content_hash?: string;
        signature_format?: string;
        platform?: { signer?: string; signature?: string };
      };
    };

    expect(signedPkg.signatures?.signature_format).toBe("ed25519");
    expect(signedPkg.signatures?.content_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(signedPkg.signatures?.platform?.signature).toMatch(/^[0-9a-f]{128}$/);

    const pkgCheck = verifyPackage(
      signedPkg as unknown as Parameters<typeof verifyPackage>[0],
      kp.publicKeyHex,
    );
    expect(pkgCheck.valid).toBe(true);

    const verified = verifyCatalogDirectory(outDir, {
      catalogPublicKeyHex: kp.publicKeyHex,
    });
    expect(verified.verifiedSignature).toBe(true);
    expect(verified.packageFiles.size).toBe(1);

    // Re-building from already-signed output preserves existing platform signatures verbatim.
    const rebuildOut = makeTempDir("jfx-pkg-resign-skip-");
    const pkgSrc = makeTempDir("jfx-pkg-resign-src-");
    writeFileSync(
      join(pkgSrc, "com.example.dns.flush.jfx"),
      readFileSync(outPkgPath),
    );
    const rebuilt = buildSignedCatalog(pkgSrc, rebuildOut, kp.privateKeyPem);
    expect(rebuilt.packagesSigned).toBe(0);
    expect(
      readFileSync(
        join(rebuildOut, "packages", "com.example.dns.flush", "1.0.0.jfx"),
      ),
    ).toEqual(readFileSync(outPkgPath));
  });

  it("preserves vendor signatures while adding platform signature when vendor key differs from catalog key", () => {
    const srcDir = makeTempDir("jfx-vendor-src-");
    const outDir = makeTempDir("jfx-vendor-out-");
    const catalogKp = generateSigningKeypair();
    const vendorSeedHex = "11".repeat(32);
    const vendorPubHex = derivePublicKeyHex(vendorSeedHex);

    const rawPkg = JSON.parse(readFileSync(sampleFixPath, "utf8")) as Record<
      string,
      unknown
    >;
    const contentHash = computeContentHash(rawPkg);
    const vendorSig = signContentHash(contentHash, vendorSeedHex);
    const vendorSigned = {
      ...rawPkg,
      signatures: {
        content_hash: contentHash,
        signature_format: "ed25519",
        vendor: {
          signer: "vendor-signer",
          signature: vendorSig,
          certificate: "",
        },
      },
    };
    writeFileSync(
      join(srcDir, "com.example.dns.flush.jfx.json"),
      `${JSON.stringify(vendorSigned, null, 2)}\n`,
    );

    const built = buildSignedCatalog(srcDir, outDir, catalogKp.privateKeyPem);
    expect(built.packagesSigned).toBe(1);

    const outPkg = JSON.parse(
      readFileSync(
        join(outDir, "packages", "com.example.dns.flush", "1.0.0.jfx"),
        "utf8",
      ),
    ) as {
      signatures?: {
        vendor?: { signer?: string; signature?: string };
        platform?: { signature?: string };
      };
    };
    expect(outPkg.signatures?.vendor?.signer).toBe("vendor-signer");
    expect(outPkg.signatures?.vendor?.signature).toBe(vendorSig);
    expect(outPkg.signatures?.platform?.signature).toMatch(/^[0-9a-f]{128}$/);
    expect(outPkg.signatures?.platform?.signature).not.toBe(
      vendorPubHex + "00".repeat(32),
    );

    const verified = verifyCatalogDirectory(outDir, {
      catalogPublicKeyHex: catalogKp.publicKeyHex,
    });
    expect(verified.verifiedSignature).toBe(true);
  });

  it("preserves opt-out with signPackages: false and fails closed in verifyCatalogDirectory on unsigned or tampered package signatures", () => {
    const outDir = makeTempDir("jfx-pkg-nosign-out-");
    const kp = generateSigningKeypair();
    const otherKp = generateSigningKeypair();

    // 1. signPackages: false leaves unsigned sample package unsigned
    const built = buildSignedCatalog(sampleFixesDir, outDir, kp.privateKeyPem, {
      signPackages: false,
    });
    expect(built.packageCount).toBe(1);
    expect(built.packagesSigned).toBe(0);

    const outPkgPath = join(
      outDir,
      "packages",
      "com.example.dns.flush",
      "1.0.0.jfx",
    );
    expect(readFileSync(outPkgPath)).toEqual(readFileSync(sampleFixPath));

    // Signed catalog verification fails closed on the unsigned package
    expect(() =>
      verifyCatalogDirectory(outDir, { catalogPublicKeyHex: kp.publicKeyHex }),
    ).toThrow(/failed Ed25519 signature verification/);

    // Explicit unsigned catalog mode (no public key) still accepts unsigned packages
    const unsignedVerified = verifyCatalogDirectory(outDir, {
      allowUnsignedCatalog: true,
    });
    expect(unsignedVerified.verifiedSignature).toBe(false);
    expect(unsignedVerified.packageFiles.size).toBe(1);

    // 2. Signed package tampered in-place (even with updated catalog sha384 + catalog.json.sig) fails closed
    const signedDir = makeTempDir("jfx-pkg-tamper-");
    buildSignedCatalog(sampleFixesDir, signedDir, kp.privateKeyPem);
    const signedPkgPath = join(
      signedDir,
      "packages",
      "com.example.dns.flush",
      "1.0.0.jfx",
    );
    const pkg = JSON.parse(readFileSync(signedPkgPath, "utf8")) as {
      metadata: { description: string };
      signatures: { platform: { signature: string } };
    };

    // 2a. Bad signature value
    const badSigPkg = structuredClone(pkg);
    badSigPkg.signatures.platform.signature = "ff".repeat(64);
    const badSigBytes = Buffer.from(
      `${JSON.stringify(badSigPkg, null, 2)}\n`,
      "utf8",
    );
    writeFileSync(signedPkgPath, badSigBytes);
    resignCatalogManifest(signedDir, badSigBytes, kp.privateKeyPem);
    expect(() =>
      verifyCatalogDirectory(signedDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
      }),
    ).toThrow(/failed Ed25519 signature verification/);

    // 2b. Tampered body with stale signature/content_hash
    const tamperedBodyPkg = structuredClone(pkg);
    tamperedBodyPkg.metadata.description = "Tampered description";
    const tamperedBodyBytes = Buffer.from(
      `${JSON.stringify(tamperedBodyPkg, null, 2)}\n`,
      "utf8",
    );
    writeFileSync(signedPkgPath, tamperedBodyBytes);
    resignCatalogManifest(signedDir, tamperedBodyBytes, kp.privateKeyPem);
    expect(() =>
      verifyCatalogDirectory(signedDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
      }),
    ).toThrow(/content_hash does not match package content/);

    // 2c. Package signed by wrong keypair inside catalog signed by kp
    const wrongKeyDir = makeTempDir("jfx-pkg-wrongkey-");
    const wrongSrcDir = makeTempDir("jfx-pkg-wrongkey-src-");
    const otherSignedDir = makeTempDir("jfx-pkg-other-signed-");
    buildSignedCatalog(sampleFixesDir, otherSignedDir, otherKp.privateKeyPem);
    writeFileSync(
      join(wrongSrcDir, "com.example.dns.flush.jfx"),
      readFileSync(
        join(
          otherSignedDir,
          "packages",
          "com.example.dns.flush",
          "1.0.0.jfx",
        ),
      ),
    );
    buildSignedCatalog(wrongSrcDir, wrongKeyDir, kp.privateKeyPem);
    expect(() =>
      verifyCatalogDirectory(wrongKeyDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
      }),
    ).toThrow(/failed Ed25519 signature verification/);
  });

  it("keeps mkdirSync usage clean for empty/custom directories", () => {
    const emptySrc = makeTempDir("jfx-empty-src-");
    const emptyOut = join(makeTempDir("jfx-empty-parent-"), "out");
    mkdirSync(emptySrc, { recursive: true });
    const kp = generateSigningKeypair();
    const res = buildSignedCatalog(emptySrc, emptyOut, kp.privateKeyPem);
    expect(res.packageCount).toBe(0);
    expect(res.packagesSigned).toBe(0);
    expect(
      verifyCatalogDirectory(emptyOut, { catalogPublicKeyHex: kp.publicKeyHex })
        .packageFiles.size,
    ).toBe(0);
  });

  it("strips stale v2/content_hash_sha384 on unsigned inputs, verifies PQC-v2-only catalogs, and enforces revocations.json", () => {
    const srcDir = makeTempDir("jfx-stale-v2-src-");
    const outDir = makeTempDir("jfx-stale-v2-out-");
    const kp = generateSigningKeypair();

    // 1. Unsigned draft carrying stale content_hash_sha384 + v2 metadata
    const sample = JSON.parse(readFileSync(sampleFixPath, "utf8")) as Record<
      string,
      unknown
    >;
    sample.signatures = {
      content_hash: `sha256:${"00".repeat(32)}`,
      content_hash_sha384: `sha384:${"aa".repeat(48)}`,
      v2: {
        sig_version: 2,
        hybrid_alg: "ml-dsa-87+ecdsa-p384-sha384",
        digest_alg: "sha384",
        key_id: "stale-key",
        p384_sig: "AA==",
        ml_dsa_87_sig: "AA==",
      },
    };
    writeFileSync(
      join(srcDir, "com.example.dns.flush.jfx.json"),
      JSON.stringify(sample, null, 2),
    );
    buildSignedCatalog(srcDir, outDir, kp.privateKeyPem);
    const builtPkg = JSON.parse(
      readFileSync(
        join(outDir, "packages", "com.example.dns.flush", "1.0.0.jfx"),
        "utf8",
      ),
    ) as { signatures?: Record<string, unknown> };
    expect(builtPkg.signatures?.content_hash_sha384).toBeUndefined();
    expect(builtPkg.signatures?.v2).toBeUndefined();

    // 2. Signed catalog-local revocations.json revoking com.example.dns.flush rejects load
    const revJson = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        sequence: 1,
        issued_at: "2026-12-14T00:00:00Z",
        revoked_packages: [
          {
            package_id: "com.example.dns.flush",
            versions: ["1.0.0"],
            reason: "revoked-in-test",
          },
        ],
        revoked_content_hashes: [],
      }),
      "utf8",
    );
    const revSig = cryptoSign(
      null,
      Buffer.concat([Buffer.from(REVOCATIONS_SIG_DOMAIN_V1, "utf8"), revJson]),
      createPrivateKey(kp.privateKeyPem),
    ).toString("hex");
    writeFileSync(join(outDir, "revocations.json"), revJson);
    writeFileSync(join(outDir, "revocations.json.sig"), revSig);
    expect(() =>
      verifyCatalogDirectory(outDir, { catalogPublicKeyHex: kp.publicKeyHex }),
    ).toThrow(/revoked/);

    // Dual-key mode must fail closed if revocations.json.sig.v2.json is missing or tampered even when v1 .sig is valid
    const dualRevKp = generateHybridSigningKeypairV2("dual-rev-test");
    const benignRev = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        sequence: 1,
        issued_at: "2026-12-14T00:00:00Z",
        revoked_packages: [],
        revoked_content_hashes: [],
      }),
      "utf8",
    );
    const benignRevSig = cryptoSign(
      null,
      Buffer.concat([Buffer.from(REVOCATIONS_SIG_DOMAIN_V1, "utf8"), benignRev]),
      createPrivateKey(kp.privateKeyPem),
    ).toString("hex");
    const catBytes = readFileSync(join(outDir, "catalog.json"));
    writeFileSync(
      join(outDir, "catalog.json.sig.v2.json"),
      JSON.stringify(signArtifactHybridV2(catBytes, dualRevKp.signer, "catalog")),
    );
    writeFileSync(join(outDir, "revocations.json"), benignRev);
    writeFileSync(join(outDir, "revocations.json.sig"), benignRevSig);
    expect(() =>
      verifyCatalogDirectory(outDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
        catalogHybridPublicKey: dualRevKp.publicKey,
      }),
    ).toThrow(/missing its Hybrid PQC v2 companion signature/);
    writeFileSync(join(outDir, "revocations.json.sig.v2.json"), "{tampered-json");
    expect(() =>
      verifyCatalogDirectory(outDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
        catalogHybridPublicKey: dualRevKp.publicKey,
      }),
    ).toThrow(/revocations\.json\.sig\.v2 is invalid JSON/);

    // 3. PQC-v2-only catalog (no cleanEd25519Key) still verifies package v2 signatures
    const v2Kp = generateHybridSigningKeypairV2("selfhosted-v2-test");
    const v2Out = makeTempDir("jfx-v2-only-out-");
    const cleanSample = JSON.parse(
      readFileSync(sampleFixPath, "utf8"),
    ) as Record<string, unknown>;
    delete cleanSample.signatures;
    const v2Pkg = signPackageHybridV2(cleanSample as never, {
      key_id: v2Kp.signer.key_id,
      p384_pkcs8_pem: v2Kp.signer.p384_pkcs8_pem,
      ml_dsa_87_pkcs8_pem: v2Kp.signer.ml_dsa_87_pkcs8_pem,
    });
    const v2PkgBytes = Buffer.from(`${JSON.stringify(v2Pkg, null, 2)}\n`, "utf8");
    const v2PkgSha384 = createHash("sha384").update(v2PkgBytes).digest("hex");
    mkdirSync(join(v2Out, "packages", "com.example.dns.flush"), {
      recursive: true,
    });
    writeFileSync(
      join(v2Out, "packages", "com.example.dns.flush", "1.0.0.jfx"),
      v2PkgBytes,
    );
    const v2CatalogBytes = Buffer.from(
      JSON.stringify({
        version: 2,
        sequence: 1,
        updated_at: "2026-12-14T00:00:00Z",
        expires_at: "2099-01-01T00:00:00Z",
        packages: {
          "com.example.dns.flush": {
            latest: "1.0.0",
            tier: 1,
            name: "Flush DNS",
            description: "Flush local DNS cache",
            category: "network",
            versions: {
              "1.0.0": {
                hash: `sha384:${v2PkgSha384}`,
                size_kb: 1,
                platforms: ["macos", "windows", "linux"],
                arch: ["arm64", "x86_64"],
                min_agent: "0.1.0",
              },
            },
          },
        },
      }),
      "utf8",
    );
    const v2CatEnv = signArtifactHybridV2(
      v2CatalogBytes,
      v2Kp.signer,
      "catalog",
    );
    writeFileSync(join(v2Out, "catalog.json"), v2CatalogBytes);
    writeFileSync(
      join(v2Out, "catalog.json.sig.v2.json"),
      JSON.stringify(v2CatEnv),
    );
    const verifiedV2 = verifyCatalogDirectory(v2Out, {
      catalogHybridPublicKey: v2Kp.publicKey,
    });
    expect(verifiedV2.verifiedSignature).toBe(true);
    expect(verifiedV2.packageFiles.size).toBe(1);

    // Wrong-key PQC-v2 package signature inside PQC-v2-only catalog must fail closed
    const wrongV2Kp = generateHybridSigningKeypairV2("selfhosted-v2-wrong");
    const wrongV2Pkg = signPackageHybridV2(cleanSample as never, {
      key_id: wrongV2Kp.signer.key_id,
      p384_pkcs8_pem: wrongV2Kp.signer.p384_pkcs8_pem,
      ml_dsa_87_pkcs8_pem: wrongV2Kp.signer.ml_dsa_87_pkcs8_pem,
    });
    const wrongV2PkgBytes = Buffer.from(
      `${JSON.stringify(wrongV2Pkg, null, 2)}\n`,
      "utf8",
    );
    writeFileSync(
      join(v2Out, "packages", "com.example.dns.flush", "1.0.0.jfx"),
      wrongV2PkgBytes,
    );
    const tamperedCat = JSON.parse(v2CatalogBytes.toString("utf8")) as {
      packages: Record<string, { versions: Record<string, { hash: string }> }>;
    };
    tamperedCat.packages["com.example.dns.flush"].versions["1.0.0"].hash =
      `sha384:${createHash("sha384").update(wrongV2PkgBytes).digest("hex")}`;
    const tamperedCatBytes = Buffer.from(JSON.stringify(tamperedCat), "utf8");
    writeFileSync(join(v2Out, "catalog.json"), tamperedCatBytes);
    writeFileSync(
      join(v2Out, "catalog.json.sig.v2.json"),
      JSON.stringify(signArtifactHybridV2(tamperedCatBytes, v2Kp.signer, "catalog")),
    );
    expect(() =>
      verifyCatalogDirectory(v2Out, { catalogHybridPublicKey: v2Kp.publicKey }),
    ).toThrow(/failed Hybrid PQC v2 signature verification/);
  });
});
