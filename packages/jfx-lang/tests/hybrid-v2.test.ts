import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { HybridPublicKeyV2, JfxPackage } from "@justfixit/shared-types";
import { generateHybridKeyPairV2, signHybridV2 } from "@justfixit/signing";
import {
  computeCanonicalContentHashSha384,
  computeCanonicalPackageBytes,
  computeContentHash,
  signPackageHybridV2,
  validatePackage,
  verifyPackage,
  verifyPackageHybridV2,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const GOLDEN_VECTOR_PATH = resolve(
  here,
  "../../../fixtures/crypto/hybrid-v2-golden-vectors.json",
);

interface GoldenFixture {
  public_key: HybridPublicKeyV2;
  v1_ed25519_pubkey_hex: string;
  jfx_package: JfxPackage;
}

function loadGoldenFixture(): GoldenFixture {
  return JSON.parse(readFileSync(GOLDEN_VECTOR_PATH, "utf8")) as GoldenFixture;
}

describe("JFX Package Hybrid v2 Dual-Signature Contract (ADR-019 Phase 2)", () => {
  it("verifies cross-language golden JFX package under BOTH v1 Ed25519 and v2 hybrid PQC envelopes and passes schema validation", () => {
    const fixture = loadGoldenFixture();
    const pkg = fixture.jfx_package;

    // Schema validator accepts additive v2 + content_hash_sha384
    const schemaRes = validatePackage(pkg);
    expect(schemaRes.valid).toBe(true);
    expect(schemaRes.errors).toEqual([]);

    // v1 Ed25519 transition verification stays green
    const v1Res = verifyPackage(pkg, fixture.v1_ed25519_pubkey_hex);
    expect(v1Res.valid).toBe(true);
    expect(v1Res.contentHash).toBe(computeContentHash(pkg));

    // v2 hybrid verification succeeds and matches canonical SHA-384
    const v2Res = verifyPackageHybridV2(pkg, [fixture.public_key]);
    expect(v2Res.valid).toBe(true);
    expect(v2Res.key_id).toBe(fixture.public_key.key_id);
    expect(v2Res.contentHashSha384).toBe(computeCanonicalContentHashSha384(pkg));
    expect(v2Res.contentHashSha384).toMatch(/^sha384:[0-9a-f]{96}$/);
  });

  it("signs and verifies a fresh package with hybrid v2 while preserving v1 signatures", () => {
    const fixture = loadGoldenFixture();
    const kp = generateHybridKeyPairV2("jfx-fresh-v2-2026");
    const signed = signPackageHybridV2(fixture.jfx_package, kp);

    expect(verifyPackage(signed, fixture.v1_ed25519_pubkey_hex).valid).toBe(true);
    const v2Res = verifyPackageHybridV2(signed, [kp.publicKey]);
    expect(v2Res.valid).toBe(true);
    expect(v2Res.key_id).toBe("jfx-fresh-v2-2026");
    expect(validatePackage(signed).valid).toBe(true);
  });

  it("rejects body tampering, mismatched content_hash_sha384, cross-domain replay, and partial signature corruption", () => {
    const fixture = loadGoldenFixture();
    const pkg = fixture.jfx_package;

    // 1. Body tampered after signing
    const tamperedBody: JfxPackage = {
      ...pkg,
      metadata: { ...pkg.metadata, name: "Tampered Name" },
    };
    const rBody = verifyPackageHybridV2(tamperedBody, [fixture.public_key]);
    expect(rBody.valid).toBe(false);
    expect(rBody.error).toContain("content_hash_sha384");

    // 2. Missing content_hash_sha384
    const noSha384: JfxPackage = {
      ...pkg,
      signatures: { ...pkg.signatures, content_hash_sha384: undefined },
    };
    expect(verifyPackageHybridV2(noSha384, [fixture.public_key]).valid).toBe(false);

    // 3. Cross-domain replay (catalog-v2 signature placed on a JFX package)
    const kp = generateHybridKeyPairV2("jfx-domain-test");
    const wrongDomainEnv = signHybridV2(
      "catalog",
      computeCanonicalPackageBytes(pkg),
      kp.privateKey,
    );
    const crossDomainPkg: JfxPackage = {
      ...pkg,
      signatures: {
        ...pkg.signatures,
        content_hash_sha384: computeCanonicalContentHashSha384(pkg),
        v2: wrongDomainEnv,
      },
    };
    expect(verifyPackageHybridV2(crossDomainPkg, [kp.publicKey]).valid).toBe(
      false,
    );

    // 4. Partial corruption (valid P-384 + corrupt ML-DSA-87)
    const mlBuf = Buffer.from(pkg.signatures.v2!.ml_dsa_87_sig, "base64");
    mlBuf[10] ^= 0xff;
    const badMlPkg: JfxPackage = {
      ...pkg,
      signatures: {
        ...pkg.signatures,
        v2: { ...pkg.signatures.v2!, ml_dsa_87_sig: mlBuf.toString("base64") },
      },
    };
    expect(verifyPackageHybridV2(badMlPkg, [fixture.public_key]).valid).toBe(
      false,
    );

    // 5. Partial corruption (corrupt P-384 + valid ML-DSA-87)
    const p384Buf = Buffer.from(pkg.signatures.v2!.p384_sig, "base64");
    p384Buf[2] ^= 0xff;
    const badP384Pkg: JfxPackage = {
      ...pkg,
      signatures: {
        ...pkg.signatures,
        v2: { ...pkg.signatures.v2!, p384_sig: p384Buf.toString("base64") },
      },
    };
    expect(verifyPackageHybridV2(badP384Pkg, [fixture.public_key]).valid).toBe(
      false,
    );
  });

  it("enforces vendor != platform signature and key_id independence on v2 dual-slot packages", () => {
    const fixture = loadGoldenFixture();
    const platKp = generateHybridKeyPairV2("fix-packages-platform-2026");
    const vendKp = generateHybridKeyPairV2("fix-packages-vendor-2026");
    const canonical = computeCanonicalPackageBytes(fixture.jfx_package);
    const sha384 = computeCanonicalContentHashSha384(fixture.jfx_package);
    const platEnv = signHybridV2("jfx", canonical, platKp.privateKey);
    const vendEnv = signHybridV2("jfx", canonical, vendKp.privateKey);

    const dualPkg: JfxPackage = {
      ...fixture.jfx_package,
      signatures: {
        ...fixture.jfx_package.signatures,
        platform: { signer: "platform.justfixit.ai", signature: "aa".repeat(64) },
        vendor: { signer: "vendor.example.com", signature: "bb".repeat(64) },
        content_hash_sha384: sha384,
        v2: platEnv,
        v2_vendor: vendEnv,
      },
    };

    expect(validatePackage(dualPkg).valid).toBe(true);
    expect(
      verifyPackageHybridV2(dualPkg, [platKp.publicKey], [vendKp.publicKey]).valid,
    ).toBe(true);

    // Same key_id across v2 and v2_vendor -> rejected
    const sameKeyId: JfxPackage = {
      ...dualPkg,
      signatures: {
        ...dualPkg.signatures,
        v2_vendor: { ...vendEnv, key_id: platEnv.key_id },
      },
    };
    const rKeyId = verifyPackageHybridV2(
      sameKeyId,
      [platKp.publicKey],
      [vendKp.publicKey],
    );
    expect(rKeyId.valid).toBe(false);
    expect(rKeyId.error).toContain("key_id");

    // Same p384_sig bytes across v2 and v2_vendor -> rejected
    const sameP384: JfxPackage = {
      ...dualPkg,
      signatures: {
        ...dualPkg.signatures,
        v2_vendor: { ...vendEnv, p384_sig: platEnv.p384_sig },
      },
    };
    expect(
      verifyPackageHybridV2(sameP384, [platKp.publicKey], [vendKp.publicKey]).valid,
    ).toBe(false);

    // Same ml_dsa_87_sig bytes across v2 and v2_vendor -> rejected
    const sameMlDsa: JfxPackage = {
      ...dualPkg,
      signatures: {
        ...dualPkg.signatures,
        v2_vendor: { ...vendEnv, ml_dsa_87_sig: platEnv.ml_dsa_87_sig },
      },
    };
    expect(
      verifyPackageHybridV2(sameMlDsa, [platKp.publicKey], [vendKp.publicKey]).valid,
    ).toBe(false);

    // Overlapping trusted platform/vendor key lists -> rejected
    expect(
      verifyPackageHybridV2(dualPkg, [platKp.publicKey], [platKp.publicKey]).valid,
    ).toBe(false);
  });
});
