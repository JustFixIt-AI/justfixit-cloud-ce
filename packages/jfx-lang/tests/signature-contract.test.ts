import { describe, it, expect } from "vitest";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { HybridPublicKeyV2, JfxPackage } from "@justfixit/shared-types";
import { generateHybridKeyPairV2 } from "@justfixit/signing";
import {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  computeCanonicalPackageBytes,
  computeContentHash,
  signPackageHybridV2,
  verifyPackageHybridV2,
} from "../src/signature-contract.js";
import { verifyContentHash } from "../src/signature.js";

describe("computeContentHash", () => {
  it("is sha256:<64hex>, excludes the signatures block, and is key-order stable", () => {
    const a = { version: "1.0.0", metadata: { name: "x", id: "y" }, signatures: { content_hash: "old" } };
    const b = { signatures: { content_hash: "DIFFERENT" }, metadata: { id: "y", name: "x" }, version: "1.0.0" };
    const ha = computeContentHash(a);
    expect(ha).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(computeContentHash(b)).toBe(ha);
  });
});

import { signContentHash, verifyEd25519, derivePublicKeyHex, isHexSignature } from "../src/signature-contract.js";

describe("ed25519 sign/verify over content_hash string (hex)", () => {
  const priv = "11".repeat(32);
  const pub = derivePublicKeyHex(priv);
  const ch = "sha256:" + "ab".repeat(32);

  it("round-trips a 128-hex signature", () => {
    const sig = signContentHash(ch, priv);
    expect(isHexSignature(sig)).toBe(true);
    expect(verifyEd25519(ch, sig, pub)).toBe(true);
  });
  it("emits lowercase hex but verifies an UPPERCASE byte-identical signature", () => {
    const sig = signContentHash(ch, priv);
    expect(sig).toBe(sig.toLowerCase());
    const upper = sig.toUpperCase();
    expect(verifyEd25519(ch, upper, pub)).toBe(true);
  });
  it("rejects a tampered content_hash", () => {
    const sig = signContentHash(ch, priv);
    expect(verifyEd25519("sha256:" + "cd".repeat(32), sig, pub)).toBe(false);
  });
  it("rejects a non-hex / wrong-length signature without throwing", () => {
    expect(verifyEd25519(ch, "not-hex", pub)).toBe(false);
    expect(verifyEd25519(ch, "ab".repeat(10), pub)).toBe(false);
  });
});

import { verifyPackage } from "../src/signature-contract.js";

function signedPkg(priv: string) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const pkg: any = { version: "1.0.0", metadata: { id: "x" }, execution: { steps: [] } };
  const content_hash = computeContentHash(pkg);
  const signature = signContentHash(content_hash, priv);
  pkg.signatures = {
    platform: { signer: "justfixit.ai", signature, certificate: "" },
    vendor: { signer: "justfixit.ai", signature, certificate: "" },
    content_hash,
    signature_format: "ed25519",
  };
  return pkg;
}

describe("verifyPackage", () => {
  const priv = "22".repeat(32);
  const pub = derivePublicKeyHex(priv);
  it("accepts a correctly signed package", () => {
    expect(verifyPackage(signedPkg(priv), pub).valid).toBe(true);
  });
  it("compares content_hash on its canonical lowercase form", () => {
    const p = signedPkg(priv);
    const res = verifyPackage(p, pub);
    expect(res.valid).toBe(true);
    expect(p.signatures.content_hash).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(computeContentHash(p)).toMatch(/^sha256:[0-9a-f]{64}$/);
  });
  it("rejects a package with no signatures block", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const p: any = { version: "1.0.0", metadata: { id: "x" }, execution: { steps: [] } };
    const res = verifyPackage(p, pub);
    expect(res.valid).toBe(false);
    expect(res.error).toBe("missing signatures block");
  });
  it("rejects a valid content_hash with no platform AND no vendor signature", () => {
    const p = signedPkg(priv);
    delete p.signatures.platform;
    delete p.signatures.vendor;
    const res = verifyPackage(p, pub);
    expect(res.valid).toBe(false);
    expect(res.error).toBe("no platform or vendor signature");
  });
  it("accepts a vendor-only package (platform absent, vendor fallback)", () => {
    const p = signedPkg(priv);
    delete p.signatures.platform;
    const res = verifyPackage(p, pub);
    expect(res.valid).toBe(true);
  });
  it("rejects a package missing content_hash", () => {
    const p = signedPkg(priv);
    delete p.signatures.content_hash;
    const res = verifyPackage(p, pub);
    expect(res.valid).toBe(false);
    expect(res.error).toBe("missing content_hash");
  });
  it("rejects a content mutation (recomputed hash mismatch)", () => {
    const p = signedPkg(priv); p.metadata.id = "tampered";
    expect(verifyPackage(p, pub).valid).toBe(false);
  });
  it("rejects a signature from a different key", () => {
    expect(verifyPackage(signedPkg("33".repeat(32)), pub).valid).toBe(false);
  });
  it("hard-rejects a non-ed25519 signature_format (no algorithm agility)", () => {
    const p = signedPkg(priv); p.signatures.signature_format = "rsa-sha256";
    expect(verifyPackage(p, pub).valid).toBe(false);
  });
  it("rejects v2 dual-slot packages in verifyPackage when vendor and platform share signature bytes or key_id", () => {
    const pSameSig = signedPkg(priv);
    pSameSig.signatures.content_hash_sha384 = "sha384:" + "00".repeat(48);
    const resSameSig = verifyPackage(pSameSig, pub);
    expect(resSameSig.valid).toBe(false);
    expect(resSameSig.error).toContain("identical vendor and platform signature bytes");

    const pSameKeyId = signedPkg(priv);
    pSameKeyId.signatures.platform.key_id = "shared-key-id";
    pSameKeyId.signatures.vendor.key_id = "shared-key-id";
    pSameKeyId.signatures.vendor.signature = "bb".repeat(64);
    const resSameKey = verifyPackage(pSameKeyId, pub);
    expect(resSameKey.valid).toBe(false);
    expect(resSameKey.error).toContain("key_id");
  });
});

describe("RFC 8785 (JCS) canonicalization hardening", () => {
  it("orders astral-plane keys by UTF-16 code units (U+10000 before U+FFFF)", () => {
    const obj = { "\ud800\udc00": 1, "\uffff": 2, a: 3 };
    const canonical = computeCanonicalPackageBytes(obj).toString("utf8");
    expect(canonical).toBe('{"a":3,"\ud800\udc00":1,"\uffff":2}');
  });

  it("rejects unsafe integer literals exceeding 2^53 - 1 in raw JSON text before JSON.parse rounds them", () => {
    const rawJson = '{"a":9007199254740993}';
    expect(() => assertSafeJcsJsonText(rawJson)).toThrow(/unsafe integer/i);
    expect(() => computeCanonicalPackageBytes(rawJson)).toThrow(/unsafe integer/i);
    expect(() => computeCanonicalPackageBytes('{"a":-9007199254740993}')).toThrow(/unsafe integer/i);
    // Boundary safe integers (±9007199254740991) are accepted
    expect(computeCanonicalPackageBytes('{"a":9007199254740991}').toString("utf8")).toBe(
      '{"a":9007199254740991}',
    );
    expect(computeCanonicalPackageBytes('{"a":-9007199254740991}').toString("utf8")).toBe(
      '{"a":-9007199254740991}',
    );
  });

  it("accepts finite IEEE-754 floats and rejects non-finite numbers and BigInt values on JS objects", () => {
    expect(computeCanonicalPackageBytes({ a: 1e20 }).toString("utf8")).toBe(
      '{"a":100000000000000000000}',
    );
    expect(computeCanonicalPackageBytes({ a: 1e21 }).toString("utf8")).toBe('{"a":1e+21}');
    expect(computeCanonicalPackageBytes({ a: 1.7976931348623157e308 }).toString("utf8")).toBe(
      '{"a":1.7976931348623157e+308}',
    );
    expect(() => computeCanonicalPackageBytes({ a: Number.NaN })).toThrow(/non-finite/i);
    expect(() => computeCanonicalPackageBytes({ a: Number.POSITIVE_INFINITY })).toThrow(/non-finite/i);
    expect(() => assertSafeJcsValue({ a: 9007199254740993n })).toThrow(/BigInt/i);
  });

  it("rejects duplicate JSON object keys (including Unicode-escaped duplicates) before JSON.parse", () => {
    expect(() => assertSafeJcsJsonText('{"a":1,"a":2}')).toThrow(/duplicate object key/i);
    expect(() =>
      assertSafeJcsJsonText('{"execution":{"steps":[]},"execution":{"steps":[{"op":"FLUSH_DNS"}]}}'),
    ).toThrow(/duplicate object key/i);
    expect(() => assertSafeJcsJsonText('{"\\u0061":1,"a":2}')).toThrow(/duplicate object key/i);
    expect(() => assertSafeJcsJsonText('{"a":{"k":1},"b":{"k":2}}')).not.toThrow();
  });

  it("rejects lone UTF-16 surrogates in both string values, object keys, and raw JSON text (literal and escaped)", () => {
    expect(() => computeCanonicalPackageBytes({ msg: "\ud800" })).toThrow(/lone UTF-16 surrogate/i);
    expect(() => computeCanonicalPackageBytes({ msg: "\udc00" })).toThrow(/lone UTF-16 surrogate/i);
    expect(() => computeCanonicalPackageBytes({ "\ud800": 1 })).toThrow(/lone UTF-16 surrogate/i);
    expect(() => assertSafeJcsJsonText('{"msg":"\\ud800"}')).toThrow(/lone UTF-16/i);
    expect(() => assertSafeJcsJsonText('{"msg":"\\udc00"}')).toThrow(/lone UTF-16/i);
    expect(() => assertSafeJcsJsonText('{"msg":"\ud800"}')).toThrow(/lone UTF-16/i);
    expect(() => computeCanonicalPackageBytes('{"msg":"\\ud800"}')).toThrow(/lone UTF-16/i);
    // Valid astral-plane surrogate pair escape is accepted
    expect(() => assertSafeJcsJsonText('{"msg":"\\ud800\\udc00"}')).not.toThrow();
  });

  it("rejects objects with custom toJSON() methods and returns false from verifyContentHash on JCS errors", () => {
    const sneaky = {
      nested: {
        toJSON() {
          return "\ud800";
        },
      },
    };
    expect(() => computeCanonicalPackageBytes(sneaky)).toThrow(/toJSON/i);
    expect(() => assertSafeJcsValue(sneaky)).toThrow(/toJSON/i);

    const priv = "55".repeat(32);
    const pkg = signedPkg(priv);
    pkg.metadata.bad = "\ud800";
    expect(verifyContentHash(pkg)).toBe(false);
  });

  it("returns invalid (without throwing) from verifyPackage when package contains unsafe JCS values", () => {
    const priv = "44".repeat(32);
    const pub = derivePublicKeyHex(priv);
    const pkg = signedPkg(priv);
    pkg.metadata.bad = "\ud800";
    const res = verifyPackage(pkg, pub);
    expect(res.valid).toBe(false);
    expect(res.error).toMatch(/lone UTF-16 surrogate/i);
  });
});

function walkJfxFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkJfxFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith(".jfx")) {
      out.push(full);
    }
  }
  return out;
}

describe("Canonical revocation enforcement in verifyPackage and verifyPackageHybridV2", () => {
  it("rejects revoked packages by (package_id, version) and by content_hash in both v1 and v2", () => {
    const priv = "66".repeat(32);
    const pub = derivePublicKeyHex(priv);
    const kpV2 = generateHybridKeyPairV2("ts-rev-v2-test");

    // 1. Revoked by (package_id, version)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const pkgById: any = {
      jfx_version: "1.0",
      package_id: "com.justfixit.macos.network.fix-slow-internet",
      version: "1.0.0",
      metadata: { name: "Revoked ID", platform: ["macos"] },
      execution: { steps: [] },
    };
    const chId = computeContentHash(pkgById);
    pkgById.signatures = {
      platform: { signer: "justfixit.ai", signature: signContentHash(chId, priv), certificate: "" },
      content_hash: chId,
      signature_format: "ed25519",
    };
    const signedV2 = signPackageHybridV2(pkgById as JfxPackage, kpV2);

    const r1 = verifyPackage(pkgById as JfxPackage, pub);
    expect(r1.valid).toBe(false);
    expect(r1.error).toMatch(/revoked/i);

    const r2 = verifyPackageHybridV2(signedV2, [kpV2.publicKey] as HybridPublicKeyV2[]);
    expect(r2.valid).toBe(false);
    expect(r2.error).toMatch(/revoked/i);

    // 2. Revoked by content_hash even with a non-revoked package_id/version
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const pkgByHash: any = {
      jfx_version: "1.0",
      package_id: "com.example.renamed",
      version: "9.9.9",
      metadata: { name: "Renamed", platform: ["macos"] },
      execution: { steps: [] },
    };
    const revokedHash =
      "sha256:e29de3f337ea4148abb98b3174c3408dac3af8fa259381d8e657b2b1b6bab7bf";
    pkgByHash.signatures = {
      platform: {
        signer: "justfixit.ai",
        signature: signContentHash(revokedHash, priv),
        certificate: "",
      },
      content_hash: revokedHash,
      signature_format: "ed25519",
    };
    const rHash = verifyPackage(pkgByHash as JfxPackage, pub);
    expect(rHash.valid).toBe(false);
    expect(rHash.error).toMatch(/revoked/i);
  });

  it("rejects every quarantined fixture under fixtures/quarantined/ with a revoked error", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const quarantinedDir = resolve(here, "../../../fixtures/quarantined");
    if (!existsSync(quarantinedDir)) {
      // Quarantined fixtures are excluded from OSS export snapshots; skip gracefully there.
      return;
    }
    const prodPubHex = readFileSync(
      resolve(here, "../../../config/trust/jfx-production-public-key.hex"),
      "utf8",
    ).trim();
    const files = walkJfxFiles(quarantinedDir).sort();
    expect(files.length).toBe(22);

    for (const file of files) {
      const pkg = JSON.parse(readFileSync(file, "utf8")) as JfxPackage;
      const res = verifyPackage(pkg, prodPubHex);
      expect(res.valid, `${file} must fail verifyPackage`).toBe(false);
      expect(res.error, `${file} must report revoked`).toMatch(/revoked/i);
    }
  });
});
