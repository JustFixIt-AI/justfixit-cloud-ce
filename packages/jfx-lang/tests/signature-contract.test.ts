import { describe, it, expect } from "vitest";
import {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  computeCanonicalPackageBytes,
  computeContentHash,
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

  it("rejects unsafe integers, non-finite numbers, and BigInt values on JS objects", () => {
    const unsafeInt = Number.MAX_SAFE_INTEGER + 1;
    expect(() => computeCanonicalPackageBytes({ a: unsafeInt })).toThrow(/unsafe integer/i);
    expect(() => computeCanonicalPackageBytes({ a: Number("9007199254740993") })).toThrow(/unsafe integer/i);
    expect(() => computeCanonicalPackageBytes({ a: Number.NaN })).toThrow(/non-finite/i);
    expect(() => computeCanonicalPackageBytes({ a: Number.POSITIVE_INFINITY })).toThrow(/non-finite/i);
    expect(() => assertSafeJcsValue({ a: 9007199254740993n })).toThrow(/BigInt/i);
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
