import { describe, it, expect } from "vitest";
import {
  computeContentHash,
  signContentHash,
  derivePublicKeyHex,
  verifyPackage,
  verifyContentHash,
} from "../src/signature.js";

/** Build a correctly signed package using a known 64-hex seed. Local to this file. */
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

describe("signature.ts (canonical contract re-export)", () => {
  const priv = "22".repeat(32);
  const pub = derivePublicKeyHex(priv);

  it("verifies a correctly signed package", () => {
    expect(verifyPackage(signedPkg(priv), pub).valid).toBe(true);
  });

  it("rejects a content mutation", () => {
    const p = signedPkg(priv);
    p.metadata.id = "tampered";
    expect(verifyPackage(p, pub).valid).toBe(false);
  });

  it("rejects a signature from a foreign key", () => {
    expect(verifyPackage(signedPkg("33".repeat(32)), pub).valid).toBe(false);
  });

  it("hard-rejects a non-ed25519 signature_format", () => {
    const p = signedPkg(priv);
    p.signatures.signature_format = "rsa-sha256";
    expect(verifyPackage(p, pub).valid).toBe(false);
  });
});

describe("verifyContentHash", () => {
  const priv = "44".repeat(32);

  it("returns true for a package with a matching content_hash", () => {
    expect(verifyContentHash(signedPkg(priv))).toBe(true);
  });

  it("returns false after a content mutation", () => {
    const p = signedPkg(priv);
    p.metadata.id = "tampered";
    expect(verifyContentHash(p)).toBe(false);
  });

  it("returns false when content_hash is missing", () => {
    const p = signedPkg(priv);
    delete p.signatures.content_hash;
    expect(verifyContentHash(p)).toBe(false);
  });
});
