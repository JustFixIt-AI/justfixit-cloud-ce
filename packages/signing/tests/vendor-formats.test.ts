import { describe, it, expect } from "vitest";
import { createHash, createSign, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { verifyVendorNativeSignature } from "../src/vendor-formats.js";

// Generate test keypairs (RSA-2048 legacy, RSA-3072, EC P-384, Ed25519)
const { publicKey, privateKey } = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const rsa3072 = generateKeyPairSync("rsa", {
  modulusLength: 3072,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const p384 = generateKeyPairSync("ec", {
  namedCurve: "P-384",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const ed25519 = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

function signData(data: string, key: string, algorithm: "SHA256" | "SHA384" | "SHA512" = "SHA256"): string {
  const signer = createSign(algorithm);
  signer.update(data);
  return signer.sign(key, "base64");
}

describe("Vendor native signatures", () => {
  const digest = createHash("sha256").update("test-artifact").digest("hex");

  describe("Authenticode", () => {
    it("verifies a valid Authenticode signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature,
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("authenticode");
    });

    it("rejects without certificate", async () => {
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: "invalid",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("certificate");
    });

    it("rejects tampered signature", async () => {
      const result = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: "dGFtcGVyZWQ=",
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
    });
  });

  describe("Apple notarization", () => {
    it("verifies a valid Apple signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "apple-notarization",
        signature,
        certificate: publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("apple-notarization");
    });
  });

  describe("GPG", () => {
    it("verifies a valid GPG signature", async () => {
      const signature = signData(digest, privateKey);
      const result = await verifyVendorNativeSignature({
        format: "gpg",
        signature,
        publicKey,
        artifactDigest: digest,
      });
      expect(result.valid).toBe(true);
      expect(result.format).toBe("gpg");
    });

    it("rejects without public key", async () => {
      const result = await verifyVendorNativeSignature({
        format: "gpg",
        signature: "invalid",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("public key");
    });
  });

  describe("Sigstore passthrough", () => {
    it("redirects to sigstore module", async () => {
      const result = await verifyVendorNativeSignature({
        format: "sigstore",
        signature: "any",
        artifactDigest: digest,
      });
      expect(result.valid).toBe(false);
      expect(result.error).toContain("signPackage/verifyPackage");
    });
  });

  describe("ADR-019 algorithm-aware SHA-384 / P-384 / Ed25519 and strict key-strength policy", () => {
    it("auto-selects SHA384 for P-384 and RSA-3072 across vendor formats in strict mode", async () => {
      const p384Sig = signData(digest, p384.privateKey, "SHA384");
      const authRes = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: p384Sig,
        certificate: p384.publicKey,
        artifactDigest: digest,
        requirePqcOr384: true,
      });
      expect(authRes.valid).toBe(true);
      expect(authRes.digestUsed).toBe("SHA384");

      const rsa3072Sig = signData(digest, rsa3072.privateKey, "SHA384");
      const appleRes = await verifyVendorNativeSignature({
        format: "apple-notarization",
        signature: rsa3072Sig,
        certificate: rsa3072.publicKey,
        artifactDigest: digest,
        requirePqcOr384: true,
      });
      expect(appleRes.valid).toBe(true);
      expect(appleRes.digestUsed).toBe("SHA384");

      const gpgRes = await verifyVendorNativeSignature({
        format: "gpg",
        signature: p384Sig,
        publicKey: p384.publicKey,
        artifactDigest: digest,
        requirePqcOr384: true,
      });
      expect(gpgRes.valid).toBe(true);
      expect(gpgRes.digestUsed).toBe("SHA384");
    });

    it("verifies GPG Ed25519 via PureEdDSA (null digest) in compat mode and rejects in strict mode", async () => {
      const edSig = cryptoSign(null, Buffer.from(digest), ed25519.privateKey).toString("base64");
      const compat = await verifyVendorNativeSignature({
        format: "gpg",
        signature: edSig,
        publicKey: ed25519.publicKey,
        artifactDigest: digest,
      });
      expect(compat.valid).toBe(true);
      expect(compat.digestUsed).toBeNull();

      const strict = await verifyVendorNativeSignature({
        format: "gpg",
        signature: edSig,
        publicKey: ed25519.publicKey,
        artifactDigest: digest,
        requirePqcOr384: true,
      });
      expect(strict.valid).toBe(false);
      expect(strict.error).toContain("384-bit");
    });

    it("rejects RSA-2048 and SHA-256 downgrades fail-closed when requirePqcOr384 is true", async () => {
      const rsa2048Sig = signData(digest, privateKey, "SHA256");
      const weakKeyRes = await verifyVendorNativeSignature({
        format: "authenticode",
        signature: rsa2048Sig,
        certificate: publicKey,
        artifactDigest: digest,
        requirePqcOr384: true,
      });
      expect(weakKeyRes.valid).toBe(false);
      expect(weakKeyRes.error).toContain("3072-bit");

      const rsa3072Sha256Sig = signData(digest, rsa3072.privateKey, "SHA256");
      const weakHashRes = await verifyVendorNativeSignature({
        format: "gpg",
        signature: rsa3072Sha256Sig,
        publicKey: rsa3072.publicKey,
        artifactDigest: digest,
        hashAlgorithm: "SHA256",
        requirePqcOr384: true,
      });
      expect(weakHashRes.valid).toBe(false);
      expect(weakHashRes.error).toContain("SHA256");
    });
  });
});
