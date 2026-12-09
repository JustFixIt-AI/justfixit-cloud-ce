import { describe, it, expect } from "vitest";
import { createSign, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import {
  platformCoSign,
  verifyPlatformCoSignature,
  loadKmsConfig,
} from "../src/platform-cosign.js";
import { computePackageDigest } from "../src/sigstore.js";
import type { JfxPackage } from "@justfixit/shared-types";

const SAMPLE_PACKAGE: JfxPackage = {
  jfx_version: "1.0",
  package_id: "com.test.cosign",
  version: "1.0.0",
  metadata: {
    name: "CoSign Test",
    description: "Testing platform co-signing",
    author: "test@example.com",
    platform: ["windows"],
    category: "software-repair",
    risk_level: "low",
    estimated_time_minutes: 1,
    requires_reboot: false,
    tags: ["test"],
  },
  signatures: { content_hash: "" },
  diagnostics: { detection_rules: [], applies_when: "ALL" },
  prerequisites: [],
  execution: { pre_flight: [], steps: [], post_flight: [] },
  rollback: { steps: [] },
  verification: { success_criteria: [], timeout_minutes: 5 },
};

// Generate test EC P-256 (legacy) and EC P-384 (CNSA 2.0 / ADR-019) keypairs
const { publicKey, privateKey } = generateKeyPairSync("ec", {
  namedCurve: "P-256",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const p384 = generateKeyPairSync("ec", {
  namedCurve: "P-384",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const p521 = generateKeyPairSync("ec", {
  namedCurve: "P-521",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const ed25519 = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

describe("Platform co-signing", () => {
  it("verifies a valid co-signature", async () => {
    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA256");
    signer.update(digest);
    const signature = signer.sign(privateKey, "base64");

    const valid = await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, publicKey);
    expect(valid).toBe(true);
  });

  it("rejects a tampered co-signature", async () => {
    const valid = await verifyPlatformCoSignature(
      SAMPLE_PACKAGE,
      "dGFtcGVyZWQ=",
      publicKey,
    );
    expect(valid).toBe(false);
  });

  it("rejects with wrong public key", async () => {
    const { publicKey: otherKey } = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA256");
    signer.update(digest);
    const signature = signer.sign(privateKey, "base64");

    const valid = await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, otherKey);
    expect(valid).toBe(false);
  });

  it("verifies a valid P-384 + SHA-384 co-signature (auto-detected & strict mode)", async () => {
    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA384");
    signer.update(digest);
    const signature = signer.sign(p384.privateKey, "base64");

    expect(await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, p384.publicKey)).toBe(true);
    expect(
      await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, p384.publicKey, {
        requirePqcOr384: true,
      }),
    ).toBe(true);
  });

  it("verifies a valid P-521 + SHA-512 co-signature in strict mode", async () => {
    const digest = computePackageDigest(SAMPLE_PACKAGE);
    const signer = createSign("SHA512");
    signer.update(digest);
    const signature = signer.sign(p521.privateKey, "base64");

    expect(
      await verifyPlatformCoSignature(SAMPLE_PACKAGE, signature, p521.publicKey, {
        requirePqcOr384: true,
      }),
    ).toBe(true);
  });

  it("verifies Ed25519 in compat mode and rejects P-256 / Ed25519 when requirePqcOr384 is true", async () => {
    const digest = computePackageDigest(SAMPLE_PACKAGE);

    const p256Signer = createSign("SHA256");
    p256Signer.update(digest);
    const p256Sig = p256Signer.sign(privateKey, "base64");
    expect(
      await verifyPlatformCoSignature(SAMPLE_PACKAGE, p256Sig, publicKey, {
        requirePqcOr384: true,
      }),
    ).toBe(false);

    const edSig = cryptoSign(null, Buffer.from(digest), ed25519.privateKey).toString("base64");
    expect(await verifyPlatformCoSignature(SAMPLE_PACKAGE, edSig, ed25519.publicKey)).toBe(true);
    expect(
      await verifyPlatformCoSignature(SAMPLE_PACKAGE, edSig, ed25519.publicKey, {
        requirePqcOr384: true,
      }),
    ).toBe(false);
  });

  describe("loadKmsConfig", () => {
    it("loads defaults when env vars not set (defaulting to sha384 per ADR-019)", () => {
      const config = loadKmsConfig();
      expect(config.keyring).toBe("justfixit-signing");
      expect(config.key).toBe("platform-cosign");
      expect(config.location).toBe("us-central1");
      expect(config.hashAlgorithm).toBe("sha384");
    });

    it("returns structured failure from platformCoSign when KMS_HASH_ALGORITHM env is invalid", async () => {
      const prevHash = process.env.KMS_HASH_ALGORITHM;
      const prevProj = process.env.GCP_PROJECT_ID;
      process.env.GCP_PROJECT_ID = "test-project";
      process.env.KMS_HASH_ALGORITHM = "md5";
      try {
        const res = await platformCoSign(SAMPLE_PACKAGE);
        expect(res.success).toBe(false);
        expect(res.error).toContain("Unsupported KMS hash algorithm");
      } finally {
        if (prevHash === undefined) delete process.env.KMS_HASH_ALGORITHM;
        else process.env.KMS_HASH_ALGORITHM = prevHash;
        if (prevProj === undefined) delete process.env.GCP_PROJECT_ID;
        else process.env.GCP_PROJECT_ID = prevProj;
      }
    });
  });
});
