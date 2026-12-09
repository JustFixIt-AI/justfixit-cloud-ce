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
    const KMS_ENV_KEYS = [
      "GCP_PROJECT_ID",
      "KMS_LOCATION",
      "KMS_KEYRING",
      "KMS_KEY",
      "KMS_KEY_VERSION",
      "KMS_HASH_ALGORITHM",
    ] as const;

    function withEnv(overrides: Record<string, string | undefined>, fn: () => void | Promise<void>) {
      const saved: Record<string, string | undefined> = {};
      for (const key of KMS_ENV_KEYS) {
        saved[key] = process.env[key];
        delete process.env[key];
      }
      for (const [key, val] of Object.entries(overrides)) {
        if (val !== undefined) process.env[key] = val;
      }
      const restore = () => {
        for (const key of KMS_ENV_KEYS) {
          if (saved[key] === undefined) delete process.env[key];
          else process.env[key] = saved[key];
        }
      };
      try {
        const result = fn();
        if (result && typeof (result as Promise<void>).finally === "function") {
          return (result as Promise<void>).finally(restore);
        }
        restore();
        return result;
      } catch (err) {
        restore();
        throw err;
      }
    }

    it("fails closed listing all missing required env vars when none are set", () => {
      let message = "";
      try {
        loadKmsConfig({});
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toContain("Missing required Cloud KMS environment variable(s)");
      expect(message).toContain("GCP_PROJECT_ID");
      expect(message).toContain("KMS_LOCATION");
      expect(message).toContain("KMS_KEYRING");
      expect(message).toContain("KMS_KEY");
      expect(message).toContain("KMS_KEY_VERSION");
    });

    it("fails closed listing only the unset or blank required env vars", () => {
      let message = "";
      try {
        loadKmsConfig({
          GCP_PROJECT_ID: "my-gcp-project",
          KMS_LOCATION: "europe-west1",
          KMS_KEYRING: "   ",
          KMS_KEY: "my-cosign-key",
        });
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toContain("KMS_KEYRING");
      expect(message).toContain("KMS_KEY_VERSION");
      expect(message).not.toContain("GCP_PROJECT_ID");
      expect(message).not.toContain("KMS_LOCATION");
      expect(message).not.toContain("KMS_KEY,");
    });

    it("returns exact trimmed config with default sha384 when all required env vars are set", () => {
      const config = loadKmsConfig({
        GCP_PROJECT_ID: "  example-project  ",
        KMS_LOCATION: "us-east1",
        KMS_KEYRING: "org-signing-ring",
        KMS_KEY: "org-cosign-key",
        KMS_KEY_VERSION: "3",
      });
      expect(config).toEqual({
        projectId: "example-project",
        location: "us-east1",
        keyring: "org-signing-ring",
        key: "org-cosign-key",
        keyVersion: "3",
        hashAlgorithm: "sha384",
      });
    });

    it("supports explicit KMS_HASH_ALGORITHM override alongside required KMS env vars", () => {
      const config = loadKmsConfig({
        GCP_PROJECT_ID: "example-project",
        KMS_LOCATION: "us-east1",
        KMS_KEYRING: "org-signing-ring",
        KMS_KEY: "org-cosign-key",
        KMS_KEY_VERSION: "2",
        KMS_HASH_ALGORITHM: "SHA512",
      });
      expect(config.hashAlgorithm).toBe("sha512");
    });

    it("returns structured failure from platformCoSign when KMS env vars are unset", async () => {
      await withEnv({}, async () => {
        const res = await platformCoSign(SAMPLE_PACKAGE);
        expect(res.success).toBe(false);
        expect(res.error).toContain("GCP_PROJECT_ID");
        expect(res.error).toContain("KMS_KEYRING");
      });
    });

    it("returns structured failure from platformCoSign when KMS_HASH_ALGORITHM env is invalid", async () => {
      await withEnv(
        {
          GCP_PROJECT_ID: "test-project",
          KMS_LOCATION: "us-east1",
          KMS_KEYRING: "test-ring",
          KMS_KEY: "test-key",
          KMS_KEY_VERSION: "1",
          KMS_HASH_ALGORITHM: "md5",
        },
        async () => {
          const res = await platformCoSign(SAMPLE_PACKAGE);
          expect(res.success).toBe(false);
          expect(res.error).toContain("Unsupported KMS hash algorithm");
        },
      );
    });

    it("returns structured failure from platformCoSign when direct kmsConfig has empty required fields", async () => {
      const res = await platformCoSign(SAMPLE_PACKAGE, {
        projectId: "test-project",
        location: "",
        keyring: "test-ring",
        key: "",
        keyVersion: "1",
      });
      expect(res.success).toBe(false);
      expect(res.error).toContain("location");
      expect(res.error).toContain("key");
    });
  });
});
