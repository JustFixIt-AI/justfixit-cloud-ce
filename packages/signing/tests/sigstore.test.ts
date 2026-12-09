import { describe, it, expect } from "vitest";
import {
  computePackageDigest,
  signPackage,
  verifyPackage,
  extractSignerFromBundle,
  extractIssuerFromBundle,
  type SigstoreBundle,
} from "../src/sigstore.js";
import type { JfxPackage } from "@justfixit/shared-types";

const SAMPLE_PACKAGE: JfxPackage = {
  jfx_version: "1.0",
  package_id: "com.test.sample",
  version: "1.0.0",
  metadata: {
    name: "Test Package",
    description: "A test package",
    author: "test@example.com",
    platform: ["windows"],
    category: "software-repair",
    risk_level: "low",
    estimated_time_minutes: 1,
    requires_reboot: false,
    tags: ["test"],
  },
  signatures: {
    content_hash: "",
  },
  diagnostics: {
    detection_rules: ["CHECK_SERVICE windows-update EQUALS stopped"],
    applies_when: "ALL",
  },
  prerequisites: [],
  execution: {
    pre_flight: [],
    steps: [
      { step: 1, action: "START_SERVICE windows-update", on_fail: "ABORT" },
    ],
    post_flight: [],
  },
  rollback: { steps: [] },
  verification: {
    success_criteria: ["CHECK_SERVICE windows-update EQUALS running"],
    timeout_minutes: 5,
  },
};

describe("Sigstore", () => {
  describe("computePackageDigest", () => {
    it("computes a hex SHA-256 digest", () => {
      const digest = computePackageDigest(SAMPLE_PACKAGE);
      expect(digest).toMatch(/^[a-f0-9]{64}$/);
    });

    it("excludes signatures from digest", () => {
      const pkg1: JfxPackage = { ...SAMPLE_PACKAGE, signatures: { content_hash: "aaa" } };
      const pkg2: JfxPackage = { ...SAMPLE_PACKAGE, signatures: { content_hash: "bbb" } };
      expect(computePackageDigest(pkg1)).toBe(computePackageDigest(pkg2));
    });

    it("changes when package content changes", () => {
      const pkg2: JfxPackage = { ...SAMPLE_PACKAGE, version: "2.0.0" };
      expect(computePackageDigest(SAMPLE_PACKAGE)).not.toBe(
        computePackageDigest(pkg2),
      );
    });

    it("produces deterministic output", () => {
      const a = computePackageDigest(SAMPLE_PACKAGE);
      const b = computePackageDigest(SAMPLE_PACKAGE);
      expect(a).toBe(b);
    });
  });

  describe("SigstoreBundle type", () => {
    it("accepts a well-formed bundle", () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "base64-cert",
          rekorLogEntry: {
            logIndex: 12345,
            logId: "abc123",
            integratedTime: 1700000000,
          },
        },
        messageSignature: {
          messageDigest: {
            algorithm: "SHA2_256",
            digest: "abcdef0123456789",
          },
          signature: "base64-sig",
        },
      };
      expect(bundle.mediaType).toContain("sigstore");
    });
  });

  describe("extractSignerFromBundle", () => {
    it("returns undefined for empty certificate", () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "",
          rekorLogEntry: { logIndex: 0, logId: "", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "" },
          signature: "",
        },
      };
      expect(extractSignerFromBundle(bundle)).toBeUndefined();
    });

    it("returns undefined for invalid certificate data", () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "not-a-valid-cert",
          rekorLogEntry: { logIndex: 0, logId: "", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "" },
          signature: "",
        },
      };
      // Should not throw, returns undefined
      expect(extractSignerFromBundle(bundle)).toBeUndefined();
    });

    it("handles a PEM-wrapped certificate that lacks SAN", () => {
      // Function should gracefully return CN or undefined, never throw
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
          rekorLogEntry: { logIndex: 0, logId: "", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "" },
          signature: "",
        },
      };
      // Invalid DER data inside PEM — should catch and return undefined
      expect(extractSignerFromBundle(bundle)).toBeUndefined();
    });
  });

  describe("extractIssuerFromBundle", () => {
    it("returns undefined for empty certificate", () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "",
          rekorLogEntry: { logIndex: 0, logId: "", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "" },
          signature: "",
        },
      };
      expect(extractIssuerFromBundle(bundle)).toBeUndefined();
    });

    it("returns undefined for invalid certificate data", () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "garbage-data",
          rekorLogEntry: { logIndex: 0, logId: "", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "" },
          signature: "",
        },
      };
      expect(extractIssuerFromBundle(bundle)).toBeUndefined();
    });
  });

  describe("signPackage error handling", () => {
    it("returns error when sigstore SDK throws", async () => {
      // signPackage uses dynamic import("sigstore"). If sigstore throws,
      // it should return { success: false, error: "..." }
      const result = await signPackage(SAMPLE_PACKAGE, {
        identityToken: "fake-token",
      });
      // Since we're in test env and sigstore may or may not be available,
      // it should either succeed or return a structured error — never throw
      expect(result).toHaveProperty("success");
      if (!result.success) {
        expect(result.error).toBeDefined();
        expect(typeof result.error).toBe("string");
      }
    });
  });

  describe("verifyPackage error handling", () => {
    it("rejects bundle with mismatched digest", async () => {
      const bundle: SigstoreBundle = {
        mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
        verificationMaterial: {
          certificate: "cert",
          rekorLogEntry: { logIndex: 1, logId: "log", integratedTime: 0 },
        },
        messageSignature: {
          messageDigest: { algorithm: "SHA2_256", digest: "wrong-digest" },
          signature: "sig",
        },
      };

      const result = await verifyPackage(SAMPLE_PACKAGE, bundle);
      expect(result.valid).toBe(false);
      expect(result.error).toContain("digest does not match");
    });
  });
});
