import { describe, it, expect } from "vitest";
import {
  initTufRepo,
  addDelegation,
  verifyDelegation,
  type TufDelegation,
  type TufRepoConfig,
} from "../src/tuf.js";

const ROOT_CONFIG: TufRepoConfig = {
  rootKeyId: "root-key-001",
  rootPublicKey: "-----BEGIN PUBLIC KEY-----\nMFkw...\n-----END PUBLIC KEY-----",
  repositoryUrl: "https://repo.justfixit.ai",
  metadataVersion: 1,
  expiresAt: new Date("2027-01-01"),
};

function makeDelegation(overrides?: Partial<TufDelegation>): TufDelegation {
  return {
    vendorId: "microsoft",
    namespace: "com.microsoft",
    publicKey: "-----BEGIN PUBLIC KEY-----\nMFkw...\n-----END PUBLIC KEY-----",
    keyId: "ms-key-001",
    delegatedPaths: ["com.microsoft.*"],
    threshold: 1,
    expiresAt: new Date("2027-01-01"),
    createdAt: new Date(),
    ...overrides,
  };
}

describe("TUF Repository", () => {
  describe("initTufRepo", () => {
    it("creates empty metadata", () => {
      const meta = initTufRepo(ROOT_CONFIG);
      expect(meta.version).toBe(1);
      expect(meta.targets).toEqual({});
      expect(meta.delegations).toEqual([]);
    });
  });

  describe("addDelegation", () => {
    it("adds a vendor delegation", () => {
      const meta = initTufRepo(ROOT_CONFIG);
      const delegation = makeDelegation();
      const updated = addDelegation(meta, delegation);

      expect(updated.delegations).toHaveLength(1);
      expect(updated.delegations[0].vendorId).toBe("microsoft");
      expect(updated.version).toBe(2);
    });

    it("adds multiple non-overlapping delegations", () => {
      let meta = initTufRepo(ROOT_CONFIG);
      meta = addDelegation(meta, makeDelegation({
        vendorId: "microsoft",
        delegatedPaths: ["com.microsoft.*"],
      }));
      meta = addDelegation(meta, makeDelegation({
        vendorId: "apple",
        delegatedPaths: ["com.apple.*"],
      }));

      expect(meta.delegations).toHaveLength(2);
      expect(meta.version).toBe(3);
    });

    it("rejects overlapping delegations from different vendors", () => {
      let meta = initTufRepo(ROOT_CONFIG);
      meta = addDelegation(meta, makeDelegation({
        vendorId: "microsoft",
        delegatedPaths: ["com.microsoft.*"],
      }));

      expect(() =>
        addDelegation(meta, makeDelegation({
          vendorId: "evil-corp",
          delegatedPaths: ["com.microsoft.*"],
        })),
      ).toThrow("overlap");
    });
  });

  describe("verifyDelegation", () => {
    it("authorizes a package in vendor namespace", () => {
      let meta = initTufRepo(ROOT_CONFIG);
      meta = addDelegation(meta, makeDelegation({
        vendorId: "microsoft",
        delegatedPaths: ["com.microsoft.*"],
      }));

      const result = verifyDelegation(meta, "com.microsoft.office-repair", "microsoft");
      expect(result.authorized).toBe(true);
    });

    it("rejects a package outside vendor namespace", () => {
      let meta = initTufRepo(ROOT_CONFIG);
      meta = addDelegation(meta, makeDelegation({
        vendorId: "microsoft",
        delegatedPaths: ["com.microsoft.*"],
      }));

      const result = verifyDelegation(meta, "com.apple.macos-repair", "microsoft");
      expect(result.authorized).toBe(false);
      expect(result.error).toContain("not in vendor");
    });

    it("rejects unknown vendor", () => {
      const meta = initTufRepo(ROOT_CONFIG);
      const result = verifyDelegation(meta, "com.unknown.package", "unknown");
      expect(result.authorized).toBe(false);
      expect(result.error).toContain("No delegation");
    });

    it("rejects expired delegation", () => {
      let meta = initTufRepo(ROOT_CONFIG);
      meta = addDelegation(meta, makeDelegation({
        vendorId: "expired-vendor",
        delegatedPaths: ["com.expired.*"],
        expiresAt: new Date("2020-01-01"),
      }));

      const result = verifyDelegation(meta, "com.expired.package", "expired-vendor");
      expect(result.authorized).toBe(false);
      expect(result.error).toContain("expired");
    });
  });
});
