import { describe, it, expect } from "vitest";
import { checkRevocation, type RevocationList } from "../src/revocation.js";

describe("Revocation checks", () => {
  const now = Math.floor(Date.now() / 1000);

  it("returns not revoked for valid package", async () => {
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now - 3600, // signed 1 hour ago
    );
    expect(result.revoked).toBe(false);
    expect(result.source).toBe("none");
  });

  it("detects revoked package from platform list", async () => {
    const revocationList: RevocationList = {
      entries: [
        {
          packageId: "com.test.malicious",
          reason: "Contains malware",
          revokedAt: new Date(),
        },
      ],
      lastUpdated: new Date(),
      version: 1,
    };

    const result = await checkRevocation(
      "com.test.malicious",
      "1.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("malware");
    expect(result.source).toBe("platform");
  });

  it("rejects future signing timestamps", async () => {
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now + 600, // 10 minutes in the future
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("future");
    expect(result.source).toBe("rekor");
  });

  it("rejects signatures older than 2 years", async () => {
    const threeYearsAgo = now - 3 * 365 * 24 * 60 * 60;
    const result = await checkRevocation(
      "com.test.package",
      "1.0.0",
      threeYearsAgo,
    );
    expect(result.revoked).toBe(true);
    expect(result.reason).toContain("2 years");
    expect(result.source).toBe("platform");
  });

  it("allows revocation list to match by version", async () => {
    const revocationList: RevocationList = {
      entries: [
        {
          packageId: "com.test.package",
          version: "1.0.0",
          reason: "Vulnerable",
          revokedAt: new Date(),
        },
      ],
      lastUpdated: new Date(),
      version: 1,
    };

    // Revoked version
    const result1 = await checkRevocation(
      "com.test.package",
      "1.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result1.revoked).toBe(true);

    // Different version — not revoked
    const result2 = await checkRevocation(
      "com.test.package",
      "2.0.0",
      now - 3600,
      { revocationList },
    );
    expect(result2.revoked).toBe(false);
  });
});
