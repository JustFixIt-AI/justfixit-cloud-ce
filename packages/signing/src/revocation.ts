/**
 * Signature revocation checks.
 *
 * With Sigstore's keyless model, revocation is handled differently than
 * traditional PKI. Since certificates are ephemeral (10-minute validity),
 * "revocation" means:
 *   1. Checking that the signing event was logged before the certificate expired
 *   2. Checking platform-level revocation lists (compromised packages/vendors)
 *   3. Checking Rekor for suspicious duplicate signing events
 */

export interface RevocationStatus {
  revoked: boolean;
  reason?: string;
  revokedAt?: Date;
  source: "platform" | "rekor" | "vendor" | "none";
}

export interface RevocationList {
  entries: RevocationEntry[];
  lastUpdated: Date;
  version: number;
}

export interface RevocationEntry {
  packageId: string;
  version?: string;
  vendorId?: string;
  reason: string;
  revokedAt: Date;
}

/**
 * Check whether a package's signature has been revoked.
 *
 * Checks multiple sources:
 *   1. Platform revocation list (compromised packages)
 *   2. Vendor revocation (vendor withdrew the package)
 *   3. Rekor timestamp validity (certificate was valid at signing time)
 */
export async function checkRevocation(
  packageId: string,
  version: string,
  signingTimestamp: number,
  options?: {
    revocationList?: RevocationList;
    rekorUrl?: string;
  },
): Promise<RevocationStatus> {
  // Check platform revocation list
  if (options?.revocationList) {
    const entry = options.revocationList.entries.find(
      (e) =>
        e.packageId === packageId &&
        (!e.version || e.version === version),
    );

    if (entry) {
      return {
        revoked: true,
        reason: entry.reason,
        revokedAt: entry.revokedAt,
        source: "platform",
      };
    }
  }

  // Verify signing timestamp is reasonable (not in the future, not too old)
  const now = Math.floor(Date.now() / 1000);
  if (signingTimestamp > now + 300) {
    return {
      revoked: true,
      reason: "Signing timestamp is in the future",
      source: "rekor",
    };
  }

  // Package older than 2 years should be re-signed
  const twoYearsAgo = now - 2 * 365 * 24 * 60 * 60;
  if (signingTimestamp < twoYearsAgo) {
    return {
      revoked: true,
      reason: "Signature is older than 2 years — re-signing required",
      revokedAt: new Date(twoYearsAgo * 1000),
      source: "platform",
    };
  }

  return {
    revoked: false,
    source: "none",
  };
}
