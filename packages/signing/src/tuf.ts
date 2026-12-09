/**
 * TUF (The Update Framework) repository metadata management.
 *
 * TUF provides repository-level trust with delegated vendor namespaces.
 * justfixit.AI acts as the root role; each vendor receives a delegated
 * targets role for their namespace (e.g., "com.microsoft.*").
 *
 * TUF defends against:
 *   - Freeze attacks (serving old versions)
 *   - Rollback attacks (downgrading to older, vulnerable versions)
 *   - Mix-and-match attacks (combining files from different versions)
 *   - Arbitrary package attacks (serving unauthorized packages)
 */

export interface TufRepoConfig {
  rootKeyId: string;
  rootPublicKey: string;
  repositoryUrl: string;
  metadataVersion: number;
  expiresAt: Date;
}

export interface TufDelegation {
  vendorId: string;
  namespace: string;
  publicKey: string;
  keyId: string;
  delegatedPaths: string[];
  threshold: number;
  expiresAt: Date;
  createdAt: Date;
}

export interface TufMetadata {
  version: number;
  expiresAt: Date;
  targets: Record<string, TufTargetEntry>;
  delegations: TufDelegation[];
}

export interface TufTargetEntry {
  packageId: string;
  version: string;
  length: number;
  hashes: {
    sha256: string;
    sha512?: string;
  };
  custom?: {
    sigstoreBundle?: string;
    vendorId?: string;
  };
}

/**
 * Initialize a new TUF repository with root metadata.
 */
export function initTufRepo(config: TufRepoConfig): TufMetadata {
  return {
    version: config.metadataVersion,
    expiresAt: config.expiresAt,
    targets: {},
    delegations: [],
  };
}

/**
 * Add a vendor delegation to the TUF repository.
 *
 * This grants a vendor the right to sign packages under their namespace.
 * For example, delegating "com.microsoft.*" to Microsoft's signing key
 * means only Microsoft can publish packages with those IDs.
 */
export function addDelegation(
  metadata: TufMetadata,
  delegation: TufDelegation,
): TufMetadata {
  // Validate no overlapping delegations
  const overlap = metadata.delegations.find((d) =>
    d.vendorId !== delegation.vendorId &&
    pathsOverlap(d.delegatedPaths, delegation.delegatedPaths),
  );

  if (overlap) {
    throw new Error(
      `Delegation paths overlap with vendor "${overlap.vendorId}": ` +
      `${overlap.delegatedPaths.join(", ")}`,
    );
  }

  return {
    ...metadata,
    version: metadata.version + 1,
    delegations: [...metadata.delegations, delegation],
  };
}

/**
 * Verify that a package is authorized under a vendor's delegation.
 */
export function verifyDelegation(
  metadata: TufMetadata,
  packageId: string,
  vendorId: string,
): { authorized: boolean; delegation?: TufDelegation; error?: string } {
  const delegation = metadata.delegations.find(
    (d) => d.vendorId === vendorId,
  );

  if (!delegation) {
    return {
      authorized: false,
      error: `No delegation found for vendor "${vendorId}"`,
    };
  }

  // Check expiration
  if (new Date() > delegation.expiresAt) {
    return {
      authorized: false,
      delegation,
      error: `Delegation for vendor "${vendorId}" has expired`,
    };
  }

  // Check if package ID matches any delegated path pattern
  const authorized = delegation.delegatedPaths.some((pattern) =>
    matchesPathPattern(packageId, pattern),
  );

  if (!authorized) {
    return {
      authorized: false,
      delegation,
      error: `Package "${packageId}" is not in vendor "${vendorId}" namespace`,
    };
  }

  return { authorized: true, delegation };
}

/**
 * Check if a package ID matches a delegated path pattern.
 * Supports glob-style wildcards: "com.microsoft.*" matches "com.microsoft.office-repair"
 */
function matchesPathPattern(packageId: string, pattern: string): boolean {
  const regexStr = pattern
    .replace(/\./g, "\\.")
    .replace(/\*/g, ".*");
  const regex = new RegExp(`^${regexStr}$`);
  return regex.test(packageId);
}

/**
 * Check if two sets of delegation paths overlap.
 */
function pathsOverlap(pathsA: string[], pathsB: string[]): boolean {
  for (const a of pathsA) {
    for (const b of pathsB) {
      // Simple overlap check: if either pattern matches the other
      if (matchesPathPattern(a, b) || matchesPathPattern(b, a)) {
        return true;
      }
    }
  }
  return false;
}
