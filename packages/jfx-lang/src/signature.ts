/**
 * JFX signature verification — delegates entirely to the canonical contract.
 * See docs/architecture/SIGNATURE_CONTRACT.md. The legacy RSA-SHA256 + PEM
 * Certificate model is removed: the algorithm is fixed to Ed25519 by policy.
 */
import type { JfxPackage } from "@justfixit/shared-types";
import { computeContentHash } from "./signature-contract.js";

export {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  computeCanonicalPackageBytes,
  computeContentHash,
  computeCanonicalContentHashSha384,
  signContentHash,
  verifyEd25519,
  verifyPackage,
  signPackageHybridV2,
  verifyPackageHybridV2,
  derivePublicKeyHex,
  isHexSignature,
  type VerificationResult,
  type HybridVerificationResultV2,
} from "./signature-contract.js";

/** Content-hash integrity check only: recompute canonical hash and compare (fail-closed). */
export function verifyContentHash(pkg: JfxPackage): boolean {
  const declared = (pkg as { signatures?: { content_hash?: string } }).signatures?.content_hash;
  if (typeof declared !== "string" || declared.length === 0) {
    return false;
  }
  try {
    return computeContentHash(pkg) === declared;
  } catch {
    return false;
  }
}
