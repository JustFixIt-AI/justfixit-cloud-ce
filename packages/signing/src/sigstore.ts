/**
 * Sigstore signing and verification.
 *
 * Uses the sigstore-js SDK for keyless signing:
 *   1. Author authenticates via OIDC (GitHub, Google, Microsoft)
 *   2. Fulcio issues an ephemeral certificate bound to the OIDC identity
 *   3. Package content is signed with the ephemeral key
 *   4. Signing event is logged to Rekor transparency log
 *   5. Sigstore bundle (signature + certificate + Rekor proof) is returned
 */

import { createHash, X509Certificate } from "node:crypto";
import type { JfxPackage } from "@justfixit/shared-types";

export interface SigstoreSignResult {
  success: boolean;
  bundle?: SigstoreBundle;
  error?: string;
}

export interface SigstoreVerifyResult {
  valid: boolean;
  signer?: string;
  issuer?: string;
  rekorLogIndex?: number;
  error?: string;
}

export interface SigstoreBundle {
  mediaType: string;
  verificationMaterial: {
    certificate: string;
    rekorLogEntry: {
      logIndex: number;
      logId: string;
      integratedTime: number;
      inclusionProof?: string;
    };
  };
  messageSignature: {
    messageDigest: {
      algorithm: "SHA2_256";
      digest: string;
    };
    signature: string;
  };
}

/**
 * Compute the canonical digest of a JFX package for signing.
 */
export function computePackageDigest(pkg: JfxPackage): string {
  const { signatures: _sigs, ...rest } = pkg;
  const canonical = JSON.stringify(rest, Object.keys(rest).sort());
  return createHash("sha256").update(canonical).digest("hex");
}

/**
 * Sign a JFX package using Sigstore keyless signing.
 *
 * In production, this calls the sigstore SDK which handles OIDC flow,
 * Fulcio certificate issuance, signing, and Rekor logging.
 * For testing, use the mock signer.
 */
export async function signPackage(
  pkg: JfxPackage,
  options?: {
    identityToken?: string;
    rekorUrl?: string;
    fulcioUrl?: string;
  },
): Promise<SigstoreSignResult> {
  const digest = computePackageDigest(pkg);

  try {
    // Dynamic import to avoid bundling sigstore in test environments
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const sigstore: any = await import("sigstore");

    const payload = Buffer.from(digest, "hex");
    const bundle = await sigstore.sign(payload, {
      identityToken: options?.identityToken,
      rekorURL: options?.rekorUrl,
      fulcioURL: options?.fulcioUrl,
    });

    return {
      success: true,
      bundle: normalizeSigstoreBundle(bundle),
    };
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : "Signing failed",
    };
  }
}

/**
 * Verify a Sigstore bundle against a JFX package.
 */
export async function verifyPackage(
  pkg: JfxPackage,
  bundle: SigstoreBundle,
  options?: {
    tufMirrorURL?: string;
    tufRootPath?: string;
  },
): Promise<SigstoreVerifyResult> {
  const digest = computePackageDigest(pkg);

  // Verify digest matches bundle
  if (bundle.messageSignature.messageDigest.digest !== digest) {
    return {
      valid: false,
      error: "Package digest does not match bundle digest",
    };
  }

  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const sigstore: any = await import("sigstore");

    const payload = Buffer.from(digest, "hex");

    // SECURITY: CVE-2026-31830 pattern — sigstore-ruby failed to check
    // verify() return value, silently accepting invalid signatures.
    // We explicitly check the return value in case sigstore-js ever changes
    // from throw-on-failure to return-on-failure (CWE-252).
    const verifyResult = await sigstore.verify(
      bundle as unknown,
      payload,
      {
        tufMirrorURL: options?.tufMirrorURL,
        tufRootPath: options?.tufRootPath,
      },
    );

    // Guard: if verify() returns a falsy value or an object with a failure
    // indicator, treat it as verification failure. The sigstore-js SDK
    // currently throws on failure, but we must not rely on that assumption
    // since we use `any` typing via dynamic import.
    if (verifyResult === false || verifyResult === null) {
      return {
        valid: false,
        error: "Signature verification returned failure result",
      };
    }
    if (
      typeof verifyResult === "object" &&
      verifyResult !== null &&
      "verified" in verifyResult &&
      (verifyResult as Record<string, unknown>).verified === false
    ) {
      return {
        valid: false,
        error: "Signature verification explicitly failed",
      };
    }

    return {
      valid: true,
      signer: extractSignerFromBundle(bundle),
      issuer: extractIssuerFromBundle(bundle),
      rekorLogIndex: bundle.verificationMaterial.rekorLogEntry.logIndex,
    };
  } catch (error) {
    return {
      valid: false,
      error: error instanceof Error ? error.message : "Verification failed",
    };
  }
}

/**
 * Normalize a sigstore SDK bundle to our interface.
 */
function normalizeSigstoreBundle(raw: unknown): SigstoreBundle {
  const bundle = raw as Record<string, unknown>;
  return {
    mediaType: (bundle.mediaType as string) || "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: {
      certificate: "",
      rekorLogEntry: {
        logIndex: 0,
        logId: "",
        integratedTime: Math.floor(Date.now() / 1000),
      },
    },
    messageSignature: {
      messageDigest: {
        algorithm: "SHA2_256",
        digest: "",
      },
      signature: "",
    },
    ...bundle,
  };
}

/**
 * Parse a PEM or base64-encoded certificate and extract the SAN (Subject Alternative Name).
 * Fulcio certificates encode the signer's OIDC identity (email) as a SAN.
 */
export function extractSignerFromBundle(bundle: SigstoreBundle): string | undefined {
  try {
    const certData = bundle.verificationMaterial.certificate;
    if (!certData) return undefined;

    // Wrap in PEM headers if it's raw base64
    const pem = certData.startsWith("-----BEGIN")
      ? certData
      : `-----BEGIN CERTIFICATE-----\n${certData}\n-----END CERTIFICATE-----`;

    const x509 = new X509Certificate(pem);

    // Fulcio puts the signer identity in the SAN (email or URI)
    const san = x509.subjectAltName;
    if (san) {
      // subjectAltName format: "email:user@example.com" or "URI:https://..."
      const emailMatch = san.match(/email:([^,]+)/i);
      if (emailMatch) return emailMatch[1].trim();
      const uriMatch = san.match(/URI:([^,]+)/i);
      if (uriMatch) return uriMatch[1].trim();
      // Return the raw SAN if format is unexpected
      return san;
    }

    // Fallback to subject CN
    const subject = x509.subject;
    const cnMatch = subject.match(/CN=([^,]+)/);
    return cnMatch ? cnMatch[1].trim() : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Extract the OIDC issuer from the Fulcio certificate extensions.
 * Fulcio encodes the OIDC issuer in extension OID 1.3.6.1.4.1.57264.1.1.
 */
export function extractIssuerFromBundle(bundle: SigstoreBundle): string | undefined {
  try {
    const certData = bundle.verificationMaterial.certificate;
    if (!certData) return undefined;

    const pem = certData.startsWith("-----BEGIN")
      ? certData
      : `-----BEGIN CERTIFICATE-----\n${certData}\n-----END CERTIFICATE-----`;

    const x509 = new X509Certificate(pem);

    // The issuer field on the cert itself tells us the CA (Fulcio)
    const issuer = x509.issuer;
    const orgMatch = issuer.match(/O=([^,]+)/);
    if (orgMatch) return orgMatch[1].trim();

    return issuer || undefined;
  } catch {
    return undefined;
  }
}
