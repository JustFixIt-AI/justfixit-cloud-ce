/**
 * Fulcio ephemeral certificate issuance.
 *
 * Fulcio is Sigstore's certificate authority. It issues short-lived (10-minute)
 * X.509 certificates bound to an OIDC identity. This means:
 *   - No long-lived signing keys to manage
 *   - Identity is verified via GitHub, Google, or Microsoft OIDC
 *   - Certificate validity is proven by Rekor timestamp, not certificate expiry
 */

export interface FulcioCertificate {
  certificate: string;
  chain: string[];
  expiresAt: Date;
  identity: {
    issuer: string;
    subject: string;
  };
}

export interface FulcioRequestOptions {
  identityToken: string;
  publicKey: string;
  fulcioUrl?: string;
}

const DEFAULT_FULCIO_URL = "https://fulcio.sigstore.dev";

/**
 * Request an ephemeral signing certificate from Fulcio.
 *
 * Flow:
 *   1. Client authenticates via OIDC (GitHub Actions, Google, etc.)
 *   2. Client generates an ephemeral keypair
 *   3. Client sends OIDC token + public key to Fulcio
 *   4. Fulcio verifies OIDC token and issues a short-lived X.509 certificate
 *   5. Certificate embeds the OIDC identity (email, repo, workflow)
 */
export async function requestFulcioCert(
  options: FulcioRequestOptions,
): Promise<FulcioCertificate> {
  const fulcioUrl = options.fulcioUrl || process.env.SIGSTORE_FULCIO_URL || DEFAULT_FULCIO_URL;

  const response = await fetch(`${fulcioUrl}/api/v2/signingCert`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${options.identityToken}`,
    },
    body: JSON.stringify({
      publicKeyRequest: {
        publicKey: {
          algorithm: "ECDSA",
          content: options.publicKey,
        },
        proofOfPossession: options.identityToken,
      },
    }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Fulcio certificate request failed (${response.status}): ${text}`);
  }

  const data = await response.json() as {
    signedCertificateEmbeddedSct: {
      chain: { certificates: Array<{ rawBytes: string }> };
    };
  };

  const chain = data.signedCertificateEmbeddedSct.chain.certificates;
  const leafCert = chain[0]?.rawBytes || "";
  const certChain = chain.slice(1).map((c) => c.rawBytes);

  // Parse OIDC identity from the token
  const identity = parseOidcIdentity(options.identityToken);

  return {
    certificate: leafCert,
    chain: certChain,
    expiresAt: new Date(Date.now() + 10 * 60 * 1000), // 10-minute validity
    identity,
  };
}

/**
 * Parse OIDC identity claims from a JWT token.
 */
function parseOidcIdentity(token: string): { issuer: string; subject: string } {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) {
      return { issuer: "unknown", subject: "unknown" };
    }
    const payload = JSON.parse(
      Buffer.from(parts[1], "base64url").toString("utf-8"),
    );
    return {
      issuer: payload.iss || "unknown",
      subject: payload.sub || payload.email || "unknown",
    };
  } catch {
    return { issuer: "unknown", subject: "unknown" };
  }
}
