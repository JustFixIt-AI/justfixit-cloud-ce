/**
 * Rekor transparency log client.
 *
 * Rekor provides an immutable, append-only log of signing events.
 * All Sigstore signing events are logged here and can be audited.
 */

export interface RekorEntry {
  uuid: string;
  logIndex: number;
  integratedTime: number;
  body: string;
  attestation?: {
    mediaType: string;
    data: string;
  };
}

export interface RekorSearchResult {
  entries: RekorEntry[];
  total: number;
}

const DEFAULT_REKOR_URL = "https://rekor.sigstore.dev";

/**
 * Submit a signing event to the Rekor transparency log.
 */
export async function submitToRekor(
  artifact: {
    digest: string;
    signature: string;
    certificate: string;
  },
  options?: { rekorUrl?: string },
): Promise<RekorEntry> {
  const rekorUrl = options?.rekorUrl || process.env.SIGSTORE_REKOR_URL || DEFAULT_REKOR_URL;

  const response = await fetch(`${rekorUrl}/api/v1/log/entries`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      kind: "hashedrekord",
      apiVersion: "0.0.1",
      spec: {
        data: {
          hash: {
            algorithm: "sha256",
            value: artifact.digest,
          },
        },
        signature: {
          content: artifact.signature,
          publicKey: {
            content: artifact.certificate,
          },
        },
      },
    }),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`Rekor submission failed (${response.status}): ${text}`);
  }

  const data = await response.json() as Record<string, RekorEntry>;
  const uuid = Object.keys(data)[0];
  const entry = data[uuid];

  return {
    uuid,
    logIndex: entry.logIndex,
    integratedTime: entry.integratedTime,
    body: entry.body,
  };
}

/**
 * Verify that a signing event is included in the Rekor log.
 */
export async function verifyRekorInclusion(
  logIndex: number,
  expectedDigest: string,
  options?: { rekorUrl?: string },
): Promise<boolean> {
  const rekorUrl = options?.rekorUrl || process.env.SIGSTORE_REKOR_URL || DEFAULT_REKOR_URL;

  const response = await fetch(
    `${rekorUrl}/api/v1/log/entries?logIndex=${logIndex}`,
  );

  if (!response.ok) {
    const text = await response.text().catch(() => "<unreadable>");
    console.error(JSON.stringify({
      function: "verifyRekorInclusion",
      error: `Rekor lookup failed (${response.status})`,
      status: response.status,
      response_body: text.slice(0, 200),
      logIndex,
      expectedDigest,
      rekorUrl,
    }));
    return false;
  }

  const data = await response.json() as Record<string, RekorEntry>;
  const entries = Object.values(data);

  if (entries.length === 0) {
    return false;
  }

  // Decode the body and verify the artifact digest matches
  const entry = entries[0];
  try {
    const body = JSON.parse(
      Buffer.from(entry.body, "base64").toString("utf-8"),
    );
    const hash = body?.spec?.data?.hash?.value;
    return hash === expectedDigest;
  } catch (error) {
    console.error(JSON.stringify({
      function: "verifyRekorInclusion",
      error: error instanceof Error ? error.message : String(error),
      context: "Failed to decode/parse Rekor entry body",
      logIndex,
      expectedDigest,
    }));
    return false;
  }
}

/**
 * Search Rekor entries by artifact hash.
 */
export async function searchRekorByHash(
  digest: string,
  options?: { rekorUrl?: string },
): Promise<RekorEntry[]> {
  const rekorUrl = options?.rekorUrl || process.env.SIGSTORE_REKOR_URL || DEFAULT_REKOR_URL;

  const response = await fetch(`${rekorUrl}/api/v1/index/retrieve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      hash: `sha256:${digest}`,
    }),
  });

  if (!response.ok) {
    const text = await response.text().catch(() => "<unreadable>");
    console.error(JSON.stringify({
      function: "searchRekorByHash",
      error: `Rekor search failed (${response.status})`,
      status: response.status,
      response_body: text.slice(0, 200),
      digest,
      rekorUrl,
    }));
    return [];
  }

  const uuids = await response.json() as string[];
  if (uuids.length === 0) {
    return [];
  }

  // Fetch full entries
  const entries: RekorEntry[] = [];
  for (const uuid of uuids.slice(0, 10)) {
    const entryRes = await fetch(`${rekorUrl}/api/v1/log/entries/${uuid}`);
    if (entryRes.ok) {
      const data = await entryRes.json() as Record<string, RekorEntry>;
      const entry = Object.values(data)[0];
      entries.push({
        uuid,
        logIndex: entry.logIndex,
        integratedTime: entry.integratedTime,
        body: entry.body,
      });
    }
  }

  return entries;
}
