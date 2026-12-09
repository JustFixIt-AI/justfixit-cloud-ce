/**
 * @justfixit/cloud-ce — Self-hostable Apache-2.0 Community Edition entrypoint.
 */
import { pathToFileURL } from "node:url";
import { createCloudCeServer } from "./server.js";

export {
  CONFIRMATION_SECRET_MIN_BYTES,
  computePackageRiskScore,
  createCloudCeApp,
  createCloudCeServer,
  extractPackageRiskLevel,
  validateOllamaUrl,
  type CloudCeOptions,
  type PackageRiskLevel,
} from "./server.js";
export {
  ARTIFACT_SIG_DOMAINS,
  HYBRID_CATALOG_V2_ALG,
  HYBRID_CATALOG_V2_DIGEST,
  HYBRID_CATALOG_V2_VERSION,
  buildDomainSeparatedArtifactDigest,
  buildSignedCatalog,
  computeArtifactSha384,
  generateHybridSigningKeypairV2,
  generateSigningKeypair,
  isSafeCatalogSegment,
  resolveArtifactDomainPrefix,
  signArtifactBytes,
  signArtifactHybridV2,
  verifyArtifactBytes,
  verifyArtifactHybridV2,
  type ArtifactDomain,
  type ArtifactDomainPrefix,
  type BuildCatalogOptions,
  type BuildCatalogResult,
  type CatalogPackageEntry,
  type CatalogVersionEntry,
  type HybridCatalogKeypairV2,
  type HybridCatalogPublicKeyV2,
  type HybridCatalogSignerV2,
  type HybridSignatureEnvelopeV2,
  type SigningKeypair,
  type StaticCatalog,
} from "./catalog-tools.js";

/** Default bind host for Cloud CE: loopback-only (`127.0.0.1`) so it never exposes on all interfaces unexpectedly (`BUG-052`). */
export const DEFAULT_CLOUD_CE_HOST = "127.0.0.1";

/**
 * Resolve the server listen host from `CLOUD_CE_HOST` or `HOST`, defaulting
 * fail-safely to loopback `127.0.0.1` instead of `0.0.0.0`.
 */
export function resolveBindHost(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const raw = (env.CLOUD_CE_HOST ?? env.HOST ?? "").trim();
  return raw || DEFAULT_CLOUD_CE_HOST;
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const port = Number(process.env.PORT || "8080");
  const host = resolveBindHost(process.env);
  const server = createCloudCeServer({
    catalogDir: process.env.CLOUD_CE_CATALOG_DIR,
    apiKey: process.env.CLOUD_CE_API_KEY,
    allowAnonymous: process.env.CLOUD_CE_ALLOW_ANONYMOUS === "true",
    confirmationSecret: process.env.CLOUD_CE_CONFIRMATION_SECRET,
    ollamaBaseUrl: process.env.OLLAMA_BASE_URL,
    ollamaModel: process.env.OLLAMA_MODEL,
  });
  server.listen(port, host, () => {
    console.log(`[cloud-ce] listening on ${host}:${port}`);
  });
}
