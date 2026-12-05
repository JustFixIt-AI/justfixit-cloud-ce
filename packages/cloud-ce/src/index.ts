/**
 * @justfixit/cloud-ce — Self-hostable Apache-2.0 Community Edition entrypoint.
 */
import { pathToFileURL } from "node:url";
import { createCloudCeServer } from "./server.js";

export {
  createCloudCeServer,
  validateOllamaUrl,
  type CloudCeOptions,
} from "./server.js";
export {
  buildSignedCatalog,
  generateSigningKeypair,
  isSafeCatalogSegment,
  signArtifactBytes,
  verifyArtifactBytes,
  type BuildCatalogResult,
  type CatalogPackageEntry,
  type CatalogVersionEntry,
  type SigningKeypair,
  type StaticCatalog,
} from "./catalog-tools.js";

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const port = Number(process.env.PORT || "8080");
  const server = createCloudCeServer({
    catalogDir: process.env.CLOUD_CE_CATALOG_DIR,
    apiKey: process.env.CLOUD_CE_API_KEY,
    allowAnonymous: process.env.CLOUD_CE_ALLOW_ANONYMOUS === "true",
    confirmationSecret: process.env.CLOUD_CE_CONFIRMATION_SECRET,
    ollamaBaseUrl: process.env.OLLAMA_BASE_URL,
    ollamaModel: process.env.OLLAMA_MODEL,
  });
  server.listen(port, () => {
    console.log(`[cloud-ce] listening on :${port}`);
  });
}
