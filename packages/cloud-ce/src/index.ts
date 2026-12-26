/**
 * @justfixit/cloud-ce — Self-hostable Apache-2.0 Community Edition entrypoint.
 */
import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createCloudCeServer, type CloudCeOptions } from "./server.js";
import type { HybridCatalogPublicKeyV2 } from "./catalog-tools.js";

export {
  API_KEY_MIN_LENGTH,
  CONFIRMATION_SECRET_MIN_BYTES,
  SECRET_MIN_DISTINCT_CHARS,
  computePackageRiskScore,
  createCloudCeApp,
  createCloudCeServer,
  extractPackageRiskLevel,
  validateOllamaUrl,
  type CloudCeOptions,
  type PackageRiskLevel,
} from "./server.js";
export {
  OutcomeAuditStore,
  type AuditOutcomeValue,
  type OutcomeQueryOptions,
  type StoredOutcomeRecord,
} from "./audit-store.js";
export {
  buildFleetPolicyBundle,
  validateFleetCatalogUrl,
  writeFleetPolicyBundle,
  type FleetPolicyBundle,
  type FleetPolicyInput,
} from "./fleet-policy.js";
export {
  ARTIFACT_SIG_DOMAINS,
  DEFAULT_CATALOG_EXPIRES_IN_DAYS,
  HYBRID_CATALOG_V2_ALG,
  HYBRID_CATALOG_V2_DIGEST,
  HYBRID_CATALOG_V2_VERSION,
  MAX_CATALOG_EXPIRES_IN_DAYS,
  buildDomainSeparatedArtifactDigest,
  buildRevokedPackages,
  buildSignedCatalog,
  computeArtifactSha384,
  describeJfxValidationFailure,
  generateHybridSigningKeypairV2,
  generateSigningKeypair,
  isSafeCatalogSegment,
  resolveArtifactDomainPrefix,
  signArtifactBytes,
  signArtifactHybridV2,
  verifyArtifactBytes,
  verifyArtifactHybridV2,
  verifyCatalogDirectory,
  type ArtifactDomain,
  type ArtifactDomainPrefix,
  type BuildCatalogOptions,
  type BuildCatalogResult,
  type CatalogKillSwitch,
  type CatalogRevokedPackage,
  type CatalogPackageEntry,
  type CatalogRolloutPolicy,
  type CatalogVersionEntry,
  type HybridCatalogKeypairV2,
  type HybridCatalogPublicKeyV2,
  type HybridCatalogSignerV2,
  type HybridSignatureEnvelopeV2,
  type SigningKeypair,
  type StaticCatalog,
  type VerifiedCatalogResult,
  type VerifyCatalogOptions,
} from "./catalog-tools.js";
export {
  MAX_COMMUNITY_TAPS,
  RESERVED_OFFICIAL_PREFIX,
  RESERVED_VENDOR_LABELS,
  validateCommunityTapDescriptor,
  verifyTapCatalogCompliance,
  type CommunityTapDescriptor,
  type TapComplianceResult,
} from "./tap.js";

/** Default bind host for Cloud CE: loopback-only (`127.0.0.1`) so it never exposes on all interfaces unexpectedly. */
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

/**
 * Parse and validate `CLOUD_CE_API_KEYS_JSON` (e.g. `{"alice":"...","bob":"..."}`)
 * for multi-actor deployments (`justfixit-cloud-ce#17`).
 *
 * Fails closed on invalid JSON, non-object payloads, empty objects,
 * prototype-polluting actor keys, or non-string/empty key values.
 */
export function parseApiKeysJson(raw: string): Record<string, string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error("CLOUD_CE_API_KEYS_JSON must be valid JSON", { cause: err });
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(
      "CLOUD_CE_API_KEYS_JSON must be a JSON object mapping actorId -> apiKey",
    );
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length === 0) {
    throw new Error("CLOUD_CE_API_KEYS_JSON must contain at least one actor entry");
  }
  const result: Record<string, string> = Object.create(null);
  for (const [actorId, keyVal] of entries) {
    const cleanActor = actorId.trim();
    if (
      !cleanActor ||
      cleanActor === "__proto__" ||
      cleanActor === "prototype" ||
      cleanActor === "constructor"
    ) {
      throw new Error(`Invalid actor ID in CLOUD_CE_API_KEYS_JSON: '${actorId}'`);
    }
    if (Object.prototype.hasOwnProperty.call(result, cleanActor)) {
      throw new Error(
        `Duplicate actor ID in CLOUD_CE_API_KEYS_JSON after trimming whitespace: '${cleanActor}'`,
      );
    }
    if (typeof keyVal !== "string" || !keyVal.trim()) {
      throw new Error(
        `CLOUD_CE_API_KEYS_JSON entry for actor '${cleanActor}' must be a non-empty string`,
      );
    }
    result[cleanActor] = keyVal.trim();
  }
  return result;
}

/**
 * Parse and validate `CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON` (`HybridCatalogPublicKeyV2`).
 */
export function parseHybridPublicKeyJson(raw: string): HybridCatalogPublicKeyV2 {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error("CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON must be valid JSON", {
      cause: err,
    });
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error(
      "CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON must be a JSON object",
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj["key_id"] !== "string" ||
    !obj["key_id"].trim() ||
    typeof obj["p384_spki_b64"] !== "string" ||
    !obj["p384_spki_b64"].trim() ||
    typeof obj["ml_dsa_87_pub_b64"] !== "string" ||
    !obj["ml_dsa_87_pub_b64"].trim()
  ) {
    throw new Error(
      "CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON must include non-empty string fields key_id, p384_spki_b64, and ml_dsa_87_pub_b64",
    );
  }
  return {
    key_id: obj["key_id"].trim(),
    p384_spki_b64: obj["p384_spki_b64"].trim(),
    ml_dsa_87_pub_b64: obj["ml_dsa_87_pub_b64"].trim(),
  };
}

/**
 * Parse `CLOUD_CE_ADMIN_ACTORS` from comma-separated actor IDs (e.g. `bob,alice`)
 * or a JSON string array (e.g. `["bob","alice"]`).
 */
export function parseAdminActorsEnv(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  let items: unknown[];
  if (trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error("CLOUD_CE_ADMIN_ACTORS must be a JSON array of actor IDs or comma-separated list", {
        cause: err,
      });
    }
    if (!Array.isArray(parsed)) {
      throw new Error("CLOUD_CE_ADMIN_ACTORS JSON value must be an array of strings");
    }
    items = parsed;
  } else {
    items = trimmed.split(",");
  }
  const actors: string[] = [];
  for (const item of items) {
    if (typeof item !== "string") {
      throw new Error("CLOUD_CE_ADMIN_ACTORS entries must be non-empty actor ID strings");
    }
    const clean = item.trim();
    if (!clean) {
      throw new Error("CLOUD_CE_ADMIN_ACTORS must not contain empty actor entries");
    }
    if (!actors.includes(clean)) actors.push(clean);
  }
  return actors;
}

/**
 * Build validated {@link CloudCeOptions} from process environment variables.
 */
export function buildCloudCeOptionsFromEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): CloudCeOptions {
  const rawApiKeysJson = env.CLOUD_CE_API_KEYS_JSON?.trim();
  const rawAdminActors = env.CLOUD_CE_ADMIN_ACTORS?.trim();
  const rawHybridPubJson = env.CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON?.trim();
  const adminActors = rawAdminActors ? parseAdminActorsEnv(rawAdminActors) : undefined;

  return {
    catalogDir: env.CLOUD_CE_CATALOG_DIR,
    catalogPublicKeyHex: env.CLOUD_CE_CATALOG_PUBLIC_KEY_HEX,
    ...(rawHybridPubJson
      ? { catalogHybridPublicKey: parseHybridPublicKeyJson(rawHybridPubJson) }
      : {}),
    allowUnsignedCatalog: env.CLOUD_CE_ALLOW_UNSIGNED_CATALOG === "true",
    apiKey: env.CLOUD_CE_API_KEY,
    ...(rawApiKeysJson ? { apiKeys: parseApiKeysJson(rawApiKeysJson) } : {}),
    ...(adminActors && adminActors.length > 0 ? { adminActors } : {}),
    allowAnonymous: env.CLOUD_CE_ALLOW_ANONYMOUS === "true",
    confirmationSecret: env.CLOUD_CE_CONFIRMATION_SECRET,
    dataDir: env.CLOUD_CE_DATA_DIR,
    ollamaBaseUrl: env.OLLAMA_BASE_URL,
    ollamaModel: env.OLLAMA_MODEL,
  };
}

/**
 * Startup warning lines for every development-only mode that is in effect.
 * Printed to stderr by the entrypoint so an insecure mode is never silent.
 */
export function describeInsecureModes(options: CloudCeOptions): string[] {
  const bar = "*".repeat(72);
  const block = (title: string, body: string[]): string[] =>
    [bar, `WARNING: INSECURE DEVELOPMENT MODE - ${title}`, ...body, bar].map(
      (line) => `[cloud-ce] ${line}`,
    );
  const lines: string[] = [];
  const hasTrustedKey =
    Boolean(options.catalogPublicKeyHex?.trim()) || Boolean(options.catalogHybridPublicKey);
  if (options.allowUnsignedCatalog === true && !hasTrustedKey) {
    lines.push(
      ...block("UNSIGNED CATALOG", [
        "CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true and no trusted catalog key is configured.",
        "The catalog signature is NOT verified. Anyone who can write to the catalog",
        "directory controls which fixes this server recommends.",
        "Local development only. For any shared or reachable deployment set",
        "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX and remove CLOUD_CE_ALLOW_UNSIGNED_CATALOG.",
      ]),
    );
  }
  const hasApiKey =
    Boolean(options.apiKey?.trim()) || Object.keys(options.apiKeys ?? {}).length > 0;
  if (options.allowAnonymous === true && !hasApiKey) {
    lines.push(
      ...block("ANONYMOUS API ACCESS", [
        "CLOUD_CE_ALLOW_ANONYMOUS=true and no API key is configured.",
        "Every /api/v1/* request is accepted WITHOUT authentication, including",
        "fix approval. Anyone who can reach this port can use the API.",
        "Local development only. For any shared or reachable deployment set",
        "CLOUD_CE_API_KEY (or CLOUD_CE_API_KEYS_JSON) and remove CLOUD_CE_ALLOW_ANONYMOUS.",
      ]),
    );
  }
  return lines;
}

/**
 * Return true when `argv1` resolves to the same canonical file as `metaUrl`,
 * handling symlinks (e.g. `node_modules/.bin/*`) and Windows case-insensitivity.
 */
export function isMainModule(
  argv1: string | undefined,
  metaUrl: string,
): boolean {
  if (!argv1) {
    return false;
  }
  const canonical = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const a = canonical(argv1);
  const b = canonical(fileURLToPath(metaUrl));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

if (typeof process !== "undefined" && isMainModule(process.argv[1], import.meta.url)) {
  const port = Number(process.env.PORT || "8080");
  const host = resolveBindHost(process.env);
  const options = buildCloudCeOptionsFromEnv(process.env);
  const server = createCloudCeServer(options);
  for (const line of describeInsecureModes(options)) {
    console.error(line);
  }
  server.listen(port, host, () => {
    console.log(`[cloud-ce] listening on ${host}:${port}`);
  });
}
