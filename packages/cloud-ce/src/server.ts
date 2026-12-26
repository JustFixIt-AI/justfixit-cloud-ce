/**
 * JustFixIt Cloud Community Edition (CE) — Self-Hostable Management Server.
 *
 * Implements the core `/api/v1/*` contract for self-hosters using:
 *   - Local static signed `.jfx` catalog (`catalog.json`, `catalog.json.sig`,
 *     optional Hybrid PQC `catalog.json.sig.v2.json`, and `packages/<id>/<ver>.jfx`)
 *     verified fail-closed at startup (signature + per-package `SHA-384` disk hash)
 *   - Optional BYO Ollama (`OLLAMA_BASE_URL`, SSRF-hardened with timeout + size cap)
 *   - `HMAC-SHA384` (`>= 384-bit`) single-use confirmation tokens bound to
 *     `(packageId, version, agentId, authenticatedActor, nonce, exp)` and backed
 *     by an in-memory server approval registry (pending tokens do not survive
 *     process restarts)
 *   - Package risk scoring derived from `metadata.risk_level`, `requires_reboot`,
 *     `tier`, and constrained JFX operation risk (`@justfixit/jfx-lang`)
 *   - Bounded anonymized outcome ring buffer and read-only single-tenant console (`/`)
 *
 * Security invariants:
 *   - Fails closed at startup unless `confirmationSecret` (`CLOUD_CE_CONFIRMATION_SECRET`)
 *     is explicitly configured with `>= 32` UTF-8 bytes and `>= 8` distinct characters
 *     (no silent `randomBytes` fallback).
 *   - Enforces minimum API key length (`>= 16` chars) and `>= 8` distinct characters
 *     on `apiKey` and every entry in `apiKeys` (`CLOUD_CE_API_KEYS_JSON`).
 *   - Fails closed on `/api/v1/*` unless `apiKey`/`apiKeys` is configured (constant-time
 *     `timingSafeEqual`) OR `allowAnonymous: true` is explicitly set.
 *   - Verifies static catalogs fail-closed at load (`catalog.json.sig` under
 *     `justfixit-catalog-v2\n`, optional Hybrid PQC v2 `catalog.json.sig.v2.json`,
 *     and every package's `sha384` digest on disk) unless `allowUnsignedCatalog: true`
 *     is explicitly set for local development with no trusted key configured.
 *   - `GET /api/v1/fix/:id` performs strict exact `package_id` lookup (returns 404
 *     on unknown IDs; never falls back to fuzzy substring search).
 *   - Enforces `lstatSync` + `realpathSync` containment and digest checks on static
 *     catalog reads (blocks symlink escapes, post-startup tampering, and files > 32 MiB).
 *   - Blocks cloud-metadata/link-local SSRF targets and HTTP redirects on Ollama calls.
 *   - Caps JSON request bodies (1 MiB), string field lengths, symptoms count, and maps.
 */
import {
  createHash,
  createHmac,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, lstatSync, readdirSync, realpathSync, statSync } from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { join, resolve } from "node:path";
import { getOperation } from "@justfixit/jfx-lang";
import { OutcomeAuditStore, isAuditOutcomeValue, type StoredOutcomeRecord } from "./audit-store.js";
import {
  computeArtifactSha384,
  isSafeCatalogSegment,
  readContainedRegularFileSafe,
  verifyCatalogDirectory,
  type HybridCatalogPublicKeyV2,
  type StaticCatalog,
} from "./catalog-tools.js";

/** Minimum UTF-8 byte length required for `CLOUD_CE_CONFIRMATION_SECRET`. */
export const CONFIRMATION_SECRET_MIN_BYTES = 32;

/** Minimum character/byte length required for `CLOUD_CE_API_KEY` and `CLOUD_CE_API_KEYS_JSON` values. */
export const API_KEY_MIN_LENGTH = 16;

/** Minimum distinct characters required to reject trivially low-entropy secrets/keys (e.g. `"a".repeat(32)`). */
export const SECRET_MIN_DISTINCT_CHARS = 8;

const MAX_BODY_BYTES = 1024 * 1024;
const MAX_CATALOG_FILE_BYTES = 32 * 1024 * 1024;
const MAX_OLLAMA_RESPONSE_BYTES = 256 * 1024;
const OLLAMA_TIMEOUT_MS = 30_000;
const DEFAULT_CONFIRMATION_TTL_MS = 5 * 60 * 1000;
const MAX_CONFIRMATION_RECORDS = 5000;
const MAX_OUTCOMES = 1000;
const MAX_ID_LEN = 256;
const MAX_SYMPTOMS = 20;
const MAX_SYMPTOM_LEN = 500;
const MAX_AGENT_OUTCOME_DURATION_MS = 3_600_000;
const MAX_AGENT_VERSION_LEN = 32;
const SHA256_LOWER_HEX_RE = /^[a-f0-9]{64}$/;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RFC3339_DATETIME_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const VALID_AGENT_OUTCOME_CODES = new Set([
  "success",
  "failure",
  "rollback",
  "timeout",
  "skipped",
]);
const VALID_AGENT_OS_FAMILIES = new Set(["macos", "windows", "linux"]);
const CONFIRMATION_TOKEN_VERSION = "v2";
const CONFIRMATION_HMAC_ALG = "sha384";
const CONFIRMATION_MAC_BYTES = 48; // 384 bits
const CONFIRMATION_KDF_DOMAIN = "justfixit:cloud-ce:confirmation-token:v2";
const MAX_CLOCK_SKEW_MS = 5_000;

export type PackageRiskLevel = "low" | "medium" | "high" | "critical";

export interface CloudCeOptions {
  /** Directory containing `catalog.json` and `packages/<id>/<version>.jfx`. */
  catalogDir?: string;
  /**
   * Raw 32-byte Ed25519 public key (64 hex chars, `CLOUD_CE_CATALOG_PUBLIC_KEY_HEX`)
   * used to verify `catalog.json.sig` under `justfixit-catalog-v2\n` at startup.
   */
  catalogPublicKeyHex?: string;
  /**
   * Optional Hybrid PQC v2 public key bundle (`CLOUD_CE_CATALOG_HYBRID_PUBLIC_KEY_JSON`)
   * used to verify `catalog.json.sig.v2.json` at startup.
   */
  catalogHybridPublicKey?: HybridCatalogPublicKeyV2;
  /**
   * Explicit local-development opt-in (`CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true`) to
   * allow loading an unsigned `catalog.json` ONLY when no trusted public key is
   * configured. Package `sha384` hashes are still verified against disk bytes.
   * Defaults to `false` (fail-closed).
   */
  allowUnsignedCatalog?: boolean;
  /** Shared API key (`>= 16` chars, `>= 8` distinct chars) required as `Authorization: Bearer <key>` on `/api/v1/*`. */
  apiKey?: string;
  /**
   * Optional map of `actorId -> apiKey` (`CLOUD_CE_API_KEYS_JSON`) for multi-actor
   * deployments so confirmation tokens are strictly bound to each authenticated actor identity.
   */
  apiKeys?: Record<string, string>;
  /**
   * Actor ids (keys of `apiKeys`) allowed to read every actor's audit records.
   * With per-actor keys, other actors only see their own records. Shared-key
   * (single-tenant) deployments are treated as admin; anonymous mode cannot export.
   */
  adminActors?: string[];
  /** Explicit opt-in for unauthenticated local/dev mode (default: false, fail-closed). */
  allowAnonymous?: boolean;
  /**
   * Mandatory secret (`>= 32` UTF-8 bytes, `>= 8` distinct chars) for signing
   * `HMAC-SHA384` single-use confirmation tokens (backed by an in-memory approval
   * registry). Startup fails closed if omitted, too short, or trivially low-entropy.
   */
  confirmationSecret?: string;
  /** Optional confirmation token lifetime in milliseconds (default: 300000 = 5m, bounds: 1000..900000). */
  confirmationTtlMs?: number;
  /** Optional BYO Ollama base URL (e.g. `http://127.0.0.1:11434`). */
  ollamaBaseUrl?: string;
  /** Optional BYO Ollama model name (default: `qwen3-coder:30b`). */
  ollamaModel?: string;
  /** Optional custom fetch implementation (for deterministic tests). */
  fetchImpl?: typeof fetch;
  /** Optional clock source returning epoch ms (for deterministic expiry tests). */
  now?: () => number;
  /** Optional server-side actor identity resolver (never read untrusted client headers without verification). */
  resolveActor?: (req: IncomingMessage, defaultActor: string) => string;
  /**
   * Optional directory for persistent `0600` JSONL audit logging (`outcomes.jsonl`,
   * `CLOUD_CE_DATA_DIR`, OSS-3 / ADR-031). When omitted, outcomes remain in memory only.
   */
  dataDir?: string;
}

type StoredOutcome = StoredOutcomeRecord;

interface LoadedPackageRecord {
  package_id: string;
  version: string;
  tier: "vendor" | "community" | "experimental";
  name: string;
  description: string;
  category: string;
  platform: string[];
  tags: string[];
  risk_level: PackageRiskLevel;
  risk_score: number;
  raw: Record<string, unknown>;
}

interface ConfirmationTokenPayload {
  v: 2;
  p: string;
  ver: string;
  a: string;
  u: string;
  n: string;
  iat: number;
  exp: number;
}

interface ServerApprovalRecord {
  nonce: string;
  packageId: string;
  version: string;
  agentId: string;
  actor: string;
  issuedAt: number;
  expiresAt: number;
}

const BLOCKED_METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "0.0.0.0",
]);

const RISK_LEVEL_BASE_SCORE: Readonly<Record<PackageRiskLevel, number>> = {
  low: 0.15,
  medium: 0.45,
  high: 0.75,
  critical: 0.95,
};

const OP_RISK_FLOOR: Readonly<Record<PackageRiskLevel, number>> = {
  low: 0.15,
  medium: 0.4,
  high: 0.7,
  critical: 0.9,
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Extract normalized risk level from a JFX package's `metadata.risk_level`,
 * defaulting cautiously to `"medium"` if missing, non-object, or unrecognized.
 */
export function extractPackageRiskLevel(
  rawPkg: unknown,
): PackageRiskLevel {
  if (!isPlainObject(rawPkg)) {
    return "medium";
  }
  const meta = isPlainObject(rawPkg["metadata"]) ? rawPkg["metadata"] : {};
  const level = String(meta["risk_level"] ?? "").trim().toLowerCase();
  if (
    level === "low" ||
    level === "medium" ||
    level === "high" ||
    level === "critical"
  ) {
    return level;
  }
  return "medium";
}

/**
 * Compute a deterministic risk score in `[0.05, 1.0]` derived from the package's
 * `metadata.risk_level`, `metadata.requires_reboot`, package `tier`, and the
 * constrained operations declared across `pre_flight`, `steps`, and `post_flight`.
 */
export function computePackageRiskScore(
  rawPkg: unknown,
  tier: "vendor" | "community" | "experimental" = "community",
): number {
  const pkgObj = isPlainObject(rawPkg) ? rawPkg : {};
  const meta = isPlainObject(pkgObj["metadata"]) ? pkgObj["metadata"] : {};
  const declaredLevel = extractPackageRiskLevel(pkgObj);
  let score = RISK_LEVEL_BASE_SCORE[declaredLevel];

  const execution = isPlainObject(pkgObj["execution"]) ? pkgObj["execution"] : {};
  const stepBuckets = [
    execution["pre_flight"],
    execution["steps"],
    execution["post_flight"],
  ];

  let stepCount = 0;
  let unknownOpCount = 0;
  for (const bucket of stepBuckets) {
    if (!Array.isArray(bucket)) continue;
    for (const rawStep of bucket) {
      let rawOp = "";
      if (typeof rawStep === "string") {
        rawOp = rawStep.trim();
      } else if (typeof rawStep === "object" && rawStep !== null) {
        rawOp = String((rawStep as Record<string, unknown>)["op"] ?? "").trim();
      }
      if (!rawOp) continue;
      // Extract only the leading opcode token (steps carry inline arguments such as
      // `"DELETE_REGISTRY 'HKLM\\...'"` or `"SET_PERMISSIONS '/path' 0600"`).
      const opName = rawOp.split(/\s+/)[0].toUpperCase();
      if (!opName) continue;
      stepCount += 1;
      const opDef = getOperation(opName);
      if (opDef) {
        const floor = OP_RISK_FLOOR[opDef.riskLevel as PackageRiskLevel];
        if (typeof floor === "number" && floor > score) {
          score = floor;
        }
      } else {
        unknownOpCount += 1;
      }
    }
  }

  if (unknownOpCount > 0) {
    score += Math.min(0.25, unknownOpCount * 0.15);
  }
  if (stepCount > 5) {
    score += Math.min(0.1, (stepCount - 5) * 0.02);
  }
  if (meta["requires_reboot"] === true) {
    score += 0.1;
  }
  if (tier === "experimental") {
    score += 0.1;
  } else if (tier === "vendor") {
    score -= 0.05;
  }

  const clamped = Math.min(1.0, Math.max(0.05, score));
  return Math.round(clamped * 100) / 100;
}

/** Validate optional BYO Ollama URL, rejecting metadata/link-local SSRF targets and credentials. */
export function validateOllamaUrl(raw: string): string {
  const parsed = new URL(raw);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported OLLAMA_BASE_URL protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("OLLAMA_BASE_URL must not contain embedded credentials");
  }
  const host = parsed.hostname.toLowerCase();
  const bareHost = host.replace(/^\[|\]$/g, "");
  if (
    BLOCKED_METADATA_HOSTS.has(bareHost) ||
    bareHost.startsWith("169.254.") ||
    /^fe[89ab][0-9a-f]:/i.test(bareHost) ||
    bareHost.startsWith("::ffff:a9fe:") ||
    bareHost.startsWith("::ffff:169.254.")
  ) {
    throw new Error(`Blocked metadata/link-local OLLAMA_BASE_URL host: ${host}`);
  }
  return parsed.origin;
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function constantTimeEquals(a: string, b: string): boolean {
  const ha = createHash("sha384").update(a, "utf8").digest();
  const hb = createHash("sha384").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

function deriveConfirmationKey(secret: string): Buffer {
  return createHmac(CONFIRMATION_HMAC_ALG, secret)
    .update(CONFIRMATION_KDF_DOMAIN)
    .digest();
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes = MAX_BODY_BYTES,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("BODY_TOO_LARGE");
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return {};
  const parsed: unknown = JSON.parse(text);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("INVALID_JSON_OBJECT");
  }
  return parsed as Record<string, unknown>;
}

function countDistinctChars(value: string): number {
  return new Set([...value]).size;
}

function validateApiKeyStrength(key: string, label: string): void {
  const trimmed = key.trim();
  if (
    trimmed.length < API_KEY_MIN_LENGTH ||
    Buffer.byteLength(trimmed, "utf8") < API_KEY_MIN_LENGTH
  ) {
    throw new Error(
      `${label} must be at least ${API_KEY_MIN_LENGTH} characters (fail-closed)`,
    );
  }
  const distinct = countDistinctChars(trimmed);
  if (distinct < SECRET_MIN_DISTINCT_CHARS) {
    throw new Error(
      `${label} has insufficient entropy (must contain at least ${SECRET_MIN_DISTINCT_CHARS} distinct characters; got ${distinct})`,
    );
  }
}

interface LoadedCatalogState {
  catalog: StaticCatalog | null;
  records: LoadedPackageRecord[];
  catalogVerified: boolean;
  catalogSha384: string | null;
  catalogSigSha384: string | null;
  catalogSigV2Sha384: string | null;
  auxiliarySha384: Map<string, string>;
  packageSha384ByKey: Map<string, string>;
}

function entryExistsOnDisk(targetPath: string): boolean {
  try {
    lstatSync(targetPath);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

function loadCatalogRecords(
  catalogDir: string | undefined,
  options: {
    catalogPublicKeyHex?: string;
    catalogHybridPublicKey?: HybridCatalogPublicKeyV2;
    allowUnsignedCatalog?: boolean;
    now?: () => number;
  },
): { catalogRootReal: string | undefined; state: LoadedCatalogState } {
  const emptyState: LoadedCatalogState = {
    catalog: null,
    records: [],
    catalogVerified: false,
    catalogSha384: null,
    catalogSigSha384: null,
    catalogSigV2Sha384: null,
    auxiliarySha384: new Map(),
    packageSha384ByKey: new Map(),
  };

  if (
    options.catalogPublicKeyHex !== undefined &&
    typeof options.catalogPublicKeyHex !== "string"
  ) {
    throw new Error(
      "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX (catalogPublicKeyHex) must be a 64-character hex string",
    );
  }
  const cleanEd25519Key = (options.catalogPublicKeyHex ?? "").trim();
  if (cleanEd25519Key && !/^[0-9a-fA-F]{64}$/.test(cleanEd25519Key)) {
    throw new Error(
      "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX (catalogPublicKeyHex) must be a 64-character hex Ed25519 public key",
    );
  }
  const hasTrustedKey = Boolean(cleanEd25519Key) || Boolean(options.catalogHybridPublicKey);

  if (!catalogDir || !catalogDir.trim()) {
    return { catalogRootReal: undefined, state: emptyState };
  }

  const resolvedDir = resolve(catalogDir.trim());
  if (!existsSync(resolvedDir)) {
    if (hasTrustedKey) {
      throw new Error(
        `CLOUD_CE_CATALOG_DIR does not exist while a trusted catalog public key is configured: ${catalogDir}`,
      );
    }
    // A set-but-missing directory is a typo or a failed mount, never "no catalog".
    throw new Error(
      `Refusing to start: CLOUD_CE_CATALOG_DIR is set but does not exist: ${catalogDir}`,
    );
  }

  const catalogRootReal = realpathSync(resolvedDir);
  try {
    if (!statSync(catalogRootReal).isDirectory()) {
      throw new Error("not a directory");
    }
    readdirSync(catalogRootReal);
  } catch (err) {
    throw new Error(
      `Refusing to start: CLOUD_CE_CATALOG_DIR is not a readable directory: ${catalogDir}`,
      { cause: err },
    );
  }
  const catalogJsonPath = join(catalogRootReal, "catalog.json");

  // Allow an empty catalog directory (e.g. fresh Docker volume containing only .gitkeep)
  // when no trusted key is configured; fail closed if a trusted key IS configured.
  // Return catalogRootReal: undefined so static routes stay disabled and later-dropped
  // unverified files cannot be served without a verified startup reload.
  if (!entryExistsOnDisk(catalogJsonPath)) {
    if (hasTrustedKey) {
      throw new Error(
        `Refusing to start: trusted catalog key is configured but catalog.json is missing in ${catalogDir}`,
      );
    }
    return { catalogRootReal: undefined, state: emptyState };
  }

  const verified = verifyCatalogDirectory(catalogRootReal, {
    catalogPublicKeyHex: cleanEd25519Key || undefined,
    catalogHybridPublicKey: options.catalogHybridPublicKey,
    allowUnsignedCatalog: options.allowUnsignedCatalog,
    now: options.now,
  });

  const packageSha384ByKey = new Map<string, string>();
  for (const [key, entry] of verified.packageFiles) {
    packageSha384ByKey.set(key, entry.sha384);
  }

  const records: LoadedPackageRecord[] = [];
  for (const [pkgId, rawEntry] of Object.entries(verified.catalog.packages)) {
    const latest = rawEntry.latest;
    const latestVersionEntry = rawEntry.versions[latest];
    const platforms = Array.isArray(latestVersionEntry?.platforms)
      ? latestVersionEntry.platforms.map(String).filter(Boolean)
      : [];
    const entryName = typeof rawEntry.name === "string" ? rawEntry.name : pkgId;
    const entryDesc =
      typeof rawEntry.description === "string" ? rawEntry.description : "";
    const entryCategory =
      typeof rawEntry.category === "string" ? rawEntry.category : "other";
    const entryTags = Array.isArray(rawEntry.tags)
      ? rawEntry.tags.map(String).filter(Boolean)
      : [];
    const entryTier = rawEntry.tier;

    const verifiedPkg = verified.packageFiles.get(`${pkgId}/${latest}`);
    let raw: Record<string, unknown> = {
      jfx_version: "1.0",
      package_id: pkgId,
      version: latest,
      metadata: {
        name: entryName,
        description: entryDesc,
        platform: platforms,
        category: entryCategory,
        tags: entryTags,
      },
    };
    if (verifiedPkg) {
      let parsedPkg: unknown;
      try {
        parsedPkg = JSON.parse(verifiedPkg.bytes.toString("utf8"));
      } catch (err) {
        if (verified.verifiedSignature) {
          throw new Error(
            `Refusing to load catalog: package '${pkgId}@${latest}' is not valid JSON`,
            { cause: err },
          );
        }
        parsedPkg = null;
      }
      if (isPlainObject(parsedPkg)) {
        raw = parsedPkg;
      } else if (verified.verifiedSignature) {
        throw new Error(
          `Refusing to load catalog: package '${pkgId}@${latest}' must be a JSON object`,
        );
      }
    }

    const tierName =
      entryTier === 1 ? "vendor" : entryTier === 3 ? "experimental" : "community";
    const riskLevel = extractPackageRiskLevel(raw);
    const riskScore = computePackageRiskScore(raw, tierName);
    records.push({
      package_id: pkgId,
      version: latest,
      tier: tierName,
      name: entryName,
      description: entryDesc,
      category: entryCategory,
      platform: platforms,
      tags: entryTags,
      risk_level: riskLevel,
      risk_score: riskScore,
      raw,
    });
  }

  return {
    catalogRootReal,
    state: {
      catalog: verified.catalog,
      records,
      catalogVerified: verified.verifiedSignature,
      catalogSha384: verified.catalogSha384,
      catalogSigSha384: verified.catalogSigSha384,
      catalogSigV2Sha384: verified.catalogSigV2Sha384,
      auxiliarySha384: verified.auxiliarySha384,
      packageSha384ByKey,
    },
  };
}

/**
 * Create a self-hostable JustFixIt Cloud Community Edition HTTP server.
 *
 * Fails closed at construction if:
 * - `options.confirmationSecret` is omitted, shorter than
 *   {@link CONFIRMATION_SECRET_MIN_BYTES} (32 UTF-8 bytes), or has fewer than
 *   {@link SECRET_MIN_DISTINCT_CHARS} (8) distinct characters;
 * - any configured `apiKey` / `apiKeys` value is shorter than
 *   {@link API_KEY_MIN_LENGTH} (16 chars), has low entropy, or duplicates another actor's key;
 * - a `catalog.json` exists in `options.catalogDir` and fails fail-closed signature
 *   or per-package `SHA-384` verification (unless `allowUnsignedCatalog: true` is
 *   explicitly set with no trusted key configured).
 */
export function createCloudCeServer(options: CloudCeOptions = {}): Server {
  const rawConfirmSecret =
    typeof options.confirmationSecret === "string"
      ? options.confirmationSecret.trim()
      : "";
  if (
    !rawConfirmSecret ||
    Buffer.byteLength(rawConfirmSecret, "utf8") < CONFIRMATION_SECRET_MIN_BYTES
  ) {
    throw new Error(
      `CLOUD_CE_CONFIRMATION_SECRET (options.confirmationSecret) is required and must be at least ${CONFIRMATION_SECRET_MIN_BYTES} bytes (fail-closed; refusing ephemeral secret generation)`,
    );
  }
  const confirmDistinct = countDistinctChars(rawConfirmSecret);
  if (confirmDistinct < SECRET_MIN_DISTINCT_CHARS) {
    throw new Error(
      `CLOUD_CE_CONFIRMATION_SECRET (options.confirmationSecret) has insufficient entropy (must contain at least ${SECRET_MIN_DISTINCT_CHARS} distinct characters; got ${confirmDistinct})`,
    );
  }
  const confirmKey = deriveConfirmationKey(rawConfirmSecret);

  const confirmationTtlMs =
    options.confirmationTtlMs ?? DEFAULT_CONFIRMATION_TTL_MS;
  if (
    !Number.isSafeInteger(confirmationTtlMs) ||
    confirmationTtlMs < 1_000 ||
    confirmationTtlMs > 15 * 60 * 1000
  ) {
    throw new Error(
      "confirmationTtlMs must be an integer between 1000 and 900000 milliseconds",
    );
  }

  const apiKey = options.apiKey?.trim() || "";
  const actorKeyPairs: Array<{ actor: string; key: string }> = [];
  const seenKeys = new Set<string>();
  if (apiKey) {
    validateApiKeyStrength(apiKey, "CLOUD_CE_API_KEY (options.apiKey)");
    seenKeys.add(apiKey);
    actorKeyPairs.push({ actor: "api-key:primary", key: apiKey });
  }
  if (options.apiKeys) {
    const seenActors = new Set<string>();
    for (const [actorId, keyVal] of Object.entries(options.apiKeys)) {
      const cleanActor = actorId.trim();
      const cleanKey = typeof keyVal === "string" ? keyVal.trim() : "";
      if (
        !cleanActor ||
        !cleanKey ||
        cleanActor === "__proto__" ||
        cleanActor === "prototype" ||
        cleanActor === "constructor"
      ) {
        throw new Error(
          "apiKeys entries must have valid non-empty actor IDs and non-empty API keys",
        );
      }
      if (seenActors.has(cleanActor)) {
        throw new Error(
          `Duplicate actor ID in apiKeys after trimming whitespace: '${cleanActor}'`,
        );
      }
      seenActors.add(cleanActor);
      validateApiKeyStrength(cleanKey, `apiKeys["${cleanActor}"]`);
      if (seenKeys.has(cleanKey)) {
        throw new Error(
          `Duplicate API key configured for actor '${cleanActor}' (each actor must have a distinct API key)`,
        );
      }
      seenKeys.add(cleanKey);
      actorKeyPairs.push({ actor: `actor:${cleanActor}`, key: cleanKey });
    }
  }
  const allowAnonymous = options.allowAnonymous === true;
  const ollamaBaseUrl = options.ollamaBaseUrl?.trim()
    ? validateOllamaUrl(options.ollamaBaseUrl.trim())
    : "";
  const ollamaModel = options.ollamaModel?.trim() || "qwen3-coder:30b";
  const fetchFn = options.fetchImpl ?? fetch;
  const nowFn = options.now ?? (() => Date.now());
  const resolveActor = options.resolveActor;
  const adminActorSet = new Set((options.adminActors ?? []).map((a) => `actor:${a.trim()}`));
  if (adminActorSet.size > 0 && !(options.apiKeys && Object.keys(options.apiKeys).length > 0)) {
    throw new Error("adminActors requires per-actor apiKeys");
  }

  const { catalogRootReal, state: catalogState } = loadCatalogRecords(
    options.catalogDir,
    {
      catalogPublicKeyHex: options.catalogPublicKeyHex,
      catalogHybridPublicKey: options.catalogHybridPublicKey,
      allowUnsignedCatalog: options.allowUnsignedCatalog,
      now: options.now,
    },
  );
  const {
    records,
    catalogVerified,
    catalogSha384,
    catalogSigSha384,
    catalogSigV2Sha384,
    auxiliarySha384,
    packageSha384ByKey,
  } = catalogState;
  const recordById = new Map(records.map((r) => [r.package_id, r]));

  const issuedApprovals = new Map<string, ServerApprovalRecord>();
  const consumedNonces = new Map<string, number>();
  const auditStore = new OutcomeAuditStore({
    dataDir: options.dataDir,
    maxRecords: MAX_OUTCOMES,
  });

  function pruneConfirmationState(now: number): void {
    for (const [nonce, rec] of issuedApprovals) {
      if (now > rec.expiresAt) issuedApprovals.delete(nonce);
    }
    while (issuedApprovals.size >= MAX_CONFIRMATION_RECORDS) {
      const oldestKey = issuedApprovals.keys().next().value;
      if (oldestKey === undefined) break;
      issuedApprovals.delete(oldestKey);
    }
    for (const [nonce, expiresAt] of consumedNonces) {
      if (now > expiresAt) consumedNonces.delete(nonce);
    }
    while (consumedNonces.size >= MAX_CONFIRMATION_RECORDS) {
      const oldestKey = consumedNonces.keys().next().value;
      if (oldestKey === undefined) break;
      consumedNonces.delete(oldestKey);
    }
  }

  function issueConfirmationToken(
    packageId: string,
    version: string,
    agentId: string,
    actor: string,
  ): string {
    const now = nowFn();
    pruneConfirmationState(now);
    const nonce = randomUUID();
    const expiresAt = now + confirmationTtlMs;
    const payload: ConfirmationTokenPayload = {
      v: 2,
      p: packageId,
      ver: version,
      a: agentId,
      u: actor,
      n: nonce,
      iat: now,
      exp: expiresAt,
    };
    const encodedPayload = Buffer.from(
      JSON.stringify(payload),
      "utf8",
    ).toString("base64url");
    const mac = createHmac(CONFIRMATION_HMAC_ALG, confirmKey)
      .update(encodedPayload)
      .digest("base64url");

    issuedApprovals.set(nonce, {
      nonce,
      packageId,
      version,
      agentId,
      actor,
      issuedAt: now,
      expiresAt,
    });
    return `${CONFIRMATION_TOKEN_VERSION}.${encodedPayload}.${mac}`;
  }

  function verifyAndConsumeConfirmationToken(
    token: string,
    expected: {
      packageId: string;
      version: string;
      agentId: string;
      actor: string;
    },
  ): boolean {
    if (typeof token !== "string") return false;
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const [verTag, encodedPayload, providedMacB64] = parts;
    if (
      verTag !== CONFIRMATION_TOKEN_VERSION ||
      !encodedPayload ||
      !providedMacB64 ||
      !/^[A-Za-z0-9_-]+$/.test(encodedPayload) ||
      !/^[A-Za-z0-9_-]+$/.test(providedMacB64)
    ) {
      return false;
    }

    // 1. Verify HMAC-SHA384 MAC using constant-time timingSafeEqual (before checking
    //    the in-memory single-use approval registry).
    // Exact canonical base64url length for 48-byte HMAC-SHA384 is 64 chars.
    if (providedMacB64.length !== 64) {
      return false;
    }
    const providedMac = Buffer.from(providedMacB64, "base64url");
    if (
      providedMac.length !== CONFIRMATION_MAC_BYTES ||
      providedMac.toString("base64url") !== providedMacB64
    ) {
      return false;
    }
    const expectedMac = createHmac(CONFIRMATION_HMAC_ALG, confirmKey)
      .update(encodedPayload)
      .digest();
    if (
      expectedMac.length !== providedMac.length ||
      !timingSafeEqual(expectedMac, providedMac)
    ) {
      return false;
    }

    // 2. Decode and validate payload claims (package, version, agent, actor, timestamps).
    let payload: ConfirmationTokenPayload;
    try {
      const parsed = JSON.parse(
        Buffer.from(encodedPayload, "base64url").toString("utf8"),
      ) as Partial<ConfirmationTokenPayload>;
      if (
        parsed.v !== 2 ||
        typeof parsed.p !== "string" ||
        typeof parsed.ver !== "string" ||
        typeof parsed.a !== "string" ||
        typeof parsed.u !== "string" ||
        typeof parsed.n !== "string" ||
        !parsed.n ||
        typeof parsed.iat !== "number" ||
        !Number.isFinite(parsed.iat) ||
        typeof parsed.exp !== "number" ||
        !Number.isFinite(parsed.exp)
      ) {
        return false;
      }
      payload = parsed as ConfirmationTokenPayload;
    } catch {
      return false;
    }

    const now = nowFn();
    pruneConfirmationState(now);
    if (now > payload.exp || payload.iat > now + MAX_CLOCK_SKEW_MS) {
      return false;
    }
    if (
      payload.p !== expected.packageId ||
      payload.ver !== expected.version ||
      payload.a !== expected.agentId ||
      payload.u !== expected.actor
    ) {
      return false;
    }

    // 3. Enforce single-use nonce consumption AND server-issued approval record match.
    if (consumedNonces.has(payload.n)) {
      return false;
    }
    const approval = issuedApprovals.get(payload.n);
    if (!approval) {
      return false;
    }
    if (
      now > approval.expiresAt ||
      approval.packageId !== expected.packageId ||
      approval.version !== expected.version ||
      approval.agentId !== expected.agentId ||
      approval.actor !== expected.actor
    ) {
      return false;
    }

    issuedApprovals.delete(payload.n);
    consumedNonces.set(payload.n, approval.expiresAt);
    return true;
  }

  function buildHealthPayload() {
    return {
      status: "ok",
      edition: "community",
      catalog_packages: records.length,
      catalog_verified: catalogVerified,
      anonymous_access: actorKeyPairs.length === 0 && allowAnonymous,
      llm_mode: ollamaBaseUrl ? "ollama" : "catalog-only",
      audit_storage: auditStore.isPersistent ? "persistent" : "memory",
    };
  }

  // Bounded per-client sliding-window rate limiter for POST /api/v1/auth/verify
  // so token verification cannot be abused as an unbounded brute-force oracle.
  // Note: when deployed behind a reverse proxy, socket.remoteAddress reflects
  // the proxy address; operators should rate-limit per end-client at the proxy.
  const AUTH_VERIFY_WINDOW_MS = 60_000;
  const AUTH_VERIFY_MAX_ATTEMPTS = 30;
  const AUTH_VERIFY_MAX_BUCKETS = 10_000;
  const AUTH_VERIFY_OVERFLOW_BUCKET = "__overflow__";
  const authVerifyBuckets = new Map<string, number[]>();

  function normalizeAuthVerifyBucketKey(remoteAddr: string): string {
    const trimmed = remoteAddr.trim().toLowerCase();
    if (!trimmed) return "unknown";
    if (trimmed.startsWith("::ffff:")) {
      return trimmed.slice("::ffff:".length);
    }
    if (!trimmed.includes(":")) {
      return trimmed;
    }
    // Bucket IPv6 clients by their /64 prefix (first 4 hextets) so rotating
    // interface IDs within a single /64 allocation cannot bypass rate limits.
    const clean = trimmed.split("%")[0] ?? trimmed;
    const parts = clean.split("::");
    if (parts.length > 2) return clean;
    const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
    const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
    const missing = parts.length === 2 ? Math.max(0, 8 - left.length - right.length) : 0;
    const expanded = [
      ...left,
      ...Array.from({ length: missing }, () => "0"),
      ...right,
    ];
    if (expanded.length !== 8) return clean;
    return `${expanded.slice(0, 4).map((h) => h.padStart(4, "0")).join(":")}::/64`;
  }

  function allowAuthVerifyAttempt(
    remoteAddr: string,
  ): { allowed: true } | { allowed: false; retryAfterSeconds: number } {
    const now = nowFn();
    const cutoff = now - AUTH_VERIFY_WINDOW_MS;
    let bucketKey = normalizeAuthVerifyBucketKey(remoteAddr);

    if (!authVerifyBuckets.has(bucketKey) && authVerifyBuckets.size >= AUTH_VERIFY_MAX_BUCKETS) {
      // Sweep expired buckets before considering overflow so live buckets are never evicted.
      for (const [k, timestamps] of authVerifyBuckets) {
        if (timestamps.length === 0 || timestamps[timestamps.length - 1]! <= cutoff) {
          authVerifyBuckets.delete(k);
        }
      }
      if (authVerifyBuckets.size >= AUTH_VERIFY_MAX_BUCKETS) {
        bucketKey = AUTH_VERIFY_OVERFLOW_BUCKET;
      }
    }

    const existing = authVerifyBuckets.get(bucketKey);
    const recent = existing ? existing.filter((ts) => ts > cutoff) : [];
    if (recent.length >= AUTH_VERIFY_MAX_ATTEMPTS) {
      authVerifyBuckets.set(bucketKey, recent);
      const oldest = recent[0] ?? now;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest + AUTH_VERIFY_WINDOW_MS - now) / 1000),
      );
      return { allowed: false, retryAfterSeconds };
    }
    recent.push(now);
    authVerifyBuckets.set(bucketKey, recent);
    return { allowed: true };
  }

  function matchConfiguredApiKey(presented: string): string | null {
    let matchedActor: string | null = null;
    for (const pair of actorKeyPairs) {
      if (constantTimeEquals(presented, pair.key)) {
        matchedActor = pair.actor;
      }
    }
    return matchedActor;
  }

  function authenticate(
    req: IncomingMessage,
    res: ServerResponse,
  ): { ok: true; actor: string; keyIdentity: string } | { ok: false } {
    if (actorKeyPairs.length === 0) {
      if (allowAnonymous) {
        const actor = resolveActor ? resolveActor(req, "anonymous") : "anonymous";
        if (typeof actor !== "string" || !actor.trim()) {
          sendJson(res, 403, { error: "Invalid actor identity", code: "AUTH_BAD_ACTOR" });
          return { ok: false };
        }
        return { ok: true, actor, keyIdentity: "anonymous" };
      }
      sendJson(res, 503, {
        error: "CLOUD_CE_API_KEY is not configured (fail-closed)",
        code: "AUTH_NOT_CONFIGURED",
      });
      return { ok: false };
    }
    const header = req.headers.authorization ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) {
      sendJson(res, 401, { error: "Unauthorized", code: "UNAUTHORIZED" });
      return { ok: false };
    }
    const presented = match[1].trim();
    const matchedActor = matchConfiguredApiKey(presented);
    if (!matchedActor) {
      sendJson(res, 401, { error: "Unauthorized", code: "UNAUTHORIZED" });
      return { ok: false };
    }
    const actor = resolveActor ? resolveActor(req, matchedActor) : matchedActor;
    if (typeof actor !== "string" || !actor.trim()) {
      sendJson(res, 403, { error: "Invalid actor identity", code: "AUTH_BAD_ACTOR" });
      return { ok: false };
    }
    return { ok: true, actor, keyIdentity: matchedActor };
  }

  function serveStaticCatalogFile(
    req: IncomingMessage,
    res: ServerResponse,
    rootReal: string,
    filePath: string,
    cacheControl: string,
    contentType: string = "application/json; charset=utf-8",
    expectedSha384?: string,
  ): void {
    const bytes = readContainedRegularFileSafe(
      rootReal,
      filePath,
      MAX_CATALOG_FILE_BYTES,
    );
    if (!bytes) {
      sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
      return;
    }
    const actualSha384 = computeArtifactSha384(bytes);
    if (expectedSha384 && !constantTimeEquals(actualSha384, expectedSha384)) {
      sendJson(res, 500, {
        error: "Catalog artifact integrity check failed",
        code: "CATALOG_INTEGRITY_ERROR",
      });
      return;
    }
    const etag = `"${actualSha384.slice(0, 24)}"`;
    if (req.headers["if-none-match"] === etag) {
      res.writeHead(304, {
        ETag: etag,
        "Cache-Control": cacheControl,
        "Access-Control-Allow-Origin": "*",
      });
      res.end();
      return;
    }
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": bytes.length,
      ETag: etag,
      "Cache-Control": cacheControl,
      "Access-Control-Allow-Origin": "*",
      "X-Content-Type-Options": "nosniff",
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    res.end(bytes);
  }

  function searchCatalog(
    query: string,
    platform?: string,
    tier?: string,
    category?: string,
    limit = 20,
    offset = 0,
  ) {
    const terms = query
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    const matches = records.filter((rec) => {
      if (
        platform &&
        !rec.platform.some((p) => p.toLowerCase() === platform.toLowerCase())
      ) {
        return false;
      }
      if (tier && rec.tier !== tier) return false;
      if (category && rec.category.toLowerCase() !== category.toLowerCase()) {
        return false;
      }
      if (terms.length === 0) return true;
      const haystack = [
        rec.package_id,
        rec.name,
        rec.description,
        rec.category,
        ...rec.tags,
      ]
        .join(" ")
        .toLowerCase();
      return terms.some((t) => haystack.includes(t));
    });

    const boundedLimit = Math.min(Math.max(1, limit), 100);
    const boundedOffset = Math.max(0, offset);
    const pageItems = matches
      .slice(boundedOffset, boundedOffset + boundedLimit)
      .map((r) => ({
        package_id: r.package_id,
        version: r.version,
        name: r.name,
        description: r.description,
        tier: r.tier,
        trust_level: "bronze",
        score: 80,
        success_rate: 1.0,
        execution_count: 0,
        platform: r.platform,
        category: r.category,
        risk_level: r.risk_level,
      }));

    return {
      results: pageItems,
      total: matches.length,
      page: Math.floor(boundedOffset / boundedLimit) + 1,
    };
  }

  async function askByoOllama(
    symptoms: string[],
    platform: string,
  ): Promise<string | null> {
    if (!ollamaBaseUrl) return null;
    try {
      const resp = await fetchFn(`${ollamaBaseUrl}/api/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(OLLAMA_TIMEOUT_MS),
        body: JSON.stringify({
          model: ollamaModel,
          stream: false,
          prompt: `Diagnose this ${platform.slice(0, 32)} computer issue concisely in 1-2 sentences. Symptoms: ${symptoms.join("; ")}`,
        }),
      });
      if (!resp.ok) return null;
      const contentLen = Number(resp.headers.get("content-length") ?? "0");
      if (contentLen > MAX_OLLAMA_RESPONSE_BYTES) return null;
      const text = await resp.text();
      if (Buffer.byteLength(text, "utf8") > MAX_OLLAMA_RESPONSE_BYTES) {
        return null;
      }
      const data = JSON.parse(text) as { response?: string };
      return typeof data.response === "string" && data.response.trim()
        ? data.response.trim()
        : null;
    } catch {
      return null;
    }
  }

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const method = req.method ?? "GET";
      const pathname = url.pathname;

      if (method === "GET" && pathname === "/health") {
        sendJson(res, 200, buildHealthPayload());
        return;
      }

      if (method === "GET" && pathname === "/") {
        const allOutcomes = auditStore.all();
        const successCount = allOutcomes.filter((o) => o.outcome === "success").length;
        const recentRows = allOutcomes
          .slice(-10)
          .reverse()
          .map((o) => `<tr><td>${escapeHtml(o.recorded_at)}</td><td>${escapeHtml(o.outcome)}</td></tr>`)
          .join("");
        const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>JustFixIt Cloud CE — Management Console</title>
</head>
<body>
  <main>
    <h1>JustFixIt Cloud Community Edition</h1>
    <p>Self-hosted management server (Apache-2.0)</p>
    <ul>
      <li>Loaded catalog packages: <strong>${escapeHtml(String(records.length))}</strong> (signature verified: <strong>${escapeHtml(String(catalogVerified))}</strong>)</li>
      <li>LLM mode: <strong>${escapeHtml(ollamaBaseUrl ? `ollama (${ollamaModel})` : "catalog-only")}</strong></li>
      <li>Audit storage: <strong>${escapeHtml(auditStore.isPersistent ? "persistent (outcomes.jsonl)" : "in-memory")}</strong></li>
      <li>Recorded outcomes: <strong>${escapeHtml(String(allOutcomes.length))}</strong> (${escapeHtml(String(successCount))} succeeded)</li>
    </ul>
    <h2>Recent Outcomes</h2>
    ${recentRows ? `<table><thead><tr><th>Time</th><th>Outcome</th></tr></thead><tbody>${recentRows}</tbody></table>` : "<p>No outcomes recorded yet.</p>"}
    <h2>Endpoints</h2>
    <ul>
      <li><code>GET /health</code></li>
      <li><code>GET /catalog.json</code></li>
      <li><code>GET /catalog.json.sig</code></li>
      <li><code>GET /catalog.json.sig.v2</code> / <code>GET /catalog.json.sig.v2.json</code></li>
      <li><code>GET /revocations.json</code> (+ <code>.sig</code> / <code>.sig.v2</code> / <code>.sig.v2.json</code>)</li>
      <li><code>GET /freshness.json</code> (+ <code>.sig</code> / <code>.sig.v2</code> / <code>.sig.v2.json</code>)</li>
      <li><code>GET /packages/:id/:version.jfx</code></li>
      <li><code>POST /api/v1/diagnose</code></li>
      <li><code>GET /api/v1/search?q=...</code></li>
      <li><code>GET /api/v1/fix/:problemId</code></li>
      <li><code>POST /api/v1/fix/execute</code></li>
      <li><code>POST /api/v1/outcome</code></li>
      <li><code>GET /api/v1/health</code></li>
      <li><code>POST /api/v1/auth/verify</code></li>
      <li><code>POST /api/v1/outcomes</code></li>
      <li><code>GET /api/v1/audit/outcomes?format=json|csv</code></li>
    </ul>
  </main>
</body>
</html>`;
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Length": Buffer.byteLength(html),
          "Content-Security-Policy":
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
        });
        res.end(html);
        return;
      }

      // Public static signed catalog serving (matches agent/desktop client contract;
      // supports HEAD for agent ETag update checks via CatalogSync::check_for_updates).
      const isStaticRead = method === "GET" || method === "HEAD";
      if (isStaticRead && pathname === "/catalog.json" && catalogRootReal) {
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "catalog.json"),
          "public, max-age=60, must-revalidate",
          "application/json; charset=utf-8",
          catalogSha384 ?? undefined,
        );
        return;
      }

      // Detached domain-separated Ed25519 signature for catalog.json
      if (isStaticRead && pathname === "/catalog.json.sig" && catalogRootReal) {
        if (!catalogSigSha384) {
          sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
          return;
        }
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "catalog.json.sig"),
          "public, max-age=60, must-revalidate",
          "text/plain; charset=utf-8",
          catalogSigSha384,
        );
        return;
      }

      // Optional detached Hybrid PQC v2 signature envelope for catalog.json
      // (served at both `/catalog.json.sig.v2` and `/catalog.json.sig.v2.json`).
      if (
        isStaticRead &&
        (pathname === "/catalog.json.sig.v2" ||
          pathname === "/catalog.json.sig.v2.json") &&
        catalogRootReal
      ) {
        if (!catalogSigV2Sha384) {
          sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
          return;
        }
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "catalog.json.sig.v2.json"),
          "public, max-age=60, must-revalidate",
          "application/json; charset=utf-8",
          catalogSigV2Sha384,
        );
        return;
      }

      // Standalone signed revocations & TUF-lite freshness timestamp endpoints (D-05)
      const staticAuxiliaryFiles: Readonly<Record<string, { file: string; contentType: string }>> = {
        "/revocations.json": { file: "revocations.json", contentType: "application/json; charset=utf-8" },
        "/revocations.json.sig": { file: "revocations.json.sig", contentType: "text/plain; charset=utf-8" },
        "/revocations.json.sig.v2": { file: "revocations.json.sig.v2.json", contentType: "application/json; charset=utf-8" },
        "/revocations.json.sig.v2.json": { file: "revocations.json.sig.v2.json", contentType: "application/json; charset=utf-8" },
        "/freshness.json": { file: "freshness.json", contentType: "application/json; charset=utf-8" },
        "/freshness.json.sig": { file: "freshness.json.sig", contentType: "text/plain; charset=utf-8" },
        "/freshness.json.sig.v2": { file: "freshness.json.sig.v2.json", contentType: "application/json; charset=utf-8" },
        "/freshness.json.sig.v2.json": { file: "freshness.json.sig.v2.json", contentType: "application/json; charset=utf-8" },
      };
      const auxEntry = isStaticRead ? staticAuxiliaryFiles[pathname] : undefined;
      if (auxEntry && catalogRootReal) {
        const auxPinned = auxiliarySha384.get(auxEntry.file);
        if (!auxPinned) {
          sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
          return;
        }
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, auxEntry.file),
          "public, max-age=60, must-revalidate",
          auxEntry.contentType,
          auxPinned,
        );
        return;
      }

      if (isStaticRead && pathname.startsWith("/packages/") && catalogRootReal) {
        const rawLower = (req.url ?? "").toLowerCase();
        if (
          rawLower.includes("%2e") ||
          rawLower.includes("%2f") ||
          rawLower.includes("%5c")
        ) {
          sendJson(res, 400, { error: "Invalid package path", code: "BAD_PATH" });
          return;
        }
        const parts = pathname.slice("/packages/".length).split("/");
        if (parts.length !== 2 || !parts[1].endsWith(".jfx")) {
          sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
          return;
        }
        const pkgId = parts[0];
        const ver = parts[1].slice(0, -".jfx".length);
        if (!isSafeCatalogSegment(pkgId) || !isSafeCatalogSegment(ver)) {
          sendJson(res, 400, { error: "Invalid package path", code: "BAD_PATH" });
          return;
        }
        const expectedPkgSha384 = packageSha384ByKey.get(`${pkgId}/${ver}`);
        if (!expectedPkgSha384) {
          sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
          return;
        }
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "packages", pkgId, `${ver}.jfx`),
          "public, max-age=86400, immutable",
          "application/json; charset=utf-8",
          expectedPkgSha384,
        );
        return;
      }

      // API key verification endpoint used by local-agent MCP clients on first
      // tool invocation (token is supplied in the JSON body rather than a
      // Bearer header, matching the local-agent MCP client contract).
      if (method === "POST" && pathname === "/api/v1/auth/verify") {
        const remoteAddr = req.socket?.remoteAddress ?? "unknown";
        const limitResult = allowAuthVerifyAttempt(remoteAddr);
        if (!limitResult.allowed) {
          res.writeHead(429, {
            "Content-Type": "application/json; charset=utf-8",
            "Retry-After": String(limitResult.retryAfterSeconds),
            "X-Content-Type-Options": "nosniff",
          });
          res.end(
            JSON.stringify({
              error: "Too many authentication verification requests",
              code: "AUTH_RATE_LIMITED",
            }),
          );
          return;
        }
        // Auth verification payloads are small tokens; cap strictly at 8 KiB.
        const body = await readJsonBody(req, 8 * 1024);
        const rawToken = body["token"];
        if (typeof rawToken !== "string" || !rawToken.trim()) {
          sendJson(res, 400, {
            error: "Missing or invalid token",
            code: "AUTH_BAD_REQUEST",
          });
          return;
        }
        if (actorKeyPairs.length === 0) {
          if (allowAnonymous) {
            // Never claim an unknown token is valid even in anonymous mode.
            sendJson(res, 200, { valid: false });
            return;
          }
          sendJson(res, 503, {
            error: "CLOUD_CE_API_KEY is not configured (fail-closed)",
            code: "AUTH_NOT_CONFIGURED",
          });
          return;
        }
        const matchedActor = matchConfiguredApiKey(rawToken.trim());
        if (!matchedActor) {
          sendJson(res, 200, { valid: false });
          return;
        }
        const uid = resolveActor ? resolveActor(req, matchedActor) : matchedActor;
        sendJson(res, 200, {
          valid: true,
          uid,
          role: "user",
          tier: "community",
        });
        return;
      }

      // All other /api/v1/* routes require authentication (fail-closed)
      let authenticatedActor = "";
      let authenticatedKeyIdentity = "";
      if (pathname.startsWith("/api/v1/")) {
        const auth = authenticate(req, res);
        if (!auth.ok) return;
        if (!auth.actor.trim()) {
          sendJson(res, 401, { error: "Unauthorized", code: "UNAUTHORIZED" });
          return;
        }
        authenticatedActor = auth.actor;
        authenticatedKeyIdentity = auth.keyIdentity;
      }

      if (method === "GET" && pathname === "/api/v1/health") {
        sendJson(res, 200, buildHealthPayload());
        return;
      }

      if (method === "GET" && pathname === "/api/v1/search") {
        const q = (url.searchParams.get("q") ?? "").trim();
        if (!q || q.length > MAX_SYMPTOM_LEN) {
          sendJson(res, 400, {
            error: "Missing or overly long query parameter q",
            code: "SEARCH_BAD_REQUEST",
          });
          return;
        }
        const platform = url.searchParams.get("platform") ?? undefined;
        const tier = url.searchParams.get("tier") ?? undefined;
        const category = url.searchParams.get("category") ?? undefined;
        const limit = Number(url.searchParams.get("limit") ?? 20) || 20;
        const offset = Number(url.searchParams.get("offset") ?? 0) || 0;
        sendJson(res, 200, searchCatalog(q, platform, tier, category, limit, offset));
        return;
      }

      if (method === "GET" && pathname.startsWith("/api/v1/fix/")) {
        let problemId: string;
        try {
          problemId = decodeURIComponent(pathname.slice("/api/v1/fix/".length));
        } catch {
          sendJson(res, 400, {
            error: "Malformed problemId encoding",
            code: "FIX_BAD_REQUEST",
          });
          return;
        }
        if (!problemId || problemId.length > MAX_ID_LEN) {
          sendJson(res, 400, {
            error: "Invalid problemId",
            code: "FIX_BAD_REQUEST",
          });
          return;
        }
        const agentId = (url.searchParams.get("agent_id") || "unknown").slice(
          0,
          MAX_ID_LEN,
        );
        // Strict exact package_id match only — never fall back to fuzzy search
        // and never mint a confirmation token for an unrelated package (justfixit-cloud-ce#17).
        const direct = recordById.get(problemId);
        if (!direct) {
          sendJson(res, 404, {
            error: `No fix package found for ID: ${problemId}`,
            code: "FIX_NOT_FOUND",
          });
          return;
        }
        const confirmationToken = issueConfirmationToken(
          direct.package_id,
          direct.version,
          agentId,
          authenticatedActor,
        );
        sendJson(res, 200, {
          recommended: direct.raw,
          alternatives: [],
          risk_score: direct.risk_score,
          confirmation_token: confirmationToken,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/diagnose") {
        const body = await readJsonBody(req);
        const state = (body["system_state"] ?? body) as Record<string, unknown>;
        const rawSymptoms = Array.isArray(state["symptoms"])
          ? state["symptoms"].map(String).filter(Boolean)
          : [];
        const symptoms = rawSymptoms
          .slice(0, MAX_SYMPTOMS)
          .map((s) => s.slice(0, MAX_SYMPTOM_LEN));
        const osField = state["os"];
        const platform = (
          typeof osField === "string"
            ? osField
            : typeof osField === "object" && osField !== null
              ? String((osField as Record<string, unknown>)["platform"] ?? "windows")
              : String(state["platform"] ?? "windows")
        ).slice(0, 32);

        if (symptoms.length === 0) {
          sendJson(res, 400, {
            error: "At least one symptom is required",
            code: "DIAGNOSE_BAD_REQUEST",
          });
          return;
        }

        const matched = searchCatalog(
          symptoms.join(" "),
          platform,
          undefined,
          undefined,
          5,
          0,
        );
        const topMatch = matched.results[0];
        const ollamaText =
          !topMatch && ollamaBaseUrl
            ? await askByoOllama(symptoms, platform)
            : null;

        const problems = topMatch
          ? [
              {
                id: topMatch.package_id,
                category: topMatch.category,
                title: topMatch.name,
                description: topMatch.description,
                confidence: 0.85,
                severity: "medium",
                related_errors: symptoms,
              },
            ]
          : ollamaText
            ? [
                {
                  id: "byo-llm-diagnosis",
                  category: "other",
                  title: "BYO Local LLM Diagnosis",
                  description: ollamaText,
                  confidence: 0.6,
                  severity: "medium",
                  related_errors: symptoms,
                },
              ]
            : [];

        sendJson(res, 200, {
          diagnostic_id: `diag_${randomUUID().slice(0, 8)}`,
          problems,
          diagnosis:
            problems[0]?.description ?? "No matching catalog fix found",
          confidence: problems[0]?.confidence ?? 0,
          fix_package_id: topMatch?.package_id ?? null,
          candidate_jfx_plan: null,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/fix/execute") {
        const body = await readJsonBody(req);
        const packageId = String(body["package_id"] ?? "");
        const version = String(body["version"] ?? "");
        const agentId = String(body["agent_id"] ?? "");
        const token = String(body["confirmation_token"] ?? "");
        const userConfirmed = body["user_confirmed"] === true;

        if (
          !packageId ||
          !version ||
          !agentId ||
          packageId.length > MAX_ID_LEN ||
          version.length > MAX_ID_LEN ||
          agentId.length > MAX_ID_LEN
        ) {
          sendJson(res, 400, {
            error: "Missing or invalid required fields: package_id, version, agent_id",
            code: "FIX_BAD_REQUEST",
          });
          return;
        }
        if (!userConfirmed) {
          sendJson(res, 400, {
            error: "User confirmation required (user_confirmed must be true)",
            code: "FIX_NOT_CONFIRMED",
          });
          return;
        }
        if (
          !token ||
          !verifyAndConsumeConfirmationToken(token, {
            packageId,
            version,
            agentId,
            actor: authenticatedActor,
          })
        ) {
          sendJson(res, 403, {
            error: "Invalid, expired, replayed, or actor-mismatched confirmation token",
            code: "FIX_INVALID_CONFIRMATION",
          });
          return;
        }
        const rec = recordById.get(packageId);
        if (!rec || rec.version !== version) {
          sendJson(res, 404, {
            error: `Package not found or version mismatch: ${packageId}@${version}`,
            code: "FIX_PACKAGE_NOT_FOUND",
          });
          return;
        }
        sendJson(res, 200, {
          execution_id: `exec_${randomUUID().slice(0, 8)}`,
          approved: true,
          risk_score: rec.risk_score,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/outcome") {
        const body = await readJsonBody(req);
        const rawExecutionId = body["execution_id"];
        const rawFixId = body["fix_id"];
        const rawProblemId = body["problem_id"];
        const outcome = body["outcome"];
        const healthDelta = body["health_delta"];
        const execTime = body["execution_time_seconds"];

        const executionId =
          typeof rawExecutionId === "string" ? rawExecutionId.trim() : "";
        const fixId = typeof rawFixId === "string" ? rawFixId.trim() : "";
        const problemIdInvalid =
          rawProblemId !== undefined &&
          (typeof rawProblemId !== "string" ||
            rawProblemId.trim().length === 0 ||
            rawProblemId.trim().length > MAX_ID_LEN);
        const execTimeInvalid =
          execTime !== undefined &&
          (typeof execTime !== "number" ||
            !Number.isFinite(execTime) ||
            execTime < 0);

        if (
          !executionId ||
          !fixId ||
          executionId.length > MAX_ID_LEN ||
          fixId.length > MAX_ID_LEN ||
          problemIdInvalid ||
          typeof outcome !== "string" ||
          !["success", "failure", "partial", "rollback"].includes(outcome) ||
          typeof healthDelta !== "number" ||
          !Number.isFinite(healthDelta) ||
          execTimeInvalid
        ) {
          sendJson(res, 400, {
            error: "Invalid outcome payload",
            code: "OUTCOME_BAD_REQUEST",
          });
          return;
        }

        const stored: StoredOutcome = {
          execution_id: executionId,
          fix_id: fixId,
          outcome: outcome as StoredOutcome["outcome"],
          health_delta: healthDelta,
          ...(authenticatedActor ? { actor: authenticatedActor } : {}),
          recorded_at: new Date(nowFn()).toISOString(),
        };
        if (typeof rawProblemId === "string") {
          stored.problem_id = rawProblemId.trim();
        }
        if (typeof execTime === "number") {
          stored.execution_time_seconds = execTime;
        }
        auditStore.append(stored);
        sendJson(res, 200, { acknowledged: true });
        return;
      }

      // Local-agent anonymized OutcomeRecord endpoint (`POST /api/v1/outcomes`)
      if (method === "POST" && pathname === "/api/v1/outcomes") {
        const body = await readJsonBody(req);
        const problemSignatureHash = body["problem_signature_hash"];
        const fixPackageHash = body["fix_package_hash"];
        const outcomeCode = body["outcome_code"];
        const durationMs = body["duration_ms"];
        const healthDeltaScore = body["health_delta_score"];
        const agentVersion = body["agent_version"];
        const osFamily = body["os_family"];
        const timestamp = body["timestamp"];
        const installationId = body["installation_id"];

        const cleanAgentVersion =
          typeof agentVersion === "string" ? agentVersion.trim() : "";
        const cleanTimestamp =
          typeof timestamp === "string" ? timestamp.trim() : "";
        const cleanInstallId =
          typeof installationId === "string" ? installationId.trim() : "";

        if (
          typeof problemSignatureHash !== "string" ||
          !SHA256_LOWER_HEX_RE.test(problemSignatureHash) ||
          typeof fixPackageHash !== "string" ||
          !SHA256_LOWER_HEX_RE.test(fixPackageHash) ||
          typeof outcomeCode !== "string" ||
          !VALID_AGENT_OUTCOME_CODES.has(outcomeCode) ||
          typeof durationMs !== "number" ||
          !Number.isSafeInteger(durationMs) ||
          durationMs < 0 ||
          durationMs > MAX_AGENT_OUTCOME_DURATION_MS ||
          typeof healthDeltaScore !== "number" ||
          !Number.isFinite(healthDeltaScore) ||
          healthDeltaScore < -100 ||
          healthDeltaScore > 100 ||
          !cleanAgentVersion ||
          cleanAgentVersion.length > MAX_AGENT_VERSION_LEN ||
          [...cleanAgentVersion].some((ch) => {
            const code = ch.charCodeAt(0);
            return code <= 0x1f || code === 0x7f;
          }) ||
          typeof osFamily !== "string" ||
          !VALID_AGENT_OS_FAMILIES.has(osFamily) ||
          !RFC3339_DATETIME_RE.test(cleanTimestamp) ||
          !Number.isFinite(Date.parse(cleanTimestamp)) ||
          !UUID_RE.test(cleanInstallId)
        ) {
          sendJson(res, 400, {
            error: "Invalid outcome record payload",
            code: "OUTCOMES_BAD_REQUEST",
          });
          return;
        }

        const mappedOutcome = outcomeCode as StoredOutcome["outcome"];

        auditStore.append({
          execution_id: cleanInstallId,
          fix_id: fixPackageHash,
          problem_id: problemSignatureHash,
          outcome: mappedOutcome,
          health_delta: healthDeltaScore,
          execution_time_seconds: durationMs / 1000,
          ...(authenticatedActor ? { actor: authenticatedActor } : {}),
          recorded_at: new Date(nowFn()).toISOString(),
        });
        sendJson(res, 200, { recorded: true });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/outcomes/summary") {
        sendJson(res, 200, {
          total: auditStore.size,
          counts: auditStore.summaryCounts(),
        });
        return;
      }

      // Small Business / Team persistent audit trail & CSV export (OSS-3 / ADR-031)
      if (method === "GET" && pathname === "/api/v1/audit/outcomes") {
        const format = (url.searchParams.get("format") ?? "json").trim().toLowerCase();
        if (format !== "json" && format !== "csv") {
          sendJson(res, 400, {
            error: "Invalid format (expected json or csv)",
            code: "AUDIT_BAD_FORMAT",
          });
          return;
        }
        const rawLimit = url.searchParams.get("limit");
        let limit: number | undefined;
        if (rawLimit !== null && rawLimit.trim() !== "") {
          if (!/^[1-9]\d*$/.test(rawLimit.trim())) {
            sendJson(res, 400, {
              error: "Invalid limit (expected positive integer)",
              code: "AUDIT_BAD_LIMIT",
            });
            return;
          }
          limit = Number(rawLimit.trim());
        }
        const outcomeFilter = url.searchParams.get("outcome")?.trim() || undefined;
        if (outcomeFilter !== undefined && !isAuditOutcomeValue(outcomeFilter)) {
          sendJson(res, 400, {
            error: "Invalid outcome filter",
            code: "AUDIT_BAD_OUTCOME",
          });
          return;
        }
        if (actorKeyPairs.length === 0) {
          sendJson(res, 403, {
            error: "Audit export requires configured API keys",
            code: "AUDIT_FORBIDDEN",
          });
          return;
        }
        const perActor = Boolean(resolveActor) || adminActorSet.size > 0 || actorKeyPairs.some((p) => p.actor.startsWith("actor:"));
        // Admin rights follow the matched key, never the resolver output, which can come from the request.
        const isAdmin = !perActor || adminActorSet.has(authenticatedKeyIdentity);
        const requestedActor = url.searchParams.get("actor") ?? undefined;
        if (!isAdmin && requestedActor !== undefined && requestedActor !== authenticatedActor) {
          sendJson(res, 403, {
            error: "Audit records of other actors require an admin actor",
            code: "AUDIT_FORBIDDEN",
          });
          return;
        }
        const rows = auditStore.query({
          actor: isAdmin ? requestedActor : undefined,
          restrictToActor: isAdmin ? undefined : authenticatedActor,
          fixId: url.searchParams.get("fix_id") ?? undefined,
          outcome: outcomeFilter,
          limit,
        });
        if (format === "csv") {
          const csv = OutcomeAuditStore.toCsv(rows);
          res.writeHead(200, {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": 'attachment; filename="audit-outcomes.csv"',
            "Content-Length": Buffer.byteLength(csv, "utf8"),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          });
          res.end(csv);
          return;
        }
        sendJson(res, 200, {
          storage: auditStore.isPersistent ? "persistent" : "memory",
          total: rows.length,
          outcomes: rows,
        });
        return;
      }

      sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
    } catch (err) {
      if (err instanceof Error && err.message === "BODY_TOO_LARGE") {
        res.writeHead(413, {
          "Content-Type": "application/json; charset=utf-8",
          Connection: "close",
          "X-Content-Type-Options": "nosniff",
        });
        res.end(
          JSON.stringify({ error: "Request body too large", code: "TOO_LARGE" }),
        );
        req.resume();
        return;
      }
      if (
        err instanceof SyntaxError ||
        (err instanceof Error && err.message === "INVALID_JSON_OBJECT")
      ) {
        sendJson(res, 400, { error: "Invalid JSON body", code: "BAD_JSON" });
        return;
      }
      sendJson(res, 500, { error: "Internal server error", code: "INTERNAL_ERROR" });
    }
  });
}

/** Alias for {@link createCloudCeServer}. */
export const createCloudCeApp = createCloudCeServer;
