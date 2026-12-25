/**
 * Core transparency witness check engine for `@justfixit/witness-node` (ADR-033).
 *
 * Fetches public signed catalog metadata from the primary CDN, an optional
 * manifest alias (e.g. `https://justfixit.ai/downloads/manifest.json`), and
 * optional volunteer mirrors (ADR-029). Verifies signatures, SHA-256 parity,
 * monotonic sequence numbers, equivocation across time and endpoints, and
 * certificate/catalog expiration windows.
 */

import {
  appendWitnessLogEntry,
  hadVerifiedRevocations,
  lastRecordedPointerState,
  revocationsBaseline,
  verifyWitnessLogChain,
  withWitnessLogLock,
  WitnessLogIntegrityError,
  type MirrorObservation,
  type RevocationsBaseline,
  type WitnessAlert,
  type WitnessLogEntry,
} from "./log.js";
import {
  OFFICIAL_PUBLIC_KEY_HEX,
  isHex64,
  isSafeCatalogDirName,
  sha256Hex,
  timingSafeHexEqual,
  validateSafeUrl,
  validateWebhookUrl,
  verifyCatalogSignature,
  verifyPointerSignature,
  verifyRevocationsSignature,
  type LookupAllFn,
} from "./verify.js";

const MAX_METADATA_BYTES = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 20_000;
const DEFAULT_EXPIRY_WARN_DAYS = 30;
const MS_PER_DAY = 86_400_000;

interface ManifestDocument {
  components?: {
    catalog?: {
      version?: string;
      url?: string;
      sha256?: string;
    };
  };
}

interface PointerDocument {
  catalog_base_url?: string;
  sequence?: number;
  expires_at?: string;
}

interface CatalogDocument {
  version?: number;
  updated_at?: string;
  sequence?: number;
  expires_at?: string;
  packages?: Record<string, unknown>;
}

export interface WitnessCheckOptions {
  primaryUrl: string;
  manifestAliasUrl?: string;
  mirrorUrls?: string[];
  logPath: string;
  trustedPublicKeyHex?: string;
  expiryWarnDays?: number;
  webhookUrl?: string;
  webhookOnWarning?: boolean;
  allowInsecureLocalhost?: boolean;
  timeoutMs?: number;
  nowMs?: number;
  fetchImpl?: typeof fetch;
  lookupFn?: LookupAllFn;
}

export interface WitnessCheckResult {
  entry: WitnessLogEntry;
  alerts: WitnessAlert[];
  hasCriticalAlert: boolean;
  webhookDispatched: boolean;
  webhookError?: string;
}

async function fetchBounded(
  url: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  maxBytes: number = MAX_METADATA_BYTES,
): Promise<{ status: number; body: Buffer }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchFn(url, {
      method: "GET",
      redirect: "error",
      signal: controller.signal,
      headers: { "user-agent": "justfixit-witness-node/0.1" },
    });
    if (resp.status === 404) {
      return { status: 404, body: Buffer.alloc(0) };
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const len = Number(resp.headers.get("content-length") ?? "0");
    if (Number.isFinite(len) && len > maxBytes) {
      throw new Error(`response exceeded ${maxBytes} byte cap`);
    }
    const reader = resp.body?.getReader();
    if (!reader) {
      const ab = await resp.arrayBuffer();
      if (ab.byteLength > maxBytes) {
        throw new Error(`response exceeded ${maxBytes} byte cap`);
      }
      return { status: resp.status, body: Buffer.from(ab) };
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`response exceeded ${maxBytes} byte cap`);
      }
      chunks.push(value);
    }
    return { status: resp.status, body: Buffer.concat(chunks, total) };
  } finally {
    clearTimeout(timer);
  }
}

function extractCatalogDirFromUrl(catalogUrl: string): string {
  const parsed = new URL(catalogUrl);
  const parts = parsed.pathname.split("/").filter(Boolean);
  const idx = parts.indexOf("releases");
  if (idx === -1 || idx + 1 >= parts.length) {
    throw new Error(`Cannot determine catalog dir from URL: ${catalogUrl}`);
  }
  const dirName = parts[idx + 1];
  if (!isSafeCatalogDirName(dirName)) {
    throw new Error(`Unsafe catalog dir name: ${dirName}`);
  }
  return dirName;
}

function checkExpiry(
  endpoint: string,
  expiresAt: string | undefined,
  nowMs: number,
  warnDays: number,
  alerts: WitnessAlert[],
): void {
  if (typeof expiresAt !== "string" || !expiresAt.trim()) {
    alerts.push({
      code: "CATALOG_EXPIRED",
      severity: "critical",
      endpoint,
      message: "Catalog is missing expires_at timestamp",
    });
    return;
  }
  const expMs = Date.parse(expiresAt);
  if (!Number.isFinite(expMs)) {
    alerts.push({
      code: "CATALOG_EXPIRED",
      severity: "critical",
      endpoint,
      message: `Catalog has invalid expires_at timestamp: ${expiresAt}`,
    });
    return;
  }
  if (expMs <= nowMs) {
    alerts.push({
      code: "CATALOG_EXPIRED",
      severity: "critical",
      endpoint,
      message: `Catalog expired at ${expiresAt}`,
      details: { expires_at: expiresAt },
    });
    return;
  }
  const remainingDays = (expMs - nowMs) / MS_PER_DAY;
  if (remainingDays <= warnDays) {
    alerts.push({
      code: "CATALOG_EXPIRING_SOON",
      severity: "warning",
      endpoint,
      message: `Catalog expires in ${remainingDays.toFixed(1)} days (${expiresAt})`,
      details: { expires_at: expiresAt, remaining_days: Number(remainingDays.toFixed(1)) },
    });
  }
}

interface EndpointSnapshot {
  manifestSha256?: string;
  catalogDir?: string;
  expectedCatalogSha256?: string;
  catalogSha256?: string;
  catalogSequence?: number;
  catalogExpiresAt?: string;
  packageCount?: number;
  hasRevocations?: boolean;
  hasPointer?: boolean;
  signatureValid?: boolean;
  pointerSequence?: number;
  pointerCatalogDir?: string;
  revocationsSha256?: string;
  revocationsSequence?: number;
  /** Why the list or its signature was not served although the catalog was. */
  revocationsFailure?: string;
}

function isPositiveSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0;
}

function parseRevocationsSequence(body: Buffer): number | undefined {
  try {
    const seq = (JSON.parse(body.toString("utf8")) as { sequence?: unknown } | null)?.sequence;
    return isPositiveSafeInt(seq) ? seq : undefined;
  } catch {
    return undefined;
  }
}

/** Compare a list whose signature verified with the lists recorded in the log. */
function checkRevocationsHistory(
  endpoint: string,
  sequence: number | undefined,
  sha256: string,
  baseline: RevocationsBaseline,
  expectCurrent: boolean,
  alerts: WitnessAlert[],
): void {
  if (sequence === undefined) {
    alerts.push({
      code: "INVALID_REVOCATIONS_SEQUENCE",
      severity: baseline.maxSequence > 0 ? "critical" : "warning",
      endpoint,
      message: "Signed revocations.json has a missing, non-positive or non-integer sequence",
    });
    return;
  }
  if (expectCurrent && sequence < baseline.maxSequence) {
    alerts.push({
      code: "REVOCATIONS_ROLLBACK",
      severity: "critical",
      endpoint,
      message: `revocations.json sequence rollback: observed ${sequence} < previous max ${baseline.maxSequence}`,
      details: { observed: sequence, previous_max: baseline.maxSequence },
    });
    return;
  }
  const recorded = baseline.firstShaBySequence.get(sequence);
  if (recorded !== undefined && !timingSafeHexEqual(recorded, sha256)) {
    alerts.push({
      code: "REVOCATIONS_EQUIVOCATION",
      severity: "critical",
      endpoint,
      message: `revocations.json at sequence ${sequence} has hash ${sha256}, but ${recorded} was recorded first`,
      details: { sequence, observed_sha256: sha256, recorded_sha256: recorded },
    });
  }
}

async function inspectPrimaryEndpoint(
  baseUrl: string,
  pubKeyHex: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  nowMs: number,
  expiryWarnDays: number,
  seenMaxSeq: number,
  revocationsRecorded: boolean,
  alerts: WitnessAlert[],
): Promise<EndpointSnapshot> {
  const snapshot: EndpointSnapshot = {};

  // Optional signed pointer.json
  try {
    const ptrRes = await fetchBounded(`${baseUrl}/catalog/current/pointer.json`, fetchFn, timeoutMs, 64 * 1024);
    if (ptrRes.status === 200) {
      const ptrSigRes = await fetchBounded(
        `${baseUrl}/catalog/current/pointer.json.sig`,
        fetchFn,
        timeoutMs,
        1024,
      );
      if (ptrSigRes.status !== 200) {
        alerts.push({
          code: "INVALID_POINTER_SIGNATURE",
          severity: "critical",
          endpoint: baseUrl,
          message: "pointer.json served without pointer.json.sig",
        });
      } else if (!verifyPointerSignature(ptrRes.body, ptrSigRes.body.toString("utf8"), pubKeyHex)) {
        alerts.push({
          code: "INVALID_POINTER_SIGNATURE",
          severity: "critical",
          endpoint: baseUrl,
          message: "pointer.json Ed25519 signature verification failed",
        });
      } else {
        let ptr: PointerDocument;
        try {
          ptr = JSON.parse(ptrRes.body.toString("utf8")) as PointerDocument;
        } catch {
          alerts.push({
            code: "INVALID_POINTER_SIGNATURE",
            severity: "critical",
            endpoint: baseUrl,
            message: "pointer.json is not valid JSON",
          });
          ptr = {};
        }
        const catalogBase =
          ptr && typeof ptr === "object" && typeof ptr.catalog_base_url === "string"
            ? ptr.catalog_base_url.trim()
            : "";
        let pointerCatalogDir: string | undefined;
        if (catalogBase) {
          try {
            pointerCatalogDir = extractCatalogDirFromUrl(
              `${catalogBase.replace(/\/+$/, "")}/catalog.json`,
            );
          } catch {
            pointerCatalogDir = undefined;
          }
        }
        if (!pointerCatalogDir) {
          alerts.push({
            code: "INVALID_POINTER_SIGNATURE",
            severity: "critical",
            endpoint: baseUrl,
            message: "pointer.json has a missing or invalid catalog_base_url",
          });
        } else {
          snapshot.hasPointer = true;
          snapshot.pointerCatalogDir = pointerCatalogDir;
          snapshot.catalogDir = pointerCatalogDir;
        }
        if (isPositiveSafeInt(ptr.sequence)) {
          if (pointerCatalogDir) snapshot.pointerSequence = ptr.sequence;
        } else {
          alerts.push({
            code: "INVALID_POINTER_SIGNATURE",
            severity: "critical",
            endpoint: baseUrl,
            message: "pointer.json has a missing or invalid sequence",
          });
        }
        if (typeof ptr.sequence === "number" && ptr.sequence < seenMaxSeq) {
          alerts.push({
            code: "ROLLBACK_DETECTED",
            severity: "critical",
            endpoint: baseUrl,
            message: `pointer.json sequence rollback: ${ptr.sequence} < ${seenMaxSeq}`,
            details: { observed: ptr.sequence, previous_max: seenMaxSeq },
          });
        }
        const ptrExpMs = typeof ptr.expires_at === "string" ? Date.parse(ptr.expires_at) : Number.NaN;
        if (!Number.isFinite(ptrExpMs)) {
          alerts.push({
            code: "INVALID_POINTER_SIGNATURE",
            severity: "critical",
            endpoint: baseUrl,
            message: "pointer.json has a missing or invalid expires_at",
          });
        } else if (ptrExpMs <= nowMs) {
          alerts.push({
            code: "INVALID_POINTER_SIGNATURE",
            severity: "critical",
            endpoint: baseUrl,
            message: `pointer.json expired at ${String(ptr.expires_at)}`,
          });
        }
      }
    } else {
      snapshot.hasPointer = false;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/fetch failed|abort|terminated/i.test(msg)) {
      alerts.push({
        code: "ENDPOINT_UNREACHABLE",
        severity: "warning",
        endpoint: baseUrl,
        message: `Could not verify pointer.json: ${msg}`,
      });
    } else {
      alerts.push({
        code: "INVALID_POINTER_SIGNATURE",
        severity: "critical",
        endpoint: baseUrl,
        message: `pointer.json check failed: ${msg}`,
      });
    }
  }

  // manifest.json
  const manifestRes = await fetchBounded(`${baseUrl}/manifest.json`, fetchFn, timeoutMs, 1024 * 1024);
  if (manifestRes.status !== 200) {
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "critical",
      endpoint: baseUrl,
      message: `manifest.json returned HTTP ${manifestRes.status}`,
    });
    return snapshot;
  }
  snapshot.manifestSha256 = sha256Hex(manifestRes.body);
  let manifest: ManifestDocument;
  try {
    manifest = JSON.parse(manifestRes.body.toString("utf8")) as ManifestDocument;
  } catch {
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "critical",
      endpoint: baseUrl,
      message: "manifest.json is not valid JSON",
    });
    return snapshot;
  }
  const catInfo = manifest.components?.catalog;
  const manifestCatalogDir = catInfo?.url ? extractCatalogDirFromUrl(catInfo.url) : undefined;
  if (!snapshot.catalogDir && manifestCatalogDir) {
    snapshot.catalogDir = manifestCatalogDir;
  }
  if (snapshot.pointerCatalogDir && manifestCatalogDir && snapshot.pointerCatalogDir !== manifestCatalogDir) {
    alerts.push({
      code: "POINTER_MISMATCH",
      severity: "critical",
      endpoint: baseUrl,
      message: `pointer.json catalog dir ${snapshot.pointerCatalogDir} differs from manifest.json catalog dir ${manifestCatalogDir}`,
      details: { pointer_catalog_dir: snapshot.pointerCatalogDir, manifest_catalog_dir: manifestCatalogDir },
    });
  }
  if (typeof catInfo?.sha256 === "string" && isHex64(catInfo.sha256)) {
    snapshot.expectedCatalogSha256 = catInfo.sha256.toLowerCase();
  } else {
    alerts.push({
      code: "MANIFEST_SHA256_MISMATCH",
      severity: "critical",
      endpoint: baseUrl,
      message: "manifest.json components.catalog.sha256 is missing or not 64 hex characters",
    });
  }
  if (!snapshot.catalogDir) {
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "critical",
      endpoint: baseUrl,
      message: "manifest.json did not specify a valid catalog directory URL",
    });
    return snapshot;
  }

  // releases/<dir>/catalog.json + .sig
  const releaseBase = `${baseUrl}/releases/${snapshot.catalogDir}`;
  const catRes = await fetchBounded(`${releaseBase}/catalog.json`, fetchFn, timeoutMs);
  if (catRes.status !== 200) {
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "critical",
      endpoint: baseUrl,
      message: `releases/${snapshot.catalogDir}/catalog.json returned HTTP ${catRes.status}`,
    });
    return snapshot;
  }
  const actualSha = sha256Hex(catRes.body);
  snapshot.catalogSha256 = actualSha;

  if (
    snapshot.expectedCatalogSha256 &&
    !timingSafeHexEqual(actualSha, snapshot.expectedCatalogSha256)
  ) {
    alerts.push({
      code: "MANIFEST_SHA256_MISMATCH",
      severity: "critical",
      endpoint: baseUrl,
      message: `catalog.json SHA-256 mismatch vs manifest (expected ${snapshot.expectedCatalogSha256}, got ${actualSha})`,
      details: {
        expected: snapshot.expectedCatalogSha256,
        actual: actualSha,
      },
    });
  }

  const sigRes = await fetchBounded(`${releaseBase}/catalog.json.sig`, fetchFn, timeoutMs, 1024);
  if (sigRes.status !== 200) {
    snapshot.signatureValid = false;
    alerts.push({
      code: "INVALID_CATALOG_SIGNATURE",
      severity: "critical",
      endpoint: baseUrl,
      message: `Missing catalog.json.sig for ${snapshot.catalogDir}`,
    });
  } else if (!verifyCatalogSignature(catRes.body, sigRes.body.toString("utf8"), pubKeyHex)) {
    snapshot.signatureValid = false;
    alerts.push({
      code: "INVALID_CATALOG_SIGNATURE",
      severity: "critical",
      endpoint: baseUrl,
      message: `catalog.json Ed25519 signature verification failed for ${snapshot.catalogDir}`,
    });
  } else {
    snapshot.signatureValid = true;
  }

  try {
    const catalog = JSON.parse(catRes.body.toString("utf8")) as CatalogDocument;
    if (isPositiveSafeInt(catalog.sequence)) {
      snapshot.catalogSequence = catalog.sequence;
      if (snapshot.pointerSequence !== undefined && snapshot.pointerSequence !== catalog.sequence) {
        alerts.push({
          code: "POINTER_MISMATCH",
          severity: "critical",
          endpoint: baseUrl,
          message: `pointer.json sequence ${snapshot.pointerSequence} differs from catalog sequence ${catalog.sequence}`,
          details: { pointer_sequence: snapshot.pointerSequence, catalog_sequence: catalog.sequence },
        });
      }
    } else {
      alerts.push({
        code: "INVALID_CATALOG_SEQUENCE",
        severity: "critical",
        endpoint: baseUrl,
        message: "catalog.json has a missing, non-positive or non-integer sequence",
      });
    }
    if (typeof catalog.expires_at === "string") {
      snapshot.catalogExpiresAt = catalog.expires_at;
    }
    snapshot.packageCount = Object.keys(catalog.packages ?? {}).length;
    checkExpiry(baseUrl, catalog.expires_at, nowMs, expiryWarnDays, alerts);
  } catch {
    alerts.push({
      code: "INVALID_CATALOG_SIGNATURE",
      severity: "critical",
      endpoint: baseUrl,
      message: `catalog.json is not valid JSON for ${snapshot.catalogDir}`,
    });
  }

  // Optional revocations.json + .sig
  try {
    const revRes = await fetchBounded(`${releaseBase}/revocations.json`, fetchFn, timeoutMs);
    if (revRes.status === 200) {
      snapshot.hasRevocations = true;
      const revSigRes = await fetchBounded(`${releaseBase}/revocations.json.sig`, fetchFn, timeoutMs, 1024);
      if (revSigRes.status !== 200) {
        snapshot.revocationsFailure = `revocations.json.sig returned HTTP ${revSigRes.status}`;
        alerts.push({
          code: "INVALID_REVOCATIONS_SIGNATURE",
          severity: "critical",
          endpoint: baseUrl,
          message: `revocations.json served without revocations.json.sig for ${snapshot.catalogDir}`,
        });
      } else if (!verifyRevocationsSignature(revRes.body, revSigRes.body.toString("utf8"), pubKeyHex)) {
        alerts.push({
          code: "INVALID_REVOCATIONS_SIGNATURE",
          severity: "critical",
          endpoint: baseUrl,
          message: `revocations.json Ed25519 signature verification failed for ${snapshot.catalogDir}`,
        });
      } else {
        snapshot.revocationsSha256 = sha256Hex(revRes.body);
        snapshot.revocationsSequence = parseRevocationsSequence(revRes.body);
      }
    } else {
      snapshot.hasRevocations = false;
      snapshot.revocationsFailure = `revocations.json returned HTTP ${revRes.status}`;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    snapshot.revocationsFailure = `Could not verify revocations.json: ${msg}`;
    if (!revocationsRecorded) {
      alerts.push({
        code: "ENDPOINT_UNREACHABLE",
        severity: "warning",
        endpoint: baseUrl,
        message: snapshot.revocationsFailure,
      });
    }
  }

  return snapshot;
}

async function inspectManifestAlias(
  aliasUrl: string,
  primary: EndpointSnapshot,
  fetchFn: typeof fetch,
  timeoutMs: number,
  alerts: WitnessAlert[],
): Promise<{ manifestSha256?: string; catalogDir?: string; catalogSha256?: string }> {
  try {
    const res = await fetchBounded(aliasUrl, fetchFn, timeoutMs, 1024 * 1024);
    if (res.status !== 200) {
      alerts.push({
        code: "MANIFEST_ALIAS_PARITY_DRIFT",
        severity: "critical",
        endpoint: aliasUrl,
        message: `Manifest alias returned HTTP ${res.status}`,
      });
      return {};
    }
    const aliasManifestSha = sha256Hex(res.body);
    const manifest = JSON.parse(res.body.toString("utf8")) as ManifestDocument;
    const catInfo = manifest.components?.catalog;
    const aliasCatalogDir = catInfo?.url ? extractCatalogDirFromUrl(catInfo.url) : undefined;
    const aliasCatalogSha =
      typeof catInfo?.sha256 === "string" && isHex64(catInfo.sha256)
        ? catInfo.sha256.toLowerCase()
        : undefined;

    if (!aliasCatalogSha) {
      alerts.push({
        code: "MANIFEST_ALIAS_PARITY_DRIFT",
        severity: "critical",
        endpoint: aliasUrl,
        message: "Alias manifest components.catalog.sha256 is missing or not 64 hex characters",
      });
    }
    if (primary.catalogDir && aliasCatalogDir !== primary.catalogDir) {
      alerts.push({
        code: "MANIFEST_ALIAS_PARITY_DRIFT",
        severity: "critical",
        endpoint: aliasUrl,
        message: `Alias catalog dir drift: alias has ${String(aliasCatalogDir)}, primary has ${primary.catalogDir}`,
        details: { alias_catalog_dir: aliasCatalogDir, primary_catalog_dir: primary.catalogDir },
      });
    } else if (
      primary.catalogSha256 &&
      aliasCatalogSha &&
      !timingSafeHexEqual(aliasCatalogSha, primary.catalogSha256)
    ) {
      alerts.push({
        code: "MANIFEST_ALIAS_PARITY_DRIFT",
        severity: "critical",
        endpoint: aliasUrl,
        message: `Alias catalog SHA-256 drift: alias has ${aliasCatalogSha}, primary has ${primary.catalogSha256}`,
        details: { alias_catalog_sha256: aliasCatalogSha, primary_catalog_sha256: primary.catalogSha256 },
      });
    }

    return {
      manifestSha256: aliasManifestSha,
      catalogDir: aliasCatalogDir,
      catalogSha256: aliasCatalogSha,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    alerts.push({
      code: "MANIFEST_ALIAS_PARITY_DRIFT",
      severity: "critical",
      endpoint: aliasUrl,
      message: `Manifest alias check failed: ${msg}`,
    });
    return {};
  }
}

async function inspectMirror(
  rawUrl: string,
  pubKeyHex: string,
  primary: EndpointSnapshot,
  fetchFn: typeof fetch,
  timeoutMs: number,
  nowMs: number,
  expiryWarnDays: number,
  seenMaxSeq: number,
  seenBySequence: Map<number, Set<string>>,
  baseline: RevocationsBaseline,
  alerts: WitnessAlert[],
): Promise<MirrorObservation> {
  const mirrorUrl = rawUrl.replace(/\/+$/, "");
  try {
    const manifestRes = await fetchBounded(`${mirrorUrl}/manifest.json`, fetchFn, timeoutMs, 1024 * 1024);
    if (manifestRes.status !== 200) {
      alerts.push({
        code: "ENDPOINT_UNREACHABLE",
        severity: "warning",
        endpoint: mirrorUrl,
        message: `Mirror manifest.json returned HTTP ${manifestRes.status}`,
      });
      return { url: mirrorUrl, reachable: false, error: `HTTP ${manifestRes.status}` };
    }
    const manifest = JSON.parse(manifestRes.body.toString("utf8")) as ManifestDocument;
    const catInfo = manifest.components?.catalog;
    if (!catInfo?.url) {
      alerts.push({
        code: "MIRROR_DIVERGENCE",
        severity: "critical",
        endpoint: mirrorUrl,
        message: "Mirror manifest.json missing components.catalog.url",
      });
      return { url: mirrorUrl, reachable: true, error: "missing catalog url" };
    }
    const catDir = extractCatalogDirFromUrl(catInfo.url);
    const releaseBase = `${mirrorUrl}/releases/${catDir}`;
    const catRes = await fetchBounded(`${releaseBase}/catalog.json`, fetchFn, timeoutMs);
    const sigRes = await fetchBounded(`${releaseBase}/catalog.json.sig`, fetchFn, timeoutMs, 1024);
    if (catRes.status !== 200 || sigRes.status !== 200) {
      alerts.push({
        code: "INVALID_CATALOG_SIGNATURE",
        severity: "critical",
        endpoint: mirrorUrl,
        message: `Mirror missing catalog.json or .sig for ${catDir}`,
      });
      return { url: mirrorUrl, reachable: true, catalog_dir: catDir, signature_valid: false };
    }

    const catSha = sha256Hex(catRes.body);
    const sigValid = verifyCatalogSignature(catRes.body, sigRes.body.toString("utf8"), pubKeyHex);
    if (!sigValid) {
      alerts.push({
        code: "INVALID_CATALOG_SIGNATURE",
        severity: "critical",
        endpoint: mirrorUrl,
        message: `Mirror served invalid Ed25519 signature for ${catDir}`,
      });
      return {
        url: mirrorUrl,
        reachable: true,
        catalog_dir: catDir,
        catalog_sha256: catSha,
        signature_valid: false,
      };
    }

    if (typeof catInfo.sha256 !== "string" || !isHex64(catInfo.sha256) || !timingSafeHexEqual(catSha, catInfo.sha256)) {
      alerts.push({
        code: "MIRROR_DIVERGENCE",
        severity: "critical",
        endpoint: mirrorUrl,
        message: "Mirror manifest.json catalog sha256 is missing, malformed, or does not match the served catalog.json",
        details: { served_sha256: catSha },
      });
    }

    const catalog = JSON.parse(catRes.body.toString("utf8")) as CatalogDocument;
    checkExpiry(mirrorUrl, catalog.expires_at, nowMs, expiryWarnDays, alerts);
    if (!isPositiveSafeInt(catalog.sequence)) {
      alerts.push({
        code: "INVALID_CATALOG_SEQUENCE",
        severity: "critical",
        endpoint: mirrorUrl,
        message: "Mirror catalog.json has a missing, non-positive or non-integer sequence",
      });
      return {
        url: mirrorUrl,
        reachable: true,
        catalog_dir: catDir,
        catalog_sha256: catSha,
        signature_valid: true,
      };
    }
    const seq = catalog.sequence;

    let mirrorRevocationsSha: string | undefined;
    let mirrorRevocationsSequence: number | undefined;
    try {
      const revRes = await fetchBounded(`${releaseBase}/revocations.json`, fetchFn, timeoutMs);
      if (revRes.status === 200) {
        const revSigRes = await fetchBounded(`${releaseBase}/revocations.json.sig`, fetchFn, timeoutMs, 1024);
        if (
          revSigRes.status !== 200 ||
          !verifyRevocationsSignature(revRes.body, revSigRes.body.toString("utf8"), pubKeyHex)
        ) {
          alerts.push({
            code: "INVALID_REVOCATIONS_SIGNATURE",
            severity: "critical",
            endpoint: mirrorUrl,
            message: `Mirror revocations.json for ${catDir} is unsigned or has an invalid signature`,
          });
        } else {
          mirrorRevocationsSha = sha256Hex(revRes.body);
          mirrorRevocationsSequence = parseRevocationsSequence(revRes.body);
          // A mirror that lags behind on the catalog may also lag on revocations; MIRROR_STALE covers that.
          const expectCurrent = seq >= (primary.catalogSequence ?? seenMaxSeq);
          checkRevocationsHistory(
            mirrorUrl,
            mirrorRevocationsSequence,
            mirrorRevocationsSha,
            baseline,
            expectCurrent,
            alerts,
          );
          if (primary.catalogDir === catDir) {
            if (!primary.revocationsSha256) {
              alerts.push({
                code: "MIRROR_DIVERGENCE",
                severity: "critical",
                endpoint: mirrorUrl,
                message: `Mirror serves a verified revocations.json for ${catDir} that the primary did not verifiably serve`,
                details: { mirror_revocations_sha256: mirrorRevocationsSha },
              });
            } else if (!timingSafeHexEqual(primary.revocationsSha256, mirrorRevocationsSha)) {
              alerts.push({
                code: "MIRROR_DIVERGENCE",
                severity: "critical",
                endpoint: mirrorUrl,
                message: `Mirror revocations.json differs from primary for ${catDir}`,
                details: {
                  mirror_revocations_sha256: mirrorRevocationsSha,
                  primary_revocations_sha256: primary.revocationsSha256,
                },
              });
            }
          }
        }
      } else if (primary.hasRevocations === true && primary.catalogDir === catDir) {
        alerts.push({
          code: "MIRROR_DIVERGENCE",
          severity: "warning",
          endpoint: mirrorUrl,
          message: `Mirror is missing revocations.json that the primary serves for ${catDir}`,
        });
      }
    } catch (err) {
      alerts.push({
        code: "ENDPOINT_UNREACHABLE",
        severity: "warning",
        endpoint: mirrorUrl,
        message: `Could not verify mirror revocations.json: ${err instanceof Error ? err.message : String(err)}`,
      });
    }

    if (primary.catalogSequence === undefined && seq < seenMaxSeq) {
      alerts.push({
        code: "ROLLBACK_DETECTED",
        severity: "critical",
        endpoint: mirrorUrl,
        message: `Primary unavailable and mirror sequence ${seq} is below previously verified max ${seenMaxSeq}`,
        details: { observed: seq, previous_max: seenMaxSeq },
      });
    }

    {
      if (
        primary.catalogSequence !== undefined &&
        seq === primary.catalogSequence &&
        primary.catalogSha256 &&
        !timingSafeHexEqual(catSha, primary.catalogSha256)
      ) {
        alerts.push({
          code: "MIRROR_DIVERGENCE",
          severity: "critical",
          endpoint: mirrorUrl,
          message: `Mirror equivocation/divergence at sequence ${seq}: mirror=${catSha}, primary=${primary.catalogSha256}`,
          details: { sequence: seq, mirror_sha256: catSha, primary_sha256: primary.catalogSha256 },
        });
      } else if (seenBySequence.has(seq) && !seenBySequence.get(seq)!.has(catSha)) {
        alerts.push({
          code: "EQUIVOCATION_SAME_SEQUENCE",
          severity: "critical",
          endpoint: mirrorUrl,
          message: `Mirror served unseen hash ${catSha} for previously recorded sequence ${seq}`,
          details: { sequence: seq, mirror_sha256: catSha },
        });
      } else if (primary.catalogSequence !== undefined && seq > primary.catalogSequence) {
        alerts.push({
          code: "MIRROR_DIVERGENCE",
          severity: "warning",
          endpoint: mirrorUrl,
          message: `Mirror is ahead of primary (mirror seq=${seq}, primary seq=${primary.catalogSequence}); primary may be withholding or rolled back`,
          details: { mirror_sequence: seq, primary_sequence: primary.catalogSequence },
        });
      } else if (primary.catalogSequence !== undefined && seq < primary.catalogSequence) {
        alerts.push({
          code: "MIRROR_STALE",
          severity: "warning",
          endpoint: mirrorUrl,
          message: `Mirror lags behind primary (mirror seq=${seq}, primary seq=${primary.catalogSequence})`,
          details: { mirror_sequence: seq, primary_sequence: primary.catalogSequence },
        });
      }
    }

    return {
      url: mirrorUrl,
      reachable: true,
      catalog_dir: catDir,
      catalog_sequence: seq,
      catalog_sha256: catSha,
      signature_valid: true,
      ...(mirrorRevocationsSha ? { revocations_sha256: mirrorRevocationsSha } : {}),
      ...(mirrorRevocationsSequence !== undefined ? { revocations_sequence: mirrorRevocationsSequence } : {}),
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "warning",
      endpoint: mirrorUrl,
      message: `Mirror check failed: ${msg}`,
    });
    return { url: mirrorUrl, reachable: false, error: msg };
  }
}

/**
 * Run a single fail-closed transparency witness check, append a hash-chained
 * observation to `witness-log.jsonl`, and optionally dispatch SSRF-guarded
 * webhook alerts.
 */
async function dispatchWebhook(
  validatedWebhook: URL,
  fetchFn: typeof fetch,
  timeoutMs: number,
  payload: Record<string, unknown>,
): Promise<{ dispatched: boolean; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchFn(validatedWebhook.toString(), {
      method: "POST",
      redirect: "error",
      signal: controller.signal,
      headers: {
        "content-type": "application/json",
        "user-agent": "justfixit-witness-node/0.1",
      },
      body: JSON.stringify(payload),
    });
    return resp.ok ? { dispatched: true } : { dispatched: false, error: `Webhook returned HTTP ${resp.status}` };
  } catch (err) {
    return { dispatched: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}

export async function runWitnessCheck(options: WitnessCheckOptions): Promise<WitnessCheckResult> {
  const allowInsecure = options.allowInsecureLocalhost === true;
  const primaryUrl = validateSafeUrl(options.primaryUrl, allowInsecure).toString().replace(/\/+$/, "");
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const nowMs = options.nowMs ?? Date.now();
  const fetchFn = options.fetchImpl ?? fetch;

  // Validate webhook URL up front (SSRF guard) if configured.
  let validatedWebhook: URL | null = null;
  if (options.webhookUrl) {
    validatedWebhook = await validateWebhookUrl(options.webhookUrl, {
      allowInsecureLocalhost: allowInsecure,
      lookupFn: options.lookupFn,
    });
  }

  const failClosed = async (err: unknown, prefix: string): Promise<never> => {
    const message = `${prefix}: ${err instanceof Error ? err.message : String(err)}`;
    if (validatedWebhook) {
      await dispatchWebhook(validatedWebhook, fetchFn, timeoutMs, {
        schema_version: 1,
        source: "@justfixit/witness-node",
        checked_at: new Date(nowMs).toISOString(),
        primary_url: primaryUrl,
        alerts: [{ code: "LOG_INTEGRITY_FAILURE", severity: "critical", endpoint: options.logPath, message }],
      });
    }
    throw err instanceof Error ? err : new Error(String(err));
  };

  try {
    return await withWitnessLogLock(options.logPath, () =>
      runWitnessCheckLocked(options, primaryUrl, validatedWebhook, failClosed),
    );
  } catch (err) {
    if (err instanceof WitnessLogIntegrityError && /locked by another/.test(err.message)) {
      return failClosed(err, "Could not acquire witness log lock");
    }
    throw err;
  }
}

async function runWitnessCheckLocked(
  options: WitnessCheckOptions,
  primaryUrl: string,
  validatedWebhook: URL | null,
  failClosed: (err: unknown, prefix: string) => Promise<never>,
): Promise<WitnessCheckResult> {
  const allowInsecure = options.allowInsecureLocalhost === true;
  const manifestAliasUrl = options.manifestAliasUrl
    ? validateSafeUrl(options.manifestAliasUrl, allowInsecure).toString()
    : undefined;
  const mirrorUrls = (options.mirrorUrls ?? [])
    .map((u) => u.trim())
    .filter(Boolean)
    .map((u) => validateSafeUrl(u, allowInsecure).toString().replace(/\/+$/, ""));
  const pubKeyHex = (options.trustedPublicKeyHex ?? OFFICIAL_PUBLIC_KEY_HEX).trim();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const nowMs = options.nowMs ?? Date.now();
  const expiryWarnDays = options.expiryWarnDays ?? DEFAULT_EXPIRY_WARN_DAYS;
  const fetchFn = options.fetchImpl ?? fetch;

  // Fail closed if existing log chain is tampered.
  const logState = verifyWitnessLogChain(options.logPath);
  if (!logState.valid) {
    return failClosed(
      new Error(`Existing witness log failed integrity verification: ${logState.error}`),
      "Witness log failed integrity verification",
    );
  }

  const alerts: WitnessAlert[] = [];
  const baseline = revocationsBaseline(logState.entries);
  const revocationsRecorded = baseline.maxSequence > 0 || hadVerifiedRevocations(logState.entries);
  let primary: EndpointSnapshot = {};
  try {
    primary = await inspectPrimaryEndpoint(
      primaryUrl,
      pubKeyHex,
      fetchFn,
      timeoutMs,
      nowMs,
      expiryWarnDays,
      logState.maxSequence,
      revocationsRecorded,
      alerts,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    alerts.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "critical",
      endpoint: primaryUrl,
      message: `Primary check failed: ${msg}`,
    });
  }

  // Historical rollback & equivocation checks against prior verified chain.
  if (primary.signatureValid === true && primary.catalogSequence !== undefined && primary.catalogSequence > 0) {
    if (logState.maxSequence > 0 && primary.catalogSequence < logState.maxSequence) {
      alerts.push({
        code: "ROLLBACK_DETECTED",
        severity: "critical",
        endpoint: primaryUrl,
        message: `Catalog sequence rollback detected: observed ${primary.catalogSequence} < previous max ${logState.maxSequence}`,
        details: { observed: primary.catalogSequence, previous_max: logState.maxSequence },
      });
    }
    const priorHashes = logState.seenBySequence.get(primary.catalogSequence);
    if (
      priorHashes &&
      primary.catalogSha256 &&
      !priorHashes.has(primary.catalogSha256.toLowerCase())
    ) {
      alerts.push({
        code: "EQUIVOCATION_SAME_SEQUENCE",
        severity: "critical",
        endpoint: primaryUrl,
        message: `Equivocation detected at sequence ${primary.catalogSequence}: new hash ${primary.catalogSha256} differs from previously recorded hash(es)`,
        details: {
          sequence: primary.catalogSequence,
          observed_sha256: primary.catalogSha256,
          previous_sha256s: Array.from(priorHashes),
        },
      });
    }
  }

  if (primary.revocationsSha256) {
    checkRevocationsHistory(
      primaryUrl,
      primary.revocationsSequence,
      primary.revocationsSha256,
      baseline,
      true,
      alerts,
    );
  }
  if (primary.revocationsFailure && revocationsRecorded) {
    alerts.push({
      code: "REVOCATIONS_WITHHELD",
      severity: "critical",
      endpoint: primaryUrl,
      message: `Signed revocations are no longer served for ${String(primary.catalogDir)} although an earlier verified entry recorded them: ${primary.revocationsFailure}`,
    });
  }
  if (primary.hasPointer === false && lastRecordedPointerState(logState.entries) === true) {
    alerts.push({
      code: "POINTER_WITHHELD",
      severity: "warning",
      endpoint: primaryUrl,
      message: "pointer.json is no longer served although the previous recorded check verified it",
    });
  }

  let aliasInfo: { manifestSha256?: string; catalogDir?: string; catalogSha256?: string } = {};
  if (manifestAliasUrl) {
    aliasInfo = await inspectManifestAlias(manifestAliasUrl, primary, fetchFn, timeoutMs, alerts);
  }

  const mirrorObservations: MirrorObservation[] = [];
  for (const mUrl of mirrorUrls) {
    const obs = await inspectMirror(
      mUrl,
      pubKeyHex,
      primary,
      fetchFn,
      timeoutMs,
      nowMs,
      expiryWarnDays,
      logState.maxSequence,
      logState.seenBySequence,
      baseline,
      alerts,
    );
    mirrorObservations.push(obs);
  }

  // Lists already below the logged baseline were reported above.
  const newestMirrorList = Math.max(0, ...mirrorObservations.map((m) => m.revocations_sequence ?? 0));
  if (
    primary.revocationsSequence !== undefined &&
    primary.revocationsSequence >= baseline.maxSequence &&
    primary.revocationsSequence < newestMirrorList
  ) {
    alerts.push({
      code: "REVOCATIONS_ROLLBACK",
      severity: "critical",
      endpoint: primaryUrl,
      message: `revocations.json sequence ${primary.revocationsSequence} is older than the verified list ${newestMirrorList} served by a mirror`,
      details: { observed: primary.revocationsSequence, mirror_max: newestMirrorList },
    });
  }

  let entry: WitnessLogEntry | undefined;
  let appendError: unknown;
  try {
    entry = appendWitnessLogEntry(
    options.logPath,
    {
      nextSeq: logState.entries.length + 1,
      prevHash: logState.lastEntryHash,
    },
    {
      checked_at: new Date(nowMs).toISOString(),
      primary_url: primaryUrl,
      ...(manifestAliasUrl ? { manifest_alias_url: manifestAliasUrl } : {}),
      trusted_public_key_hex: pubKeyHex,
      ...(primary.catalogDir ? { catalog_dir: primary.catalogDir } : {}),
      ...(primary.catalogSequence !== undefined ? { catalog_sequence: primary.catalogSequence } : {}),
      ...(primary.catalogSha256 ? { catalog_sha256: primary.catalogSha256 } : {}),
      ...(primary.signatureValid !== undefined ? { catalog_signature_valid: primary.signatureValid } : {}),
      ...(primary.catalogExpiresAt ? { catalog_expires_at: primary.catalogExpiresAt } : {}),
      ...(primary.packageCount !== undefined ? { package_count: primary.packageCount } : {}),
      ...(primary.hasRevocations !== undefined ? { has_revocations: primary.hasRevocations } : {}),
      ...(primary.hasPointer !== undefined ? { has_pointer: primary.hasPointer } : {}),
      ...(primary.revocationsSha256 ? { revocations_sha256: primary.revocationsSha256 } : {}),
      ...(primary.revocationsSequence !== undefined ? { revocations_sequence: primary.revocationsSequence } : {}),
      ...(aliasInfo.manifestSha256 ? { alias_manifest_sha256: aliasInfo.manifestSha256 } : {}),
      ...(aliasInfo.catalogDir ? { alias_catalog_dir: aliasInfo.catalogDir } : {}),
      ...(aliasInfo.catalogSha256 ? { alias_catalog_sha256: aliasInfo.catalogSha256 } : {}),
      mirrors: mirrorObservations,
      alerts,
    },
  );
  } catch (err) {
    appendError = err;
    alerts.push({
      code: "LOG_INTEGRITY_FAILURE",
      severity: "critical",
      endpoint: options.logPath,
      message: `Could not append to witness log: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  const hasCriticalAlert = alerts.some((a) => a.severity === "critical");
  const shouldDispatchWebhook =
    validatedWebhook !== null &&
    (hasCriticalAlert || (options.webhookOnWarning === true && alerts.length > 0));

  let webhookDispatched = false;
  let webhookError: string | undefined;
  if (shouldDispatchWebhook && validatedWebhook) {
    const res = await dispatchWebhook(validatedWebhook, fetchFn, timeoutMs, {
      schema_version: 1,
      source: "@justfixit/witness-node",
      checked_at: entry?.checked_at ?? new Date(nowMs).toISOString(),
      log_seq: entry?.seq,
      entry_hash: entry?.entry_hash,
      primary_url: primaryUrl,
      catalog_dir: primary.catalogDir,
      catalog_sequence: primary.catalogSequence,
      catalog_sha256: primary.catalogSha256,
      alerts,
    });
    webhookDispatched = res.dispatched;
    webhookError = res.error;
  }

  if (appendError || !entry) {
    throw appendError instanceof Error ? appendError : new Error(String(appendError));
  }

  return {
    entry,
    alerts,
    hasCriticalAlert,
    webhookDispatched,
    ...(webhookError ? { webhookError } : {}),
  };
}
