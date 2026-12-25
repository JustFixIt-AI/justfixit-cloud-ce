/**
 * Verify-before-promote atomic syncer for `@justfixit/mirror-node` (ADR-029).
 *
 * Pulls manifest/pointer, signed catalog, optional signed revocations,
 * packages, and optional signature packs from the authoritative upstream CDN.
 * Verifies every signature, digest, monotonic `sequence`, and `expires_at`
 * BEFORE promoting anything to `catalog/current` or `mirror-status.json`.
 * If any check fails, the previous verified snapshot remains untouched.
 */

import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  unlinkSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import {
  OFFICIAL_PUBLIC_KEY_HEX,
  assertManifestFresh,
  assertManifestMatchesCatalog,
  extractCatalogDirFromUrl,
  isNotExpired,
  isSafeCatalogDirName,
  isSafePackSegment,
  isSafePackageId,
  isSafeVersion,
  isValidBaseUrl,
  parseManifestCatalog,
  sha256Hex,
  verifyCatalogSignature,
  verifyManifestSignature,
  verifyPackageDigest,
  verifyPointerSignature,
  verifyRevocationsSignature,
} from "./verify.js";

const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024; // 16 MiB
const DEFAULT_CONCURRENCY = 8;
const DEFAULT_TIMEOUT_MS = 30_000;

export interface MirrorStatus {
  schema_version: 1;
  upstream_base_url: string;
  trusted_public_key_hex: string;
  active_catalog_dir: string;
  catalog_sha256: string;
  catalog_sequence: number;
  catalog_expires_at: string;
  package_count: number;
  signature_pack_count: number;
  has_revocations: boolean;
  /** Anti-rollback watermark of the last verified revocations.json; survives generation loss. */
  revocations_sequence?: number;
  revocations_sha256?: string;
  has_pointer?: boolean;
  /** Set only when the served manifest.json was signature-verified; the server refuses any other manifest. */
  manifest_sha256?: string;
  /** Anti-rollback watermark of the last signed manifest; kept while upstream serves an unsigned one. */
  manifest_sequence?: number;
  last_sync_at: string;
  packages_downloaded: number;
  packages_reused: number;
  bytes_downloaded: number;
}

export interface SyncMirrorOptions {
  upstreamBaseUrl: string;
  dataDir: string;
  trustedPublicKeyHex?: string;
  allowInsecureLocalhost?: boolean;
  concurrency?: number;
  timeoutMs?: number;
  nowMs?: number;
  fetchImpl?: typeof fetch;
}

interface CatalogVersionEntry {
  hash?: string;
  size_kb?: number;
}

interface CatalogEntry {
  latest?: string;
  versions?: Record<string, CatalogVersionEntry>;
}

interface SignaturePackEntry {
  version?: string;
  hash?: string;
}

interface CatalogDocument {
  version: number;
  updated_at?: string;
  sequence?: number;
  expires_at?: string;
  packages?: Record<string, CatalogEntry>;
  signature_packs?: Record<string, SignaturePackEntry>;
}

interface PointerDocument {
  catalog_base_url?: string;
  sequence?: number;
  expires_at?: string;
}

function writeAtomic(targetPath: string, data: Buffer | string): void {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  try {
    writeFileSync(tmpPath, data);
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    throw err;
  }
}

async function fetchBounded(
  url: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  maxBytes: number = MAX_ARTIFACT_BYTES,
): Promise<{ status: number; body: Buffer }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchFn(url, {
      method: "GET",
      redirect: "error",
      signal: controller.signal,
      headers: { "user-agent": "justfixit-mirror-node/0.1" },
    });
    if (resp.status === 404) {
      return { status: 404, body: Buffer.alloc(0) };
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} fetching ${url}`);
    }
    const contentLen = Number(resp.headers.get("content-length") ?? "0");
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      throw new Error(`Upstream response exceeded ${maxBytes} byte cap for ${url}`);
    }
    const reader = resp.body?.getReader();
    if (!reader) {
      const ab = await resp.arrayBuffer();
      if (ab.byteLength > maxBytes) {
        throw new Error(`Upstream response exceeded ${maxBytes} byte cap for ${url}`);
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
        throw new Error(`Upstream response exceeded ${maxBytes} byte cap for ${url}`);
      }
      chunks.push(value);
    }
    return { status: resp.status, body: Buffer.concat(chunks, total) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Hybrid PQC v2 signatures cannot be cryptographically verified by this zero-dependency
 * node; they are relayed opaquely (clients verify them) after a structural sanity check
 * so a malformed upstream sidecar is never persisted.
 */
function assertOpaqueJsonSidecar(name: string, body: Buffer): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8"));
  } catch {
    throw new Error(`${name} is not valid JSON (fail-closed)`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${name} must be a JSON object (fail-closed)`);
  }
}

function readPreviousStatus(dataDir: string): MirrorStatus | null {
  const statusPath = join(dataDir, "mirror-status.json");
  if (!existsSync(statusPath)) return null;
  let parsed: MirrorStatus;
  try {
    parsed = JSON.parse(readFileSync(statusPath, "utf8")) as MirrorStatus;
  } catch {
    throw new Error(
      "mirror-status.json is corrupt; refusing to reset the anti-rollback watermark (inspect and remove it manually)",
    );
  }
  if (!Number.isSafeInteger(parsed.catalog_sequence) || parsed.catalog_sequence < 1) {
    throw new Error(
      "mirror-status.json has an invalid catalog_sequence; refusing to reset the anti-rollback watermark (inspect and remove it manually)",
    );
  }
  if (
    parsed.revocations_sequence !== undefined &&
    (!Number.isSafeInteger(parsed.revocations_sequence) || parsed.revocations_sequence < 1)
  ) {
    throw new Error(
      "mirror-status.json has an invalid revocations_sequence; refusing to reset the anti-rollback watermark (inspect and remove it manually)",
    );
  }
  if (
    parsed.revocations_sha256 !== undefined &&
    (typeof parsed.revocations_sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(parsed.revocations_sha256))
  ) {
    throw new Error(
      "mirror-status.json has an invalid revocations_sha256; refusing to reset the anti-rollback watermark (inspect and remove it manually)",
    );
  }
  return parsed;
}

function swapCurrentSymlink(dataDir: string, generationName: string): void {
  const catalogDir = join(dataDir, "catalog");
  const currentPath = join(catalogDir, "current");
  const tmpLink = `${currentPath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  symlinkSync(join("generations", generationName), tmpLink, "dir");
  try {
    // Windows cannot rename over an existing directory link, so it is removed first there.
    if (existsSync(currentPath) && (process.platform === "win32" || !lstatSync(currentPath).isSymbolicLink())) {
      rmSync(currentPath, { recursive: true, force: true });
    }
    renameSync(tmpLink, currentPath);
  } catch (err) {
    rmSync(tmpLink, { force: true });
    throw err;
  }
}

function pruneOldGenerations(dataDir: string, keep: ReadonlySet<string>, keepReleases: ReadonlySet<string>): void {
  try {
    const gensDir = join(dataDir, "catalog", "generations");
    for (const name of readdirSync(gensDir)) {
      if (!keep.has(name)) rmSync(join(gensDir, name), { recursive: true, force: true });
    }
    const relDir = join(dataDir, "releases");
    for (const name of readdirSync(relDir)) {
      if (isSafeCatalogDirName(name) && !keepReleases.has(name)) {
        rmSync(join(relDir, name), { recursive: true, force: true });
      }
    }
  } catch {
    // pruning is best-effort; never fail a verified sync
  }
}

async function runPool<T>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<void>,
): Promise<void> {
  let cursor = 0;
  const n = Math.max(1, Math.min(concurrency, items.length || 1));
  const runners = Array.from({ length: n }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      await worker(items[idx]);
    }
  });
  await Promise.all(runners);
}

function revocationsSequence(bytes: Buffer, label: string): number {
  const { sequence } = JSON.parse(bytes.toString("utf8")) as { sequence?: unknown };
  if (!Number.isSafeInteger(sequence) || (sequence as number) < 1) {
    throw new Error(`Invalid or missing revocations sequence in ${label}`);
  }
  return sequence as number;
}

/** Same rule as the agent: a lower sequence is a rollback; an equal sequence must be byte-identical. */
function assertRevocationsNotRolledBack(
  next: Buffer,
  servedPath: string,
  previous: MirrorStatus | null,
): { sequence: number; sha256: string } {
  const nextSeq = revocationsSequence(next, "upstream revocations.json");
  const nextSha = sha256Hex(next);
  if (previous?.revocations_sequence !== undefined) {
    if (nextSeq < previous.revocations_sequence) {
      throw new Error(
        `Revocations rollback rejected: received sequence ${nextSeq} < previous ${previous.revocations_sequence}`,
      );
    }
    if (
      nextSeq === previous.revocations_sequence &&
      previous.revocations_sha256 &&
      nextSha !== previous.revocations_sha256.toLowerCase()
    ) {
      throw new Error(
        `Revocations changed without a new sequence (${nextSeq}); refusing to replace the previously verified list`,
      );
    }
  }
  if (existsSync(servedPath)) {
    const served = readFileSync(servedPath);
    const servedSeq = revocationsSequence(served, "the served revocations.json");
    if (nextSeq < servedSeq) {
      throw new Error(`Revocations rollback rejected: received sequence ${nextSeq} < served ${servedSeq}`);
    }
    if (nextSeq === servedSeq && !next.equals(served)) {
      throw new Error(`Revocations changed without a new sequence (${nextSeq}); refusing to replace the served list`);
    }
  }
  return { sequence: nextSeq, sha256: nextSha };
}

/**
 * Perform a single fail-closed, verify-before-promote mirror sync.
 */
export async function syncMirrorOnce(options: SyncMirrorOptions): Promise<MirrorStatus> {
  const upstream = options.upstreamBaseUrl.trim().replace(/\/+$/, "");
  const pubKeyHex = (options.trustedPublicKeyHex ?? OFFICIAL_PUBLIC_KEY_HEX).trim();
  const allowInsecure = options.allowInsecureLocalhost === true;
  const concurrency = options.concurrency ?? DEFAULT_CONCURRENCY;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const nowMs = options.nowMs ?? Date.now();
  const fetchFn = options.fetchImpl ?? fetch;
  const dataDir = resolve(options.dataDir);

  if (!isValidBaseUrl(upstream, allowInsecure)) {
    throw new Error(`Invalid or insecure upstream URL: ${upstream}`);
  }

  mkdirSync(dataDir, { recursive: true });
  const previous = readPreviousStatus(dataDir);
  const previousSeq = previous?.catalog_sequence ?? 0;
  let bytesDownloaded = 0;

  // 1. Discover active immutable catalog dir from optional signed pointer or manifest.json.
  let manifestBytes: Buffer | null = null;
  let manifestSigBytes: Buffer | null = null;
  let manifestSequence = previous?.manifest_sequence ?? 0;
  let expectedCatalogSha256: string | null = null;
  let activeCatalogDir: string | null = null;

  let pointerBytes: Buffer | null = null;
  let pointerSigBytes: Buffer | null = null;
  let pointerSequence: number | null = null;
  {
    const ptrRes = await fetchBounded(`${upstream}/catalog/current/pointer.json`, fetchFn, timeoutMs, 64 * 1024);
    if (ptrRes.status === 200) {
      const ptrSigRes = await fetchBounded(
        `${upstream}/catalog/current/pointer.json.sig`,
        fetchFn,
        timeoutMs,
        1024,
      );
      if (ptrSigRes.status !== 200) {
        throw new Error("Upstream served pointer.json without pointer.json.sig (fail-closed)");
      }
      if (!verifyPointerSignature(ptrRes.body, ptrSigRes.body.toString("utf8"), pubKeyHex)) {
        throw new Error("Catalog pointer Ed25519 signature verification FAILED");
      }
      const ptr = JSON.parse(ptrRes.body.toString("utf8")) as PointerDocument;
      if (!isNotExpired(ptr.expires_at, nowMs)) {
        throw new Error(`Catalog pointer expired at ${String(ptr.expires_at)}`);
      }
      if (typeof ptr.sequence !== "number" || !Number.isSafeInteger(ptr.sequence) || ptr.sequence <= 0) {
        throw new Error(`Catalog pointer has an invalid sequence: ${String(ptr.sequence)}`);
      }
      if (ptr.sequence < previousSeq) {
        throw new Error(
          `Catalog pointer rollback rejected: sequence ${ptr.sequence} < ${previousSeq}`,
        );
      }
      if (typeof ptr.catalog_base_url !== "string" || !ptr.catalog_base_url.trim()) {
        throw new Error("Catalog pointer is missing a valid catalog_base_url (fail-closed)");
      }
      activeCatalogDir = extractCatalogDirFromUrl(`${ptr.catalog_base_url.trim().replace(/\/+$/, "")}/catalog.json`);
      if (!activeCatalogDir) {
        throw new Error(`Catalog pointer has an invalid catalog_base_url: ${ptr.catalog_base_url} (fail-closed)`);
      }
      pointerSequence = ptr.sequence;
      pointerBytes = ptrRes.body;
      pointerSigBytes = ptrSigRes.body;
      bytesDownloaded += ptrRes.body.length + ptrSigRes.body.length;
    } else if (ptrRes.status !== 404) {
      throw new Error(`pointer.json fetch returned HTTP ${ptrRes.status} (fail-closed)`);
    }
  }
  const hadPointer = Boolean(previous?.has_pointer) || existsSync(join(dataDir, "catalog", "current", "pointer.json"));
  if (!pointerBytes && hadPointer) {
    throw new Error("pointer.json disappeared upstream after a previous sync had one (fail-closed)");
  }

  const manifestRes = await fetchBounded(`${upstream}/manifest.json`, fetchFn, timeoutMs, 1024 * 1024);
  if (manifestRes.status === 200) {
    bytesDownloaded += manifestRes.body.length;
    const mSigRes = await fetchBounded(`${upstream}/manifest.json.sig`, fetchFn, timeoutMs, 1024);
    if (mSigRes.status === 200) {
      if (!verifyManifestSignature(manifestRes.body, mSigRes.body.toString("utf8"), pubKeyHex)) {
        throw new Error("manifest.json Ed25519 signature verification FAILED");
      }
      manifestBytes = manifestRes.body;
      manifestSigBytes = mSigRes.body;
      bytesDownloaded += mSigRes.body.length;
    } else {
      console.warn(
        `[mirror-sync] WARNING: ${upstream}/manifest.json has no manifest.json.sig; it is unverified and will not be served by this mirror`,
      );
    }
    // Without a pointer the manifest, even an unsigned one, is a discovery hint; the catalog it names is still verified below.
    if (!activeCatalogDir) {
      const catInfo = parseManifestCatalog(manifestRes.body);
      if (catInfo?.url) {
        activeCatalogDir = extractCatalogDirFromUrl(catInfo.url);
      }
      if (typeof catInfo?.sha256 === "string" && /^[0-9a-f]{64}$/i.test(catInfo.sha256)) {
        expectedCatalogSha256 = catInfo.sha256.toLowerCase();
      }
    }
  }

  if (!activeCatalogDir) {
    throw new Error("Could not discover active catalog directory from upstream pointer.json or manifest.json");
  }

  const releaseRelBase = `releases/${activeCatalogDir}`;
  const releaseUpstream = `${upstream}/${releaseRelBase}`;
  const releaseDiskDir = join(dataDir, releaseRelBase);

  // 2. Fetch & cryptographically verify catalog.json + catalog.json.sig.
  const catRes = await fetchBounded(`${releaseUpstream}/catalog.json`, fetchFn, timeoutMs);
  if (catRes.status !== 200) {
    throw new Error(`Upstream catalog.json returned HTTP ${catRes.status} at ${releaseUpstream}`);
  }
  const catSigRes = await fetchBounded(`${releaseUpstream}/catalog.json.sig`, fetchFn, timeoutMs, 1024);
  if (catSigRes.status !== 200) {
    throw new Error(`Missing catalog.json.sig at ${releaseUpstream} (fail-closed)`);
  }
  bytesDownloaded += catRes.body.length + catSigRes.body.length;

  const actualCatSha256 = sha256Hex(catRes.body);
  if (expectedCatalogSha256 && actualCatSha256 !== expectedCatalogSha256) {
    throw new Error(
      `catalog.json SHA-256 mismatch vs manifest: expected ${expectedCatalogSha256}, got ${actualCatSha256}`,
    );
  }
  if (!verifyCatalogSignature(catRes.body, catSigRes.body.toString("utf8"), pubKeyHex)) {
    throw new Error("catalog.json Ed25519 signature verification FAILED");
  }

  const catalog = JSON.parse(catRes.body.toString("utf8")) as CatalogDocument;
  const sequence = typeof catalog.sequence === "number" ? catalog.sequence : 0;
  if (!Number.isSafeInteger(sequence) || sequence <= 0) {
    throw new Error(`Invalid or missing catalog sequence: ${String(catalog.sequence)}`);
  }
  if (sequence < previousSeq) {
    throw new Error(`Catalog rollback rejected: received sequence ${sequence} < previous ${previousSeq}`);
  }
  if (previous && sequence === previousSeq && actualCatSha256 !== previous.catalog_sha256) {
    throw new Error(
      `Catalog equivocation rejected: Catalog changed without a new sequence (${sequence}): received sha256 ${actualCatSha256}, previously verified ${previous.catalog_sha256}`,
    );
  }
  if (pointerSequence !== null && sequence !== pointerSequence) {
    throw new Error(
      `Catalog sequence ${sequence} does not match the verified pointer sequence ${pointerSequence} (pointer sequence binding)`,
    );
  }
  if (!isNotExpired(catalog.expires_at, nowMs)) {
    throw new Error(`Catalog expired at ${String(catalog.expires_at)}`);
  }
  if (manifestBytes) {
    manifestSequence = assertManifestFresh(manifestBytes, manifestSequence, nowMs);
    assertManifestMatchesCatalog(
      manifestBytes,
      { catalogDir: activeCatalogDir, sequence, sha256: actualCatSha256 },
      allowInsecure,
    );
  }

  // Optional Hybrid PQC v2 catalog signature sidecar.
  let catSigV2Bytes: Buffer | null = null;
  const catSigV2Res = await fetchBounded(`${releaseUpstream}/catalog.json.sig.v2`, fetchFn, timeoutMs, 32 * 1024);
  if (catSigV2Res.status === 200) {
    assertOpaqueJsonSidecar("catalog.json.sig.v2", catSigV2Res.body);
    catSigV2Bytes = catSigV2Res.body;
    bytesDownloaded += catSigV2Res.body.length;
  }

  // 3. Optional revocations.json (if present, signature MUST verify).
  let revBytes: Buffer | null = null;
  let revSigBytes: Buffer | null = null;
  let revocationsMeta: { sequence: number; sha256: string } | null = null;
  const revRes = await fetchBounded(`${releaseUpstream}/revocations.json`, fetchFn, timeoutMs);
  if (revRes.status === 200) {
    const revSigRes = await fetchBounded(`${releaseUpstream}/revocations.json.sig`, fetchFn, timeoutMs, 1024);
    if (revSigRes.status !== 200) {
      throw new Error("revocations.json served without revocations.json.sig (fail-closed)");
    }
    if (!verifyRevocationsSignature(revRes.body, revSigRes.body.toString("utf8"), pubKeyHex)) {
      throw new Error("revocations.json Ed25519 signature verification FAILED");
    }
    revocationsMeta = assertRevocationsNotRolledBack(
      revRes.body,
      join(dataDir, "catalog", "current", "revocations.json"),
      previous,
    );
    revBytes = revRes.body;
    revSigBytes = revSigRes.body;
    bytesDownloaded += revRes.body.length + revSigRes.body.length;
  } else if (revRes.status !== 404) {
    throw new Error(`revocations.json fetch returned HTTP ${revRes.status} (fail-closed)`);
  }
  const hadRevocations =
    Boolean(previous?.has_revocations) ||
    previous?.revocations_sequence !== undefined ||
    existsSync(join(dataDir, "catalog", "current", "revocations.json"));
  if (!revBytes && hadRevocations) {
    throw new Error("revocations.json disappeared upstream after a previous sync had one (fail-closed)");
  }

  // 4. Download & digest-verify every package version in the catalog (skip already-verified files).
  const packageTasks: Array<{ id: string; version: string; hash: string }> = [];
  const packagesObj = catalog.packages ?? {};
  for (const [pkgId, entry] of Object.entries(packagesObj)) {
    if (!isSafePackageId(pkgId)) {
      throw new Error(`Unsafe package_id in verified catalog: ${pkgId}`);
    }
    const versions = entry.versions ?? {};
    for (const [ver, meta] of Object.entries(versions)) {
      if (!isSafeVersion(ver)) {
        throw new Error(`Unsafe version in verified catalog: ${pkgId}@${ver}`);
      }
      if (typeof meta.hash !== "string" || !meta.hash.trim()) {
        throw new Error(`Missing digest for ${pkgId}@${ver}`);
      }
      packageTasks.push({ id: pkgId, version: ver, hash: meta.hash });
    }
  }

  let packagesDownloaded = 0;
  let packagesReused = 0;

  await runPool(packageTasks, concurrency, async (task) => {
    const destPath = join(releaseDiskDir, "packages", task.id, `${task.version}.jfx`);
    if (existsSync(destPath)) {
      const existing = readFileSync(destPath);
      if (verifyPackageDigest(existing, task.hash)) {
        packagesReused += 1;
        return;
      }
    }
    const pkgRes = await fetchBounded(
      `${releaseUpstream}/packages/${encodeURIComponent(task.id)}/${encodeURIComponent(task.version)}.jfx`,
      fetchFn,
      timeoutMs,
    );
    if (pkgRes.status !== 200) {
      throw new Error(`Missing package ${task.id}@${task.version} (HTTP ${pkgRes.status})`);
    }
    if (!verifyPackageDigest(pkgRes.body, task.hash)) {
      throw new Error(`Package digest mismatch for ${task.id}@${task.version} (expected ${task.hash})`);
    }
    writeAtomic(destPath, pkgRes.body);
    packagesDownloaded += 1;
    bytesDownloaded += pkgRes.body.length;
  });

  // 5. Optional signature packs.
  const sigPacksObj = catalog.signature_packs ?? {};
  const packTasks: Array<{ packId: string; version: string; hash: string }> = [];
  for (const [packId, entry] of Object.entries(sigPacksObj)) {
    if (
      !isSafePackSegment(packId) ||
      typeof entry.version !== "string" ||
      !isSafePackSegment(entry.version) ||
      typeof entry.hash !== "string"
    ) {
      throw new Error(`Invalid signature pack entry: ${packId}`);
    }
    packTasks.push({ packId, version: entry.version, hash: entry.hash });
  }

  await runPool(packTasks, concurrency, async (task) => {
    const destPath = join(releaseDiskDir, "signature-packs", task.packId, `${task.version}.jfxsig.gz`);
    if (existsSync(destPath) && verifyPackageDigest(readFileSync(destPath), task.hash)) {
      return;
    }
    const res = await fetchBounded(
      `${releaseUpstream}/signature-packs/${task.packId}/${task.version}.jfxsig.gz`,
      fetchFn,
      timeoutMs,
    );
    if (res.status !== 200 || !verifyPackageDigest(res.body, task.hash)) {
      throw new Error(`Signature pack ${task.packId}@${task.version} failed download/hash check`);
    }
    writeAtomic(destPath, res.body);
    bytesDownloaded += res.body.length;
  });

  // 6. All cryptographic & integrity checks passed — promote atomically.
  writeAtomic(join(releaseDiskDir, "catalog.json"), catRes.body);
  writeAtomic(join(releaseDiskDir, "catalog.json.sig"), catSigRes.body);
  if (catSigV2Bytes) writeAtomic(join(releaseDiskDir, "catalog.json.sig.v2"), catSigV2Bytes);
  if (revBytes && revSigBytes) {
    writeAtomic(join(releaseDiskDir, "revocations.json"), revBytes);
    writeAtomic(join(releaseDiskDir, "revocations.json.sig"), revSigBytes);
  }

  const generationName = `gen-${sequence}-${nowMs}-${randomBytes(4).toString("hex")}`;
  const genDir = join(dataDir, "catalog", "generations", generationName);
  writeAtomic(join(genDir, "catalog.json"), catRes.body);
  writeAtomic(join(genDir, "catalog.json.sig"), catSigRes.body);
  if (catSigV2Bytes) writeAtomic(join(genDir, "catalog.json.sig.v2"), catSigV2Bytes);
  if (revBytes && revSigBytes) {
    writeAtomic(join(genDir, "revocations.json"), revBytes);
    writeAtomic(join(genDir, "revocations.json.sig"), revSigBytes);
  }
  if (pointerBytes && pointerSigBytes) {
    writeAtomic(join(genDir, "pointer.json"), pointerBytes);
    writeAtomic(join(genDir, "pointer.json.sig"), pointerSigBytes);
  }
  if (manifestBytes && manifestSigBytes) {
    writeAtomic(join(genDir, "manifest.json"), manifestBytes);
    writeAtomic(join(genDir, "manifest.json.sig"), manifestSigBytes);
  }

  // Single atomic rename of the `current` symlink: readers see the old or the new generation, never a mix.
  swapCurrentSymlink(dataDir, generationName);

  const status: MirrorStatus = {
    schema_version: 1,
    upstream_base_url: upstream,
    trusted_public_key_hex: pubKeyHex,
    active_catalog_dir: activeCatalogDir,
    catalog_sha256: actualCatSha256,
    catalog_sequence: sequence,
    catalog_expires_at: String(catalog.expires_at),
    package_count: packageTasks.length,
    signature_pack_count: packTasks.length,
    has_revocations: Boolean(revBytes && revSigBytes),
    ...(revocationsMeta
      ? { revocations_sequence: revocationsMeta.sequence, revocations_sha256: revocationsMeta.sha256 }
      : previous?.revocations_sequence !== undefined
        ? {
            revocations_sequence: previous.revocations_sequence,
            ...(previous.revocations_sha256 ? { revocations_sha256: previous.revocations_sha256 } : {}),
          }
        : {}),
    has_pointer: Boolean(pointerBytes && pointerSigBytes),
    ...(manifestBytes ? { manifest_sha256: sha256Hex(manifestBytes) } : {}),
    ...(manifestSequence > 0 ? { manifest_sequence: manifestSequence } : {}),
    last_sync_at: new Date(nowMs).toISOString(),
    packages_downloaded: packagesDownloaded,
    packages_reused: packagesReused,
    bytes_downloaded: bytesDownloaded,
  };
  writeAtomic(join(dataDir, "mirror-status.json"), `${JSON.stringify(status, null, 2)}\n`);

  const keepGenerations = new Set([generationName]);
  const keepReleases = new Set([activeCatalogDir]);
  if (previous?.active_catalog_dir && isSafeCatalogDirName(previous.active_catalog_dir)) {
    keepReleases.add(previous.active_catalog_dir);
  }
  pruneOldGenerations(dataDir, keepGenerations, keepReleases);
  return status;
}
