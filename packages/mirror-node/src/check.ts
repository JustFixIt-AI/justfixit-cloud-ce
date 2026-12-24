/**
 * Zero-trust mirror health verifier (`justfixit-mirror check --url <url>`).
 *
 * Independently verifies that a candidate volunteer mirror serves a valid,
 * non-expired, cryptographically signed catalog and matching sample package.
 */

import {
  OFFICIAL_PUBLIC_KEY_HEX,
  assertManifestFresh,
  assertManifestMatchesCatalog,
  isNotExpired,
  isSafeCatalogDirName,
  isSafePackageId,
  isSafeVersion,
  isValidBaseUrl,
  sha256Hex,
  verifyCatalogSignature,
  verifyManifestSignature,
  verifyPackageDigest,
} from "./verify.js";

const MAX_DOC_BYTES = 16 * 1024 * 1024;
const MAX_PACKAGE_BYTES = 16 * 1024 * 1024;

export interface CheckMirrorOptions {
  url: string;
  trustedPublicKeyHex?: string;
  allowInsecureLocalhost?: boolean;
  timeoutMs?: number;
  nowMs?: number;
  fetchImpl?: typeof fetch;
}

export interface MirrorCheckReport {
  ok: boolean;
  url: string;
  catalog_sequence?: number;
  catalog_expires_at?: string;
  catalog_sha256?: string;
  package_count?: number;
  sample_package_checked?: string;
  errors: string[];
}

export async function checkMirrorHealth(options: CheckMirrorOptions): Promise<MirrorCheckReport> {
  const baseUrl = options.url.trim().replace(/\/+$/, "");
  const pubKeyHex = (options.trustedPublicKeyHex ?? OFFICIAL_PUBLIC_KEY_HEX).trim();
  const allowInsecure = options.allowInsecureLocalhost === true;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const nowMs = options.nowMs ?? Date.now();
  const fetchFn = options.fetchImpl ?? fetch;
  const errors: string[] = [];

  if (!isValidBaseUrl(baseUrl, allowInsecure)) {
    return { ok: false, url: baseUrl, errors: [`Invalid or insecure mirror URL: ${baseUrl}`] };
  }

  async function get(path: string, maxBytes = MAX_DOC_BYTES): Promise<{ status: number; body: Buffer }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetchFn(`${baseUrl}${path}`, {
        redirect: "error",
        signal: controller.signal,
        headers: { "user-agent": "justfixit-mirror-check/0.1" },
      });
      const declared = Number(resp.headers.get("content-length") ?? "0");
      if (Number.isFinite(declared) && declared > maxBytes) {
        await resp.body?.cancel();
        throw new Error(`Mirror response for ${path} exceeds ${maxBytes} byte cap`);
      }
      const reader = resp.body?.getReader();
      if (!reader) return { status: resp.status, body: Buffer.alloc(0) };
      const chunks: Uint8Array[] = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error(`Mirror response for ${path} exceeds ${maxBytes} byte cap`);
        }
        chunks.push(value);
      }
      return { status: resp.status, body: Buffer.concat(chunks, total) };
    } finally {
      clearTimeout(timer);
    }
  }

  const report: MirrorCheckReport = { ok: false, url: baseUrl, errors };

  try {
    const catRes = await get("/catalog/current/catalog.json");
    if (catRes.status !== 200) {
      errors.push(`/catalog/current/catalog.json returned HTTP ${catRes.status}`);
      return report;
    }
    const sigRes = await get("/catalog/current/catalog.json.sig");
    if (sigRes.status !== 200) {
      errors.push(`/catalog/current/catalog.json.sig returned HTTP ${sigRes.status}`);
      return report;
    }

    if (!verifyCatalogSignature(catRes.body, sigRes.body.toString("utf8"), pubKeyHex)) {
      errors.push("catalog.json Ed25519 signature verification FAILED");
      return report;
    }

    report.catalog_sha256 = sha256Hex(catRes.body);
    const catalog = JSON.parse(catRes.body.toString("utf8")) as {
      sequence?: number;
      expires_at?: string;
      packages?: Record<string, { latest?: string; versions?: Record<string, { hash?: string }> }>;
    };

    report.catalog_sequence = catalog.sequence;
    report.catalog_expires_at = catalog.expires_at;
    if (typeof catalog.sequence !== "number" || catalog.sequence <= 0) {
      errors.push(`Invalid catalog sequence: ${String(catalog.sequence)}`);
    }
    if (!isNotExpired(catalog.expires_at, nowMs)) {
      errors.push(`Catalog expired at ${String(catalog.expires_at)}`);
    }

    const pkgIds = Object.keys(catalog.packages ?? {});
    report.package_count = pkgIds.length;
    if (pkgIds.length === 0) {
      errors.push("Catalog contains zero packages; nothing to verify");
    } else {
      const sampleId = pkgIds[0];
      const entry = catalog.packages?.[sampleId];
      const latestVer = entry?.latest;
      const expectedHash = latestVer ? entry?.versions?.[latestVer]?.hash : undefined;
      if (sampleId && latestVer && expectedHash && isSafePackageId(sampleId) && isSafeVersion(latestVer)) {
        const pkgRes = await get(`/packages/${encodeURIComponent(sampleId)}/${encodeURIComponent(latestVer)}.jfx`, MAX_PACKAGE_BYTES);
        if (pkgRes.status !== 200) {
          errors.push(`Sample package ${sampleId}@${latestVer} returned HTTP ${pkgRes.status}`);
        } else if (!verifyPackageDigest(pkgRes.body, expectedHash)) {
          errors.push(`Sample package ${sampleId}@${latestVer} digest verification FAILED`);
        } else {
          report.sample_package_checked = `${sampleId}@${latestVer}`;
        }
      } else {
        errors.push("Sample package check skipped: first catalog entry lacks a safe id, latest version, or digest");
      }
    }

    // Optional status consistency check
    let catalogDir: string | undefined;
    const statusRes = await get("/mirror-status.json");
    if (statusRes.status === 200) {
      const st = JSON.parse(statusRes.body.toString("utf8")) as {
        active_catalog_dir?: string;
        catalog_sha256?: string;
      };
      catalogDir = st.active_catalog_dir;
      if (st.catalog_sha256 && st.catalog_sha256 !== report.catalog_sha256) {
        errors.push(`mirror-status.json catalog_sha256 does not match served catalog.json`);
      }
    }

    // A manifest is optional, but a mirror must never serve one that is unverified, on any path.
    const manifestPaths = ["/manifest.json", "/catalog/current/manifest.json"];
    if (catalogDir !== undefined && isSafeCatalogDirName(catalogDir)) {
      manifestPaths.push(`/releases/${catalogDir}/manifest.json`);
    }
    for (const path of manifestPaths) {
      const manifestRes = await get(path);
      if (manifestRes.status === 404) continue;
      if (manifestRes.status !== 200) {
        errors.push(`${path} returned HTTP ${manifestRes.status}`);
        continue;
      }
      const manifestSigRes = await get(`${path}.sig`);
      if (manifestSigRes.status !== 200) {
        errors.push(`Mirror serves ${path} without a signature`);
        continue;
      }
      if (!verifyManifestSignature(manifestRes.body, manifestSigRes.body.toString("utf8"), pubKeyHex)) {
        errors.push(`${path} Ed25519 signature verification FAILED`);
        continue;
      }
      assertManifestFresh(manifestRes.body, 0, nowMs);
      const manifestDir = assertManifestMatchesCatalog(
        manifestRes.body,
        { catalogDir, sequence: catalog.sequence, sha256: report.catalog_sha256 },
        allowInsecure,
      );
      const dirCatalogRes = await get(`/releases/${manifestDir}/catalog.json`);
      if (dirCatalogRes.status !== 200 || !dirCatalogRes.body.equals(catRes.body)) {
        errors.push(`${path} names ${manifestDir}, which does not hold the verified catalog`);
      }
    }
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
  }

  report.ok = errors.length === 0;
  return report;
}
