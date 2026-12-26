/**
 * Hardened read-only HTTP mirror server for `@justfixit/mirror-node` (ADR-029).
 *
 * Serves the exact same URL layout as `https://updates.justfixit.ai` PLUS root
 * aliases (`/catalog.json`, `/catalog.json.sig`, `/revocations.json`,
 * `/packages/<id>/<ver>.jfx`) mapped to the active verified catalog so
 * `JUSTFIXIT_CATALOG_MIRRORS=https://mirror.example.org` works directly.
 */

import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { join, resolve, sep } from "node:path";
import type { MirrorStatus } from "./sync.js";
import {
  isSafeCatalogDirName,
  isSafePackSegment,
  isSafePackageId,
  isNotExpired,
  isSafeVersion,
  sha256Hex,
} from "./verify.js";

const MUTABLE_CACHE = "public, max-age=60, must-revalidate";
const IMMUTABLE_CACHE = "public, max-age=86400, immutable";
const STATUS_CACHE = "public, max-age=30";

const CURRENT_ALLOWLIST: Readonly<Record<string, string>> = {
  "pointer.json": "application/json; charset=utf-8",
  "pointer.json.sig": "text/plain; charset=utf-8",
  "catalog.json": "application/json; charset=utf-8",
  "catalog.json.sig": "text/plain; charset=utf-8",
  "catalog.json.sig.v2": "application/json; charset=utf-8",
  "catalog.json.sig.v2.json": "application/json; charset=utf-8",
  "revocations.json": "application/json; charset=utf-8",
  "revocations.json.sig": "text/plain; charset=utf-8",
  "revocations.json.sig.v2": "application/json; charset=utf-8",
  "revocations.json.sig.v2.json": "application/json; charset=utf-8",
  "freshness.json": "application/json; charset=utf-8",
  "freshness.json.sig": "text/plain; charset=utf-8",
  "freshness.json.sig.v2": "application/json; charset=utf-8",
  "freshness.json.sig.v2.json": "application/json; charset=utf-8",
};

export interface MirrorServerOptions {
  dataDir: string;
}

function sendJson(res: ServerResponse, status: number, body: unknown, cacheControl = "no-store"): void {
  const payload = Buffer.from(`${JSON.stringify(body)}\n`, "utf8");
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": payload.length,
    "Cache-Control": cacheControl,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  res.end(payload);
}

function readContainedFile(rootReal: string, candidatePath: string): Buffer | null {
  if (!existsSync(candidatePath)) return null;
  let realTarget: string;
  try {
    realTarget = realpathSync(candidatePath);
  } catch {
    return null;
  }
  const prefix = rootReal.endsWith(sep) ? rootReal : `${rootReal}${sep}`;
  if (!realTarget.startsWith(prefix)) {
    return null;
  }
  try {
    const st = statSync(realTarget);
    if (!st.isFile()) return null;
    return readFileSync(realTarget);
  } catch {
    return null;
  }
}

function serveFile(
  req: IncomingMessage,
  res: ServerResponse,
  rootReal: string,
  filePath: string,
  contentType: string,
  cacheControl: string,
): void {
  const bytes = readContainedFile(rootReal, filePath);
  if (!bytes) {
    sendJson(res, 404, { error: "Not found" });
    return;
  }
  const etag = `"${sha256Hex(bytes).slice(0, 24)}"`;
  if (req.headers["if-none-match"] === etag) {
    res.writeHead(304, {
      ETag: etag,
      "Cache-Control": cacheControl,
      "Access-Control-Allow-Origin": "*",
      "X-Content-Type-Options": "nosniff",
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
    "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  if (req.method === "HEAD") {
    res.end();
  } else {
    res.end(bytes);
  }
}

function readActiveStatus(rootReal: string): MirrorStatus | null {
  const raw = readContainedFile(rootReal, join(rootReal, "mirror-status.json"));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw.toString("utf8")) as MirrorStatus;
    if (
      typeof parsed.active_catalog_dir === "string" &&
      isSafeCatalogDirName(parsed.active_catalog_dir)
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

/** Data written by older versions may hold an unverified manifest; only one recorded by a verified sync is served. */
function hasVerifiedManifest(rootReal: string): boolean {
  const expected = readActiveStatus(rootReal)?.manifest_sha256;
  if (!expected) return false;
  const bytes = readContainedFile(rootReal, join(rootReal, "catalog", "current", "manifest.json"));
  return bytes !== null && sha256Hex(bytes) === expected;
}

function hasUnsafeRawPath(rawUrl: string): boolean {
  const lower = rawUrl.toLowerCase();
  return (
    rawUrl.includes("\0") ||
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c") ||
    lower.includes("%00") ||
    rawUrl.includes("..")
  );
}

export function createMirrorServer(options: MirrorServerOptions): Server {
  const dataDir = resolve(options.dataDir);
  const rootReal = existsSync(dataDir) ? realpathSync(dataDir) : dataDir;

  return createServer((req, res) => {
    const method = req.method ?? "GET";
    if (method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Max-Age": "86400",
      });
      res.end();
      return;
    }
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, {
        Allow: "GET, HEAD, OPTIONS",
        "Content-Type": "application/json; charset=utf-8",
      });
      res.end(JSON.stringify({ error: "Method not allowed" }));
      return;
    }

    const rawUrl = req.url ?? "/";
    if (hasUnsafeRawPath(rawUrl)) {
      sendJson(res, 400, { error: "Invalid path" });
      return;
    }

    let pathname: string;
    try {
      pathname = new URL(rawUrl, "http://localhost").pathname;
    } catch {
      sendJson(res, 400, { error: "Malformed URL" });
      return;
    }

    // 1. Health & status
    if (pathname === "/health") {
      const status = readActiveStatus(rootReal);
      if (!status) {
        sendJson(res, 503, { ok: false, error: "Initial mirror sync not completed yet" });
        return;
      }
      if (!isNotExpired(status.catalog_expires_at)) {
        sendJson(res, 503, {
          ok: false,
          error: "Active catalog has expired; mirror is stale",
          catalog_expires_at: status.catalog_expires_at,
        });
        return;
      }
      sendJson(res, 200, {
        ok: true,
        active_catalog_dir: status.active_catalog_dir,
        catalog_sequence: status.catalog_sequence,
        catalog_expires_at: status.catalog_expires_at,
        package_count: status.package_count,
        last_sync_at: status.last_sync_at,
      });
      return;
    }

    if (pathname === "/mirror-status.json") {
      serveFile(req, res, rootReal, join(rootReal, "mirror-status.json"), "application/json; charset=utf-8", STATUS_CACHE);
      return;
    }

    // 2. Manifest
    if ((pathname === "/manifest.json" || pathname === "/manifest.json.sig") && !hasVerifiedManifest(rootReal)) {
      sendJson(res, 404, { error: "Not found" });
      return;
    }
    if (pathname === "/manifest.json") {
      serveFile(req, res, rootReal, join(rootReal, "catalog", "current", "manifest.json"), "application/json; charset=utf-8", MUTABLE_CACHE);
      return;
    }
    if (pathname === "/manifest.json.sig") {
      serveFile(req, res, rootReal, join(rootReal, "catalog", "current", "manifest.json.sig"), "text/plain; charset=utf-8", MUTABLE_CACHE);
      return;
    }

    // 3. Stable /catalog/current/* allowlisted discovery directory
    if (pathname.startsWith("/catalog/current/")) {
      const file = pathname.slice("/catalog/current/".length);
      const ct = CURRENT_ALLOWLIST[file];
      if (!ct) {
        sendJson(res, 404, { error: "Not found" });
        return;
      }
      serveFile(req, res, rootReal, join(rootReal, "catalog", "current", file), ct, MUTABLE_CACHE);
      return;
    }

    // 4. Immutable /releases/catalog-v<ver>/*
    if (pathname.startsWith("/releases/")) {
      const parts = pathname.slice("/releases/".length).split("/");
      const catalogDir = parts[0] ?? "";
      if (!isSafeCatalogDirName(catalogDir)) {
        sendJson(res, 404, { error: "Not found" });
        return;
      }
      if (parts.length === 2) {
        const file = parts[1];
        const ct = CURRENT_ALLOWLIST[file];
        if (!ct) {
          sendJson(res, 404, { error: "Not found" });
          return;
        }
        serveFile(req, res, rootReal, join(rootReal, "releases", catalogDir, file), ct, IMMUTABLE_CACHE);
        return;
      }
      if (parts.length === 4 && parts[1] === "packages" && parts[3].endsWith(".jfx")) {
        const pkgId = parts[2];
        const ver = parts[3].slice(0, -".jfx".length);
        if (!isSafePackageId(pkgId) || !isSafeVersion(ver)) {
          sendJson(res, 400, { error: "Invalid package path" });
          return;
        }
        serveFile(
          req,
          res,
          rootReal,
          join(rootReal, "releases", catalogDir, "packages", pkgId, `${ver}.jfx`),
          "application/json; charset=utf-8",
          IMMUTABLE_CACHE,
        );
        return;
      }
      if (parts.length === 4 && parts[1] === "signature-packs") {
        const packId = parts[2];
        const file = parts[3];
        if (!isSafePackSegment(packId) || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.jfxsig\.gz(\.sig(\.v2)?)?$/.test(file)) {
          sendJson(res, 400, { error: "Invalid signature pack path" });
          return;
        }
        serveFile(
          req,
          res,
          rootReal,
          join(rootReal, "releases", catalogDir, "signature-packs", packId, file),
          "application/octet-stream",
          IMMUTABLE_CACHE,
        );
        return;
      }
      sendJson(res, 404, { error: "Not found" });
      return;
    }

    // 5. Root aliases mapped to the active verified catalog (compatible with JUSTFIXIT_CATALOG_MIRRORS)
    const rootAlias = pathname.startsWith("/") ? pathname.slice(1) : pathname;
    if (CURRENT_ALLOWLIST[rootAlias]) {
      serveFile(req, res, rootReal, join(rootReal, "catalog", "current", rootAlias), CURRENT_ALLOWLIST[rootAlias], MUTABLE_CACHE);
      return;
    }

    if (pathname.startsWith("/packages/")) {
      const status = readActiveStatus(rootReal);
      if (!status) {
        sendJson(res, 503, { error: "Mirror not initialized" });
        return;
      }
      const parts = pathname.slice("/packages/".length).split("/");
      if (parts.length !== 2 || !parts[1].endsWith(".jfx")) {
        sendJson(res, 400, { error: "Invalid package path" });
        return;
      }
      const pkgId = parts[0];
      const ver = parts[1].slice(0, -".jfx".length);
      if (!isSafePackageId(pkgId) || !isSafeVersion(ver)) {
        sendJson(res, 400, { error: "Invalid package path" });
        return;
      }
      serveFile(
        req,
        res,
        rootReal,
        join(rootReal, "releases", status.active_catalog_dir, "packages", pkgId, `${ver}.jfx`),
        "application/json; charset=utf-8",
        IMMUTABLE_CACHE,
      );
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });
}
