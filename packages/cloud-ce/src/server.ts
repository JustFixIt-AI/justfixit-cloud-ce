/**
 * JustFixIt Cloud Community Edition (CE) — Self-Hostable Management Server.
 *
 * Implements the core `/api/v1/*` contract for self-hosters using:
 *   - Local static Ed25519-signed `.jfx` catalog (`catalog.json` + `packages/<id>/<ver>.jfx`)
 *   - Optional BYO Ollama (`OLLAMA_BASE_URL`, SSRF-hardened with timeout + size cap)
 *   - Single-use HMAC-SHA256 confirmation tokens (bounded map with expiry eviction)
 *   - Bounded anonymized outcome ring buffer and read-only single-tenant console (`/`)
 *
 * Security invariants:
 *   - Fails closed on `/api/v1/*` unless `apiKey` is configured (constant-time
 *     `timingSafeEqual`) OR `allowAnonymous: true` is explicitly set.
 *   - Enforces `lstatSync` + `realpathSync` containment on all static catalog reads
 *     (blocks symlink escapes and files > 32 MiB).
 *   - Blocks cloud-metadata/link-local SSRF targets and HTTP redirects on Ollama calls.
 *   - Caps JSON request bodies (1 MiB), string field lengths, symptoms count, and maps.
 */
import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { join, resolve } from "node:path";
import {
  isContainedPath,
  isSafeCatalogSegment,
  type StaticCatalog,
} from "./catalog-tools.js";

const MAX_BODY_BYTES = 1024 * 1024;
const MAX_CATALOG_FILE_BYTES = 32 * 1024 * 1024;
const MAX_OLLAMA_RESPONSE_BYTES = 256 * 1024;
const OLLAMA_TIMEOUT_MS = 30_000;
const CONFIRMATION_TTL_MS = 5 * 60 * 1000;
const MAX_CONFIRMATION_TOKENS = 5000;
const MAX_OUTCOMES = 1000;
const MAX_ID_LEN = 256;
const MAX_SYMPTOMS = 20;
const MAX_SYMPTOM_LEN = 500;

export interface CloudCeOptions {
  /** Directory containing `catalog.json` and `packages/<id>/<version>.jfx`. */
  catalogDir?: string;
  /** Shared API key required as `Authorization: Bearer <key>` on `/api/v1/*`. */
  apiKey?: string;
  /** Explicit opt-in for unauthenticated local/dev mode (default: false, fail-closed). */
  allowAnonymous?: boolean;
  /** Secret for signing single-use confirmation tokens (auto-generated random 32B if omitted). */
  confirmationSecret?: string;
  /** Optional BYO Ollama base URL (e.g. `http://127.0.0.1:11434`). */
  ollamaBaseUrl?: string;
  /** Optional BYO Ollama model name (default: `qwen3-coder:30b`). */
  ollamaModel?: string;
  /** Optional custom fetch implementation (for deterministic tests). */
  fetchImpl?: typeof fetch;
}

interface StoredOutcome {
  execution_id: string;
  fix_id: string;
  problem_id: string;
  outcome: "success" | "failure" | "partial" | "rollback";
  health_delta: number;
  execution_time_seconds: number;
  recorded_at: string;
}

interface LoadedPackageRecord {
  package_id: string;
  version: string;
  tier: "vendor" | "community" | "experimental";
  name: string;
  description: string;
  category: string;
  platform: string[];
  tags: string[];
  raw: Record<string, unknown>;
}

const BLOCKED_METADATA_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "0.0.0.0",
]);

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
    bareHost.startsWith("fe80:") ||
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
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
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

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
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

/**
 * Safely read a regular, non-symlink file strictly contained inside `rootReal`,
 * bounded to `maxBytes`. Returns `null` if missing, symlinked, escaped, or oversized.
 */
function readContainedRegularFile(
  rootReal: string,
  targetPath: string,
  maxBytes: number,
): Buffer | null {
  try {
    const lst = lstatSync(targetPath);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > maxBytes) {
      return null;
    }
    const real = realpathSync(targetPath);
    if (!isContainedPath(rootReal, real)) {
      return null;
    }
    return readFileSync(real);
  } catch {
    return null;
  }
}

function loadCatalogRecords(catalogRootReal?: string): {
  catalog: StaticCatalog | null;
  records: LoadedPackageRecord[];
} {
  if (!catalogRootReal) return { catalog: null, records: [] };
  const catalogBytes = readContainedRegularFile(
    catalogRootReal,
    join(catalogRootReal, "catalog.json"),
    MAX_CATALOG_FILE_BYTES,
  );
  if (!catalogBytes) return { catalog: null, records: [] };

  const catalog = JSON.parse(catalogBytes.toString("utf8")) as StaticCatalog;
  const records: LoadedPackageRecord[] = [];
  for (const [pkgId, entry] of Object.entries(catalog.packages ?? {})) {
    if (!isSafeCatalogSegment(pkgId) || !isSafeCatalogSegment(entry.latest)) {
      continue;
    }
    const pkgBytes = readContainedRegularFile(
      catalogRootReal,
      join(catalogRootReal, "packages", pkgId, `${entry.latest}.jfx`),
      MAX_BODY_BYTES,
    );
    let raw: Record<string, unknown> = {
      jfx_version: "1.0",
      package_id: pkgId,
      version: entry.latest,
      metadata: {
        name: entry.name,
        description: entry.description,
        platform: entry.versions[entry.latest]?.platforms ?? [],
        category: entry.category,
        tags: entry.tags ?? [],
      },
    };
    if (pkgBytes) {
      try {
        raw = JSON.parse(pkgBytes.toString("utf8")) as Record<string, unknown>;
      } catch {
        // Keep metadata stub if file cannot be parsed
      }
    }
    const tierName =
      entry.tier === 1 ? "vendor" : entry.tier === 3 ? "experimental" : "community";
    records.push({
      package_id: pkgId,
      version: entry.latest,
      tier: tierName,
      name: entry.name ?? pkgId,
      description: entry.description ?? "",
      category: entry.category ?? "other",
      platform: entry.versions[entry.latest]?.platforms ?? [],
      tags: entry.tags ?? [],
      raw,
    });
  }
  return { catalog, records };
}

/** Create a self-hostable JustFixIt Cloud Community Edition HTTP server. */
export function createCloudCeServer(options: CloudCeOptions = {}): Server {
  const catalogRootReal =
    options.catalogDir && existsSync(resolve(options.catalogDir))
      ? realpathSync(resolve(options.catalogDir))
      : undefined;
  const apiKey = options.apiKey?.trim() || "";
  const allowAnonymous = options.allowAnonymous === true;
  const confirmSecret =
    options.confirmationSecret && options.confirmationSecret.length >= 32
      ? options.confirmationSecret
      : randomBytes(32).toString("hex");
  const ollamaBaseUrl = options.ollamaBaseUrl?.trim()
    ? validateOllamaUrl(options.ollamaBaseUrl.trim())
    : "";
  const ollamaModel = options.ollamaModel?.trim() || "qwen3-coder:30b";
  const fetchFn = options.fetchImpl ?? fetch;

  const { records } = loadCatalogRecords(catalogRootReal);
  const recordById = new Map(records.map((r) => [r.package_id, r]));

  const confirmationTokens = new Map<
    string,
    { packageId: string; agentId: string; expiresAt: number }
  >();
  const outcomes: StoredOutcome[] = [];

  function pruneConfirmationTokens(now: number): void {
    for (const [k, v] of confirmationTokens) {
      if (now > v.expiresAt) confirmationTokens.delete(k);
    }
    while (confirmationTokens.size >= MAX_CONFIRMATION_TOKENS) {
      const oldestKey = confirmationTokens.keys().next().value;
      if (oldestKey === undefined) break;
      confirmationTokens.delete(oldestKey);
    }
  }

  function issueToken(packageId: string, agentId: string): string {
    const now = Date.now();
    pruneConfirmationTokens(now);
    const nonce = randomUUID();
    const token = createHmac("sha256", confirmSecret)
      .update(`${packageId}:${agentId}:${nonce}`)
      .digest("hex");
    confirmationTokens.set(token, {
      packageId,
      agentId,
      expiresAt: now + CONFIRMATION_TTL_MS,
    });
    return token;
  }

  function consumeToken(
    token: string,
    packageId: string,
    agentId: string,
  ): boolean {
    const entry = confirmationTokens.get(token);
    if (!entry) return false;
    confirmationTokens.delete(token);
    if (Date.now() > entry.expiresAt) return false;
    return entry.packageId === packageId && entry.agentId === agentId;
  }

  function authenticate(req: IncomingMessage, res: ServerResponse): boolean {
    if (!apiKey) {
      if (allowAnonymous) return true;
      sendJson(res, 503, {
        error: "CLOUD_CE_API_KEY is not configured (fail-closed)",
        code: "AUTH_NOT_CONFIGURED",
      });
      return false;
    }
    const header = req.headers.authorization ?? "";
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match || !constantTimeEquals(match[1].trim(), apiKey)) {
      sendJson(res, 401, { error: "Unauthorized", code: "UNAUTHORIZED" });
      return false;
    }
    return true;
  }

  function serveStaticCatalogFile(
    req: IncomingMessage,
    res: ServerResponse,
    rootReal: string,
    filePath: string,
    cacheControl: string,
    contentType: string = "application/json; charset=utf-8",
  ): void {
    const bytes = readContainedRegularFile(
      rootReal,
      filePath,
      MAX_CATALOG_FILE_BYTES,
    );
    if (!bytes) {
      sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
      return;
    }
    const etag = `"${createHash("sha256").update(bytes).digest("hex").slice(0, 16)}"`;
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
        risk_level: "low",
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
        sendJson(res, 200, {
          status: "ok",
          edition: "community",
          catalog_packages: records.length,
          llm_mode: ollamaBaseUrl ? "ollama" : "catalog-only",
        });
        return;
      }

      if (method === "GET" && pathname === "/") {
        const successCount = outcomes.filter((o) => o.outcome === "success").length;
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
      <li>Loaded catalog packages: <strong>${escapeHtml(String(records.length))}</strong></li>
      <li>LLM mode: <strong>${escapeHtml(ollamaBaseUrl ? `ollama (${ollamaModel})` : "catalog-only")}</strong></li>
      <li>Recorded outcomes: <strong>${escapeHtml(String(outcomes.length))}</strong> (${escapeHtml(String(successCount))} succeeded)</li>
    </ul>
    <h2>Endpoints</h2>
    <ul>
      <li><code>GET /health</code></li>
      <li><code>GET /catalog.json</code></li>
      <li><code>GET /catalog.json.sig</code></li>
      <li><code>GET /packages/:id/:version.jfx</code></li>
      <li><code>POST /api/v1/diagnose</code></li>
      <li><code>GET /api/v1/search?q=...</code></li>
      <li><code>GET /api/v1/fix/:problemId</code></li>
      <li><code>POST /api/v1/fix/execute</code></li>
      <li><code>POST /api/v1/outcome</code></li>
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

      // Public static signed catalog serving (matches agent/desktop client contract)
      if (method === "GET" && pathname === "/catalog.json" && catalogRootReal) {
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "catalog.json"),
          "public, max-age=60, must-revalidate",
        );
        return;
      }

      // Detached Ed25519 signature for catalog.json (ADR-018, BUG-045)
      if (method === "GET" && pathname === "/catalog.json.sig" && catalogRootReal) {
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "catalog.json.sig"),
          "public, max-age=60, must-revalidate",
          "text/plain; charset=utf-8",
        );
        return;
      }

      if (method === "GET" && pathname.startsWith("/packages/") && catalogRootReal) {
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
        serveStaticCatalogFile(
          req,
          res,
          catalogRootReal,
          join(catalogRootReal, "packages", pkgId, `${ver}.jfx`),
          "public, max-age=86400, immutable",
        );
        return;
      }

      // All /api/v1/* routes require authentication (fail-closed)
      if (pathname.startsWith("/api/v1/")) {
        if (!authenticate(req, res)) return;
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
        const direct = recordById.get(problemId);
        const candidates = direct
          ? [direct]
          : searchCatalog(problemId.replaceAll(/[-_.]/g, " ")).results
              .map((r) => recordById.get(r.package_id))
              .filter((r): r is LoadedPackageRecord => Boolean(r));
        if (candidates.length === 0) {
          sendJson(res, 404, {
            error: `No fix packages found for problem: ${problemId}`,
            code: "FIX_NOT_FOUND",
          });
          return;
        }
        const recommended = candidates[0];
        const confirmationToken = issueToken(recommended.package_id, agentId);
        sendJson(res, 200, {
          recommended: recommended.raw,
          alternatives: candidates.slice(1).map((c) => c.raw),
          risk_score: 0.2,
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
        if (!token || !consumeToken(token, packageId, agentId)) {
          sendJson(res, 403, {
            error: "Invalid or expired confirmation token",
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
          risk_score: 0.2,
        });
        return;
      }

      if (method === "POST" && pathname === "/api/v1/outcome") {
        const body = await readJsonBody(req);
        const executionId = String(body["execution_id"] ?? "");
        const fixId = String(body["fix_id"] ?? "");
        const problemId = String(body["problem_id"] ?? "");
        const outcome = String(body["outcome"] ?? "");
        const healthDelta = body["health_delta"];
        const execTime = body["execution_time_seconds"];

        if (
          !executionId ||
          !fixId ||
          !problemId ||
          executionId.length > MAX_ID_LEN ||
          fixId.length > MAX_ID_LEN ||
          problemId.length > MAX_ID_LEN ||
          !["success", "failure", "partial", "rollback"].includes(outcome) ||
          typeof healthDelta !== "number" ||
          !Number.isFinite(healthDelta) ||
          typeof execTime !== "number" ||
          !Number.isFinite(execTime) ||
          execTime < 0
        ) {
          sendJson(res, 400, {
            error: "Invalid outcome payload",
            code: "OUTCOME_BAD_REQUEST",
          });
          return;
        }

        if (outcomes.length >= MAX_OUTCOMES) outcomes.shift();
        outcomes.push({
          execution_id: executionId,
          fix_id: fixId,
          problem_id: problemId,
          outcome: outcome as StoredOutcome["outcome"],
          health_delta: healthDelta,
          execution_time_seconds: execTime,
          recorded_at: new Date().toISOString(),
        });
        sendJson(res, 200, { acknowledged: true });
        return;
      }

      if (method === "GET" && pathname === "/api/v1/outcomes/summary") {
        const counts = { success: 0, failure: 0, partial: 0, rollback: 0 };
        for (const o of outcomes) counts[o.outcome]++;
        sendJson(res, 200, { total: outcomes.length, counts });
        return;
      }

      sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
    } catch (err) {
      if (err instanceof Error && err.message === "BODY_TOO_LARGE") {
        sendJson(res, 413, { error: "Request body too large", code: "TOO_LARGE" });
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
