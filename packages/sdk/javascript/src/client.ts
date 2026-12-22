/**
 * JustFixItClient — main SDK client class.
 *
 * Provides typed methods for all justfixit.AI REST API endpoints
 * with automatic retry, exponential backoff, timeout, and logging.
 *
 * Security invariant:
 * - Never silently defaults to `https://api.justfixit.ai`. Callers MUST supply
 *   an explicit `base_url` / `baseUrl`, configure `JUSTFIXIT_API_URL`, or pass
 *   `allowHostedDefault: true` / `allow_hosted_default: true` explicitly.
 */
import type {
  ClientConfig,
  SystemState,
  DiagnosisResult,
  FixRecommendation,
  ExecutionResult,
  SearchResult,
  OutcomeReport,
  ExecutionOutcome,
  GetFixOptions,
  ExecuteFixOptions,
  OutcomeReportOptions,
  SearchOptions,
} from "./types.js";
import {
  JustFixItError,
  AuthError,
  ValidationError,
  NetworkError,
  RateLimitError,
  TimeoutError,
} from "./errors.js";
import { createDiagnoseMethod } from "./diagnose.js";
import { createGetFixMethod, createExecuteFixMethod } from "./fix.js";
import { createSearchMethod } from "./search.js";
import { createReportOutcomeMethod } from "./outcome.js";

/** Per-request overrides supported by {@link JustFixItClient}'s internal HTTP helper. */
export interface RequestOptions {
  /** Override client-level `max_retries` (e.g. `0` for non-idempotent execution). */
  maxRetries?: number;
  /** Additional HTTP headers merged onto the request (e.g. `Idempotency-Key`). */
  headers?: Record<string, string>;
}

/** Hosted cloud endpoint used ONLY when `allowHostedDefault: true` is explicitly set. */
export const HOSTED_DEFAULT_BASE_URL = "https://api.justfixit.ai";
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RETRIES = 3;
const INITIAL_RETRY_DELAY_MS = 500;

const BLOCKED_BASE_URL_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "0.0.0.0",
  "::",
]);

function isBlockedBaseUrlHost(hostname: string): boolean {
  const bare = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!bare) return true;
  if (BLOCKED_BASE_URL_HOSTS.has(bare)) return true;
  if (bare.startsWith("169.254.")) return true;
  // IPv6 link-local fe80::/10 (fe80..febf)
  if (/^fe[89ab][0-9a-f]:/i.test(bare)) return true;
  // IPv6 unspecified (e.g. 0:0:0:0:0:0:0:0)
  if (/^(?:0+:){2,}0*$/.test(bare)) return true;
  // IPv4-mapped IPv6 link-local / metadata / unspecified
  if (
    bare.startsWith("::ffff:169.254.") ||
    bare.startsWith("::ffff:a9fe:") ||
    bare === "::ffff:0.0.0.0" ||
    bare === "::ffff:0:0" ||
    /^0+:0+:0+:0+:0+:ffff:(?:169\.254\.|a9fe:|0\.0\.0\.0$|0+:0+$)/i.test(bare)
  ) {
    return true;
  }
  return false;
}

function readEnvApiUrl(): string {
  const maybeProcess = (
    globalThis as { process?: { env?: Record<string, string | undefined> } }
  ).process;
  return (maybeProcess?.env?.JUSTFIXIT_API_URL ?? "").trim();
}

function resolveClientBaseUrl(config: ClientConfig): string {
  const explicit = (config.base_url ?? config.baseUrl ?? "").trim();
  const envUrl = readEnvApiUrl();
  const allowHosted =
    config.allow_hosted_default === true || config.allowHostedDefault === true;

  const rawUrl = explicit || envUrl || (allowHosted ? HOSTED_DEFAULT_BASE_URL : "");
  if (!rawUrl) {
    throw new ValidationError(
      "API base URL is required (fail-closed): pass base_url / baseUrl, set JUSTFIXIT_API_URL, or explicitly opt in with allowHostedDefault: true.",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ValidationError(`Invalid API base URL: "${rawUrl}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ValidationError(
      `Unsupported API base URL protocol "${parsed.protocol}" (expected http: or https:)`,
    );
  }
  if (!parsed.hostname) {
    throw new ValidationError("API base URL must include a hostname.");
  }
  if (parsed.username || parsed.password) {
    throw new ValidationError(
      "API base URL must not contain embedded credentials (username/password).",
    );
  }
  if (parsed.search || parsed.hash || rawUrl.includes("?") || rawUrl.includes("#")) {
    throw new ValidationError(
      "API base URL must not contain query parameters or URL fragments.",
    );
  }
  if (isBlockedBaseUrlHost(parsed.hostname)) {
    throw new ValidationError(
      `Blocked metadata, link-local, or unspecified API base URL host: "${parsed.hostname}"`,
    );
  }

  return rawUrl.replace(/\/+$/, "");
}

export class JustFixItClient {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly logRequests: boolean;

  /** Diagnose system state and return detected problems. */
  public readonly diagnose: (
    systemState: SystemState,
  ) => Promise<DiagnosisResult>;

  /** Get a fix recommendation for a diagnosed problem. */
  public readonly getFix: (
    problemId: string,
    options?: GetFixOptions,
  ) => Promise<FixRecommendation>;

  /** Request execution approval for a fix package. */
  public readonly executeFix: (
    packageId: string,
    version: string,
    userConfirmed: boolean,
    options?: ExecuteFixOptions,
  ) => Promise<ExecutionResult>;

  /** Search for fix packages. */
  public readonly search: (
    query: string,
    options?: SearchOptions,
  ) => Promise<SearchResult>;

  /** Report the outcome of a fix execution. */
  public readonly reportOutcome: (
    fixId: string,
    outcome: ExecutionOutcome,
    healthDelta: number,
    options?: OutcomeReportOptions,
  ) => Promise<OutcomeReport>;

  constructor(config: ClientConfig) {
    if (!config.api_key) {
      throw new AuthError("API key is required.");
    }

    this.apiKey = config.api_key;
    this.baseUrl = resolveClientBaseUrl(config);
    this.timeoutMs = config.timeout_ms ?? DEFAULT_TIMEOUT_MS;
    this.maxRetries = config.max_retries ?? DEFAULT_MAX_RETRIES;
    this.logRequests = config.log_requests ?? false;

    // Bind operation methods, injecting the request helper
    const boundRequest = this.request.bind(this);
    this.diagnose = createDiagnoseMethod(boundRequest);
    this.getFix = createGetFixMethod(boundRequest);
    this.executeFix = createExecuteFixMethod(boundRequest);
    this.search = createSearchMethod(boundRequest);
    this.reportOutcome = createReportOutcomeMethod(boundRequest);
  }

  /** Return the resolved base URL configured on this client. */
  public getBaseUrl(): string {
    return this.baseUrl;
  }

  /**
   * Low-level HTTP request helper with retry, backoff, timeout, and logging.
   */
  private async request(
    method: string,
    path: string,
    body?: unknown,
    options?: RequestOptions,
  ): Promise<unknown> {
    const url = `${this.baseUrl}${path}`;
    const effectiveMaxRetries =
      options?.maxRetries !== undefined
        ? Math.max(0, options.maxRetries)
        : this.maxRetries;

    let lastError: Error | undefined;

    for (let attempt = 0; attempt <= effectiveMaxRetries; attempt++) {
      if (attempt > 0) {
        const delay =
          INITIAL_RETRY_DELAY_MS * Math.pow(2, attempt - 1) +
          Math.random() * 100;
        await sleep(delay);
      }

      try {
        if (this.logRequests) {
          console.log(
            `[justfixit-sdk] ${method} ${url} (attempt ${attempt + 1})`,
          );
        }

        const controller = new AbortController();
        const timeoutId = setTimeout(
          () => controller.abort(),
          this.timeoutMs,
        );

        let response: Response;
        try {
          const headers: Record<string, string> = {
            ...(options?.headers ?? {}),
            Authorization: `Bearer ${this.apiKey}`,
            "User-Agent": "@justfixit/sdk/0.2.0-preview",
          };
          if (body !== undefined) {
            headers["Content-Type"] = "application/json";
          }
          response = await fetch(url, {
            method,
            headers,
            body: body !== undefined ? JSON.stringify(body) : undefined,
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeoutId);
        }

        if (this.logRequests) {
          console.log(
            `[justfixit-sdk] Response: ${response.status} ${response.statusText}`,
          );
        }

        // Handle error status codes
        if (response.status === 401) {
          throw new AuthError();
        }

        if (response.status === 400) {
          const errorBody = (await response.json().catch(() => ({}))) as Record<
            string,
            unknown
          >;
          const msg =
            (typeof errorBody["error"] === "string" && errorBody["error"]) ||
            (typeof errorBody["message"] === "string" && errorBody["message"]) ||
            "Validation failed";
          throw new ValidationError(msg, errorBody);
        }

        if (response.status === 429) {
          const retryAfter = response.headers.get("Retry-After");
          const parsedRetry = retryAfter ? Number.parseFloat(retryAfter) : NaN;
          const retryMs = Number.isFinite(parsedRetry) && parsedRetry > 0
            ? parsedRetry * 1000
            : 1000;
          // Rate limit errors are retryable — continue the retry loop
          lastError = new RateLimitError(retryMs);
          continue;
        }

        if (response.status >= 500) {
          // Server errors are retryable
          const text = await response.text().catch(() => "");
          lastError = new NetworkError(
            `Server error ${response.status}: ${text}`,
          );
          continue;
        }

        if (!response.ok) {
          // Other 4xx responses (e.g. 403, 404) are client errors and non-retryable.
          const text = await response.text().catch(() => "");
          throw new JustFixItError(
            `Request failed with status ${response.status}: ${text}`,
          );
        }

        return await response.json();
      } catch (error) {
        if (
          error instanceof AuthError ||
          error instanceof ValidationError ||
          (error instanceof JustFixItError &&
            !(error instanceof RateLimitError) &&
            !(error instanceof NetworkError) &&
            !(error instanceof TimeoutError))
        ) {
          // Non-retryable errors
          throw error;
        }

        if (error instanceof DOMException && error.name === "AbortError") {
          lastError = new TimeoutError(this.timeoutMs);
          continue;
        }

        if (
          error instanceof RateLimitError ||
          error instanceof NetworkError ||
          error instanceof TimeoutError
        ) {
          lastError = error;
          continue;
        }

        // Unknown fetch errors (network-level)
        lastError = new NetworkError(
          (error as Error).message ?? "Request failed",
          error as Error,
        );
        continue;
      }
    }

    // All retries exhausted
    throw lastError ?? new NetworkError("Request failed after all retries.");
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
