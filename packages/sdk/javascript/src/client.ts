/**
 * JustFixItClient — main SDK client class.
 *
 * Provides typed methods for all justfixit.AI REST API endpoints
 * with automatic retry, exponential backoff, timeout, and logging.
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

const DEFAULT_BASE_URL = "https://api.justfixit.ai";
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_RETRIES = 3;
const INITIAL_RETRY_DELAY_MS = 500;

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
    this.baseUrl = (config.base_url ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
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

  /**
   * Low-level HTTP request helper with retry, backoff, timeout, and logging.
   */
  private async request(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<unknown> {
    const url = `${this.baseUrl}${path}`;

    let lastError: Error | undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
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
            Authorization: `Bearer ${this.apiKey}`,
            "User-Agent": "@justfixit/sdk/0.1.0",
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
