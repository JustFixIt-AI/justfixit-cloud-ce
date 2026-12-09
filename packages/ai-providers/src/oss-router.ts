/**
 * @justfixit/ai-providers — Multi-Model Open-Source LLM Fallback Router (`ADR-021` / `FEAT-029`)
 *
 * Responsibilities & security boundaries:
 * - Routes cloud open-source fallback requests across the vetted `ADR-021` model pool:
 *   - `llama-3.3-70b` (general diagnostic triage / high-complexity cloud fallback)
 *   - `qwen-2.5-coder-7b` (JFX 1.0 structured package generation specialist)
 *   - `mistral-small-24b` (fast structured JSON/JFX intermediate fallback)
 * - Enforces complexity/task/budget/latency routing (`selectModelChain`) and
 *   fail-closed `local_only` privacy mode (zero cloud egress).
 * - Protects upstream availability via a per-provider sliding-window circuit breaker
 *   (`SlidingWindowCircuitBreaker`) that opens after `N` failures within a sliding
 *   window and performs a single half-open probe after cooldown.
 * - Enforces fail-closed SSRF validation on every OpenAI-compatible HTTPS endpoint:
 *   strict `https:` only, no credentials-in-URL, no `localhost`/private/reserved/
 *   metadata IPv4/IPv6 literals or DNS resolutions, `redirect: "error"`, request
 *   timeouts, and a hard bounded streaming response cap (`readBoundedResponseText`).
 * - Enforces a strict fail-closed JFX-only output guard (`assertSafeJfxOutput`)
 *   rejecting raw shell opcodes (`RUN_COMMAND`, `EXEC_SHELL`, etc.), raw shell
 *   invocations (`bash -c`, `powershell`, `cmd /c`), and shell chaining metacharacters
 *   anywhere in structured JFX generation responses (including nested `IF`/`VERIFY`/
 *   `ROLLBACK` steps).
 */

import * as dns from "node:dns";
import * as net from "node:net";
import { resolveApiKey } from "./config.js";
import { calculateCost, estimateTokenCount } from "./providers/openai-compatible.js";
import type {
  ChatMessage,
  LlmCapability,
  ModelPricing,
  ProviderType,
  ResponseFormat,
} from "./types.js";

// ---------------------------------------------------------------------------
// Validated Limits & Policy Constants
// ---------------------------------------------------------------------------

/** Centralized safety bounds for `OssFallbackRouter` (zero scattered magic literals). */
export const OSS_ROUTER_LIMITS = Object.freeze({
  maxUrlLength: 2_048,
  minTimeoutMs: 500,
  defaultTimeoutMs: 15_000,
  maxTimeoutMs: 120_000,
  minResponseBytes: 1_024,
  defaultMaxResponseBytes: 512 * 1024, // 512 KiB
  hardMaxResponseBytes: 4 * 1024 * 1024, // 4 MiB ceiling
  defaultCircuitFailureThreshold: 5,
  maxCircuitFailureThreshold: 100,
  minCircuitWindowMs: 1_000,
  defaultCircuitWindowMs: 60_000,
  maxCircuitWindowMs: 3_600_000,
  minCircuitCooldownMs: 1_000,
  defaultCircuitCooldownMs: 60_000,
  maxCircuitCooldownMs: 3_600_000,
  defaultMaxFailoverAttempts: 3,
  maxFailoverAttemptsCeiling: 10,
  maxJsonInspectionDepth: 32,
  budgetDowngradeThresholdRatio: 0.8,
});

// ---------------------------------------------------------------------------
// Public Types
// ---------------------------------------------------------------------------

/** Open-source model families standardized in `ADR-021`. */
export type OssModelFamily =
  | "llama-3.3-70b"
  | "qwen-2.5-coder-7b"
  | "mistral-small-24b";

/** Diagnostic/synthesis task categories routed by `OssFallbackRouter`. */
export type OssTaskKind =
  | "triage"
  | "diagnosis"
  | "consensus"
  | "jfx_generation";

/** Complexity tiers defined in `ADR-021` §2.5. */
export type TaskComplexity =
  | "simple"
  | "moderate"
  | "complex"
  | "jfx_generation";

/** Privacy & egress control modes (`ADR-021` §2.3). */
export type InferencePrivacyMode =
  | "standard"
  | "zero_retention_cloud"
  | "local_only";

/** Open-source license identifiers for the vetted cloud pool. */
export type OssModelLicense = "MIT" | "Apache-2.0" | "Llama-3.3-Community";

/** Descriptor for an OpenAI-compatible cloud OSS model endpoint. */
export interface OssModelEndpoint {
  /** Stable unique provider identifier (used as circuit-breaker key). */
  readonly provider_id: string;
  /** Provider-specific model ID sent in the OpenAI-compatible request body. */
  readonly model_id: string;
  /** Canonical `ADR-021` model family. */
  readonly family: OssModelFamily;
  /** Deployment type (`cloud` or `self_hosted`). */
  readonly provider_type: Exclude<ProviderType, "local">;
  /** Full HTTPS OpenAI-compatible chat completions endpoint URL. */
  readonly endpoint_url: string;
  /** Environment variable holding the provider Bearer token (never logged). */
  readonly api_key_env: string;
  /** Optional explicit Bearer token override for dependency injection / tests. */
  readonly api_key?: string;
  /** Permissive / approved open-weight license. */
  readonly license: OssModelLicense;
  /** Whether Zero Data Retention (ZDR) is enabled on this upstream endpoint. */
  readonly zero_data_retention: boolean;
  /** Whether the endpoint supports strict JSON Schema `response_format`. */
  readonly supports_strict_json_schema: boolean;
  /** Capabilities supported by this model endpoint. */
  readonly capabilities: readonly LlmCapability[];
  /** Maximum context window in tokens. */
  readonly max_context_tokens: number;
  /** Per-million-token pricing for budget routing and cost tracking. */
  readonly pricing: ModelPricing;
  /** Expected P95 latency SLO in milliseconds. */
  readonly p95_latency_budget_ms: number;
}

/** Circuit-breaker lifecycle states. */
export type CircuitStatus = "closed" | "open" | "half_open";

/** Snapshot of a single provider's sliding-window circuit breaker state. */
export interface SlidingCircuitState {
  readonly provider_id: string;
  readonly status: CircuitStatus;
  readonly failures_in_window: number;
  readonly opened_at_ms: number | null;
  readonly cooldown_until_ms: number | null;
  readonly half_open_probe_in_flight: boolean;
}

/** Validated configuration for `SlidingWindowCircuitBreaker`. */
export interface SlidingCircuitBreakerConfig {
  /** Number of failures within `windowMs` that trip the circuit open. Default: 5. */
  readonly failureThreshold?: number;
  /** Sliding failure tracking window in milliseconds. Default: 60_000. */
  readonly windowMs?: number;
  /** Cooldown duration in milliseconds before allowing a half-open probe. Default: 60_000. */
  readonly cooldownMs?: number;
  /** Injectable monotonic/wall clock in milliseconds (for deterministic tests). */
  readonly now?: () => number;
}

/** Injectable DNS lookup function for deterministic SSRF testing. */
export type OssDnsLookupFn = (
  hostname: string,
  options: { all: true; verbatim: true },
) => Promise<Array<{ address: string; family: number }>>;

/** Injectable fetch function for deterministic offline tests. */
export type OssFetchFn = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

/** Options for `selectModelChain`. */
export interface SelectModelChainOptions {
  /** Privacy mode; `"local_only"` fails closed with an empty chain. Default: `"zero_retention_cloud"`. */
  readonly privacyMode?: InferencePrivacyMode;
  /** Optional hard latency SLO ceiling in milliseconds. */
  readonly maxLatencyMs?: number;
  /** Estimated input tokens used for budget filtering. Default: `1_500`. */
  readonly estimatedInputTokens?: number;
  /** Estimated output tokens used for budget filtering. Default: `1_024`. */
  readonly estimatedOutputTokens?: number;
  /** Current budget utilization ratio (`0..=1`); `>= 0.8` downgrades to cost-optimized ordering. */
  readonly budgetUtilizationRatio?: number;
}

/** Request payload accepted by `OssFallbackRouter.complete`. */
export interface OssCompletionRequest<T = unknown> {
  readonly taskKind: OssTaskKind;
  readonly complexity: TaskComplexity;
  /** Maximum permitted USD cost for this call. */
  readonly budgetUsd: number;
  readonly messages: readonly ChatMessage[];
  readonly maxTokens?: number;
  readonly temperature?: number;
  readonly timeoutMs?: number;
  readonly maxLatencyMs?: number;
  readonly privacyMode?: InferencePrivacyMode;
  readonly budgetUtilizationRatio?: number;
  readonly responseFormat?: ResponseFormat;
  /**
   * Enforce fail-closed JFX-only shell-free output validation.
   * For `taskKind === "jfx_generation"`, this guard is ALWAYS enforced and cannot be disabled.
   */
  readonly enforceJfxGuard?: boolean;
  /** Optional caller-supplied schema/semantic validator applied after the JFX safety guard. */
  readonly validator?: (
    raw: unknown,
  ) => { valid: true; value: T } | { valid: false; errors: string[] };
}

/** Verified completion response returned by `OssFallbackRouter.complete`. */
export interface OssCompletionResponse<T = unknown> {
  readonly content: string;
  readonly parsed?: T;
  readonly provider_id: string;
  readonly model_id: string;
  readonly family: OssModelFamily;
  readonly attempts: number;
  readonly latency_ms: number;
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly estimated_cost_usd: number;
  readonly jfx_guard_passed: boolean;
}

/** Validated constructor options for `OssFallbackRouter`. */
export interface OssFallbackRouterOptions {
  /** Open-source model endpoints. Defaults to `DEFAULT_OSS_MODEL_POOL`. */
  readonly endpoints?: readonly OssModelEndpoint[];
  /** Circuit breaker configuration overrides. */
  readonly circuitBreaker?: SlidingCircuitBreakerConfig;
  /** Maximum failover attempts across eligible endpoints. Default: 3. */
  readonly maxFailoverAttempts?: number;
  /** Default HTTP timeout in milliseconds. Default: `15_000`. */
  readonly defaultTimeoutMs?: number;
  /** Hard cap in bytes for upstream HTTP response bodies. Default: `512 KiB`. */
  readonly maxResponseBytes?: number;
  /** Require `zero_data_retention: true` on all registered cloud endpoints. Default: `true`. */
  readonly requireZeroDataRetention?: boolean;
  /** Optional strict allowlist of permitted endpoint hostnames (lowercase). */
  readonly allowedHosts?: ReadonlySet<string>;
  /** Injectable `fetch` implementation for deterministic tests. */
  readonly fetchFn?: OssFetchFn;
  /** Injectable DNS resolver for deterministic SSRF validation. */
  readonly dnsLookup?: OssDnsLookupFn;
  /** Injectable clock in milliseconds. */
  readonly now?: () => number;
}

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/** Machine-readable error codes emitted by `OssFallbackRouter`. */
export type OssRouterErrorCode =
  | "INVALID_CONFIG"
  | "INVALID_REQUEST"
  | "SSRF_BLOCKED"
  | "RESPONSE_TOO_LARGE"
  | "UNSAFE_SHELL_OUTPUT"
  | "VALIDATION_FAILED"
  | "NO_ELIGIBLE_MODELS"
  | "ALL_PROVIDERS_FAILED"
  | "PRIVACY_EGRESS_BLOCKED";

/** Typed fail-closed error thrown by `OssFallbackRouter` and its guards. */
export class OssRouterError extends Error {
  readonly code: OssRouterErrorCode;

  constructor(code: OssRouterErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "OssRouterError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Default ADR-021 Open-Source Cloud Fallback Pool
// ---------------------------------------------------------------------------

/**
 * Default vetted `ADR-021` open-source cloud fallback pool:
 * - `llama-3.3-70b`: high-complexity diagnostic triage & cloud fallback
 * - `qwen-2.5-coder-7b`: JFX 1.0 structured package generation specialist
 * - `mistral-small-24b`: fast structured JSON/JFX intermediate fallback
 */
export const DEFAULT_OSS_MODEL_POOL: readonly OssModelEndpoint[] = Object.freeze([
  Object.freeze<OssModelEndpoint>({
    provider_id: "oss-llama-3.3-70b",
    model_id: "llama-3.3-70b-versatile",
    family: "llama-3.3-70b",
    provider_type: "cloud",
    endpoint_url: "https://api.groq.com/openai/v1/chat/completions",
    api_key_env: "GROQ_API_KEY",
    license: "Llama-3.3-Community",
    zero_data_retention: true,
    supports_strict_json_schema: true,
    capabilities: Object.freeze<readonly LlmCapability[]>([
      "chat",
      "structured_output",
      "code_generation",
      "reasoning",
      "tool_calling",
    ]),
    max_context_tokens: 128_000,
    pricing: Object.freeze({ input_per_mtok: 0.59, output_per_mtok: 0.79 }),
    p95_latency_budget_ms: 4_000,
  }),
  Object.freeze<OssModelEndpoint>({
    provider_id: "oss-qwen-2.5-coder-7b",
    model_id: "Qwen/Qwen2.5-Coder-7B-Instruct",
    family: "qwen-2.5-coder-7b",
    provider_type: "cloud",
    endpoint_url: "https://api.together.xyz/v1/chat/completions",
    api_key_env: "TOGETHER_API_KEY",
    license: "Apache-2.0",
    zero_data_retention: true,
    supports_strict_json_schema: true,
    capabilities: Object.freeze<readonly LlmCapability[]>([
      "chat",
      "structured_output",
      "code_generation",
      "fast_response",
    ]),
    max_context_tokens: 32_768,
    pricing: Object.freeze({ input_per_mtok: 0.15, output_per_mtok: 0.25 }),
    p95_latency_budget_ms: 2_500,
  }),
  Object.freeze<OssModelEndpoint>({
    provider_id: "oss-mistral-small-24b",
    model_id: "mistral-small-24b-instruct",
    family: "mistral-small-24b",
    provider_type: "cloud",
    endpoint_url: "https://api.mistral.ai/v1/chat/completions",
    api_key_env: "MISTRAL_API_KEY",
    license: "Apache-2.0",
    zero_data_retention: true,
    supports_strict_json_schema: true,
    capabilities: Object.freeze<readonly LlmCapability[]>([
      "chat",
      "structured_output",
      "code_generation",
      "fast_response",
      "tool_calling",
    ]),
    max_context_tokens: 128_000,
    pricing: Object.freeze({ input_per_mtok: 0.10, output_per_mtok: 0.30 }),
    p95_latency_budget_ms: 1_500,
  }),
]);

// ---------------------------------------------------------------------------
// SSRF-Guarded HTTPS Endpoint Validation & Bounded Response Reader
// ---------------------------------------------------------------------------

const defaultDnsLookup: OssDnsLookupFn = (hostname, options) =>
  dns.promises.lookup(hostname, options);

const BLOCKED_EXACT_HOSTS = new Set<string>([
  "localhost",
  "metadata",
  "metadata.goog",
  "metadata.google.internal",
]);

const BLOCKED_HOST_SUFFIXES = [".localhost", ".local", ".internal"];

function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/** Return `true` when an IPv4 literal falls in any non-globally-routable range. */
export function isPrivateOrReservedIPv4(ip: string): boolean {
  const rawParts = ip.split(".");
  // Reject leading-zero octal-style octets (e.g. 0127.0.0.1) fail-closed.
  if (rawParts.length !== 4 || rawParts.some((part) => !/^(0|[1-9]\d{0,2})$/.test(part))) {
    return true;
  }
  const parts = rawParts.map((part) => Number.parseInt(part, 10));
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 shared address space (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast / reserved / broadcast
  return false;
}

function parseIPv6ToHextets(addr: string): number[] | null {
  const lower = addr.toLowerCase();
  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSegment = (segment: string): number[] | null => {
    if (segment === "") return [];
    const tokens = segment.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes(".")) {
        if (i !== tokens.length - 1 || !net.isIPv4(token)) return null;
        const octets = token.split(".").map((n) => Number.parseInt(n, 10));
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const full = parseSegment(doubleColonParts[0]);
    return full && full.length === 8 ? full : null;
  }

  const left = parseSegment(doubleColonParts[0]);
  const right = parseSegment(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/** Return `true` when an IPv6 literal falls in any private, loopback, or tunneling prefix. */
export function isPrivateOrReservedIPv6(addr: string): boolean {
  const w = parseIPv6ToHextets(addr);
  if (!w) return true; // Fail closed on unparseable IPv6

  const allZeroPrefix =
    w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0;
  // ::/128 unspecified, ::1/128 loopback, ::/96 deprecated IPv4-compatible
  if (allZeroPrefix && w[5] === 0) return true;
  // ::ffff:0:0/96 IPv4-mapped
  if (allZeroPrefix && w[5] === 0xffff) return true;
  // ::ffff:0:0:0/96 IPv4-translated
  if (
    w[0] === 0 &&
    w[1] === 0 &&
    w[2] === 0 &&
    w[3] === 0 &&
    w[4] === 0xffff &&
    w[5] === 0
  ) {
    return true;
  }
  // 64:ff9b::/96 NAT64 well-known & 64:ff9b:1::/48 NAT64 local-use
  if (
    w[0] === 0x0064 &&
    w[1] === 0xff9b &&
    w[2] === 0 &&
    w[3] === 0 &&
    w[4] === 0 &&
    w[5] === 0
  ) {
    return true;
  }
  if (w[0] === 0x0064 && w[1] === 0xff9b && w[2] === 0x0001) return true;
  // 100::/64 discard-only
  if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
  // 2001:0000::/32 Teredo tunneling
  if (w[0] === 0x2001 && w[1] === 0x0000) return true;
  // 2001:2::/48 benchmarking
  if (w[0] === 0x2001 && w[1] === 0x0002 && w[2] === 0) return true;
  // 2002::/16 6to4 tunneling
  if (w[0] === 0x2002) return true;
  // fc00::/7 ULA
  if ((w[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 link-local & fec0::/10 deprecated site-local
  if ((w[0] & 0xffc0) === 0xfe80 || (w[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 multicast
  if ((w[0] & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 documentation
  if (w[0] === 0x2001 && w[1] === 0x0db8) return true;

  return false;
}

function normalizeHostname(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

function normalizeAllowedHosts(
  allowedHosts?: ReadonlySet<string>,
): ReadonlySet<string> | undefined {
  if (!allowedHosts) return undefined;
  const normalized = new Set<string>();
  for (const host of allowedHosts) {
    const cleaned = normalizeHostname(host);
    if (cleaned.length > 0) {
      normalized.add(cleaned);
    }
  }
  return normalized;
}

/**
 * Validate an OpenAI-compatible cloud OSS endpoint URL fail-closed against SSRF.
 *
 * Security invariants:
 * - Strictly `https:` protocol only (rejects `http:`, `file:`, `ftp:`, etc.).
 * - Rejects embedded URL credentials (`user:pass@host`) and control characters.
 * - Rejects `localhost`, `.localhost`/`.local`/`.internal`, cloud metadata hosts,
 *   single-label internal hostnames, `%` zone IDs, and all private/loopback/
 *   reserved IPv4 & IPv6 literals.
 *
 * @throws {OssRouterError} with code `"SSRF_BLOCKED"` on any rejected URL.
 */
export function validateOssEndpointUrl(
  rawUrl: unknown,
  options: { allowedHosts?: ReadonlySet<string> } = {},
): URL {
  if (typeof rawUrl !== "string") {
    throw new OssRouterError("SSRF_BLOCKED", "OSS endpoint URL must be a string");
  }
  if (hasControlCharacters(rawUrl)) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      "OSS endpoint URL must not contain control characters",
    );
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > OSS_ROUTER_LIMITS.maxUrlLength) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      "OSS endpoint URL is empty or exceeds maximum length",
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new OssRouterError("SSRF_BLOCKED", "OSS endpoint URL is malformed");
  }

  if (parsed.protocol !== "https:") {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      `OSS endpoint URL must use https: (got ${parsed.protocol})`,
    );
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      "OSS endpoint URL must not contain embedded credentials",
    );
  }

  const host = normalizeHostname(parsed.hostname);
  if (!host || host.includes("%")) {
    throw new OssRouterError("SSRF_BLOCKED", "OSS endpoint URL has an invalid hostname");
  }

  const normalizedAllowedHosts = normalizeAllowedHosts(options.allowedHosts);
  if (normalizedAllowedHosts && !normalizedAllowedHosts.has(host)) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      `OSS endpoint host "${host}" is not in the allowed host list`,
    );
  }

  if (
    BLOCKED_EXACT_HOSTS.has(host) ||
    BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))
  ) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      `OSS endpoint host "${host}" is a blocked local or internal destination`,
    );
  }

  const unbracketed =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;

  if (net.isIPv4(unbracketed)) {
    if (isPrivateOrReservedIPv4(unbracketed)) {
      throw new OssRouterError(
        "SSRF_BLOCKED",
        `OSS endpoint targets a private, loopback, or reserved IPv4 address`,
      );
    }
    return parsed;
  }

  if (host.startsWith("[") || net.isIPv6(unbracketed)) {
    if (isPrivateOrReservedIPv6(unbracketed)) {
      throw new OssRouterError(
        "SSRF_BLOCKED",
        `OSS endpoint targets a private, loopback, or reserved IPv6 address`,
      );
    }
    return parsed;
  }

  if (!host.includes(".")) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      "OSS endpoint must target a fully qualified public hostname",
    );
  }

  return parsed;
}

/**
 * Perform pre-flight DNS resolution for `hostname` prior to calling `fetch()` and
 * verify EVERY returned IPv4/IPv6 record is globally routable. Fails closed on
 * DNS failure, empty answers, or any private/loopback/reserved IP record.
 *
 * Note: Because standard Web Fetch does not pin the resolved IP address at the
 * socket layer across separate lookups, operators should pair pre-flight DNS
 * validation with explicit `allowedHosts` pinning for production endpoints.
 *
 * @throws {OssRouterError} with code `"SSRF_BLOCKED"` on any blocked address or DNS failure.
 */
export async function resolveAndValidateOssEndpointHost(
  hostname: string,
  lookupFn: OssDnsLookupFn = defaultDnsLookup,
): Promise<string[]> {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!host || host.includes("%")) {
    throw new OssRouterError("SSRF_BLOCKED", "OSS endpoint has an invalid hostname");
  }

  const unbracketed =
    host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;

  if (net.isIPv4(unbracketed)) {
    if (isPrivateOrReservedIPv4(unbracketed)) {
      throw new OssRouterError(
        "SSRF_BLOCKED",
        "OSS endpoint targets a private, loopback, or reserved IPv4 address",
      );
    }
    return [unbracketed];
  }

  if (host.startsWith("[") || net.isIPv6(unbracketed)) {
    if (isPrivateOrReservedIPv6(unbracketed)) {
      throw new OssRouterError(
        "SSRF_BLOCKED",
        "OSS endpoint targets a private, loopback, or reserved IPv6 address",
      );
    }
    return [unbracketed];
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookupFn(host, { all: true, verbatim: true });
  } catch (err) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      `DNS resolution failed for OSS endpoint host ${host}: ${err instanceof Error ? err.message : "unknown error"}`,
      { cause: err },
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new OssRouterError(
      "SSRF_BLOCKED",
      `DNS resolution returned no addresses for OSS endpoint host ${host}`,
    );
  }

  const validated: string[] = [];
  for (const record of records) {
    const addr = typeof record?.address === "string" ? record.address.trim() : "";
    if (net.isIPv4(addr)) {
      if (isPrivateOrReservedIPv4(addr)) {
        throw new OssRouterError(
          "SSRF_BLOCKED",
          `OSS endpoint host ${host} resolved to a private or reserved IPv4 address`,
        );
      }
      validated.push(addr);
    } else if (net.isIPv6(addr)) {
      if (isPrivateOrReservedIPv6(addr)) {
        throw new OssRouterError(
          "SSRF_BLOCKED",
          `OSS endpoint host ${host} resolved to a private or reserved IPv6 address`,
        );
      }
      validated.push(addr);
    } else {
      throw new OssRouterError(
        "SSRF_BLOCKED",
        `OSS endpoint host ${host} resolved to an unrecognized IP address format`,
      );
    }
  }

  return validated;
}

/**
 * Read a Fetch `Response` body as UTF-8 text while enforcing a hard byte limit.
 * Cancels the underlying stream immediately upon exceeding `maxBytes` to prevent
 * memory exhaustion DoS from malicious or misconfigured upstream endpoints.
 *
 * @throws {OssRouterError} with code `"RESPONSE_TOO_LARGE"` if body exceeds `maxBytes`.
 */
export async function readBoundedResponseText(
  response: Response,
  maxBytes: number,
): Promise<string> {
  if (!Number.isInteger(maxBytes) || maxBytes < 1) {
    throw new OssRouterError(
      "INVALID_CONFIG",
      "maxBytes must be a positive integer",
    );
  }

  const declaredLen = response.headers.get("content-length");
  if (declaredLen !== null) {
    const parsedLen = Number.parseInt(declaredLen, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      if (response.body) {
        await response.body.cancel().catch(() => {
          // Best-effort cancellation of declared-oversized upstream body.
        });
      }
      throw new OssRouterError(
        "RESPONSE_TOO_LARGE",
        `OSS endpoint response exceeds maximum allowed size (${maxBytes} bytes)`,
      );
    }
  }

  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new OssRouterError(
        "RESPONSE_TOO_LARGE",
        `OSS endpoint response exceeds maximum allowed size (${maxBytes} bytes)`,
      );
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {
            // Best-effort cancellation of oversized streaming response.
          });
          throw new OssRouterError(
            "RESPONSE_TOO_LARGE",
            `OSS endpoint response stream exceeded maximum allowed size (${maxBytes} bytes)`,
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, totalBytes).toString("utf8");
}

// ---------------------------------------------------------------------------
// Strict Fail-Closed JFX-Only Output Guard (Zero Raw Shell)
// ---------------------------------------------------------------------------

/** Unconstrained shell opcodes categorically prohibited in JFX output (`ADR-021` §2.4). */
const FORBIDDEN_JFX_OPCODES = new Set<string>([
  "RUN_COMMAND",
  "EXEC_SHELL",
  "EVAL",
  "SHELL",
  "SPAWN_SHELL",
  "SYSTEM_EXEC",
  "EXEC_COMMAND",
  "RUN_SHELL",
]);

/** Shell interpreter binaries prohibited in JFX execution fields (blocks split-field RUN_SYSTEM_TOOL bypasses). */
const FORBIDDEN_SHELL_BINARIES = new Set<string>([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "csh",
  "tcsh",
  "fish",
  "ash",
  "cmd",
  "cmd.exe",
  "command.com",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "wscript",
  "wscript.exe",
  "cscript",
  "cscript.exe",
  "mshta",
  "mshta.exe",
]);

/** Patterns that MUST NEVER appear anywhere in a structured JFX response. */
const GLOBAL_FORBIDDEN_SHELL_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  {
    label: "forbidden unconstrained shell opcode",
    re: /\b(?:RUN_COMMAND|EXEC_SHELL|SPAWN_SHELL|SYSTEM_EXEC|EXEC_COMMAND|RUN_SHELL)\b/i,
  },
  {
    label: "POSIX shell -c invocation",
    re: /\b(?:bash|sh|zsh|dash|ksh)\s+(?:--?[a-z0-9-]+\s+)*-[a-z]*c\b/i,
  },
  {
    label: "POSIX shell binary path",
    re: /(?:^|[\s"'`(])\/(?:[\w.-]+\/)*bin\/(?:ba|da|z|k|a|c|tc)?sh\b/i,
  },
  {
    label: "PowerShell invocation",
    re: /\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|invoke-expression)\b/i,
  },
  {
    label: "Windows cmd.exe /c or /k invocation",
    re: /\bcmd(?:\.exe)?\s+(?:\/[a-z0-9:]+\s+)*\/[ck]\b/i,
  },
  {
    label: "Windows full path shell binary",
    re: /(?:^|[\s"'`(])[a-z]:\\[^\s"'`]*\\(?:cmd|powershell|pwsh|wscript|cscript|mshta)(?:\.exe)?\b/i,
  },
  {
    label: "shell command substitution",
    re: /`|\$\(/,
  },
];

/** Execution-bearing JFX keys where shell binaries & chaining metacharacters are prohibited. */
const EXECUTION_FIELD_KEYS = new Set<string>([
  "op",
  "opcode",
  "operation",
  "operations",
  "command",
  "cmd",
  "script",
  "action",
  "args",
  "argv",
  "step",
  "steps",
  "if",
  "then",
  "else",
  "verify",
  "rollback",
  "on_fail",
  "tool",
  "target",
]);

const EXECUTION_CHAINING_RE = /&&|\|\||;|\|/;

function extractNormalizedBasename(rawToken: string): string {
  const unquoted = rawToken.trim().replace(/^["']+|["']+$/g, "").trim();
  if (!unquoted) return "";
  const segments = unquoted.split(/[\\/]/).filter((seg) => seg.length > 0);
  const last = segments[segments.length - 1] ?? "";
  return last.replace(/^["']+|["']+$/g, "").toLowerCase();
}

function inspectJfxValue(
  value: unknown,
  path: string,
  inExecutionContext: boolean,
  depth: number,
  violations: string[],
): void {
  if (depth > OSS_ROUTER_LIMITS.maxJsonInspectionDepth) {
    violations.push(`${path}: exceeded maximum JFX JSON nesting depth (${OSS_ROUTER_LIMITS.maxJsonInspectionDepth})`);
    return;
  }

  if (typeof value === "string") {
    const trimmed = value.trim();
    const upperTrimmed = trimmed.toUpperCase();
    if (inExecutionContext && FORBIDDEN_JFX_OPCODES.has(upperTrimmed)) {
      violations.push(`${path}: forbidden JFX opcode "${upperTrimmed}"`);
      return;
    }

    if (inExecutionContext && trimmed.length > 0) {
      const fullBasename = extractNormalizedBasename(trimmed);
      if (FORBIDDEN_SHELL_BINARIES.has(fullBasename)) {
        violations.push(`${path}: forbidden shell binary "${fullBasename}" in execution field`);
      } else {
        const leadingToken = trimmed.split(/\s+/)[0] ?? "";
        const leadingBasename = extractNormalizedBasename(leadingToken);
        if (FORBIDDEN_SHELL_BINARIES.has(leadingBasename)) {
          violations.push(`${path}: forbidden shell binary "${leadingBasename}" in execution field`);
        }
      }
    }

    for (const pattern of GLOBAL_FORBIDDEN_SHELL_PATTERNS) {
      if (pattern.re.test(value)) {
        violations.push(`${path}: ${pattern.label}`);
      }
    }

    if (inExecutionContext && EXECUTION_CHAINING_RE.test(value)) {
      violations.push(`${path}: shell chaining metacharacter in execution field`);
    }
    return;
  }

  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      inspectJfxValue(value[i], `${path}[${i}]`, inExecutionContext, depth + 1, violations);
    }
    return;
  }

  if (value !== null && typeof value === "object") {
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      const normalizedKey = key.trim().toLowerCase();
      if (FORBIDDEN_JFX_OPCODES.has(key.trim().toUpperCase())) {
        violations.push(`${path}.${key}: forbidden JFX opcode key`);
      }
      const childExecContext = inExecutionContext || EXECUTION_FIELD_KEYS.has(normalizedKey);
      inspectJfxValue(nested, `${path}.${key}`, childExecContext, depth + 1, violations);
    }
  }
}

/**
 * Inspect raw or parsed JFX model output and return a list of detected shell/safety
 * violations. Returns an empty array only when the output passes all fail-closed checks.
 */
export function detectUnsafeShellPatterns(rawOutput: unknown): string[] {
  const violations: string[] = [];

  if (typeof rawOutput === "string") {
    for (const pattern of GLOBAL_FORBIDDEN_SHELL_PATTERNS) {
      if (pattern.re.test(rawOutput)) {
        violations.push(`raw: ${pattern.label}`);
      }
    }
    // Also attempt JSON parsing so nested execution fields (`IF`/`VERIFY`/`ROLLBACK`) are checked.
    try {
      const parsed: unknown = JSON.parse(rawOutput);
      inspectJfxValue(parsed, "$", false, 0, violations);
    } catch {
      // Raw non-JSON string: apply strict chaining check on top-level text as well.
      if (EXECUTION_CHAINING_RE.test(rawOutput)) {
        violations.push("raw: shell chaining metacharacter in non-JSON JFX output");
      }
    }
    return violations;
  }

  inspectJfxValue(rawOutput, "$", false, 0, violations);
  return violations;
}

/**
 * Assert fail-closed that a structured JFX generation response contains ZERO raw shell
 * opcodes (`RUN_COMMAND`, `EXEC_SHELL`, etc.), raw shell invocations (`bash -c`,
 * `powershell`, `cmd /c`), or shell metacharacter chains (including inside nested
 * `IF` / `VERIFY` / `ROLLBACK` steps).
 *
 * @throws {OssRouterError} with code `"UNSAFE_SHELL_OUTPUT"` if any violation is detected.
 */
export function assertSafeJfxOutput(rawOutput: unknown): void {
  const violations = detectUnsafeShellPatterns(rawOutput);
  if (violations.length > 0) {
    throw new OssRouterError(
      "UNSAFE_SHELL_OUTPUT",
      `Rejected unsafe shell output in JFX response: ${violations[0]}`,
    );
  }
}

// ---------------------------------------------------------------------------
// Per-Provider Sliding-Window Circuit Breaker
// ---------------------------------------------------------------------------

interface InternalBreakerEntry {
  status: CircuitStatus;
  failures: number[];
  openedAtMs: number | null;
  cooldownUntilMs: number | null;
  halfOpenProbeInFlight: boolean;
}

/**
 * Per-provider sliding-window circuit breaker (`ADR-021` §2.3).
 *
 * Lifecycle:
 * - **Closed:** tracks failure timestamps inside `[now - windowMs, now]`.
 *   Opens once `failures.length >= failureThreshold`.
 * - **Open:** rejects attempts until `now >= cooldownUntilMs`.
 * - **Half-Open:** after cooldown expires, admits exactly ONE probe request.
 *   A successful probe closes the circuit; a failed probe immediately re-opens it.
 */
export class SlidingWindowCircuitBreaker {
  private readonly failureThreshold: number;
  private readonly windowMs: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private lastNow = Number.NEGATIVE_INFINITY;
  private readonly entries = new Map<string, InternalBreakerEntry>();

  constructor(config: SlidingCircuitBreakerConfig = {}) {
    const threshold =
      config.failureThreshold ?? OSS_ROUTER_LIMITS.defaultCircuitFailureThreshold;
    const windowMs = config.windowMs ?? OSS_ROUTER_LIMITS.defaultCircuitWindowMs;
    const cooldownMs =
      config.cooldownMs ?? OSS_ROUTER_LIMITS.defaultCircuitCooldownMs;

    if (
      !Number.isInteger(threshold) ||
      threshold < 1 ||
      threshold > OSS_ROUTER_LIMITS.maxCircuitFailureThreshold
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `circuitBreaker.failureThreshold must be an integer in [1, ${OSS_ROUTER_LIMITS.maxCircuitFailureThreshold}]`,
      );
    }
    if (
      !Number.isFinite(windowMs) ||
      windowMs < OSS_ROUTER_LIMITS.minCircuitWindowMs ||
      windowMs > OSS_ROUTER_LIMITS.maxCircuitWindowMs
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `circuitBreaker.windowMs must be in [${OSS_ROUTER_LIMITS.minCircuitWindowMs}, ${OSS_ROUTER_LIMITS.maxCircuitWindowMs}]`,
      );
    }
    if (
      !Number.isFinite(cooldownMs) ||
      cooldownMs < OSS_ROUTER_LIMITS.minCircuitCooldownMs ||
      cooldownMs > OSS_ROUTER_LIMITS.maxCircuitCooldownMs
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `circuitBreaker.cooldownMs must be in [${OSS_ROUTER_LIMITS.minCircuitCooldownMs}, ${OSS_ROUTER_LIMITS.maxCircuitCooldownMs}]`,
      );
    }

    this.failureThreshold = threshold;
    this.windowMs = windowMs;
    this.cooldownMs = cooldownMs;
    this.now = config.now ?? (() => Date.now());
  }

  /** Monotonic clamp so backward wall-clock adjustments cannot freeze open cooldowns. */
  private currentTimeMs(): number {
    const rawNow = this.now();
    if (Number.isFinite(rawNow)) {
      this.lastNow = Math.max(this.lastNow, rawNow);
    }
    return Number.isFinite(this.lastNow) ? this.lastNow : 0;
  }

  private getOrCreate(providerId: string): InternalBreakerEntry {
    let entry = this.entries.get(providerId);
    if (!entry) {
      entry = {
        status: "closed",
        failures: [],
        openedAtMs: null,
        cooldownUntilMs: null,
        halfOpenProbeInFlight: false,
      };
      this.entries.set(providerId, entry);
    }
    return entry;
  }

  private pruneAndAdvance(entry: InternalBreakerEntry, nowMs: number): void {
    const cutoff = nowMs - this.windowMs;
    entry.failures = entry.failures.filter((ts) => ts >= cutoff);

    if (
      entry.status === "open" &&
      entry.cooldownUntilMs !== null &&
      nowMs >= entry.cooldownUntilMs
    ) {
      entry.status = "half_open";
      entry.halfOpenProbeInFlight = false;
    }
  }

  /** Inspect current circuit state without acquiring a half-open probe permit. */
  getState(providerId: string): SlidingCircuitState {
    const nowMs = this.currentTimeMs();
    const entry = this.getOrCreate(providerId);
    this.pruneAndAdvance(entry, nowMs);

    return {
      provider_id: providerId,
      status: entry.status,
      failures_in_window: entry.failures.length,
      opened_at_ms: entry.openedAtMs,
      cooldown_until_ms: entry.cooldownUntilMs,
      half_open_probe_in_flight: entry.halfOpenProbeInFlight,
    };
  }

  /** Return `true` if the provider is eligible to receive a request right now. */
  canAttempt(providerId: string): boolean {
    const state = this.getState(providerId);
    if (state.status === "closed") return true;
    if (state.status === "half_open") return !state.half_open_probe_in_flight;
    return false;
  }

  /**
   * Attempt to acquire an execution permit for `providerId`.
   * In `"half_open"` state, admits at most one concurrent probe.
   */
  acquirePermit(providerId: string): boolean {
    const nowMs = this.currentTimeMs();
    const entry = this.getOrCreate(providerId);
    this.pruneAndAdvance(entry, nowMs);

    if (entry.status === "closed") {
      return true;
    }
    if (entry.status === "half_open" && !entry.halfOpenProbeInFlight) {
      entry.halfOpenProbeInFlight = true;
      return true;
    }
    return false;
  }

  /** Record a successful call, closing the circuit and resetting its failure window. */
  recordSuccess(providerId: string): void {
    const entry = this.getOrCreate(providerId);
    entry.status = "closed";
    entry.failures = [];
    entry.openedAtMs = null;
    entry.cooldownUntilMs = null;
    entry.halfOpenProbeInFlight = false;
  }

  /** Record a failed call; opens (or re-opens from half-open) when threshold is reached. */
  recordFailure(providerId: string): void {
    const nowMs = this.currentTimeMs();
    const entry = this.getOrCreate(providerId);
    this.pruneAndAdvance(entry, nowMs);

    if (entry.status === "half_open") {
      // Half-open probe failed: immediately re-open for another full cooldown.
      entry.status = "open";
      entry.openedAtMs = nowMs;
      entry.cooldownUntilMs = nowMs + this.cooldownMs;
      entry.halfOpenProbeInFlight = false;
      entry.failures.push(nowMs);
      return;
    }

    entry.failures.push(nowMs);
    if (entry.failures.length >= this.failureThreshold) {
      entry.status = "open";
      entry.openedAtMs = nowMs;
      entry.cooldownUntilMs = nowMs + this.cooldownMs;
      entry.halfOpenProbeInFlight = false;
    }
  }

  /** Manually reset a provider's circuit breaker to closed. */
  reset(providerId: string): void {
    this.entries.delete(providerId);
  }
}

// ---------------------------------------------------------------------------
// Complexity / Task / Budget / Latency Routing Matrix
// ---------------------------------------------------------------------------

/**
 * Unified predicate for JFX package generation requests across routing, schema
 * selection, mandatory shell guarding, and JSON parsing.
 */
function isJfxGeneration(
  taskKind: OssTaskKind,
  complexity: TaskComplexity,
): boolean {
  return taskKind === "jfx_generation" || complexity === "jfx_generation";
}

function assertValidNonNegativeTokenCount(value: unknown, fieldName: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new OssRouterError(
      "INVALID_REQUEST",
      `${fieldName} must be a finite non-negative number`,
    );
  }
  return value;
}

/**
 * Deterministic model family priority matrix per `(taskKind, complexity)` aligned to `ADR-021`.
 */
function resolveFamilyPriority(
  taskKind: OssTaskKind,
  complexity: TaskComplexity,
  costOptimizedDowngrade: boolean,
): readonly OssModelFamily[] {
  if (isJfxGeneration(taskKind, complexity)) {
    return ["qwen-2.5-coder-7b", "mistral-small-24b", "llama-3.3-70b"];
  }

  // Budget utilization >= 80%: downgrade frontier/70B cloud fallback to lower-cost models first.
  if (costOptimizedDowngrade) {
    return ["mistral-small-24b", "qwen-2.5-coder-7b", "llama-3.3-70b"];
  }

  if (taskKind === "consensus" || complexity === "complex") {
    return ["llama-3.3-70b", "mistral-small-24b", "qwen-2.5-coder-7b"];
  }

  if (taskKind === "diagnosis" && complexity === "moderate") {
    return ["mistral-small-24b", "llama-3.3-70b", "qwen-2.5-coder-7b"];
  }

  // Simple triage / fast structured classification
  return ["mistral-small-24b", "qwen-2.5-coder-7b", "llama-3.3-70b"];
}

// ---------------------------------------------------------------------------
// OssFallbackRouter
// ---------------------------------------------------------------------------

/**
 * Multi-model open-source LLM fallback router (`ADR-021` / `FEAT-029`).
 *
 * Coordinates model selection across `llama-3.3-70b`, `qwen-2.5-coder-7b`, and
 * `mistral-small-24b`, sliding-window circuit breaking, SSRF-guarded HTTPS calls,
 * bounded streaming response reads, and strict fail-closed JFX-only output guarding.
 */
export class OssFallbackRouter {
  private readonly endpoints: readonly OssModelEndpoint[];
  private readonly circuitBreaker: SlidingWindowCircuitBreaker;
  private readonly maxFailoverAttempts: number;
  private readonly defaultTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly requireZeroDataRetention: boolean;
  private readonly allowedHosts?: ReadonlySet<string>;
  private readonly fetchFn: OssFetchFn;
  private readonly dnsLookup: OssDnsLookupFn;
  private readonly now: () => number;

  constructor(options: OssFallbackRouterOptions = {}) {
    const endpoints = options.endpoints ?? DEFAULT_OSS_MODEL_POOL;
    if (!Array.isArray(endpoints) || endpoints.length === 0) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        "OssFallbackRouter requires at least one OSS model endpoint",
      );
    }

    const defaultTimeoutMs =
      options.defaultTimeoutMs ?? OSS_ROUTER_LIMITS.defaultTimeoutMs;
    if (
      !Number.isFinite(defaultTimeoutMs) ||
      defaultTimeoutMs < OSS_ROUTER_LIMITS.minTimeoutMs ||
      defaultTimeoutMs > OSS_ROUTER_LIMITS.maxTimeoutMs
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `defaultTimeoutMs must be in [${OSS_ROUTER_LIMITS.minTimeoutMs}, ${OSS_ROUTER_LIMITS.maxTimeoutMs}]`,
      );
    }

    const maxResponseBytes =
      options.maxResponseBytes ?? OSS_ROUTER_LIMITS.defaultMaxResponseBytes;
    if (
      !Number.isInteger(maxResponseBytes) ||
      maxResponseBytes < OSS_ROUTER_LIMITS.minResponseBytes ||
      maxResponseBytes > OSS_ROUTER_LIMITS.hardMaxResponseBytes
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `maxResponseBytes must be an integer in [${OSS_ROUTER_LIMITS.minResponseBytes}, ${OSS_ROUTER_LIMITS.hardMaxResponseBytes}]`,
      );
    }

    const maxFailoverAttempts =
      options.maxFailoverAttempts ?? OSS_ROUTER_LIMITS.defaultMaxFailoverAttempts;
    if (
      !Number.isInteger(maxFailoverAttempts) ||
      maxFailoverAttempts < 1 ||
      maxFailoverAttempts > OSS_ROUTER_LIMITS.maxFailoverAttemptsCeiling
    ) {
      throw new OssRouterError(
        "INVALID_CONFIG",
        `maxFailoverAttempts must be an integer in [1, ${OSS_ROUTER_LIMITS.maxFailoverAttemptsCeiling}]`,
      );
    }

    const requireZeroDataRetention = options.requireZeroDataRetention ?? true;
    const normalizedAllowedHosts = normalizeAllowedHosts(options.allowedHosts);
    const seenProviderIds = new Set<string>();

    // Validate every endpoint URL & policy fail-closed at construction time.
    for (const ep of endpoints) {
      if (!ep.provider_id || !ep.model_id) {
        throw new OssRouterError(
          "INVALID_CONFIG",
          "Every OSS model endpoint requires non-empty provider_id and model_id",
        );
      }
      if (seenProviderIds.has(ep.provider_id)) {
        throw new OssRouterError(
          "INVALID_CONFIG",
          `Duplicate OSS provider_id "${ep.provider_id}"`,
        );
      }
      seenProviderIds.add(ep.provider_id);

      validateOssEndpointUrl(ep.endpoint_url, {
        allowedHosts: normalizedAllowedHosts,
      });

      if (requireZeroDataRetention && !ep.zero_data_retention) {
        throw new OssRouterError(
          "INVALID_CONFIG",
          `OSS endpoint "${ep.provider_id}" does not enable Zero Data Retention (ZDR)`,
        );
      }
      if (
        !Number.isFinite(ep.pricing.input_per_mtok) ||
        ep.pricing.input_per_mtok < 0 ||
        !Number.isFinite(ep.pricing.output_per_mtok) ||
        ep.pricing.output_per_mtok < 0
      ) {
        throw new OssRouterError(
          "INVALID_CONFIG",
          `OSS endpoint "${ep.provider_id}" has invalid pricing`,
        );
      }
      if (!Number.isFinite(ep.p95_latency_budget_ms) || ep.p95_latency_budget_ms <= 0) {
        throw new OssRouterError(
          "INVALID_CONFIG",
          `OSS endpoint "${ep.provider_id}" has invalid p95_latency_budget_ms`,
        );
      }
    }

    this.endpoints = [...endpoints];
    this.now = options.now ?? (() => Date.now());
    this.circuitBreaker = new SlidingWindowCircuitBreaker({
      ...options.circuitBreaker,
      now: options.circuitBreaker?.now ?? this.now,
    });
    this.maxFailoverAttempts = maxFailoverAttempts;
    this.defaultTimeoutMs = defaultTimeoutMs;
    this.maxResponseBytes = maxResponseBytes;
    this.requireZeroDataRetention = requireZeroDataRetention;
    this.allowedHosts = normalizedAllowedHosts;
    this.fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
    this.dnsLookup = options.dnsLookup ?? defaultDnsLookup;
  }

  /**
   * Select an ordered failover chain of eligible open-source cloud models for the
   * given `(taskKind, complexity, budgetUsd)` and optional latency/privacy constraints.
   *
   * - Returns `[]` immediately when `privacyMode === "local_only"` (zero cloud egress).
   * - Filters out endpoints with open circuit breakers, insufficient budget, ZDR mismatch,
   *   or P95 latency above `maxLatencyMs`.
   * - Orders remaining endpoints according to the `ADR-021` routing matrix.
   */
  selectModelChain(
    taskKind: OssTaskKind,
    complexity: TaskComplexity,
    budgetUsd: number,
    options: SelectModelChainOptions = {},
  ): OssModelEndpoint[] {
    if (typeof budgetUsd !== "number" || !Number.isFinite(budgetUsd) || budgetUsd < 0) {
      throw new OssRouterError(
        "INVALID_REQUEST",
        "budgetUsd must be a finite non-negative number",
      );
    }

    const privacyMode = options.privacyMode ?? "zero_retention_cloud";
    if (privacyMode === "local_only") {
      return [];
    }

    const maxLatencyMs = options.maxLatencyMs;
    if (
      maxLatencyMs !== undefined &&
      (!Number.isFinite(maxLatencyMs) || maxLatencyMs <= 0)
    ) {
      throw new OssRouterError(
        "INVALID_REQUEST",
        "maxLatencyMs must be a finite positive number",
      );
    }

    const estInputTokens =
      options.estimatedInputTokens === undefined
        ? 1_500
        : assertValidNonNegativeTokenCount(
            options.estimatedInputTokens,
            "estimatedInputTokens",
          );
    const estOutputTokens =
      options.estimatedOutputTokens === undefined
        ? 1_024
        : assertValidNonNegativeTokenCount(
            options.estimatedOutputTokens,
            "estimatedOutputTokens",
          );
    const budgetRatio = options.budgetUtilizationRatio ?? 0;
    const costDowngrade =
      Number.isFinite(budgetRatio) &&
      budgetRatio >= OSS_ROUTER_LIMITS.budgetDowngradeThresholdRatio;

    const jfxGen = isJfxGeneration(taskKind, complexity);
    const familyPriority = resolveFamilyPriority(taskKind, complexity, costDowngrade);

    const eligible = this.endpoints.filter((ep) => {
      if (!this.circuitBreaker.canAttempt(ep.provider_id)) {
        return false;
      }
      if (
        (privacyMode === "zero_retention_cloud" || this.requireZeroDataRetention) &&
        !ep.zero_data_retention
      ) {
        return false;
      }
      if (jfxGen && !ep.supports_strict_json_schema) {
        return false;
      }
      if (maxLatencyMs !== undefined && ep.p95_latency_budget_ms > maxLatencyMs) {
        return false;
      }
      const estimatedCost = calculateCost(ep.pricing, estInputTokens, estOutputTokens);
      if (estimatedCost > budgetUsd) {
        return false;
      }
      return true;
    });

    eligible.sort((a, b) => {
      const rankA = familyPriority.indexOf(a.family);
      const rankB = familyPriority.indexOf(b.family);
      const normalizedA = rankA === -1 ? familyPriority.length : rankA;
      const normalizedB = rankB === -1 ? familyPriority.length : rankB;
      if (normalizedA !== normalizedB) return normalizedA - normalizedB;
      return a.p95_latency_budget_ms - b.p95_latency_budget_ms;
    });

    return eligible;
  }

  /**
   * Execute an OpenAI-compatible completion with automatic failover across the
   * selected OSS model chain, SSRF validation, bounded response reads, and strict
   * fail-closed JFX-only output validation.
   */
  async complete<T = unknown>(
    request: OssCompletionRequest<T>,
  ): Promise<OssCompletionResponse<T>> {
    if (!Array.isArray(request.messages) || request.messages.length === 0) {
      throw new OssRouterError(
        "INVALID_REQUEST",
        "messages must be a non-empty array",
      );
    }

    const privacyMode = request.privacyMode ?? "zero_retention_cloud";
    if (privacyMode === "local_only") {
      throw new OssRouterError(
        "PRIVACY_EGRESS_BLOCKED",
        "Cloud OSS inference blocked because privacyMode is local_only",
      );
    }

    const timeoutMs = request.timeoutMs ?? this.defaultTimeoutMs;
    if (
      !Number.isFinite(timeoutMs) ||
      timeoutMs < OSS_ROUTER_LIMITS.minTimeoutMs ||
      timeoutMs > OSS_ROUTER_LIMITS.maxTimeoutMs
    ) {
      throw new OssRouterError(
        "INVALID_REQUEST",
        `timeoutMs must be in [${OSS_ROUTER_LIMITS.minTimeoutMs}, ${OSS_ROUTER_LIMITS.maxTimeoutMs}]`,
      );
    }

    const estimatedInputTokens = estimateTokenCount([...request.messages]);
    const estimatedOutputTokens =
      request.maxTokens === undefined
        ? 1_024
        : assertValidNonNegativeTokenCount(request.maxTokens, "maxTokens");

    const chain = this.selectModelChain(
      request.taskKind,
      request.complexity,
      request.budgetUsd,
      {
        privacyMode,
        maxLatencyMs: request.maxLatencyMs,
        estimatedInputTokens,
        estimatedOutputTokens,
        budgetUtilizationRatio: request.budgetUtilizationRatio,
      },
    );

    if (chain.length === 0) {
      throw new OssRouterError(
        "NO_ELIGIBLE_MODELS",
        `No eligible OSS models available for task=${request.taskKind}, complexity=${request.complexity}, budgetUsd=${request.budgetUsd}`,
      );
    }

    // JFX generation ALWAYS enforces the shell-free JFX guard — cannot be disabled.
    const jfxGen = isJfxGeneration(request.taskKind, request.complexity);
    const enforceJfxGuard = jfxGen ? true : (request.enforceJfxGuard ?? false);

    const maxAttempts = Math.min(chain.length, this.maxFailoverAttempts);
    let lastError: Error | null = null;
    let attempts = 0;

    for (let i = 0; i < maxAttempts; i++) {
      const endpoint = chain[i];
      if (!endpoint) continue;

      if (!this.circuitBreaker.acquirePermit(endpoint.provider_id)) {
        continue;
      }
      attempts += 1;

      try {
        const parsedUrl = validateOssEndpointUrl(endpoint.endpoint_url, {
          allowedHosts: this.allowedHosts,
        });
        await resolveAndValidateOssEndpointHost(parsedUrl.hostname, this.dnsLookup);

        const body: Record<string, unknown> = {
          model: endpoint.model_id,
          messages: request.messages.map((m) => ({ role: m.role, content: m.content })),
        };
        if (request.temperature !== undefined) body.temperature = request.temperature;
        if (request.maxTokens !== undefined) body.max_tokens = request.maxTokens;
        if (request.responseFormat) {
          body.response_format = request.responseFormat;
        } else if (jfxGen) {
          body.response_format = { type: "json_object" };
        }

        const headers: Record<string, string> = {
          "Content-Type": "application/json",
        };
        const apiKey = endpoint.api_key ?? resolveApiKey(endpoint.api_key_env);
        if (apiKey) {
          headers["Authorization"] = `Bearer ${apiKey}`;
        }

        const startedAt = this.now();
        const resp = await this.fetchFn(parsedUrl.toString(), {
          method: "POST",
          redirect: "error",
          headers,
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(timeoutMs),
        });

        const rawText = await readBoundedResponseText(resp, this.maxResponseBytes);
        const latencyMs = Math.max(0, this.now() - startedAt);

        if (!resp.ok) {
          throw new Error(
            `${endpoint.provider_id} HTTP ${resp.status}: ${rawText.slice(0, 256)}`,
          );
        }

        let payload: Record<string, unknown>;
        try {
          payload = JSON.parse(rawText) as Record<string, unknown>;
        } catch (err) {
          throw new Error(`Invalid JSON envelope from ${endpoint.provider_id}`, {
            cause: err,
          });
        }

        const choices = payload.choices as Array<Record<string, unknown>> | undefined;
        const firstChoice = choices?.[0];
        const message = firstChoice?.message as Record<string, unknown> | undefined;
        const content = typeof message?.content === "string" ? message.content : null;
        if (content === null) {
          throw new Error(
            `Malformed completion payload from ${endpoint.provider_id}: missing choices[0].message.content`,
          );
        }

        let parsedValue: T | undefined;
        if (enforceJfxGuard) {
          assertSafeJfxOutput(content);
        }

        if (jfxGen || request.validator) {
          let parsedJson: unknown;
          try {
            parsedJson = JSON.parse(content);
          } catch (err) {
            throw new OssRouterError(
              "VALIDATION_FAILED",
              `Model ${endpoint.model_id} returned non-JSON structured JFX payload`,
              { cause: err },
            );
          }

          if (enforceJfxGuard) {
            assertSafeJfxOutput(parsedJson);
          }

          if (request.validator) {
            const verdict = request.validator(parsedJson);
            if (!verdict.valid) {
              throw new OssRouterError(
                "VALIDATION_FAILED",
                `Structured output validation failed: ${verdict.errors.join("; ")}`,
              );
            }
            parsedValue = verdict.value;
          } else {
            parsedValue = parsedJson as T;
          }
        }

        const usage = payload.usage as Record<string, unknown> | undefined;
        const inputTokens =
          typeof usage?.prompt_tokens === "number" && Number.isFinite(usage.prompt_tokens)
            ? usage.prompt_tokens
            : estimatedInputTokens;
        const outputTokens =
          typeof usage?.completion_tokens === "number" &&
          Number.isFinite(usage.completion_tokens)
            ? usage.completion_tokens
            : estimateTokenCount([{ role: "assistant", content }]);

        const estimatedCostUsd = calculateCost(
          endpoint.pricing,
          inputTokens,
          outputTokens,
        );

        this.circuitBreaker.recordSuccess(endpoint.provider_id);

        return {
          content,
          parsed: parsedValue,
          provider_id: endpoint.provider_id,
          model_id:
            typeof payload.model === "string" && payload.model.length > 0
              ? payload.model
              : endpoint.model_id,
          family: endpoint.family,
          attempts,
          latency_ms: latencyMs,
          input_tokens: inputTokens,
          output_tokens: outputTokens,
          estimated_cost_usd: estimatedCostUsd,
          jfx_guard_passed: enforceJfxGuard,
        };
      } catch (err) {
        this.circuitBreaker.recordFailure(endpoint.provider_id);

        // Fail closed immediately on unsafe shell output or SSRF violations.
        if (
          err instanceof OssRouterError &&
          (err.code === "UNSAFE_SHELL_OUTPUT" || err.code === "SSRF_BLOCKED")
        ) {
          throw err;
        }

        lastError = err instanceof Error ? err : new Error(String(err));
      }
    }

    if (lastError instanceof OssRouterError && lastError.code === "RESPONSE_TOO_LARGE") {
      throw lastError;
    }

    throw new OssRouterError(
      "ALL_PROVIDERS_FAILED",
      `All ${attempts} OSS model attempt(s) failed. Last error: ${lastError?.message ?? "unknown"}`,
      { cause: lastError ?? undefined },
    );
  }

  /** Inspect a provider's current sliding-window circuit breaker state. */
  getCircuitState(providerId: string): SlidingCircuitState {
    return this.circuitBreaker.getState(providerId);
  }

  /** Reset a provider's circuit breaker back to closed. */
  resetCircuit(providerId: string): void {
    this.circuitBreaker.reset(providerId);
  }

  /** Return all registered OSS endpoints (defensive shallow copy). */
  getEndpoints(): readonly OssModelEndpoint[] {
    return [...this.endpoints];
  }
}

/**
 * Factory helper returning a validated `OssFallbackRouter` instance.
 *
 * @param options - Optional pool, circuit breaker, SSRF, and transport overrides.
 */
export function createOssFallbackRouter(
  options?: OssFallbackRouterOptions,
): OssFallbackRouter {
  return new OssFallbackRouter(options);
}
