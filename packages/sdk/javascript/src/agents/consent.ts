/**
 * Cryptographic Single-Use `HMAC-SHA384` Consent Token Issuer & Verifier
 * for IoT `ExecutionAgent` Plugins (`BUG-054`).
 *
 * Security invariants:
 * - Requires an explicit signing secret of `>= 32` bytes (fail-closed; no
 *   default or weak length-only check).
 * - Uses domain-separated `HMAC-SHA384` (48-byte / 384-bit MAC) verified via
 *   constant-time `crypto.timingSafeEqual`.
 * - Binds every token to `(package_id, target_id, nonce, iat, exp)` and
 *   enforces single-use nonce consumption with bounded expiry pruning so static
 *   forgeries, replays, expired tokens, and cross-package/cross-target tokens
 *   all fail closed.
 */
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { IoTAgentError } from "./types.js";

/** Minimum secret length in bytes for `HMAC-SHA384` IoT consent tokens. */
export const CONSENT_SECRET_MIN_BYTES = 32;

/** Default consent token validity window (5 minutes). */
export const DEFAULT_CONSENT_TTL_MS = 5 * 60 * 1000;

const CONSENT_TOKEN_VERSION = "v2";
const CONSENT_HMAC_ALG = "sha384";
const CONSENT_MAC_BYTES = 48; // 384 bits
const CONSENT_KDF_DOMAIN = "justfixit:iot-consent-token:v2";
const DEFAULT_MAX_CONSUMED_NONCES = 10_000;
const MAX_CLOCK_SKEW_MS = 5_000;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Context supplied to custom or default IoT consent token verifiers. */
export interface ConsentVerificationContext {
  consent_token: string;
  package_id: string;
  target_id: string;
  agent_id: string;
}

/** Options for {@link createConsentTokenIssuer}. */
export interface ConsentTokenIssuerOptions {
  /** Shared HMAC secret (`>= 32` bytes). Never log or commit. */
  secret: string | Uint8Array;
  /** Default token lifetime in milliseconds (default: 300000 = 5m, bounds: 1000..900000). */
  ttlMs?: number;
  /** Maximum consumed nonces tracked in memory (default: 10000, bounds: 100..100000). */
  maxConsumedNonces?: number;
  /** Optional clock provider for deterministic tests. */
  now?: () => Date;
}

/** Parameters required to issue a bound single-use IoT consent token. */
export interface ConsentTokenIssueParams {
  package_id: string;
  target_id: string;
  /** Optional per-token lifetime override in milliseconds (bounds: 1000..900000). */
  ttlMs?: number;
}

/** Cryptographic `HMAC-SHA384` consent token issuer & single-use verifier. */
export interface ConsentTokenIssuer {
  /** Issue a fresh single-use `HMAC-SHA384` consent token bound to `(package_id, target_id)`. */
  issue(params: ConsentTokenIssueParams): string;
  /**
   * Verify MAC (`timingSafeEqual`), expiry, `(package_id, target_id)` binding,
   * and single-use nonce consumption. Returns `true` iff valid and unconsumed.
   */
  verifyAndConsume(
    token: string,
    expected: { package_id: string; target_id: string },
  ): boolean;
}

interface ConsentTokenPayload {
  v: 2;
  p: string;
  t: string;
  n: string;
  iat: number;
  exp: number;
}

function normalizeSecretBytes(secret: string | Uint8Array): Uint8Array {
  if (secret instanceof Uint8Array) {
    if (secret.byteLength < CONSENT_SECRET_MIN_BYTES) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `consentSecret must be at least ${CONSENT_SECRET_MIN_BYTES} bytes`,
      );
    }
    return secret;
  }
  if (typeof secret !== "string") {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `consentSecret must be a string or Uint8Array of at least ${CONSENT_SECRET_MIN_BYTES} bytes`,
    );
  }
  const trimmed = secret.trim();
  const bytes = textEncoder.encode(trimmed);
  if (bytes.byteLength < CONSENT_SECRET_MIN_BYTES) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `consentSecret must be at least ${CONSENT_SECRET_MIN_BYTES} bytes`,
    );
  }
  return bytes;
}

function assertBoundedTtl(ttlMs: number): number {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > 15 * 60 * 1000) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      "consent token ttlMs must be an integer between 1000 and 900000",
    );
  }
  return ttlMs;
}

/**
 * Create a domain-separated `HMAC-SHA384` single-use IoT consent token issuer
 * and verifier (`BUG-054`).
 */
export function createConsentTokenIssuer(
  options: ConsentTokenIssuerOptions,
): ConsentTokenIssuer {
  const secretBytes = normalizeSecretBytes(options?.secret);
  const derivedKey = createHmac(CONSENT_HMAC_ALG, secretBytes)
    .update(CONSENT_KDF_DOMAIN)
    .digest();
  const defaultTtlMs = assertBoundedTtl(options.ttlMs ?? DEFAULT_CONSENT_TTL_MS);
  const maxConsumed = options.maxConsumedNonces ?? DEFAULT_MAX_CONSUMED_NONCES;
  if (
    !Number.isSafeInteger(maxConsumed) ||
    maxConsumed < 100 ||
    maxConsumed > 100_000
  ) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      "maxConsumedNonces must be an integer between 100 and 100000",
    );
  }
  const nowFn = options.now ?? (() => new Date());
  const consumedNonces = new Map<string, number>();

  function pruneConsumed(nowMs: number): void {
    // Remove ONLY expired nonces; never evict unexpired consumed nonces (fail-closed on saturation).
    for (const [nonce, exp] of consumedNonces) {
      if (nowMs > exp) consumedNonces.delete(nonce);
    }
  }

  return {
    issue(params: ConsentTokenIssueParams): string {
      const pkgId = typeof params?.package_id === "string" ? params.package_id.trim() : "";
      const targetId = typeof params?.target_id === "string" ? params.target_id.trim() : "";
      if (
        !pkgId ||
        !targetId ||
        CONTROL_CHAR_RE.test(pkgId) ||
        CONTROL_CHAR_RE.test(targetId)
      ) {
        throw new IoTAgentError(
          "INVALID_ARGUMENT",
          "Consent token package_id and target_id must be non-empty control-char-free strings",
        );
      }
      const ttl = assertBoundedTtl(params.ttlMs ?? defaultTtlMs);
      const nowMs = nowFn().getTime();
      const payload: ConsentTokenPayload = {
        v: 2,
        p: pkgId,
        t: targetId,
        n: randomUUID(),
        iat: nowMs,
        exp: nowMs + ttl,
      };
      const encoded = encodeBase64Url(textEncoder.encode(JSON.stringify(payload)));
      const mac = createHmac(CONSENT_HMAC_ALG, derivedKey)
        .update(encoded)
        .digest("base64url");
      return `${CONSENT_TOKEN_VERSION}.${encoded}.${mac}`;
    },

    verifyAndConsume(
      token: string,
      expected: { package_id: string; target_id: string },
    ): boolean {
      if (typeof token !== "string" || CONTROL_CHAR_RE.test(token)) {
        return false;
      }
      const parts = token.trim().split(".");
      if (parts.length !== 3) {
        return false;
      }
      const [verTag, encoded, providedMacB64] = parts;
      if (
        verTag !== CONSENT_TOKEN_VERSION ||
        !encoded ||
        !providedMacB64 ||
        !/^[A-Za-z0-9_-]+$/.test(encoded) ||
        !/^[A-Za-z0-9_-]+$/.test(providedMacB64)
      ) {
        return false;
      }

      let providedMac: Uint8Array;
      try {
        providedMac = decodeBase64Url(providedMacB64);
      } catch {
        return false;
      }
      if (providedMac.byteLength !== CONSENT_MAC_BYTES) {
        return false;
      }
      const expectedMac = createHmac(CONSENT_HMAC_ALG, derivedKey)
        .update(encoded)
        .digest();
      if (
        expectedMac.byteLength !== providedMac.byteLength ||
        !timingSafeEqual(expectedMac, providedMac)
      ) {
        return false;
      }

      let payload: ConsentTokenPayload;
      try {
        const parsed = JSON.parse(
          textDecoder.decode(decodeBase64Url(encoded)),
        ) as Partial<ConsentTokenPayload>;
        if (
          parsed.v !== 2 ||
          typeof parsed.p !== "string" ||
          typeof parsed.t !== "string" ||
          typeof parsed.n !== "string" ||
          !parsed.n ||
          typeof parsed.iat !== "number" ||
          !Number.isFinite(parsed.iat) ||
          typeof parsed.exp !== "number" ||
          !Number.isFinite(parsed.exp)
        ) {
          return false;
        }
        payload = parsed as ConsentTokenPayload;
      } catch {
        return false;
      }

      const nowMs = nowFn().getTime();
      pruneConsumed(nowMs);
      if (nowMs > payload.exp || payload.iat > nowMs + MAX_CLOCK_SKEW_MS) {
        return false;
      }
      if (
        payload.p !== expected.package_id ||
        payload.t !== expected.target_id
      ) {
        return false;
      }
      if (consumedNonces.has(payload.n)) {
        return false;
      }
      // Fail closed if the unexpired nonce ledger is saturated instead of evicting an unexpired entry.
      if (consumedNonces.size >= maxConsumed) {
        return false;
      }

      consumedNonces.set(payload.n, payload.exp);
      return true;
    },
  };
}
