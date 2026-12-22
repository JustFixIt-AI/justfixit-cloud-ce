/**
 * Hybrid Post-Quantum (`ML-DSA-87` FIPS 204 + `ECDSA P-384` / `SHA-384`)
 * v2 dual-signature engine (`ADR-019` Phase 2).
 *
 * Responsibilities & security invariants:
 * - Zero external npm dependencies: uses Node.js built-in `node:crypto`
 *   (OpenSSL 3.5+ native FIPS 204 `ml-dsa-87` and `ec` `secp384r1` with
 *   `sha384` ASN.1 DER signatures), failing closed with a clear error on
 *   older runtimes lacking `ml-dsa-87`.
 * - Wire-format parity with Rust `justfixit-jfx::hybrid_v2` (`fips204` 0.5 +
 *   `ring` 0.17):
 *   - `p384_spki_b64`: exact 120-byte DER SPKI (`23-byte fixed P-384 header` +
 *     `97-byte uncompressed SEC1 point 0x04 || X(48) || Y(48)`).
 *   - `ml_dsa_87_pub_b64`: exact raw 2,592-byte FIPS 204 ML-DSA-87 public key
 *     (wrapped with the 22-byte ASN.1 SPKI prefix for `node:crypto`).
 *   - `p384_sig`: base64 ASN.1 DER ECDSA P-384 / SHA-384 signature.
 *   - `ml_dsa_87_sig`: base64 4,627-byte FIPS 204 ML-DSA-87 signature (empty
 *     context `ctx = ""`).
 * - Mandatory conjunction: `verifyHybridV2` MUST verify BOTH `ECDSA P-384`
 *   AND `ML-DSA-87` over `DOMAIN_PREFIX || payload_bytes`, failing closed on
 *   any version/algorithm/digest/key_id/domain/length/signature discrepancy.
 */

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import type {
  HybridPublicKeyV2,
  SignatureEnvelopeV2,
} from "@justfixit/shared-types";

export type { HybridPublicKeyV2, SignatureEnvelopeV2 };

/** Canonical hybrid v2 combiner identifier (`ADR-019` §3.2). */
export const HYBRID_V2_ALG = "ml-dsa-87+ecdsa-p384-sha384" as const;

/** Canonical digest identifier for the v2 envelope (`ADR-019` §3.2). */
export const HYBRID_V2_DIGEST_ALG = "sha384" as const;

/** Canonical envelope version number (`ADR-019` §3.2). */
export const HYBRID_V2_SIG_VERSION = 2 as const;

/** Strict domain-separation prefix for v1 Ed25519 remote security policy signatures. */
export const SECURITY_POLICY_SIG_DOMAIN_V1 =
  "justfixit-security-policy-v1\n" as const;

/** Strict domain-separation prefix for v1 Ed25519 revocation manifest signatures. */
export const REVOCATIONS_SIG_DOMAIN_V1 =
  "justfixit-revocations-v1\n" as const;

/** Maximum permitted UTF-8 byte length (256 KiB) for a signed `security_policy.toml` payload. */
export const MAX_SECURITY_POLICY_BYTES = 256 * 1024;

/** Strict domain-separation prefixes for all 8 v2 classes (7 artifact classes + trust rotation, `ADR-019` §3.2). */
export const HYBRID_V2_DOMAINS = {
  jfx: "justfixit-jfx-v2\n",
  catalog: "justfixit-catalog-v2\n",
  sigpack: "justfixit-sigpack-v2\n",
  remoteConfig: "justfixit-remote-config-v2\n",
  manifest: "justfixit-manifest-v2\n",
  securityPolicy: "justfixit-security-policy-v2\n",
  revocations: "justfixit-revocations-v2\n",
  trustRotation: "justfixit-trust-rotation-v2\n",
} as const;

/** Logical domain name accepted by {@link signHybridV2} and {@link verifyHybridV2}. */
export type HybridV2DomainName = keyof typeof HYBRID_V2_DOMAINS;

/** Exact wire domain-separation prefix string. */
export type HybridV2DomainPrefix = (typeof HYBRID_V2_DOMAINS)[HybridV2DomainName];

/** Raw NIST FIPS 204 ML-DSA-87 public key size in bytes. */
export const ML_DSA_87_RAW_PUBLIC_KEY_BYTES = 2_592;

/** Raw NIST FIPS 204 ML-DSA-87 signature size in bytes. */
export const ML_DSA_87_SIGNATURE_BYTES = 4_627;

/** Fixed 22-byte ASN.1 DER SubjectPublicKeyInfo header for OID 2.16.840.1.101.3.4.3.19 (id-ml-dsa-87). */
export const ML_DSA_87_SPKI_PREFIX = Buffer.from(
  "30820a32300b060960864801650304031303820a2100",
  "hex",
);

/** Fixed 23-byte ASN.1 DER SubjectPublicKeyInfo header for EC secp384r1 (P-384) uncompressed point. */
export const P384_SPKI_PREFIX = Buffer.from(
  "3076301006072a8648ce3d020106052b81040022036200",
  "hex",
);

/** Raw SEC1 uncompressed P-384 public key point length (`0x04 || X(48) || Y(48)`). */
export const P384_RAW_POINT_BYTES = 97;

/** Exact DER SPKI length for an uncompressed P-384 public key (`23 + 97 = 120`). */
export const P384_SPKI_DER_BYTES = P384_SPKI_PREFIX.length + P384_RAW_POINT_BYTES;

/** Maximum permitted size (16 KiB) for an encoded `X-Config-Signature-V2` header or detached JSON envelope. */
export const MAX_ENVELOPE_V2_HEADER_BYTES = 16 * 1024;

const MIN_P384_DER_SIG_BYTES = 8;
const MAX_P384_DER_SIG_BYTES = 128;
const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const ALLOWED_ENVELOPE_KEYS = new Set([
  "sig_version",
  "hybrid_alg",
  "key_id",
  "digest_alg",
  "p384_sig",
  "ml_dsa_87_sig",
]);
const VALID_DOMAIN_PREFIXES = new Set<string>(Object.values(HYBRID_V2_DOMAINS));

/** Private key bundle for hybrid v2 signing. Never log or commit. */
export interface HybridPrivateKeyV2 {
  key_id: string;
  p384_pkcs8_pem: string;
  ml_dsa_87_pkcs8_pem: string;
}

/** Generated hybrid v2 key pair (public + private halves). */
export interface HybridKeyPairV2 {
  key_id: string;
  publicKey: HybridPublicKeyV2;
  privateKey: HybridPrivateKeyV2;
}

/** Result of {@link verifyHybridV2}. */
export interface HybridVerifyResultV2 {
  valid: boolean;
  key_id?: string;
  error?: string;
}

/**
 * Resolve either a logical domain name (`"jfx"`, `"catalog"`, ...) or an exact
 * wire prefix (`"justfixit-jfx-v2\n"`, ...) into the canonical wire prefix.
 *
 * @throws Error if `domain` is not a recognized `HYBRID_V2_DOMAINS` entry.
 */
export function resolveHybridV2DomainPrefix(
  domain: HybridV2DomainName | HybridV2DomainPrefix,
): HybridV2DomainPrefix {
  if (Object.prototype.hasOwnProperty.call(HYBRID_V2_DOMAINS, domain)) {
    return HYBRID_V2_DOMAINS[domain as HybridV2DomainName];
  }
  if (VALID_DOMAIN_PREFIXES.has(domain)) {
    return domain as HybridV2DomainPrefix;
  }
  throw new Error(`Unsupported hybrid v2 signing domain: '${String(domain)}'`);
}

/**
 * Construct the canonical metadata-bound byte payload signed for
 * `GET /config/v1/security-policy.toml`:
 *
 *   `{policy_version}\n{issued_at_unix}\n{expires_at_unix}\n` || `raw_toml_bytes`
 *
 * Because all three leading fields are strictly base-10 positive safe integers
 * (never containing newlines), the mapping from `(policyVersion, issuedAtUnix,
 * expiresAtUnix, rawToml)` to bytes is injective so headers cannot be spoofed
 * or replayed independently of the TOML body.
 *
 * Must match Rust `justfixit_jfx::hybrid_v2::build_security_policy_signed_payload`
 * byte-for-byte.
 *
 * @throws Error if any metadata field is invalid or `rawToml` is empty, contains
 *   NUL bytes, is invalid UTF-8, or exceeds {@link MAX_SECURITY_POLICY_BYTES} (256 KiB).
 */
export function buildSecurityPolicySignedPayload(
  policyVersion: number,
  issuedAtUnix: number,
  expiresAtUnix: number,
  rawToml: Buffer | Uint8Array | string,
): Buffer {
  if (!Number.isSafeInteger(policyVersion) || policyVersion < 1) {
    throw new Error("security policy policyVersion must be a positive safe integer >= 1");
  }
  if (!Number.isSafeInteger(issuedAtUnix) || issuedAtUnix <= 0) {
    throw new Error("security policy issuedAtUnix must be a positive safe integer");
  }
  if (!Number.isSafeInteger(expiresAtUnix) || expiresAtUnix <= issuedAtUnix) {
    throw new Error("security policy expiresAtUnix must be a safe integer > issuedAtUnix");
  }
  const tomlBuf =
    typeof rawToml === "string"
      ? Buffer.from(rawToml, "utf8")
      : Buffer.isBuffer(rawToml)
        ? rawToml
        : Buffer.from(rawToml);
  if (tomlBuf.length === 0 || tomlBuf.length > MAX_SECURITY_POLICY_BYTES) {
    throw new Error(
      `security policy TOML size ${tomlBuf.length} out of bounds (1..=${MAX_SECURITY_POLICY_BYTES})`,
    );
  }
  if (tomlBuf.includes(0)) {
    throw new Error("security policy TOML must not contain NUL bytes");
  }
  // Enforce fatal UTF-8 validation to match Rust `build_security_policy_signed_payload`.
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(tomlBuf);
  } catch (err) {
    throw new Error("security policy TOML must be valid UTF-8", { cause: err });
  }
  const header = Buffer.from(
    `${policyVersion}\n${issuedAtUnix}\n${expiresAtUnix}\n`,
    "utf8",
  );
  return Buffer.concat([header, tomlBuf]);
}

/**
 * Construct the exact v1 Ed25519 domain-separated signing input for
 * `GET /config/v1/security-policy.toml`:
 *
 *   `justfixit-security-policy-v1\n` || `buildSecurityPolicySignedPayload(...)`
 *
 * Must match Rust `justfixit_jfx::hybrid_v2::build_security_policy_v1_signing_input`
 * byte-for-byte.
 */
export function buildSecurityPolicyV1SigningInput(
  policyVersion: number,
  issuedAtUnix: number,
  expiresAtUnix: number,
  rawToml: Buffer | Uint8Array | string,
): Buffer {
  const payload = buildSecurityPolicySignedPayload(
    policyVersion,
    issuedAtUnix,
    expiresAtUnix,
    rawToml,
  );
  return Buffer.concat([
    Buffer.from(SECURITY_POLICY_SIG_DOMAIN_V1, "utf8"),
    payload,
  ]);
}

/**
 * Construct the exact domain-separated byte input signed by both `ECDSA P-384`
 * and `ML-DSA-87`: `DOMAIN_PREFIX || payload_bytes`.
 */
export function buildHybridV2SigningInput(
  domain: HybridV2DomainName | HybridV2DomainPrefix,
  payload: Buffer | Uint8Array | string,
): Buffer {
  const prefix = resolveHybridV2DomainPrefix(domain);
  const payloadBuf =
    typeof payload === "string"
      ? Buffer.from(payload, "utf8")
      : Buffer.isBuffer(payload)
        ? payload
        : Buffer.from(payload);
  return Buffer.concat([Buffer.from(prefix, "utf8"), payloadBuf]);
}

/**
 * Strictly decode standard base64, rejecting whitespace, malformed padding, or
 * non-canonical trailing bits.
 */
function decodeStrictBase64(raw: string): Buffer | null {
  if (
    typeof raw !== "string" ||
    raw.length === 0 ||
    raw.length % 4 !== 0 ||
    !STRICT_BASE64_RE.test(raw)
  ) {
    return null;
  }
  const decoded = Buffer.from(raw, "base64");
  if (decoded.length === 0 || decoded.toString("base64") !== raw) {
    return null;
  }
  return decoded;
}

/**
 * Validate a `key_id` identifier (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
 */
export function isValidHybridKeyId(keyId: unknown): keyId is string {
  return typeof keyId === "string" && KEY_ID_RE.test(keyId);
}

/**
 * Extract the raw 97-byte uncompressed SEC1 P-384 public point from a
 * base64-encoded 120-byte DER SPKI (`p384_spki_b64`).
 *
 * Enforces the exact 23-byte `secp384r1` SPKI DER prefix and `0x04` uncompressed
 * point marker so Rust (`ring`) and Node.js (`node:crypto`) agree 100% on key bytes.
 *
 * @throws Error if `p384SpkiB64` is malformed or not a valid uncompressed P-384 SPKI.
 */
export function extractP384RawPointFromSpki(p384SpkiB64: string): Buffer {
  const der = decodeStrictBase64(p384SpkiB64);
  if (!der || der.length !== P384_SPKI_DER_BYTES) {
    throw new Error(
      `Invalid P-384 SPKI: expected ${P384_SPKI_DER_BYTES}-byte base64 DER`,
    );
  }
  if (!der.subarray(0, P384_SPKI_PREFIX.length).equals(P384_SPKI_PREFIX)) {
    throw new Error("Invalid P-384 SPKI: unexpected ASN.1 DER header");
  }
  const rawPoint = der.subarray(P384_SPKI_PREFIX.length);
  if (rawPoint.length !== P384_RAW_POINT_BYTES || rawPoint[0] !== 0x04) {
    throw new Error(
      "Invalid P-384 SPKI: expected 97-byte uncompressed SEC1 point starting with 0x04",
    );
  }
  return Buffer.from(rawPoint);
}

/**
 * Wrap a 97-byte uncompressed SEC1 P-384 public key point (`0x04 || X || Y`)
 * into the canonical base64-encoded 120-byte DER SPKI (`p384_spki_b64`).
 */
export function p384SpkiFromRawPoint(rawPoint: Uint8Array): string {
  if (rawPoint.length !== P384_RAW_POINT_BYTES || rawPoint[0] !== 0x04) {
    throw new Error(
      "Invalid P-384 raw point: expected 97 bytes starting with 0x04",
    );
  }
  return Buffer.concat([P384_SPKI_PREFIX, Buffer.from(rawPoint)]).toString(
    "base64",
  );
}

/**
 * Wrap a raw 2,592-byte FIPS 204 ML-DSA-87 public key with the 22-byte ASN.1
 * SPKI DER header for `node:crypto` `createPublicKey`.
 */
function mlDsa87PublicKeyFromRawB64(rawPubB64: string): KeyObject {
  const raw = decodeStrictBase64(rawPubB64);
  if (!raw || raw.length !== ML_DSA_87_RAW_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid ML-DSA-87 public key: expected ${ML_DSA_87_RAW_PUBLIC_KEY_BYTES} raw bytes`,
    );
  }
  const spkiDer = Buffer.concat([ML_DSA_87_SPKI_PREFIX, raw]);
  try {
    const keyObj = createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });
    if ((keyObj.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
      throw new Error(
        `Unexpected ML-DSA-87 key type: ${String(keyObj.asymmetricKeyType)}`,
      );
    }
    return keyObj;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to load ML-DSA-87 public key (requires Node.js with OpenSSL 3.5+ FIPS 204 support): ${msg}`,
      { cause: err },
    );
  }
}

function p384PublicKeyFromSpkiB64(spkiB64: string): KeyObject {
  // Validate exact 120-byte DER header + 97-byte uncompressed SEC1 point first.
  const rawPoint = extractP384RawPointFromSpki(spkiB64);
  const spkiDer = Buffer.concat([P384_SPKI_PREFIX, rawPoint]);
  const keyObj = createPublicKey({
    key: spkiDer,
    format: "der",
    type: "spki",
  });
  if (
    keyObj.asymmetricKeyType !== "ec" ||
    keyObj.asymmetricKeyDetails?.namedCurve !== "secp384r1"
  ) {
    throw new Error("P-384 SPKI did not decode to an EC secp384r1 public key");
  }
  return keyObj;
}

/**
 * Generate a fresh hybrid v2 (`ML-DSA-87` + `ECDSA P-384`) key pair using
 * Node.js built-in `node:crypto` (OpenSSL 3.5+).
 *
 * Fails closed with a descriptive error if `keyId` is invalid or if the current
 * Node.js runtime does not support native FIPS 204 `ml-dsa-87`.
 */
export function generateHybridKeyPairV2(keyId: string): HybridKeyPairV2 {
  if (!isValidHybridKeyId(keyId)) {
    throw new Error(
      `Invalid hybrid v2 key_id '${String(keyId)}': must match ${KEY_ID_RE.source}`,
    );
  }

  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const p384SpkiDer = p384.publicKey.export({ type: "spki", format: "der" });
  if (
    p384SpkiDer.length !== P384_SPKI_DER_BYTES ||
    !p384SpkiDer.subarray(0, P384_SPKI_PREFIX.length).equals(P384_SPKI_PREFIX) ||
    p384SpkiDer[P384_SPKI_PREFIX.length] !== 0x04
  ) {
    throw new Error("Generated P-384 key did not yield canonical 120-byte SPKI DER");
  }

  let mlDsaPair: { publicKey: KeyObject; privateKey: KeyObject };
  try {
    // `@types/node` 22 predates OpenSSL 3.5's `"ml-dsa-87"` overload, which is
    // supported natively at runtime in Node >= 24.7 / v26.8.2.
    const gen = generateKeyPairSync as unknown as (
      type: string,
    ) => { publicKey: KeyObject; privateKey: KeyObject };
    mlDsaPair = gen("ml-dsa-87");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Node.js runtime lacks native FIPS 204 ML-DSA-87 support (OpenSSL 3.5+ required): ${msg}`,
      { cause: err },
    );
  }

  const mlDsaSpkiDer = mlDsaPair.publicKey.export({ type: "spki", format: "der" });
  const expectedMlDsaSpkiLen =
    ML_DSA_87_SPKI_PREFIX.length + ML_DSA_87_RAW_PUBLIC_KEY_BYTES;
  if (
    mlDsaSpkiDer.length !== expectedMlDsaSpkiLen ||
    !mlDsaSpkiDer
      .subarray(0, ML_DSA_87_SPKI_PREFIX.length)
      .equals(ML_DSA_87_SPKI_PREFIX)
  ) {
    throw new Error(
      `Generated ML-DSA-87 key yielded unexpected SPKI DER (${mlDsaSpkiDer.length} bytes)`,
    );
  }
  const mlDsaRawPub = mlDsaSpkiDer.subarray(ML_DSA_87_SPKI_PREFIX.length);

  return {
    key_id: keyId,
    publicKey: {
      key_id: keyId,
      p384_spki_b64: p384SpkiDer.toString("base64"),
      ml_dsa_87_pub_b64: mlDsaRawPub.toString("base64"),
    },
    privateKey: {
      key_id: keyId,
      p384_pkcs8_pem: p384.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
      ml_dsa_87_pkcs8_pem: mlDsaPair.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
    },
  };
}

/**
 * Derive the public key bundle ({@link HybridPublicKeyV2}) from a
 * {@link HybridPrivateKeyV2}.
 */
export function deriveHybridPublicKeyV2(
  privateKey: HybridPrivateKeyV2,
): HybridPublicKeyV2 {
  if (!isValidHybridKeyId(privateKey.key_id)) {
    throw new Error("Invalid hybrid v2 privateKey.key_id");
  }
  const p384Priv = createPrivateKey(privateKey.p384_pkcs8_pem);
  if (
    p384Priv.asymmetricKeyType !== "ec" ||
    p384Priv.asymmetricKeyDetails?.namedCurve !== "secp384r1"
  ) {
    throw new Error("Hybrid v2 private key must contain an EC secp384r1 key");
  }
  const p384SpkiDer = createPublicKey(p384Priv).export({
    type: "spki",
    format: "der",
  });
  const p384SpkiB64 = p384SpkiDer.toString("base64");
  extractP384RawPointFromSpki(p384SpkiB64);

  let mlDsaPriv: KeyObject;
  try {
    mlDsaPriv = createPrivateKey(privateKey.ml_dsa_87_pkcs8_pem);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to load ML-DSA-87 private key (OpenSSL 3.5+ required): ${msg}`,
      { cause: err },
    );
  }
  if ((mlDsaPriv.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
    throw new Error(
      `Hybrid v2 private key must contain an ML-DSA-87 key, got '${String(mlDsaPriv.asymmetricKeyType)}'`,
    );
  }
  const mlDsaSpkiDer = createPublicKey(mlDsaPriv).export({
    type: "spki",
    format: "der",
  });
  const expectedLen =
    ML_DSA_87_SPKI_PREFIX.length + ML_DSA_87_RAW_PUBLIC_KEY_BYTES;
  if (
    mlDsaSpkiDer.length !== expectedLen ||
    !mlDsaSpkiDer
      .subarray(0, ML_DSA_87_SPKI_PREFIX.length)
      .equals(ML_DSA_87_SPKI_PREFIX)
  ) {
    throw new Error("Derived ML-DSA-87 SPKI DER has unexpected prefix or length");
  }
  return {
    key_id: privateKey.key_id,
    p384_spki_b64: p384SpkiB64,
    ml_dsa_87_pub_b64: mlDsaSpkiDer
      .subarray(ML_DSA_87_SPKI_PREFIX.length)
      .toString("base64"),
  };
}

/**
 * Parse and strictly validate a JSON-serialized {@link HybridPrivateKeyV2}
 * (used by env vars like `JUSTFIXIT_CONFIG_HYBRID_V2_KEY_JSON` and CLI
 * `--hybrid-v2-key` files).
 */
export function parseHybridPrivateKeyV2Json(rawJson: string): HybridPrivateKeyV2 {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid hybrid v2 private key JSON: ${msg}`, { cause: err });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Hybrid v2 private key JSON must be an object");
  }
  const obj = parsed as Record<string, unknown>;
  if (
    !isValidHybridKeyId(obj.key_id) ||
    typeof obj.p384_pkcs8_pem !== "string" ||
    typeof obj.ml_dsa_87_pkcs8_pem !== "string" ||
    !obj.p384_pkcs8_pem.trim() ||
    !obj.ml_dsa_87_pkcs8_pem.trim()
  ) {
    throw new Error(
      "Hybrid v2 private key JSON must contain valid key_id, p384_pkcs8_pem, and ml_dsa_87_pkcs8_pem",
    );
  }
  const key: HybridPrivateKeyV2 = {
    key_id: obj.key_id,
    p384_pkcs8_pem: obj.p384_pkcs8_pem,
    ml_dsa_87_pkcs8_pem: obj.ml_dsa_87_pkcs8_pem,
  };
  // Eagerly validate both cryptographic keys fail-closed.
  deriveHybridPublicKeyV2(key);
  return key;
}

/**
 * Produce a hybrid v2 dual signature (`ECDSA P-384 / SHA-384` + `ML-DSA-87`)
 * over `DOMAIN_PREFIX || payload_bytes`.
 *
 * @throws Error if `domain` or `privateKey` is invalid or if the runtime lacks ML-DSA-87.
 */
export function signHybridV2(
  domain: HybridV2DomainName | HybridV2DomainPrefix,
  payload: Buffer | Uint8Array | string,
  privateKey: HybridPrivateKeyV2,
): SignatureEnvelopeV2 {
  if (!isValidHybridKeyId(privateKey.key_id)) {
    throw new Error(
      `Invalid hybrid v2 key_id '${String(privateKey.key_id)}'`,
    );
  }
  const signingInput = buildHybridV2SigningInput(domain, payload);

  const p384Priv = createPrivateKey(privateKey.p384_pkcs8_pem);
  if (
    p384Priv.asymmetricKeyType !== "ec" ||
    p384Priv.asymmetricKeyDetails?.namedCurve !== "secp384r1"
  ) {
    throw new Error("Hybrid v2 p384_pkcs8_pem must be an EC secp384r1 private key");
  }

  let mlDsaPriv: KeyObject;
  try {
    mlDsaPriv = createPrivateKey(privateKey.ml_dsa_87_pkcs8_pem);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to load ML-DSA-87 private key (OpenSSL 3.5+ required): ${msg}`,
      { cause: err },
    );
  }
  if ((mlDsaPriv.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
    throw new Error(
      `Hybrid v2 ml_dsa_87_pkcs8_pem must be an ML-DSA-87 private key, got '${String(mlDsaPriv.asymmetricKeyType)}'`,
    );
  }

  const p384Sig = cryptoSign("sha384", signingInput, p384Priv);
  let mlDsaSig: Buffer;
  try {
    mlDsaSig = cryptoSign(null, signingInput, mlDsaPriv);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to produce ML-DSA-87 signature (OpenSSL 3.5+ required): ${msg}`,
      { cause: err },
    );
  }
  if (mlDsaSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(
      `Unexpected ML-DSA-87 signature length: ${mlDsaSig.length} (expected ${ML_DSA_87_SIGNATURE_BYTES})`,
    );
  }

  return {
    sig_version: HYBRID_V2_SIG_VERSION,
    hybrid_alg: HYBRID_V2_ALG,
    key_id: privateKey.key_id,
    digest_alg: HYBRID_V2_DIGEST_ALG,
    p384_sig: p384Sig.toString("base64"),
    ml_dsa_87_sig: mlDsaSig.toString("base64"),
  };
}

/**
 * Validate structural integrity of a candidate {@link SignatureEnvelopeV2}
 * without running public-key verification.
 *
 * Returns decoded signature buffers on success or an error string on failure.
 */
function validateEnvelopeV2Structure(
  candidate: unknown,
):
  | {
      ok: true;
      envelope: SignatureEnvelopeV2;
      p384SigBytes: Buffer;
      mlDsaSigBytes: Buffer;
    }
  | { ok: false; error: string } {
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    return { ok: false, error: "v2 signature envelope must be a JSON object" };
  }
  const obj = candidate as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
      return {
        ok: false,
        error: `v2 signature envelope contains unexpected field '${key}'`,
      };
    }
  }
  if (obj.sig_version !== HYBRID_V2_SIG_VERSION) {
    return {
      ok: false,
      error: `unsupported sig_version '${String(obj.sig_version)}' (expected ${HYBRID_V2_SIG_VERSION})`,
    };
  }
  if (obj.hybrid_alg !== HYBRID_V2_ALG) {
    return {
      ok: false,
      error: `unsupported hybrid_alg '${String(obj.hybrid_alg)}' (expected '${HYBRID_V2_ALG}')`,
    };
  }
  if (obj.digest_alg !== HYBRID_V2_DIGEST_ALG) {
    return {
      ok: false,
      error: `unsupported digest_alg '${String(obj.digest_alg)}' (expected '${HYBRID_V2_DIGEST_ALG}')`,
    };
  }
  if (!isValidHybridKeyId(obj.key_id)) {
    return { ok: false, error: "invalid or missing key_id in v2 signature envelope" };
  }
  if (typeof obj.p384_sig !== "string" || typeof obj.ml_dsa_87_sig !== "string") {
    return {
      ok: false,
      error: "missing p384_sig or ml_dsa_87_sig string in v2 signature envelope",
    };
  }
  const p384SigBytes = decodeStrictBase64(obj.p384_sig);
  if (
    !p384SigBytes ||
    p384SigBytes.length < MIN_P384_DER_SIG_BYTES ||
    p384SigBytes.length > MAX_P384_DER_SIG_BYTES
  ) {
    return {
      ok: false,
      error: "p384_sig is not valid base64 ASN.1 DER ECDSA P-384 signature bytes",
    };
  }
  const mlDsaSigBytes = decodeStrictBase64(obj.ml_dsa_87_sig);
  if (!mlDsaSigBytes || mlDsaSigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return {
      ok: false,
      error: `ml_dsa_87_sig must decode to exactly ${ML_DSA_87_SIGNATURE_BYTES} bytes`,
    };
  }
  return {
    ok: true,
    envelope: {
      sig_version: HYBRID_V2_SIG_VERSION,
      hybrid_alg: HYBRID_V2_ALG,
      key_id: obj.key_id,
      digest_alg: HYBRID_V2_DIGEST_ALG,
      p384_sig: obj.p384_sig,
      ml_dsa_87_sig: obj.ml_dsa_87_sig,
    },
    p384SigBytes,
    mlDsaSigBytes,
  };
}

/**
 * Verify a {@link SignatureEnvelopeV2} over `DOMAIN_PREFIX || payload_bytes`
 * against an allowlist of trusted {@link HybridPublicKeyV2} keys.
 *
 * Security invariants (fail-closed):
 * - Enforces exact `sig_version === 2`, `hybrid_alg === "ml-dsa-87+ecdsa-p384-sha384"`,
 *   `digest_alg === "sha384"`, valid `key_id`, exact 4,627-byte `ml_dsa_87_sig`,
 *   and strict domain prefix.
 * - Requires an explicit match on `envelope.key_id` in `trustedKeys`.
 * - **Mandatory conjunction:** BOTH `ECDSA P-384 / SHA-384` AND `ML-DSA-87`
 *   MUST pass; if either fails, verification returns `{ valid: false }`.
 */
export function verifyHybridV2(
  domain: HybridV2DomainName | HybridV2DomainPrefix,
  payload: Buffer | Uint8Array | string,
  envelope: unknown,
  trustedKeys: readonly HybridPublicKeyV2[],
): HybridVerifyResultV2 {
  let signingInput: Buffer;
  try {
    signingInput = buildHybridV2SigningInput(domain, payload);
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : "invalid domain",
    };
  }

  if (!Array.isArray(trustedKeys) || trustedKeys.length === 0) {
    return { valid: false, error: "no trusted hybrid v2 public keys configured" };
  }

  const parsed = validateEnvelopeV2Structure(envelope);
  if (!parsed.ok) {
    return { valid: false, error: parsed.error };
  }

  const matchingKeys = trustedKeys.filter(
    (k) => k && typeof k.key_id === "string" && k.key_id === parsed.envelope.key_id,
  );
  if (matchingKeys.length === 0) {
    return {
      valid: false,
      error: `untrusted key_id '${parsed.envelope.key_id}'`,
    };
  }
  if (matchingKeys.length > 1) {
    return {
      valid: false,
      error: `ambiguous duplicate trusted key_id '${parsed.envelope.key_id}'`,
    };
  }
  const trustedKey = matchingKeys[0];

  let p384Pub: KeyObject;
  let mlDsaPub: KeyObject;
  try {
    p384Pub = p384PublicKeyFromSpkiB64(trustedKey.p384_spki_b64);
    mlDsaPub = mlDsa87PublicKeyFromRawB64(trustedKey.ml_dsa_87_pub_b64);
  } catch (err) {
    return {
      valid: false,
      error:
        err instanceof Error
          ? err.message
          : "failed to parse trusted hybrid v2 public key",
    };
  }

  let p384Valid = false;
  let mlDsaValid = false;
  try {
    p384Valid = cryptoVerify(
      "sha384",
      signingInput,
      p384Pub,
      parsed.p384SigBytes,
    );
  } catch {
    p384Valid = false;
  }

  try {
    mlDsaValid = cryptoVerify(
      null,
      signingInput,
      mlDsaPub,
      parsed.mlDsaSigBytes,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      valid: false,
      error: `ML-DSA-87 verification error (OpenSSL 3.5+ required): ${msg}`,
    };
  }

  if (!p384Valid && !mlDsaValid) {
    return {
      valid: false,
      error: "both ECDSA P-384 and ML-DSA-87 signatures failed verification",
    };
  }
  if (!p384Valid) {
    return {
      valid: false,
      error: "ECDSA P-384 signature failed verification (mandatory hybrid conjunction)",
    };
  }
  if (!mlDsaValid) {
    return {
      valid: false,
      error: "ML-DSA-87 signature failed verification (mandatory hybrid conjunction)",
    };
  }

  return { valid: true, key_id: parsed.envelope.key_id };
}

/**
 * Encode a {@link SignatureEnvelopeV2} as a compact base64url JSON string
 * suitable for HTTP headers such as `X-Config-Signature-V2`.
 *
 * Enforces the strict `<= 16 KiB` size ceiling fail-closed.
 */
export function encodeEnvelopeV2Header(envelope: SignatureEnvelopeV2): string {
  const checked = validateEnvelopeV2Structure(envelope);
  if (!checked.ok) {
    throw new Error(`Cannot encode invalid v2 envelope header: ${checked.error}`);
  }
  const encoded = Buffer.from(JSON.stringify(checked.envelope), "utf8").toString(
    "base64url",
  );
  if (Buffer.byteLength(encoded, "utf8") > MAX_ENVELOPE_V2_HEADER_BYTES) {
    throw new Error(
      `Encoded v2 signature header exceeds ${MAX_ENVELOPE_V2_HEADER_BYTES} bytes`,
    );
  }
  return encoded;
}

/**
 * Decode and structurally validate a base64url-encoded JSON
 * {@link SignatureEnvelopeV2} header (e.g. `X-Config-Signature-V2`).
 *
 * Enforces the strict `<= 16 KiB` ceiling before decoding and validates all
 * envelope fields fail-closed.
 */
export function decodeEnvelopeV2Header(header: string): SignatureEnvelopeV2 {
  if (typeof header !== "string") {
    throw new Error("v2 signature header must be a string");
  }
  const trimmed = header.trim();
  if (trimmed.length === 0) {
    throw new Error("v2 signature header is empty");
  }
  if (Buffer.byteLength(trimmed, "utf8") > MAX_ENVELOPE_V2_HEADER_BYTES) {
    throw new Error(
      `v2 signature header exceeds maximum allowed size (${MAX_ENVELOPE_V2_HEADER_BYTES} bytes)`,
    );
  }
  if (!STRICT_BASE64URL_RE.test(trimmed)) {
    throw new Error("v2 signature header contains non-base64url characters");
  }
  const decodedBuf = Buffer.from(trimmed, "base64url");
  if (
    decodedBuf.length === 0 ||
    decodedBuf.length > MAX_ENVELOPE_V2_HEADER_BYTES
  ) {
    throw new Error(
      `decoded v2 signature header exceeds maximum allowed size (${MAX_ENVELOPE_V2_HEADER_BYTES} bytes)`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodedBuf.toString("utf8"));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`v2 signature header is not valid JSON: ${msg}`, {
      cause: err,
    });
  }
  const checked = validateEnvelopeV2Structure(parsed);
  if (!checked.ok) {
    throw new Error(`Invalid v2 signature header envelope: ${checked.error}`);
  }
  return checked.envelope;
}
