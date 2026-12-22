import { describe, it, expect } from "vitest";
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  HYBRID_V2_ALG,
  HYBRID_V2_DOMAINS,
  SECURITY_POLICY_SIG_DOMAIN_V1,
  MAX_SECURITY_POLICY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  MAX_ENVELOPE_V2_HEADER_BYTES,
  P384_RAW_POINT_BYTES,
  P384_SPKI_DER_BYTES,
  buildSecurityPolicySignedPayload,
  buildSecurityPolicyV1SigningInput,
  decodeEnvelopeV2Header,
  deriveHybridPublicKeyV2,
  encodeEnvelopeV2Header,
  extractP384RawPointFromSpki,
  generateHybridKeyPairV2,
  p384SpkiFromRawPoint,
  parseHybridPrivateKeyV2Json,
  signHybridV2,
  verifyHybridV2,
  type HybridPublicKeyV2,
  type HybridV2DomainName,
  type SignatureEnvelopeV2,
} from "../src/hybrid-v2.js";

const here = dirname(fileURLToPath(import.meta.url));
const GOLDEN_VECTOR_PATH = resolve(
  here,
  "../../../fixtures/crypto/hybrid-v2-golden-vectors.json",
);
const SECURITY_POLICY_GOLDEN_VECTOR_PATH = resolve(
  here,
  "../../../fixtures/crypto/security-policy-golden-vector.json",
);
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

type OriginalFiveDomains = Exclude<
  HybridV2DomainName,
  "securityPolicy" | "revocations"
>;

interface GoldenFixture {
  public_key: HybridPublicKeyV2;
  vectors: Record<
    OriginalFiveDomains,
    {
      domain: string;
      payload_b64: string;
      envelope: SignatureEnvelopeV2;
      header_b64url?: string;
    }
  >;
}

interface SecurityPolicyGoldenFixture {
  policy_version: number;
  issued_at_unix: number;
  expires_at_unix: number;
  domain_v1: string;
  domain_v2: string;
  policy_toml: string;
  v1_ed25519_pubkey_hex: string;
  v1_signature_hex: string;
  v2_public_key: HybridPublicKeyV2;
  v2_envelope: SignatureEnvelopeV2;
  v2_header_b64url: string;
  cross_domain_remote_config_v2_envelope: SignatureEnvelopeV2;
  cross_domain_remote_config_v2_header_b64url: string;
}

function loadGoldenFixture(): GoldenFixture {
  return JSON.parse(readFileSync(GOLDEN_VECTOR_PATH, "utf8")) as GoldenFixture;
}

function loadSecurityPolicyGoldenFixture(): SecurityPolicyGoldenFixture {
  return JSON.parse(
    readFileSync(SECURITY_POLICY_GOLDEN_VECTOR_PATH, "utf8"),
  ) as SecurityPolicyGoldenFixture;
}

function flipFirstBitOfBase64(b64: string): string {
  const buf = Buffer.from(b64, "base64");
  buf[0] ^= 0x01;
  return buf.toString("base64");
}

describe("ADR-019 Phase 2: Hybrid v2 (ML-DSA-87 + ECDSA P-384 / SHA-384)", () => {
  const ORIGINAL_FIVE_DOMAINS: OriginalFiveDomains[] = [
    "jfx",
    "catalog",
    "sigpack",
    "remoteConfig",
    "manifest",
  ];
  const ALL_SEVEN_DOMAINS: HybridV2DomainName[] = [
    ...ORIGINAL_FIVE_DOMAINS,
    "securityPolicy",
    "revocations",
  ];

  it("verifies deterministic golden vectors across all 5 domains", () => {
    const fixture = loadGoldenFixture();
    const rawPoint = extractP384RawPointFromSpki(
      fixture.public_key.p384_spki_b64,
    );
    expect(rawPoint.length).toBe(P384_RAW_POINT_BYTES);
    expect(rawPoint[0]).toBe(0x04);
    expect(p384SpkiFromRawPoint(rawPoint)).toBe(
      fixture.public_key.p384_spki_b64,
    );

    for (const domain of ORIGINAL_FIVE_DOMAINS) {
      const vec = fixture.vectors[domain];
      expect(vec.domain).toBe(HYBRID_V2_DOMAINS[domain]);
      const payload = Buffer.from(vec.payload_b64, "base64");
      const res = verifyHybridV2(domain, payload, vec.envelope, [
        fixture.public_key,
      ]);
      expect(res.valid).toBe(true);
      expect(res.key_id).toBe(fixture.public_key.key_id);
      expect(Buffer.from(vec.envelope.ml_dsa_87_sig, "base64").length).toBe(
        ML_DSA_87_SIGNATURE_BYTES,
      );
    }

    // Verify base64url header encoding/decoding on remoteConfig golden vector
    const remoteVec = fixture.vectors.remoteConfig;
    expect(remoteVec.header_b64url).toBeDefined();
    const decoded = decodeEnvelopeV2Header(remoteVec.header_b64url!);
    expect(decoded).toEqual(remoteVec.envelope);
  });

  it("rejects cross-domain replay across all 5 domain pairs", () => {
    const fixture = loadGoldenFixture();
    for (const sourceDomain of ORIGINAL_FIVE_DOMAINS) {
      const vec = fixture.vectors[sourceDomain];
      const payload = Buffer.from(vec.payload_b64, "base64");
      for (const targetDomain of ALL_SEVEN_DOMAINS) {
        if (targetDomain === sourceDomain) continue;
        const res = verifyHybridV2(targetDomain, payload, vec.envelope, [
          fixture.public_key,
        ]);
        expect(res.valid).toBe(false);
      }
    }
  });

  it("enforces mandatory conjunction: rejects valid P-384 + corrupt ML-DSA-87 AND corrupt P-384 + valid ML-DSA-87", () => {
    const fixture = loadGoldenFixture();
    const vec = fixture.vectors.catalog;
    const payload = Buffer.from(vec.payload_b64, "base64");

    const corruptMlDsa: SignatureEnvelopeV2 = {
      ...vec.envelope,
      ml_dsa_87_sig: flipFirstBitOfBase64(vec.envelope.ml_dsa_87_sig),
    };
    const r1 = verifyHybridV2("catalog", payload, corruptMlDsa, [
      fixture.public_key,
    ]);
    expect(r1.valid).toBe(false);
    expect(r1.error).toContain("ML-DSA-87");

    const corruptP384: SignatureEnvelopeV2 = {
      ...vec.envelope,
      p384_sig: flipFirstBitOfBase64(vec.envelope.p384_sig),
    };
    const r2 = verifyHybridV2("catalog", payload, corruptP384, [
      fixture.public_key,
    ]);
    expect(r2.valid).toBe(false);
    expect(r2.error).toContain("ECDSA P-384");
  });

  it("generates keys, derives public keys, parses key JSON, signs, and verifies across all 7 domains", () => {
    const kp = generateHybridKeyPairV2("unit-test-v2-2026");
    expect(Buffer.from(kp.publicKey.p384_spki_b64, "base64").length).toBe(
      P384_SPKI_DER_BYTES,
    );
    expect(deriveHybridPublicKeyV2(kp.privateKey)).toEqual(kp.publicKey);

    const parsedPriv = parseHybridPrivateKeyV2Json(
      JSON.stringify(kp.privateKey),
    );
    expect(parsedPriv).toEqual(kp.privateKey);

    const payload = Buffer.from('{"hello":"post-quantum"}', "utf8");
    for (const domain of ALL_SEVEN_DOMAINS) {
      const env = signHybridV2(domain, payload, kp.privateKey);
      expect(env.sig_version).toBe(2);
      expect(env.hybrid_alg).toBe(HYBRID_V2_ALG);
      expect(env.digest_alg).toBe("sha384");
      expect(env.key_id).toBe("unit-test-v2-2026");
      expect(verifyHybridV2(domain, payload, env, [kp.publicKey]).valid).toBe(
        true,
      );
      expect(
        verifyHybridV2(domain, Buffer.from('{"hello":"tampered"}'), env, [
          kp.publicKey,
        ]).valid,
      ).toBe(false);
    }
  });

  it("fails closed on untrusted key_id, wrong version/alg/digest, truncated ML-DSA-87 sig, extra fields, and empty trust set", () => {
    const fixture = loadGoldenFixture();
    const vec = fixture.vectors.jfx;
    const payload = Buffer.from(vec.payload_b64, "base64");

    expect(verifyHybridV2("jfx", payload, vec.envelope, []).valid).toBe(false);
    expect(
      verifyHybridV2("jfx", payload, vec.envelope, [
        { ...fixture.public_key, key_id: "different-key-id" },
      ]).valid,
    ).toBe(false);
    expect(
      verifyHybridV2(
        "jfx",
        payload,
        { ...vec.envelope, sig_version: 1 },
        [fixture.public_key],
      ).valid,
    ).toBe(false);
    expect(
      verifyHybridV2(
        "jfx",
        payload,
        { ...vec.envelope, hybrid_alg: "ed25519" },
        [fixture.public_key],
      ).valid,
    ).toBe(false);
    expect(
      verifyHybridV2(
        "jfx",
        payload,
        { ...vec.envelope, digest_alg: "sha256" },
        [fixture.public_key],
      ).valid,
    ).toBe(false);
    expect(
      verifyHybridV2(
        "jfx",
        payload,
        { ...vec.envelope, ml_dsa_87_sig: Buffer.alloc(64, 1).toString("base64") },
        [fixture.public_key],
      ).valid,
    ).toBe(false);
    expect(
      verifyHybridV2(
        "jfx",
        payload,
        { ...vec.envelope, unexpected_field: true },
        [fixture.public_key],
      ).valid,
    ).toBe(false);
  });

  it("enforces <= 16 KiB ceiling and strict base64url parsing on header encode/decode", () => {
    const fixture = loadGoldenFixture();
    const env = fixture.vectors.remoteConfig.envelope;
    const encoded = encodeEnvelopeV2Header(env);
    expect(Buffer.byteLength(encoded, "utf8")).toBeLessThanOrEqual(
      MAX_ENVELOPE_V2_HEADER_BYTES,
    );
    expect(decodeEnvelopeV2Header(encoded)).toEqual(env);

    expect(() => decodeEnvelopeV2Header("")).toThrow();
    expect(() =>
      decodeEnvelopeV2Header("A".repeat(MAX_ENVELOPE_V2_HEADER_BYTES + 1)),
    ).toThrow(/maximum allowed size/);
    expect(() => decodeEnvelopeV2Header("not+valid/base64url==")).toThrow(
      /non-base64url/,
    );
    expect(() =>
      parseHybridPrivateKeyV2Json('{"key_id":"bad"}'),
    ).toThrow();
  });

  it("verifies cross-language security-policy golden vector (v1 Ed25519 + v2 Hybrid) and rejects cross-domain replay", () => {
    const fixture = loadSecurityPolicyGoldenFixture();
    expect(fixture.domain_v1).toBe(SECURITY_POLICY_SIG_DOMAIN_V1);
    expect(fixture.domain_v2).toBe(HYBRID_V2_DOMAINS.securityPolicy);

    const signedPayload = buildSecurityPolicySignedPayload(
      fixture.policy_version,
      fixture.issued_at_unix,
      fixture.expires_at_unix,
      fixture.policy_toml,
    );
    const v1Input = buildSecurityPolicyV1SigningInput(
      fixture.policy_version,
      fixture.issued_at_unix,
      fixture.expires_at_unix,
      fixture.policy_toml,
    );

    // 1. v1 Ed25519 verification
    const edPub = createPublicKey({
      key: Buffer.concat([
        ED25519_SPKI_PREFIX,
        Buffer.from(fixture.v1_ed25519_pubkey_hex, "hex"),
      ]),
      format: "der",
      type: "spki",
    });
    const v1SigBuf = Buffer.from(fixture.v1_signature_hex, "hex");
    expect(cryptoVerify(null, v1Input, edPub, v1SigBuf)).toBe(true);
    // Unprefixed payload MUST NOT verify.
    expect(cryptoVerify(null, signedPayload, edPub, v1SigBuf)).toBe(false);
    // Tampered policy_version MUST NOT verify.
    const bumpedVersionInput = buildSecurityPolicyV1SigningInput(
      fixture.policy_version + 1,
      fixture.issued_at_unix,
      fixture.expires_at_unix,
      fixture.policy_toml,
    );
    expect(cryptoVerify(null, bumpedVersionInput, edPub, v1SigBuf)).toBe(false);

    // 2. v2 Hybrid verification + header roundtrip
    const decodedHeader = decodeEnvelopeV2Header(fixture.v2_header_b64url);
    expect(decodedHeader).toEqual(fixture.v2_envelope);
    const v2Res = verifyHybridV2("securityPolicy", signedPayload, decodedHeader, [
      fixture.v2_public_key,
    ]);
    expect(v2Res.valid).toBe(true);
    expect(v2Res.key_id).toBe(fixture.v2_public_key.key_id);

    // 3. Cross-domain replay rejection (both directions)
    expect(
      verifyHybridV2("remoteConfig", signedPayload, fixture.v2_envelope, [
        fixture.v2_public_key,
      ]).valid,
    ).toBe(false);
    const wrongDomainDecoded = decodeEnvelopeV2Header(
      fixture.cross_domain_remote_config_v2_header_b64url,
    );
    expect(
      verifyHybridV2("remoteConfig", signedPayload, wrongDomainDecoded, [
        fixture.v2_public_key,
      ]).valid,
    ).toBe(true);
    expect(
      verifyHybridV2("securityPolicy", signedPayload, wrongDomainDecoded, [
        fixture.v2_public_key,
      ]).valid,
    ).toBe(false);

    // 4. Payload builder rejects invalid metadata and oversized/empty/NUL TOML
    expect(() =>
      buildSecurityPolicySignedPayload(0, 1_700_000_000, 1_700_086_400, "a = 1"),
    ).toThrow(/policyVersion/);
    expect(() =>
      buildSecurityPolicySignedPayload(1, 0, 1_700_086_400, "a = 1"),
    ).toThrow(/issuedAtUnix/);
    expect(() =>
      buildSecurityPolicySignedPayload(1, 1_700_086_400, 1_700_086_400, "a = 1"),
    ).toThrow(/expiresAtUnix/);
    expect(() =>
      buildSecurityPolicySignedPayload(1, 1_700_000_000, 1_700_086_400, ""),
    ).toThrow(/out of bounds/);
    expect(() =>
      buildSecurityPolicySignedPayload(
        1,
        1_700_000_000,
        1_700_086_400,
        "a".repeat(MAX_SECURITY_POLICY_BYTES + 1),
      ),
    ).toThrow(/out of bounds/);
    expect(() =>
      buildSecurityPolicySignedPayload(
        1,
        1_700_000_000,
        1_700_086_400,
        "ok\0bad",
      ),
    ).toThrow(/NUL/);

    // 5. Reject invalid UTF-8 byte sequences fail-closed (parity with Rust)
    expect(() =>
      buildSecurityPolicySignedPayload(
        1,
        1_700_000_000,
        1_700_086_400,
        Buffer.from([0xff, 0xfe, 0x61]),
      ),
    ).toThrow(/UTF-8/);
    expect(() =>
      buildSecurityPolicyV1SigningInput(
        1,
        1_700_000_000,
        1_700_086_400,
        new Uint8Array([0xc3, 0x28]),
      ),
    ).toThrow(/UTF-8/);
  });
});
