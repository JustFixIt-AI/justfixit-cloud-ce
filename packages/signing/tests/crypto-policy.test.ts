import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import {
  validateAsymmetricKeyStrength,
  selectVerificationDigest,
  verifySignatureWithPolicy,
} from "../src/crypto-policy.js";

const p256 = generateKeyPairSync("ec", {
  namedCurve: "P-256",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const p384 = generateKeyPairSync("ec", {
  namedCurve: "P-384",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const p521 = generateKeyPairSync("ec", {
  namedCurve: "P-521",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const secp256k1 = generateKeyPairSync("ec", {
  namedCurve: "secp256k1",
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const ed25519 = generateKeyPairSync("ed25519", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const ed448 = generateKeyPairSync("ed448", {
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const rsa1024 = generateKeyPairSync("rsa", {
  modulusLength: 1024,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const rsa2048 = generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

const rsa3072 = generateKeyPairSync("rsa", {
  modulusLength: 3072,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

describe("validateAsymmetricKeyStrength", () => {
  it("accepts P-384, P-521, Ed448, and RSA-3072 under default strict policy", () => {
    expect(validateAsymmetricKeyStrength(p384.publicKey)).toMatchObject({
      valid: true,
      keyType: "ec",
      curve: "secp384r1",
      bits: 384,
      recommendedHash: "SHA384",
    });
    expect(validateAsymmetricKeyStrength(p521.publicKey)).toMatchObject({
      valid: true,
      keyType: "ec",
      curve: "secp521r1",
      bits: 521,
      recommendedHash: "SHA512",
    });
    expect(validateAsymmetricKeyStrength(ed448.publicKey)).toMatchObject({
      valid: true,
      keyType: "ed448",
      bits: 448,
      recommendedHash: null,
    });
    expect(validateAsymmetricKeyStrength(rsa3072.publicKey)).toMatchObject({
      valid: true,
      keyType: "rsa",
      bits: 3072,
      recommendedHash: "SHA384",
    });
  });

  it("rejects P-256, standalone Ed25519, and RSA-2048 under default strict policy", () => {
    const p256Res = validateAsymmetricKeyStrength(p256.publicKey);
    expect(p256Res.valid).toBe(false);
    expect(p256Res.reason).toContain("384-bit");

    const edRes = validateAsymmetricKeyStrength(ed25519.publicKey);
    expect(edRes.valid).toBe(false);
    expect(edRes.reason).toContain("384-bit");

    const rsaRes = validateAsymmetricKeyStrength(rsa2048.publicKey);
    expect(rsaRes.valid).toBe(false);
    expect(rsaRes.reason).toContain("3072-bit");
  });

  it("enforces >=384-bit ECC and >=3072-bit RSA floor even if lower limits are passed with requirePqcOr384: true", () => {
    expect(
      validateAsymmetricKeyStrength(p256.publicKey, {
        requirePqcOr384: true,
        minEccBits: 256,
      }).valid,
    ).toBe(false);
    expect(
      validateAsymmetricKeyStrength(rsa2048.publicKey, {
        requirePqcOr384: true,
        minRsaBits: 2048,
      }).valid,
    ).toBe(false);
  });

  it("allows P-256, Ed25519, and RSA-2048 in explicit compatibility mode while still rejecting weak/disallowed keys", () => {
    expect(
      validateAsymmetricKeyStrength(p256.publicKey, { requirePqcOr384: false }).valid,
    ).toBe(true);
    expect(
      validateAsymmetricKeyStrength(ed25519.publicKey, { requirePqcOr384: false }).valid,
    ).toBe(true);
    expect(
      validateAsymmetricKeyStrength(rsa2048.publicKey, { requirePqcOr384: false }).valid,
    ).toBe(true);

    // Weak RSA-1024 and non-NIST secp256k1 always fail closed.
    expect(
      validateAsymmetricKeyStrength(rsa1024.publicKey, { requirePqcOr384: false }).valid,
    ).toBe(false);
    expect(
      validateAsymmetricKeyStrength(secp256k1.publicKey, { requirePqcOr384: false }).valid,
    ).toBe(false);
  });

  it("fails closed on private keys, empty strings, malformed PEM, and invalid policy numbers", () => {
    expect(validateAsymmetricKeyStrength(p384.privateKey).valid).toBe(false);
    expect(validateAsymmetricKeyStrength("").valid).toBe(false);
    expect(validateAsymmetricKeyStrength("not-a-pem").valid).toBe(false);
    expect(validateAsymmetricKeyStrength(p384.publicKey, { minEccBits: 0 }).valid).toBe(false);
    expect(validateAsymmetricKeyStrength(p384.publicKey, { minRsaBits: -1 }).valid).toBe(false);
  });
});

describe("selectVerificationDigest", () => {
  it("auto-selects digest by key algorithm and size", () => {
    expect(selectVerificationDigest(p384.publicKey)).toBe("SHA384");
    expect(selectVerificationDigest(p521.publicKey)).toBe("SHA512");
    expect(selectVerificationDigest(p256.publicKey)).toBe("SHA256");
    expect(selectVerificationDigest(rsa3072.publicKey)).toBe("SHA384");
    expect(selectVerificationDigest(rsa2048.publicKey)).toBe("SHA256");
    expect(selectVerificationDigest(ed25519.publicKey)).toBeNull();
    expect(selectVerificationDigest(ed448.publicKey)).toBeNull();
  });

  it("honors explicit hashAlgorithm for EC/RSA and rejects digest overrides for EdDSA", () => {
    expect(selectVerificationDigest(rsa3072.publicKey, "SHA512")).toBe("SHA512");
    expect(selectVerificationDigest(p384.publicKey, "SHA512")).toBe("SHA512");
    expect(() => selectVerificationDigest(ed25519.publicKey, "SHA384")).toThrow(
      /PureEdDSA/,
    );
  });
});

describe("verifySignatureWithPolicy", () => {
  const payload = "justfixit-test-digest";

  it("verifies P-384/SHA384, P-521/SHA512, RSA-3072/SHA384, and Ed448 in strict mode", () => {
    const p384Sig = cryptoSign("SHA384", Buffer.from(payload), p384.privateKey).toString("base64");
    expect(
      verifySignatureWithPolicy(payload, p384Sig, p384.publicKey, { requirePqcOr384: true }),
    ).toMatchObject({ valid: true, digestUsed: "SHA384" });

    const p521Sig = cryptoSign("SHA512", Buffer.from(payload), p521.privateKey).toString("base64");
    expect(
      verifySignatureWithPolicy(payload, p521Sig, p521.publicKey, { requirePqcOr384: true }),
    ).toMatchObject({ valid: true, digestUsed: "SHA512" });

    const rsaSig = cryptoSign("SHA384", Buffer.from(payload), rsa3072.privateKey).toString("base64");
    expect(
      verifySignatureWithPolicy(payload, rsaSig, rsa3072.publicKey, { requirePqcOr384: true }),
    ).toMatchObject({ valid: true, digestUsed: "SHA384" });

    const ed448Sig = cryptoSign(null, Buffer.from(payload), ed448.privateKey).toString("base64");
    expect(
      verifySignatureWithPolicy(payload, ed448Sig, ed448.publicKey, { requirePqcOr384: true }),
    ).toMatchObject({ valid: true, digestUsed: null });
  });

  it("verifies Ed25519 in compat mode and rejects it + SHA256 downgrades in strict mode", () => {
    const edSig = cryptoSign(null, Buffer.from(payload), ed25519.privateKey).toString("base64");
    expect(verifySignatureWithPolicy(payload, edSig, ed25519.publicKey)).toMatchObject({
      valid: true,
      digestUsed: null,
    });
    expect(
      verifySignatureWithPolicy(payload, edSig, ed25519.publicKey, { requirePqcOr384: true }).valid,
    ).toBe(false);

    // P-384 key signed with SHA256 must fail closed in strict mode.
    const p384Sha256Sig = cryptoSign("SHA256", Buffer.from(payload), p384.privateKey).toString("base64");
    const strictDowngrade = verifySignatureWithPolicy(payload, p384Sha256Sig, p384.publicKey, {
      hashAlgorithm: "SHA256",
      requirePqcOr384: true,
    });
    expect(strictDowngrade.valid).toBe(false);
    expect(strictDowngrade.error).toContain("SHA256");
  });

  it("rejects empty or non-base64 signatures fail-closed", () => {
    expect(verifySignatureWithPolicy(payload, "", p384.publicKey).valid).toBe(false);
    expect(verifySignatureWithPolicy(payload, "!!!not-base64!!!", p384.publicKey).valid).toBe(false);
  });
});
