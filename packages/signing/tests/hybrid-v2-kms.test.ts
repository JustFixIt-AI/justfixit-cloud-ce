import { describe, it, expect } from "vitest";
import { createHash, sign as cryptoSign } from "node:crypto";
import {
  generateHybridKeyPairV2,
  verifyHybridV2,
  assertDistinctVendorPlatformKmsSpecs,
  assertValidKmsKeyVersionPath,
  signHybridV2WithKms,
  validateHybridV2KmsKeySpec,
  type KmsAsymmetricSignClient,
} from "../src/index.js";

function createFullRoundtripMockKmsClient(
  p384Resource: string,
  mlDsaResource: string,
  p384Pem: string,
  mlDsaPem: string,
  expectedSigningInput: Buffer,
) {
  const calls: Array<{ name: string; mode: "digest" | "data" }> = [];
  const expectedDigest = createHash("sha384").update(expectedSigningInput).digest();
  const client: KmsAsymmetricSignClient = {
    async asymmetricSign(request) {
      if (request.name === p384Resource) {
        expect(request.data).toBeUndefined();
        expect(Buffer.from(request.digest?.sha384 ?? [])).toEqual(expectedDigest);
        calls.push({ name: request.name, mode: "digest" });
        const sig = cryptoSign("sha384", expectedSigningInput, p384Pem);
        return [{ signature: sig }];
      }
      if (request.name === mlDsaResource) {
        expect(request.digest).toBeUndefined();
        expect(Buffer.from(request.data ?? [])).toEqual(expectedSigningInput);
        calls.push({ name: request.name, mode: "data" });
        const sig = cryptoSign(null, Buffer.from(request.data!), mlDsaPem);
        return [{ signature: sig }];
      }
      throw new Error(`Unknown KMS resource ${request.name}`);
    },
  };
  return { client, calls };
}

describe("Cloud KMS hybrid v2 signing plumbing", () => {
  const PLAT_P384 =
    "projects/example-project/locations/global/keyRings/jfx-signing-pqc/cryptoKeys/jfx-fix-packages-platform-p384/cryptoKeyVersions/1";
  const PLAT_MLDSA =
    "projects/example-project/locations/global/keyRings/jfx-signing-pqc/cryptoKeys/jfx-fix-packages-platform-ml-dsa-87/cryptoKeyVersions/1";
  const VEND_P384 =
    "projects/example-project/locations/global/keyRings/jfx-signing-pqc/cryptoKeys/jfx-fix-packages-vendor-p384/cryptoKeyVersions/1";
  const VEND_MLDSA =
    "projects/example-project/locations/global/keyRings/jfx-signing-pqc/cryptoKeys/jfx-fix-packages-vendor-ml-dsa-87/cryptoKeyVersions/1";

  it("signs a domain-separated payload via mocked Cloud KMS and verifies via verifyHybridV2", async () => {
    const kp = generateHybridKeyPairV2("jfx-platform-kms-v2-2026");
    const payload = Buffer.from('{"package_id":"com.example.fix"}', "utf8");
    const signingInput = Buffer.concat([Buffer.from("justfixit-jfx-v2\n", "utf8"), payload]);

    const { client, calls } = createFullRoundtripMockKmsClient(
      PLAT_P384,
      PLAT_MLDSA,
      kp.privateKey.p384_pkcs8_pem,
      kp.privateKey.ml_dsa_87_pkcs8_pem,
      signingInput,
    );

    const envelope = await signHybridV2WithKms(
      "jfx",
      payload,
      {
        keyId: kp.key_id,
        p384KeyVersion: PLAT_P384,
        mlDsa87KeyVersion: PLAT_MLDSA,
      },
      client,
    );

    expect(calls).toEqual([
      { name: PLAT_P384, mode: "digest" },
      { name: PLAT_MLDSA, mode: "data" },
    ]);
    const verified = verifyHybridV2("jfx", payload, envelope, [kp.publicKey]);
    expect(verified.valid).toBe(true);
    expect(verified.key_id).toBe("jfx-platform-kms-v2-2026");
  });

  it("fails closed on malformed KMS resource paths, shared P-384/ML-DSA paths, empty/wrong-size KMS responses, and vendor==platform collision", async () => {
    expect(() => assertValidKmsKeyVersionPath("bad/path")).toThrow();
    expect(() =>
      validateHybridV2KmsKeySpec({
        keyId: "k1",
        p384KeyVersion: PLAT_P384,
        mlDsa87KeyVersion: PLAT_P384,
      }),
    ).toThrow(/must be distinct/);

    expect(() =>
      assertDistinctVendorPlatformKmsSpecs(
        { keyId: "same-id", p384KeyVersion: PLAT_P384, mlDsa87KeyVersion: PLAT_MLDSA },
        { keyId: "same-id", p384KeyVersion: VEND_P384, mlDsa87KeyVersion: VEND_MLDSA },
      ),
    ).toThrow(/key_id/);
    expect(() =>
      assertDistinctVendorPlatformKmsSpecs(
        { keyId: "plat-id", p384KeyVersion: PLAT_P384, mlDsa87KeyVersion: PLAT_MLDSA },
        { keyId: "vend-id", p384KeyVersion: PLAT_P384, mlDsa87KeyVersion: VEND_MLDSA },
      ),
    ).toThrow(/P-384/);
    expect(() =>
      assertDistinctVendorPlatformKmsSpecs(
        { keyId: "plat-id", p384KeyVersion: PLAT_P384, mlDsa87KeyVersion: PLAT_MLDSA },
        { keyId: "vend-id", p384KeyVersion: VEND_P384, mlDsa87KeyVersion: PLAT_MLDSA },
      ),
    ).toThrow(/ML-DSA-87/);

    const badLengthClient: KmsAsymmetricSignClient = {
      async asymmetricSign(req) {
        if (req.name === PLAT_P384) return [{ signature: Buffer.alloc(96, 1) }];
        return [{ signature: Buffer.alloc(10, 2) }]; // invalid ML-DSA-87 length
      },
    };
    await expect(
      signHybridV2WithKms(
        "catalog",
        "hello",
        { keyId: "k1", p384KeyVersion: PLAT_P384, mlDsa87KeyVersion: PLAT_MLDSA },
        badLengthClient,
      ),
    ).rejects.toThrow(/4627 bytes/);
  });
});
