/**
 * Self-hosted artifact signing, domain-separated SHA-384 verification, Hybrid
 * PQC v2 (`ML-DSA-87 + ECDSA P-384 / SHA-384`, `ADR-019`) support, and static
 * `.jfx` catalog builder for JustFixIt Cloud Community Edition (`BUG-053`).
 *
 * Security invariants:
 * - Every signature MUST bind an explicit artifact-class domain-separation
 *   prefix (`justfixit-catalog-v2\n`, `justfixit-jfx-v2\n`, or
 *   `justfixit-sigpack-v2\n`) so a signature issued for one artifact class can
 *   never be replayed as another.
 * - All catalog/package integrity digests and pre-hashes use `SHA-384`
 *   (`>= 384-bit`) per `ADR-019`.
 * - Zero external cryptographic dependencies: relies exclusively on Node.js
 *   built-in `node:crypto`.
 *
 * Legacy v1 BYO Catalog Migration Note:
 * - Earlier v1 BYO catalogs signed raw `catalog.json` bytes with Ed25519
 *   without a domain prefix and recorded `sha256:` hashes. Those v1 signatures
 *   are intentionally rejected by v2 verifiers to prevent cross-domain replay.
 * - Self-hosters upgrading from v1 MUST re-run `buildSignedCatalog(...)` with
 *   their signing key(s) to regenerate `catalog.json` (`sha384:` package hashes)
 *   and `catalog.json.sig` (and optional `catalog.json.sig.v2.json` Hybrid PQC
 *   envelope) before upgrading clients.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const SAFE_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const MAX_JFX_BYTES = 1024 * 1024; // 1 MiB per package file
const KEY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Mandatory per-artifact-class v2 domain-separation prefixes (`ADR-019`). */
export const ARTIFACT_SIG_DOMAINS = Object.freeze({
  catalog: "justfixit-catalog-v2\n",
  jfx: "justfixit-jfx-v2\n",
  sigpack: "justfixit-sigpack-v2\n",
} as const);

/** Logical artifact signing domain name. */
export type ArtifactDomain = keyof typeof ARTIFACT_SIG_DOMAINS;

/** Exact wire domain-separation prefix string. */
export type ArtifactDomainPrefix = (typeof ARTIFACT_SIG_DOMAINS)[ArtifactDomain];

const VALID_DOMAIN_PREFIXES = new Set<string>(Object.values(ARTIFACT_SIG_DOMAINS));

/** Canonical Hybrid PQC v2 algorithm and digest identifiers (`ADR-019`). */
export const HYBRID_CATALOG_V2_ALG = "ml-dsa-87+ecdsa-p384-sha384" as const;
export const HYBRID_CATALOG_V2_DIGEST = "sha384" as const;
export const HYBRID_CATALOG_V2_VERSION = 2 as const;

const ML_DSA_87_RAW_PUBLIC_KEY_BYTES = 2_592;
const ML_DSA_87_SIGNATURE_BYTES = 4_627;
const ML_DSA_87_SPKI_PREFIX = Buffer.from(
  "30820a32300b060960864801650304031303820a2100",
  "hex",
);
const P384_SPKI_PREFIX = Buffer.from(
  "3076301006072a8648ce3d020106052b81040022036200",
  "hex",
);
const P384_SPKI_DER_BYTES = P384_SPKI_PREFIX.length + 97;
const STRICT_BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ALLOWED_ENVELOPE_KEYS = new Set([
  "sig_version",
  "hybrid_alg",
  "key_id",
  "digest_alg",
  "p384_sig",
  "ml_dsa_87_sig",
]);

function decodeStrictBase64(raw: unknown): Buffer | null {
  if (typeof raw !== "string" || raw.length === 0 || !STRICT_BASE64_RE.test(raw)) {
    return null;
  }
  const decoded = Buffer.from(raw, "base64");
  if (decoded.length === 0 || decoded.toString("base64") !== raw) {
    return null;
  }
  return decoded;
}

export interface SigningKeypair {
  privateKeyPem: string;
  publicKeyPem: string;
  /** Raw 32-byte Ed25519 public key encoded as 64 lowercase hex characters. */
  publicKeyHex: string;
}

/** Public verification key bundle for Hybrid PQC v2 (`ML-DSA-87` + `ECDSA P-384`). */
export interface HybridCatalogPublicKeyV2 {
  key_id: string;
  p384_spki_b64: string;
  ml_dsa_87_pub_b64: string;
}

/** Private signing material bundle for Hybrid PQC v2 (`ML-DSA-87` + `ECDSA P-384`). */
export interface HybridCatalogSignerV2 {
  key_id: string;
  p384_pkcs8_pem: string;
  ml_dsa_87_pkcs8_pem: string;
}

/** Generated Hybrid PQC v2 keypair for self-hosted catalogs. */
export interface HybridCatalogKeypairV2 {
  key_id: string;
  publicKey: HybridCatalogPublicKeyV2;
  signer: HybridCatalogSignerV2;
}

/** Wire-compatible `ADR-019` Hybrid PQC v2 detached signature envelope. */
export interface HybridSignatureEnvelopeV2 {
  sig_version: 2;
  hybrid_alg: typeof HYBRID_CATALOG_V2_ALG;
  key_id: string;
  digest_alg: typeof HYBRID_CATALOG_V2_DIGEST;
  p384_sig: string;
  ml_dsa_87_sig: string;
}

export interface CatalogVersionEntry {
  /** Integrity digest formatted as `sha384:<96-lowercase-hex>`. */
  hash: string;
  size_kb: number;
  platforms: string[];
  arch: string[];
  min_agent: string;
}

export interface CatalogPackageEntry {
  latest: string;
  tier: 1 | 2 | 3;
  name: string;
  description: string;
  category: string;
  tags: string[];
  versions: Record<string, CatalogVersionEntry>;
}

export interface StaticCatalog {
  version: 2;
  digest_alg: "sha384";
  updated_at: string;
  packages: Record<string, CatalogPackageEntry>;
}

export interface BuildCatalogOptions {
  /** Optional Hybrid PQC v2 (`ML-DSA-87 + ECDSA P-384`) signer bundle. */
  hybridSigner?: HybridCatalogSignerV2;
}

export interface BuildCatalogResult {
  catalog: StaticCatalog;
  catalogPath: string;
  packageCount: number;
  /** Lowercase 96-hex SHA-384 digest of `catalog.json`. */
  sha384: string;
  /** Exact wire domain prefix used for catalog signatures. */
  signatureDomain: typeof ARTIFACT_SIG_DOMAINS.catalog;
  ed25519Sig?: string;
  hybridSigV2?: HybridSignatureEnvelopeV2;
}

/**
 * Resolve a logical artifact domain (`"catalog"`, `"jfx"`, `"sigpack"`) or
 * exact wire prefix into the canonical domain-separation prefix.
 *
 * @throws Error fail-closed if `domain` is missing or unrecognized.
 */
export function resolveArtifactDomainPrefix(
  domain: ArtifactDomain | ArtifactDomainPrefix,
): ArtifactDomainPrefix {
  if (typeof domain === "string") {
    if (Object.prototype.hasOwnProperty.call(ARTIFACT_SIG_DOMAINS, domain)) {
      return ARTIFACT_SIG_DOMAINS[domain as ArtifactDomain];
    }
    if (VALID_DOMAIN_PREFIXES.has(domain)) {
      return domain as ArtifactDomainPrefix;
    }
  }
  throw new Error(
    `Unsupported artifact signing domain: '${String(domain)}' (expected catalog, jfx, or sigpack)`,
  );
}

/** Compute the lowercase 96-character hex SHA-384 digest of `data`. */
export function computeArtifactSha384(data: Buffer): string {
  return createHash("sha384").update(data).digest("hex");
}

/**
 * Build the domain-separated SHA-384 pre-hash signing input for Ed25519
 * artifact signatures: `DOMAIN_PREFIX || SHA384(data)`.
 */
export function buildDomainSeparatedArtifactDigest(
  data: Buffer,
  domain: ArtifactDomain | ArtifactDomainPrefix,
): Buffer {
  const prefix = resolveArtifactDomainPrefix(domain);
  const digest = createHash("sha384").update(data).digest();
  return Buffer.concat([Buffer.from(prefix, "utf8"), digest]);
}

/** Generate a fresh Ed25519 signing keypair for a self-hosted catalog. */
export function generateSigningKeypair(): SigningKeypair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey
    .export({ type: "pkcs8", format: "pem" })
    .toString();
  const publicKeyPem = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();
  // SPKI DER for Ed25519 has a fixed 12-byte header followed by the 32-byte raw key.
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const publicKeyHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
  return { privateKeyPem, publicKeyPem, publicKeyHex };
}

/**
 * Sign artifact bytes under a mandatory per-artifact-class domain prefix and
 * SHA-384 digest (`DOMAIN_PREFIX || SHA384(data)`) using an Ed25519 PKCS#8
 * private key PEM, returning a 128-char lowercase hex signature.
 *
 * @throws Error if `domain` is omitted/invalid or `privateKeyPem` is invalid.
 */
export function signArtifactBytes(
  data: Buffer,
  privateKeyPem: string,
  domain: ArtifactDomain | ArtifactDomainPrefix,
): string {
  const signingInput = buildDomainSeparatedArtifactDigest(data, domain);
  const key = createPrivateKey(privateKeyPem);
  return cryptoSign(null, signingInput, key).toString("hex");
}

/**
 * Verify a domain-separated SHA-384 Ed25519 artifact signature against a raw
 * 32-byte hex public key. Fails closed (`false`) on unknown domain, malformed
 * hex, cross-domain signature replay, or tampered bytes.
 */
export function verifyArtifactBytes(
  data: Buffer,
  sigHex: string,
  publicKeyHex: string,
  domain: ArtifactDomain | ArtifactDomainPrefix,
): boolean {
  let signingInput: Buffer;
  try {
    signingInput = buildDomainSeparatedArtifactDigest(data, domain);
  } catch {
    return false;
  }
  if (typeof sigHex !== "string" || !/^[0-9a-fA-F]{128}$/.test(sigHex.trim())) {
    return false;
  }
  if (
    typeof publicKeyHex !== "string" ||
    !/^[0-9a-fA-F]{64}$/.test(publicKeyHex.trim())
  ) {
    return false;
  }
  // Prepend standard RFC 8410 Ed25519 SPKI prefix (30 2a 30 05 06 03 2b 65 70 03 21 00).
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const spkiDer = Buffer.concat([
    spkiPrefix,
    Buffer.from(publicKeyHex.trim(), "hex"),
  ]);
  try {
    const pubKey = createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });
    return cryptoVerify(
      null,
      signingInput,
      pubKey,
      Buffer.from(sigHex.trim(), "hex"),
    );
  } catch {
    return false;
  }
}

/**
 * Generate a Hybrid PQC v2 (`ML-DSA-87` FIPS 204 + `ECDSA P-384`) keypair for
 * self-hosted catalogs (`ADR-019`). Requires Node.js with OpenSSL 3.5+ ML-DSA-87 support.
 */
export function generateHybridSigningKeypairV2(
  keyId: string,
): HybridCatalogKeypairV2 {
  if (!KEY_ID_RE.test(keyId)) {
    throw new Error(`Invalid hybrid v2 key_id: '${keyId}'`);
  }
  const p384 = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
  const p384SpkiDer = p384.publicKey.export({ type: "spki", format: "der" });
  if (
    p384SpkiDer.length !== P384_SPKI_DER_BYTES ||
    !p384SpkiDer.subarray(0, P384_SPKI_PREFIX.length).equals(P384_SPKI_PREFIX)
  ) {
    throw new Error("Unexpected ECDSA P-384 SPKI DER encoding");
  }

  let mlDsa: ReturnType<typeof generateKeyPairSync>;
  try {
    mlDsa = generateKeyPairSync("ml-dsa-87" as unknown as "ed25519");
  } catch (err) {
    throw new Error(
      "Runtime OpenSSL lacks native ml-dsa-87 support required for Hybrid PQC v2",
      { cause: err },
    );
  }
  const mlSpkiDer = mlDsa.publicKey.export({ type: "spki", format: "der" });
  if (
    mlSpkiDer.length !== ML_DSA_87_SPKI_PREFIX.length + ML_DSA_87_RAW_PUBLIC_KEY_BYTES ||
    !mlSpkiDer
      .subarray(0, ML_DSA_87_SPKI_PREFIX.length)
      .equals(ML_DSA_87_SPKI_PREFIX)
  ) {
    throw new Error("Unexpected ML-DSA-87 SPKI DER encoding");
  }
  const mlRawPub = mlSpkiDer.subarray(ML_DSA_87_SPKI_PREFIX.length);

  return {
    key_id: keyId,
    publicKey: {
      key_id: keyId,
      p384_spki_b64: p384SpkiDer.toString("base64"),
      ml_dsa_87_pub_b64: mlRawPub.toString("base64"),
    },
    signer: {
      key_id: keyId,
      p384_pkcs8_pem: p384.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
      ml_dsa_87_pkcs8_pem: mlDsa.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
    },
  };
}

/**
 * Sign artifact bytes using Hybrid PQC v2 (`ML-DSA-87` + `ECDSA P-384` / `SHA-384`)
 * over `DOMAIN_PREFIX || data`, matching `@justfixit/signing` `SignatureEnvelopeV2`.
 */
export function signArtifactHybridV2(
  data: Buffer,
  signer: HybridCatalogSignerV2,
  domain: ArtifactDomain | ArtifactDomainPrefix,
): HybridSignatureEnvelopeV2 {
  if (!signer || typeof signer !== "object" || !KEY_ID_RE.test(String(signer.key_id ?? ""))) {
    throw new Error(`Invalid hybrid v2 key_id: '${String(signer?.key_id)}'`);
  }
  const prefix = resolveArtifactDomainPrefix(domain);
  const input = Buffer.concat([Buffer.from(prefix, "utf8"), data]);

  const p384Key = createPrivateKey(signer.p384_pkcs8_pem);
  if (
    p384Key.asymmetricKeyType !== "ec" ||
    p384Key.asymmetricKeyDetails?.namedCurve !== "secp384r1"
  ) {
    throw new Error("Hybrid v2 p384_pkcs8_pem must be an EC secp384r1 private key");
  }
  const p384Sig = cryptoSign("sha384", input, p384Key);

  const mlKey = createPrivateKey(signer.ml_dsa_87_pkcs8_pem);
  if ((mlKey.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
    throw new Error(
      `Hybrid v2 ml_dsa_87_pkcs8_pem must be an ML-DSA-87 private key, got '${String(mlKey.asymmetricKeyType)}'`,
    );
  }
  const mlSig = cryptoSign(null, input, mlKey);
  if (mlSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
    throw new Error(
      `Unexpected ML-DSA-87 signature length: ${mlSig.length} (expected ${ML_DSA_87_SIGNATURE_BYTES})`,
    );
  }

  return {
    sig_version: HYBRID_CATALOG_V2_VERSION,
    hybrid_alg: HYBRID_CATALOG_V2_ALG,
    key_id: signer.key_id,
    digest_alg: HYBRID_CATALOG_V2_DIGEST,
    p384_sig: p384Sig.toString("base64"),
    ml_dsa_87_sig: mlSig.toString("base64"),
  };
}

/**
 * Verify a Hybrid PQC v2 (`ML-DSA-87` + `ECDSA P-384` / `SHA-384`) signature
 * envelope over `DOMAIN_PREFIX || data`. Enforces mandatory conjunction: BOTH
 * `ECDSA P-384` AND `ML-DSA-87` must verify under the exact expected domain.
 */
export function verifyArtifactHybridV2(
  data: Buffer,
  envelope: HybridSignatureEnvelopeV2,
  publicKey: HybridCatalogPublicKeyV2,
  domain: ArtifactDomain | ArtifactDomainPrefix,
): boolean {
  try {
    const prefix = resolveArtifactDomainPrefix(domain);

    if (
      !envelope ||
      typeof envelope !== "object" ||
      Array.isArray(envelope) ||
      !publicKey ||
      typeof publicKey !== "object" ||
      Array.isArray(publicKey)
    ) {
      return false;
    }

    for (const key of Object.keys(envelope)) {
      if (!ALLOWED_ENVELOPE_KEYS.has(key)) {
        return false;
      }
    }

    if (
      envelope.sig_version !== HYBRID_CATALOG_V2_VERSION ||
      envelope.hybrid_alg !== HYBRID_CATALOG_V2_ALG ||
      envelope.digest_alg !== HYBRID_CATALOG_V2_DIGEST ||
      typeof envelope.key_id !== "string" ||
      typeof publicKey.key_id !== "string" ||
      !KEY_ID_RE.test(envelope.key_id) ||
      envelope.key_id !== publicKey.key_id
    ) {
      return false;
    }

    const p384SpkiDer = decodeStrictBase64(publicKey.p384_spki_b64);
    if (
      !p384SpkiDer ||
      p384SpkiDer.length !== P384_SPKI_DER_BYTES ||
      !p384SpkiDer.subarray(0, P384_SPKI_PREFIX.length).equals(P384_SPKI_PREFIX) ||
      p384SpkiDer[P384_SPKI_PREFIX.length] !== 0x04
    ) {
      return false;
    }
    const mlRawPub = decodeStrictBase64(publicKey.ml_dsa_87_pub_b64);
    if (!mlRawPub || mlRawPub.length !== ML_DSA_87_RAW_PUBLIC_KEY_BYTES) {
      return false;
    }

    const p384Sig = decodeStrictBase64(envelope.p384_sig);
    const mlSig = decodeStrictBase64(envelope.ml_dsa_87_sig);
    if (!p384Sig || p384Sig.length < 8 || p384Sig.length > 128) {
      return false;
    }
    if (!mlSig || mlSig.length !== ML_DSA_87_SIGNATURE_BYTES) {
      return false;
    }

    const p384Pub = createPublicKey({
      key: p384SpkiDer,
      format: "der",
      type: "spki",
    });
    if (
      p384Pub.asymmetricKeyType !== "ec" ||
      p384Pub.asymmetricKeyDetails?.namedCurve !== "secp384r1"
    ) {
      return false;
    }

    const mlPub = createPublicKey({
      key: Buffer.concat([ML_DSA_87_SPKI_PREFIX, mlRawPub]),
      format: "der",
      type: "spki",
    });
    if ((mlPub.asymmetricKeyType as string | undefined) !== "ml-dsa-87") {
      return false;
    }

    const input = Buffer.concat([Buffer.from(prefix, "utf8"), data]);
    const p384Ok = cryptoVerify("sha384", input, p384Pub, p384Sig);
    const mlOk = cryptoVerify(null, input, mlPub, mlSig);
    return p384Ok && mlOk;
  } catch {
    return false;
  }
}

/** Validate a path segment so catalog package IDs and versions can never escape outDir. */
export function isSafeCatalogSegment(segment: string): boolean {
  return (
    SAFE_SEGMENT.test(segment) &&
    !segment.includes("..") &&
    segment !== "__proto__" &&
    segment !== "prototype" &&
    segment !== "constructor"
  );
}

/** Verify `targetPath` resolves strictly inside `rootReal` with no symlink escape. */
export function isContainedPath(rootReal: string, targetPath: string): boolean {
  const resolved = resolve(targetPath);
  const rel = relative(rootReal, resolved);
  return rel !== "" && !rel.startsWith("..") && !rel.startsWith(sep);
}

function walkJfxFiles(dir: string, rootReal: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    // Reject symlinks to prevent arbitrary file read or cyclic directory recursion.
    const st = lstatSync(full);
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      const realDir = realpathSync(full);
      if (!isContainedPath(rootReal, realDir)) continue;
      found.push(...walkJfxFiles(realDir, rootReal));
    } else if (
      st.isFile() &&
      st.size <= MAX_JFX_BYTES &&
      (entry.endsWith(".jfx") || entry.endsWith(".json")) &&
      entry !== "catalog.json"
    ) {
      const realFile = realpathSync(full);
      if (isContainedPath(rootReal, realFile)) {
        found.push(realFile);
      }
    }
  }
  return found.sort();
}

function assertNotSymlink(pathToCheck: string): void {
  try {
    if (lstatSync(pathToCheck).isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink: ${pathToCheck}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
}

/**
 * Build a static `catalog.json` + `packages/<id>/<version>.jfx` tree from a
 * directory of JFX JSON packages, computing `SHA-384` package/catalog digests
 * and optionally signing `catalog.json` under the mandatory
 * `justfixit-catalog-v2\n` domain prefix (Ed25519 and/or Hybrid PQC v2).
 */
export function buildSignedCatalog(
  sourceDir: string,
  outDir: string,
  privateKeyPem?: string,
  options: BuildCatalogOptions = {},
): BuildCatalogResult {
  const srcRoot = realpathSync(resolve(sourceDir));
  mkdirSync(resolve(outDir), { recursive: true });
  const dstRoot = realpathSync(resolve(outDir));

  // Null-prototype map prevents prototype-property collisions (`constructor`, `toString`, etc.).
  const packages: Record<string, CatalogPackageEntry> = Object.create(null);
  const files = walkJfxFiles(srcRoot, srcRoot);

  for (const filePath of files) {
    const raw = readFileSync(filePath);
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
    } catch {
      continue;
    }

    const packageId = String(parsed["package_id"] ?? "").trim();
    const version = String(parsed["version"] ?? "").trim();
    if (!packageId || !version) continue;
    if (!isSafeCatalogSegment(packageId) || !isSafeCatalogSegment(version)) {
      throw new Error(
        `Unsafe package_id or version rejected: ${packageId}@${version}`,
      );
    }

    const meta = (parsed["metadata"] ?? {}) as Record<string, unknown>;
    const platforms = Array.isArray(meta["platform"])
      ? meta["platform"].map(String).filter(Boolean)
      : ["windows", "macos", "linux"];
    const tags = Array.isArray(meta["tags"])
      ? meta["tags"].map(String).filter(Boolean)
      : [];
    const tierRaw = String(meta["tier"] ?? "community").toLowerCase();
    const tier: 1 | 2 | 3 =
      tierRaw === "vendor" ? 1 : tierRaw === "experimental" ? 3 : 2;

    const sha384 = computeArtifactSha384(raw);
    const sizeKb = Math.max(1, Math.ceil(raw.length / 1024));

    const packagesRoot = join(dstRoot, "packages");
    assertNotSymlink(packagesRoot);
    mkdirSync(packagesRoot, { recursive: true });

    const pkgDestDir = join(packagesRoot, packageId);
    assertNotSymlink(pkgDestDir);
    mkdirSync(pkgDestDir, { recursive: true });
    if (!isContainedPath(dstRoot, realpathSync(pkgDestDir))) {
      throw new Error(`Output package directory escaped catalog root: ${pkgDestDir}`);
    }

    const pkgFile = join(pkgDestDir, `${version}.jfx`);
    assertNotSymlink(pkgFile);
    writeFileSync(pkgFile, raw);

    if (!Object.hasOwn(packages, packageId)) {
      const versions: Record<string, CatalogVersionEntry> = Object.create(null);
      versions[version] = {
        hash: `sha384:${sha384}`,
        size_kb: sizeKb,
        platforms,
        arch: ["x64", "arm64"],
        min_agent: "0.1.0",
      };
      packages[packageId] = {
        latest: version,
        tier,
        name: String(meta["name"] ?? packageId),
        description: String(meta["description"] ?? ""),
        category: String(meta["category"] ?? "other"),
        tags,
        versions,
      };
    } else {
      const existing = packages[packageId];
      existing.latest = version;
      existing.versions[version] = {
        hash: `sha384:${sha384}`,
        size_kb: sizeKb,
        platforms,
        arch: ["x64", "arm64"],
        min_agent: "0.1.0",
      };
    }
  }

  const catalog: StaticCatalog = {
    version: 2,
    digest_alg: "sha384",
    updated_at: new Date().toISOString(),
    packages,
  };

  const catalogBytes = Buffer.from(
    `${JSON.stringify(catalog, null, 2)}\n`,
    "utf8",
  );
  const catalogPath = join(dstRoot, "catalog.json");
  assertNotSymlink(catalogPath);
  writeFileSync(catalogPath, catalogBytes);

  const sha384 = computeArtifactSha384(catalogBytes);
  let ed25519Sig: string | undefined;
  if (privateKeyPem) {
    ed25519Sig = signArtifactBytes(catalogBytes, privateKeyPem, "catalog");
    const sigPath = join(dstRoot, "catalog.json.sig");
    assertNotSymlink(sigPath);
    writeFileSync(sigPath, `${ed25519Sig}\n`, "utf8");
  }

  let hybridSigV2: HybridSignatureEnvelopeV2 | undefined;
  if (options.hybridSigner) {
    hybridSigV2 = signArtifactHybridV2(
      catalogBytes,
      options.hybridSigner,
      "catalog",
    );
    const sigV2Path = join(dstRoot, "catalog.json.sig.v2.json");
    assertNotSymlink(sigV2Path);
    writeFileSync(sigV2Path, `${JSON.stringify(hybridSigV2, null, 2)}\n`, "utf8");
  }

  return {
    catalog,
    catalogPath,
    packageCount: Object.keys(packages).length,
    sha384,
    signatureDomain: ARTIFACT_SIG_DOMAINS.catalog,
    ed25519Sig,
    ...(hybridSigV2 ? { hybridSigV2 } : {}),
  };
}

const MAX_CATALOG_JSON_BYTES = 32 * 1024 * 1024;
const MAX_SIG_FILE_BYTES = 64 * 1024;
const SHA384_PREFIXED_RE = /^sha384:([0-9a-f]{96})$/;
const ED25519_PUBLIC_KEY_HEX_RE = /^[0-9a-fA-F]{64}$/;

/** Options controlling fail-closed static catalog verification (`BUG-061` / `#115`). */
export interface VerifyCatalogOptions {
  /** Raw 32-byte Ed25519 public key (64 hex chars) to verify `catalog.json.sig`. */
  catalogPublicKeyHex?: string;
  /** Optional Hybrid PQC v2 public key bundle to verify `catalog.json.sig.v2.json`. */
  catalogHybridPublicKey?: HybridCatalogPublicKeyV2;
  /**
   * Explicit opt-in ONLY for unsigned local development catalogs when NO trusted
   * public key (`catalogPublicKeyHex` / `catalogHybridPublicKey`) is configured.
   * Defaults to `false` (fail-closed).
   */
  allowUnsignedCatalog?: boolean;
}

/** Verified static catalog contents and per-package SHA-384 digests (`BUG-061` / `#115`). */
export interface VerifiedCatalogResult {
  catalog: StaticCatalog;
  catalogBytes: Buffer;
  catalogSha384: string;
  /** Pinned lowercase SHA-384 digest of `catalog.json.sig` when present at load, else `null`. */
  catalogSigSha384: string | null;
  /** Pinned lowercase SHA-384 digest of `catalog.json.sig.v2.json` when present at load, else `null`. */
  catalogSigV2Sha384: string | null;
  /** True when at least one configured trusted public key verified `catalog.json`. */
  verifiedSignature: boolean;
  /** Map of `"<packageId>/<version>"` to verified `.jfx` file bytes and lowercase SHA-384 hex digest. */
  packageFiles: Map<string, { bytes: Buffer; sha384: string }>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Safely read a regular, non-symlink file strictly contained inside `rootReal`,
 * bounded to `maxBytes`. Uses `O_NOFOLLOW` (on POSIX) + `fstatSync(fd)` +
 * bounded `readSync` chunks to prevent symlink TOCTOU swaps and file-growth
 * overreads (`BUG-061`). Returns `null` if missing, symlinked, escaped, or oversized.
 */
export function readContainedRegularFileSafe(
  rootReal: string,
  targetPath: string,
  maxBytes: number,
): Buffer | null {
  let fd: number | undefined;
  try {
    const lst = lstatSync(targetPath);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size > maxBytes) {
      return null;
    }
    const realBefore = realpathSync(targetPath);
    if (!isContainedPath(rootReal, realBefore)) {
      return null;
    }
    const openFlags =
      fsConstants.O_RDONLY |
      (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0);
    fd = openSync(realBefore, openFlags);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.size > maxBytes) {
      return null;
    }
    const realAfter = realpathSync(targetPath);
    if (realAfter !== realBefore || !isContainedPath(rootReal, realAfter)) {
      return null;
    }
    const chunks: Buffer[] = [];
    const chunkBuf = Buffer.allocUnsafe(Math.min(64 * 1024, Math.max(1, maxBytes + 1)));
    let total = 0;
    while (true) {
      const toRead = Math.min(chunkBuf.length, maxBytes + 1 - total);
      const bytesRead = readSync(fd, chunkBuf, 0, toRead, null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > maxBytes) {
        return null;
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }
    return Buffer.concat(chunks, total);
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Best-effort descriptor cleanup.
      }
    }
  }
}

/**
 * Verify a static Cloud CE catalog directory fail-closed (`BUG-061` / `#115`):
 *
 * 1. Validates configured Ed25519 (`catalogPublicKeyHex`) and/or Hybrid PQC v2
 *    (`catalogHybridPublicKey`) public key formats.
 * 2. When any trusted key is configured, requires and verifies `catalog.json.sig`
 *    under `justfixit-catalog-v2\n` (`verifyArtifactBytes`) and/or
 *    `catalog.json.sig.v2.json` (`verifyArtifactHybridV2`).
 * 3. When no trusted key is configured, refuses to load unless
 *    `allowUnsignedCatalog: true` is explicitly set (for local development only).
 * 4. Validates `catalog.json` structure and verifies EVERY listed package file
 *    (`packages/<id>/<version>.jfx`) exists as a non-symlink regular file inside
 *    `catalogDir` and matches its declared `sha384:<96-hex>` digest on disk.
 *
 * @throws Error on missing/tampered catalog, missing/invalid signature, unsafe
 *   path segments, missing package files, or mismatched SHA-384 package digests.
 */
export function verifyCatalogDirectory(
  catalogDir: string,
  options: VerifyCatalogOptions = {},
): VerifiedCatalogResult {
  if (
    options.catalogPublicKeyHex !== undefined &&
    typeof options.catalogPublicKeyHex !== "string"
  ) {
    throw new Error(
      "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX (catalogPublicKeyHex) must be a 64-character hex string",
    );
  }
  const cleanEd25519Key = (options.catalogPublicKeyHex ?? "").trim();
  if (cleanEd25519Key && !ED25519_PUBLIC_KEY_HEX_RE.test(cleanEd25519Key)) {
    throw new Error(
      "CLOUD_CE_CATALOG_PUBLIC_KEY_HEX (catalogPublicKeyHex) must be a 64-character hex Ed25519 public key",
    );
  }

  const hybridKey = options.catalogHybridPublicKey;
  if (hybridKey !== undefined) {
    if (
      !isPlainRecord(hybridKey) ||
      typeof hybridKey.key_id !== "string" ||
      typeof hybridKey.p384_spki_b64 !== "string" ||
      typeof hybridKey.ml_dsa_87_pub_b64 !== "string"
    ) {
      throw new Error(
        "catalogHybridPublicKey must be an object with string key_id, p384_spki_b64, and ml_dsa_87_pub_b64",
      );
    }
  }

  const hasTrustedKey = Boolean(cleanEd25519Key) || Boolean(hybridKey);
  const allowUnsigned = options.allowUnsignedCatalog === true;

  let rootReal: string;
  try {
    rootReal = realpathSync(resolve(catalogDir));
  } catch (err) {
    throw new Error(`Catalog directory does not exist or is unreadable: ${catalogDir}`, {
      cause: err,
    });
  }

  const catalogBytes = readContainedRegularFileSafe(
    rootReal,
    join(rootReal, "catalog.json"),
    MAX_CATALOG_JSON_BYTES,
  );
  if (!catalogBytes) {
    throw new Error(
      `Refusing to load catalog: catalog.json is missing, symlinked, or exceeds size limit in ${catalogDir}`,
    );
  }

  let verifiedSignature = false;
  let catalogSigSha384: string | null = null;
  let catalogSigV2Sha384: string | null = null;

  if (hasTrustedKey) {
    if (cleanEd25519Key) {
      const sigBytes = readContainedRegularFileSafe(
        rootReal,
        join(rootReal, "catalog.json.sig"),
        MAX_SIG_FILE_BYTES,
      );
      if (!sigBytes) {
        throw new Error(
          "Refusing to load catalog: catalog.json.sig is missing, symlinked, or unreadable",
        );
      }
      const sigHex = sigBytes.toString("utf8").trim();
      if (!verifyArtifactBytes(catalogBytes, sigHex, cleanEd25519Key, "catalog")) {
        throw new Error(
          "Refusing to load catalog: catalog.json.sig failed domain-separated Ed25519 verification",
        );
      }
      catalogSigSha384 = computeArtifactSha384(sigBytes);
    }

    if (hybridKey) {
      const sigV2Bytes = readContainedRegularFileSafe(
        rootReal,
        join(rootReal, "catalog.json.sig.v2.json"),
        MAX_SIG_FILE_BYTES,
      );
      if (!sigV2Bytes) {
        throw new Error(
          "Refusing to load catalog: catalog.json.sig.v2.json is missing, symlinked, or unreadable",
        );
      }
      let envelope: HybridSignatureEnvelopeV2;
      try {
        envelope = JSON.parse(
          sigV2Bytes.toString("utf8"),
        ) as HybridSignatureEnvelopeV2;
      } catch (err) {
        throw new Error(
          "Refusing to load catalog: catalog.json.sig.v2.json is not valid JSON",
          { cause: err },
        );
      }
      if (!verifyArtifactHybridV2(catalogBytes, envelope, hybridKey, "catalog")) {
        throw new Error(
          "Refusing to load catalog: catalog.json.sig.v2.json failed Hybrid PQC v2 verification",
        );
      }
      catalogSigV2Sha384 = computeArtifactSha384(sigV2Bytes);
    }
    verifiedSignature = true;
  } else if (!allowUnsigned) {
    throw new Error(
      "Refusing to load unverified catalog: configure CLOUD_CE_CATALOG_PUBLIC_KEY_HEX (options.catalogPublicKeyHex) or options.catalogHybridPublicKey, or explicitly set CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true (options.allowUnsignedCatalog: true) for local development only",
    );
  }

  // Also pin optional companion signature files present on disk at load time so
  // post-startup disk tampering cannot alter them without detection.
  if (catalogSigSha384 === null) {
    const optionalSig = readContainedRegularFileSafe(
      rootReal,
      join(rootReal, "catalog.json.sig"),
      MAX_SIG_FILE_BYTES,
    );
    if (optionalSig) {
      catalogSigSha384 = computeArtifactSha384(optionalSig);
    }
  }
  if (catalogSigV2Sha384 === null) {
    const optionalSigV2 = readContainedRegularFileSafe(
      rootReal,
      join(rootReal, "catalog.json.sig.v2.json"),
      MAX_SIG_FILE_BYTES,
    );
    if (optionalSigV2) {
      catalogSigV2Sha384 = computeArtifactSha384(optionalSigV2);
    }
  }

  let parsedCatalog: unknown;
  try {
    parsedCatalog = JSON.parse(catalogBytes.toString("utf8"));
  } catch (err) {
    throw new Error("Refusing to load catalog: catalog.json is not valid JSON", {
      cause: err,
    });
  }
  if (
    !isPlainRecord(parsedCatalog) ||
    !Object.hasOwn(parsedCatalog, "packages") ||
    !isPlainRecord(parsedCatalog["packages"])
  ) {
    throw new Error(
      "Refusing to load catalog: catalog.json must be a JSON object with a packages map",
    );
  }

  const packageFiles = new Map<string, { bytes: Buffer; sha384: string }>();
  for (const [pkgId, rawEntry] of Object.entries(parsedCatalog["packages"])) {
    if (!isPlainRecord(rawEntry)) {
      throw new Error(
        `Refusing to load catalog: package entry '${pkgId}' must be a JSON object`,
      );
    }
    const latest = typeof rawEntry["latest"] === "string" ? rawEntry["latest"] : "";
    if (!isSafeCatalogSegment(pkgId) || !isSafeCatalogSegment(latest)) {
      throw new Error(
        `Refusing to load catalog: unsafe package_id or latest version '${pkgId}@${latest}'`,
      );
    }
    const versionsMap = rawEntry["versions"];
    if (
      !isPlainRecord(versionsMap) ||
      !Object.hasOwn(versionsMap, latest) ||
      !isPlainRecord(versionsMap[latest])
    ) {
      throw new Error(
        `Refusing to load catalog: package '${pkgId}' is missing version metadata for latest '${latest}'`,
      );
    }

    for (const [ver, rawVerEntry] of Object.entries(versionsMap)) {
      if (!isSafeCatalogSegment(ver) || !isPlainRecord(rawVerEntry)) {
        throw new Error(
          `Refusing to load catalog: unsafe or malformed version entry '${pkgId}@${ver}'`,
        );
      }
      const declaredHash =
        typeof rawVerEntry["hash"] === "string" ? rawVerEntry["hash"].trim() : "";
      const hashMatch = SHA384_PREFIXED_RE.exec(declaredHash);
      if (!hashMatch) {
        throw new Error(
          `Refusing to load catalog: package '${pkgId}@${ver}' must declare a valid sha384:<96-hex> hash`,
        );
      }
      const expectedSha384 = hashMatch[1];

      const pkgRelPath = join("packages", pkgId, `${ver}.jfx`);
      const pkgBytes = readContainedRegularFileSafe(
        rootReal,
        join(rootReal, pkgRelPath),
        MAX_JFX_BYTES,
      );
      if (!pkgBytes) {
        throw new Error(
          `Refusing to load catalog: package file '${pkgRelPath}' is missing, symlinked, or exceeds size limit`,
        );
      }
      const actualSha384 = computeArtifactSha384(pkgBytes);
      const expectedBuf = Buffer.from(expectedSha384, "hex");
      const actualBuf = Buffer.from(actualSha384, "hex");
      if (
        expectedBuf.length !== actualBuf.length ||
        !timingSafeEqual(expectedBuf, actualBuf)
      ) {
        throw new Error(
          `Refusing to load catalog: SHA-384 hash mismatch for '${pkgId}@${ver}' (expected ${expectedSha384}, got ${actualSha384})`,
        );
      }

      packageFiles.set(`${pkgId}/${ver}`, {
        bytes: pkgBytes,
        sha384: actualSha384,
      });
    }
  }

  return {
    catalog: parsedCatalog as unknown as StaticCatalog,
    catalogBytes,
    catalogSha384: computeArtifactSha384(catalogBytes),
    catalogSigSha384,
    catalogSigV2Sha384,
    verifiedSignature,
    packageFiles,
  };
}
