/**
 * Self-hosted Ed25519 key generation, raw-byte artifact signing/verification,
 * and static `.jfx` catalog builder for JustFixIt Cloud Community Edition.
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";

const SAFE_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const MAX_JFX_BYTES = 1024 * 1024; // 1 MiB per package file

export interface SigningKeypair {
  privateKeyPem: string;
  publicKeyPem: string;
  /** Raw 32-byte Ed25519 public key encoded as 64 lowercase hex characters. */
  publicKeyHex: string;
}

export interface CatalogVersionEntry {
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
  version: 1;
  updated_at: string;
  packages: Record<string, CatalogPackageEntry>;
}

export interface BuildCatalogResult {
  catalog: StaticCatalog;
  catalogPath: string;
  packageCount: number;
  sha256: string;
  ed25519Sig?: string;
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

/** Sign raw artifact bytes with an Ed25519 PKCS#8 private key PEM, returning hex signature. */
export function signArtifactBytes(
  data: Buffer,
  privateKeyPem: string,
): string {
  const key = createPrivateKey(privateKeyPem);
  return cryptoSign(null, data, key).toString("hex");
}

/** Verify raw artifact bytes against a hex Ed25519 signature and raw 32-byte hex public key. */
export function verifyArtifactBytes(
  data: Buffer,
  sigHex: string,
  publicKeyHex: string,
): boolean {
  if (!/^[0-9a-fA-F]{128}$/.test(sigHex.trim())) return false;
  if (!/^[0-9a-fA-F]{64}$/.test(publicKeyHex.trim())) return false;
  // Prepend standard RFC 8410 Ed25519 SPKI prefix (30 2a 30 05 06 03 2b 65 70 03 21 00).
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const spkiDer = Buffer.concat([
    spkiPrefix,
    Buffer.from(publicKeyHex.trim(), "hex"),
  ]);
  const pubKey = createPublicKey({ key: spkiDer, format: "der", type: "spki" });
  return cryptoVerify(
    null,
    data,
    pubKey,
    Buffer.from(sigHex.trim(), "hex"),
  );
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
 * directory of JFX JSON packages, optionally Ed25519-signing `catalog.json`.
 */
export function buildSignedCatalog(
  sourceDir: string,
  outDir: string,
  privateKeyPem?: string,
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

    const sha256 = createHash("sha256").update(raw).digest("hex");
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
        hash: `sha256:${sha256}`,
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
        hash: `sha256:${sha256}`,
        size_kb: sizeKb,
        platforms,
        arch: ["x64", "arm64"],
        min_agent: "0.1.0",
      };
    }
  }

  const catalog: StaticCatalog = {
    version: 1,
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

  const sha256 = createHash("sha256").update(catalogBytes).digest("hex");
  let ed25519Sig: string | undefined;
  if (privateKeyPem) {
    ed25519Sig = signArtifactBytes(catalogBytes, privateKeyPem);
    const sigPath = join(dstRoot, "catalog.json.sig");
    assertNotSymlink(sigPath);
    writeFileSync(sigPath, `${ed25519Sig}\n`, "utf8");
  }

  return {
    catalog,
    catalogPath,
    packageCount: Object.keys(packages).length,
    sha256,
    ed25519Sig,
  };
}
