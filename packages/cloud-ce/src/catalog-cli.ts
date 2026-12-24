#!/usr/bin/env node
/**
 * `cloud-ce-catalog` — Runnable CLI for generating BYO Ed25519 catalog keys,
 * building domain-separated SHA-384 signed catalogs, and verifying catalogs
 * offline.
 *
 * Subcommands:
 *   - `keygen --out-dir <dir> [--force]`
 *   - `build --source <dir> --out <dir> [--private-key <pem-path>] [--no-sign-packages]`
 *   - `verify --catalog <dir> --public-key <64-hex-or-file>`
 *
 * Security invariants:
 *   - Private keys are written with mode `0600`, never printed to stdout/stderr,
 *     and never written through symlinks.
 *   - `verify` enforces domain-separated Ed25519 signature verification
 *     (`justfixit-catalog-v2\n`), checks every `.jfx` file's `sha384` hash on
 *     disk, and verifies each package's Ed25519 signature against `--public-key`.
 */
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildSignedCatalog,
  generateSigningKeypair,
  verifyCatalogDirectory,
  type CatalogRolloutPolicy,
} from "./catalog-tools.js";
import { buildFleetPolicyBundle, writeFleetPolicyBundle } from "./fleet-policy.js";
import {
  validateCommunityTapDescriptor,
  verifyTapCatalogCompliance,
  type CommunityTapDescriptor,
} from "./tap.js";

export interface CatalogCliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const USAGE = `Usage:
  cloud-ce-catalog keygen --out-dir <dir> [--force]
  cloud-ce-catalog build --source <dir> --out <dir> [--private-key <pem-file>] [--no-sign-packages] [--sequence <positive-int>] [--expires-in-days <positive-int>] [--ring <canary|early_access|production>] [--rollout-pct <0..100>] [--revoke <id@ver>]...
  cloud-ce-catalog verify --catalog <dir> --public-key <64-hex-or-file>
  cloud-ce-catalog tap-init --tap-id <id> --name <label> --url <https://...> --public-key <64-hex-or-file> --namespace <prefix.> [--namespace ...] [--out <file>] [--force]
  cloud-ce-catalog tap-verify --tap <justfixit-tap.json> --catalog <dir>   (publisher self-check: trusts the key in the descriptor; NOT consumer trust verification)
  cloud-ce-catalog fleet-policy --url <https://...> --public-key <64-hex-or-file> [--out-dir <dir>] [--org <name>]
  cloud-ce-catalog --help`;

/** Nearest enclosing directory that holds a `.git` entry, or `undefined`. */
function findEnclosingGitRepository(dir: string): string | undefined {
  for (let current = dir; ; current = dirname(current)) {
    if (existsSync(join(current, ".git"))) return current;
    if (dirname(current) === current) return undefined;
  }
}

function parseFlags(args: string[]): {
  flags: Map<string, string | boolean>;
  revokes: string[];
  namespaces: string[];
} {
  const flags = new Map<string, string | boolean>();
  const revokes: string[] = [];
  const namespaces: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--help" || token === "-h") {
      flags.set("help", true);
    } else if (token === "--force") {
      flags.set("force", true);
    } else if (token === "--no-sign-packages") {
      flags.set("no-sign-packages", true);
    } else if (token === "--namespace") {
      const value = args[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for flag --namespace");
      }
      namespaces.push(value.trim());
      i++;
    } else if (token === "--revoke") {
      const value = args[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error(`Missing value for flag --revoke`);
      }
      revokes.push(value.trim());
      i++;
    } else if (
      token === "--out-dir" ||
      token === "--source" ||
      token === "--out" ||
      token === "--private-key" ||
      token === "--sequence" ||
      token === "--expires-in-days" ||
      token === "--ring" ||
      token === "--rollout-pct" ||
      token === "--catalog" ||
      token === "--public-key" ||
      token === "--tap-id" ||
      token === "--name" ||
      token === "--url" ||
      token === "--org" ||
      token === "--tap"
    ) {
      const value = args[i + 1];
      if (!value || value.startsWith("--")) {
        throw new Error(`Missing value for flag ${token}`);
      }
      flags.set(token.slice(2), value);
      i++;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return { flags, revokes, namespaces };
}

function assertNotSymlinkPath(filePath: string): void {
  try {
    if (lstatSync(filePath).isSymbolicLink()) {
      throw new Error(`Refusing to write through symlink: ${filePath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}

/** Replace a file through a temp file and rename, which never writes through a symlink or hard link at `filePath`. */
function replaceFileAtomically(filePath: string, text: string): void {
  const tmp = `${filePath}.tmp-${randomBytes(6).toString("hex")}`;
  try {
    writeFileSync(tmp, text, { encoding: "utf8", flag: "wx" });
    renameSync(tmp, filePath);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

function resolvePublicKeyHex(rawArg: string): string {
  const trimmed = rawArg.trim();
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    return trimmed.toLowerCase();
  }
  const filePath = resolve(trimmed);
  if (!existsSync(filePath)) {
    throw new Error(
      `--public-key must be a 64-character hex Ed25519 public key or an existing file path: ${trimmed}`,
    );
  }
  const st = lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile() || st.size > 4096) {
    throw new Error(`Refusing to read public key from symlink or invalid file: ${filePath}`);
  }
  const content = readFileSync(filePath, "utf8").trim();
  if (!/^[0-9a-fA-F]{64}$/.test(content)) {
    throw new Error(
      `Public key file ${filePath} must contain a 64-character hex Ed25519 public key`,
    );
  }
  return content.toLowerCase();
}

function readTapDescriptorFile(tapPath: string): string {
  const refuse = () => new Error(`Refusing to read tap descriptor from symlink or invalid file: ${tapPath}`);
  let fd: number;
  try {
    fd = openSync(tapPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch {
    throw refuse();
  }
  try {
    const opened = fstatSync(fd, { bigint: true });
    if (!opened.isFile() || opened.size > 65536n) throw refuse();
    // Open first, then confirm the path is still that same non-symlink file
    // (O_NOFOLLOW is unavailable on Windows, where open follows symlinks).
    const path = lstatSync(tapPath, { bigint: true });
    if (path.isSymbolicLink() || path.ino !== opened.ino || path.dev !== opened.dev) throw refuse();
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/**
 * Execute the `cloud-ce-catalog` CLI and return a process exit code (`0` = ok, `1` = error).
 */
export function runCatalogCli(
  argv: string[],
  io: CatalogCliIo = {
    stdout: (line) => console.log(line),
    stderr: (line) => console.error(line),
  },
): number {
  try {
    const [cmd, ...rest] = argv;
    if (!cmd || cmd === "--help" || cmd === "-h") {
      io.stdout(USAGE);
      return 0;
    }

    const { flags, revokes, namespaces } = parseFlags(rest);
    if (flags.get("help") === true) {
      io.stdout(USAGE);
      return 0;
    }

    if (cmd === "keygen") {
      const outDirArg = flags.get("out-dir");
      if (typeof outDirArg !== "string" || !outDirArg.trim()) {
        throw new Error("keygen requires --out-dir <dir>");
      }
      const force = flags.get("force") === true;
      const outDir = resolve(outDirArg.trim());
      mkdirSync(outDir, { recursive: true });

      const privPath = join(outDir, "catalog-private.pem");
      const pubPath = join(outDir, "catalog-public.hex");
      assertNotSymlinkPath(privPath);
      assertNotSymlinkPath(pubPath);

      if (!force && (existsSync(privPath) || existsSync(pubPath))) {
        throw new Error(
          `Key files already exist in ${outDir} (pass --force to overwrite)`,
        );
      }

      const kp = generateSigningKeypair();
      writeFileSync(privPath, kp.privateKeyPem, { encoding: "utf8", mode: 0o600 });
      // Explicitly enforce 0600 on POSIX even when --force overwrites a looser existing file.
      if (process.platform !== "win32") {
        chmodSync(privPath, 0o600);
      }
      writeFileSync(pubPath, `${kp.publicKeyHex}\n`, { encoding: "utf8", mode: 0o644 });

      io.stdout(`Generated Ed25519 catalog signing keypair:`);
      io.stdout(`  private_key: ${privPath} (mode 0600 — keep offline, never commit)`);
      io.stdout(`  public_key:  ${pubPath}`);
      io.stdout(`  public_key_hex: ${kp.publicKeyHex}`);
      const enclosingRepo = findEnclosingGitRepository(outDir);
      if (enclosingRepo) {
        io.stderr(
          `warning: ${privPath} is inside the git repository ${enclosingRepo}; move it outside the repository ("git add -A" would stage the private key)`,
        );
      }
      return 0;
    }

    if (cmd === "build") {
      const sourceArg = flags.get("source");
      const outArg = flags.get("out");
      if (
        typeof sourceArg !== "string" ||
        !sourceArg.trim() ||
        typeof outArg !== "string" ||
        !outArg.trim()
      ) {
        throw new Error("build requires non-empty --source <dir> and --out <dir>");
      }

      const privKeyArg = flags.get("private-key");
      let privateKeyPem: string | undefined;
      if (privKeyArg !== undefined) {
        if (typeof privKeyArg !== "string" || !privKeyArg.trim()) {
          throw new Error("--private-key requires a non-empty file path");
        }
        const privPath = resolve(privKeyArg.trim());
        const st = lstatSync(privPath);
        if (st.isSymbolicLink() || !st.isFile() || st.size > 16384) {
          throw new Error(
            `Refusing to read private key from symlink or invalid file: ${privPath}`,
          );
        }
        privateKeyPem = readFileSync(privPath, "utf8");
      }

      const parsePositiveIntFlag = (flagName: string): number | undefined => {
        const raw = flags.get(flagName);
        if (raw === undefined) return undefined;
        if (typeof raw !== "string" || !/^[1-9]\d*$/.test(raw.trim())) {
          throw new Error(`--${flagName} must be a positive integer (>= 1)`);
        }
        const parsed = Number(raw.trim());
        if (!Number.isSafeInteger(parsed) || parsed < 1) {
          throw new Error(`--${flagName} must be a positive safe integer (>= 1)`);
        }
        return parsed;
      };
      const sequence = parsePositiveIntFlag("sequence");
      const expiresInDays = parsePositiveIntFlag("expires-in-days");
      const noSignPackages = flags.get("no-sign-packages") === true;

      let rollout: CatalogRolloutPolicy | undefined;
      const rawRing = flags.get("ring");
      if (rawRing !== undefined) {
        const ringAliases: Record<string, CatalogRolloutPolicy["ring"]> = {
          canary: "canary",
          early_access: "early_access",
          early: "early_access",
          production: "production",
          general: "production",
        };
        const ring = typeof rawRing === "string" ? ringAliases[rawRing.trim()] : undefined;
        if (!ring) {
          throw new Error("--ring must be one of: canary, early_access (alias early), production (alias general)");
        }
        rollout = { ...(rollout ?? {}), ring };
      }
      const rawPct = flags.get("rollout-pct");
      if (rawPct !== undefined) {
        if (typeof rawPct !== "string" || !/^\d+$/.test(rawPct.trim())) {
          throw new Error("--rollout-pct must be an integer between 0 and 100");
        }
        const pct = Number(rawPct.trim());
        if (!Number.isSafeInteger(pct) || pct < 0 || pct > 100) {
          throw new Error("--rollout-pct must be an integer between 0 and 100");
        }
        rollout = { ...(rollout ?? {}), percentage: pct };
      }

      const result = buildSignedCatalog(
        sourceArg.trim(),
        outArg.trim(),
        privateKeyPem,
        {
          ...(sequence !== undefined ? { sequence } : {}),
          ...(expiresInDays !== undefined ? { expiresInDays } : {}),
          ...(noSignPackages ? { signPackages: false } : {}),
          ...(revokes.length > 0 ? { revokedPackages: revokes } : {}),
          ...(rollout ? { rollout } : {}),
        },
      );
      io.stdout(
        `Built ${result.packageCount} package(s) -> ${result.catalogPath}`,
      );
      io.stdout(`  sequence: ${result.catalog.sequence}`);
      io.stdout(`  expires_at: ${result.catalog.expires_at}`);
      io.stdout(`  sha384: ${result.sha384}`);
      io.stdout(`  domain: ${JSON.stringify(result.signatureDomain)}`);
      io.stdout(`  signed: ${Boolean(result.ed25519Sig)}`);
      io.stdout(`  packages_signed: ${result.packagesSigned}`);
      if (revokes.length > 0) {
        io.stdout(`  revoked_packages: ${revokes.join(", ")}`);
      }
      if (rollout) {
        io.stdout(`  rollout: ${JSON.stringify(rollout)}`);
      }
      return 0;
    }

    if (cmd === "fleet-policy") {
      const urlArg = flags.get("url");
      const pubKeyArg = flags.get("public-key");
      if (
        typeof urlArg !== "string" ||
        !urlArg.trim() ||
        typeof pubKeyArg !== "string" ||
        !pubKeyArg.trim()
      ) {
        throw new Error(
          "fleet-policy requires --url <https://...> and --public-key <64-hex-or-file>",
        );
      }
      const publicKeyHex = resolvePublicKeyHex(pubKeyArg.trim());
      const orgName = typeof flags.get("org") === "string" ? (flags.get("org") as string) : undefined;
      const bundle = buildFleetPolicyBundle({
        catalogUrl: urlArg.trim(),
        publicKeyHex,
        orgName,
      });
      const outDirArg = flags.get("out-dir");
      if (typeof outDirArg === "string" && outDirArg.trim()) {
        const files = writeFleetPolicyBundle(outDirArg.trim(), bundle);
        io.stdout(`Generated fleet policy bundle in ${resolve(outDirArg.trim())}:`);
        for (const f of files) {
          io.stdout(`  - ${f}`);
        }
      } else {
        io.stdout(bundle.catalogPolicyJson.trimEnd());
      }
      return 0;
    }

    if (cmd === "verify") {
      const catalogArg = flags.get("catalog");
      const pubKeyArg = flags.get("public-key");
      if (
        typeof catalogArg !== "string" ||
        !catalogArg.trim() ||
        typeof pubKeyArg !== "string" ||
        !pubKeyArg.trim()
      ) {
        throw new Error(
          "verify requires non-empty --catalog <dir> and --public-key <64-hex-or-file>",
        );
      }
      const publicKeyHex = resolvePublicKeyHex(pubKeyArg.trim());
      const verified = verifyCatalogDirectory(catalogArg.trim(), {
        catalogPublicKeyHex: publicKeyHex,
      });
      io.stdout(
        `Verified catalog (${Object.keys(verified.catalog.packages).length} package(s), ${verified.packageFiles.size} file(s))`,
      );
      io.stdout(`  catalog_sha384: ${verified.catalogSha384}`);
      io.stdout(`  signature_verified: ${verified.verifiedSignature}`);
      return 0;
    }

    if (cmd === "tap-init") {
      const tapId = flags.get("tap-id");
      const name = flags.get("name");
      const url = flags.get("url");
      const pubKeyArg = flags.get("public-key");
      if (
        typeof tapId !== "string" ||
        typeof name !== "string" ||
        typeof url !== "string" ||
        typeof pubKeyArg !== "string" ||
        namespaces.length === 0
      ) {
        throw new Error(
          "tap-init requires --tap-id, --name, --url, --public-key, and at least one --namespace",
        );
      }
      const descriptor = validateCommunityTapDescriptor({
        tap_id: tapId,
        display_name: name,
        catalog_url: url,
        public_key: resolvePublicKeyHex(pubKeyArg),
        allowed_namespace_prefixes: namespaces,
      });
      const outArg = flags.get("out");
      const jsonText = `${JSON.stringify(descriptor, null, 2)}\n`;
      if (typeof outArg === "string" && outArg.trim()) {
        const outPath = resolve(outArg.trim());
        mkdirSync(dirname(outPath), { recursive: true });
        if (flags.get("force") === true) {
          assertNotSymlinkPath(outPath);
          replaceFileAtomically(outPath, jsonText);
        } else {
          try {
            writeFileSync(outPath, jsonText, { encoding: "utf8", flag: "wx" });
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
            throw new Error(`Refusing to overwrite existing tap descriptor (use --force): ${outPath}`, { cause: err });
          }
        }
        io.stdout(`Wrote tap descriptor -> ${outPath}`);
      } else {
        io.stdout(jsonText.trimEnd());
      }
      return 0;
    }

    if (cmd === "tap-verify") {
      const tapArg = flags.get("tap");
      const catalogArg = flags.get("catalog");
      if (typeof tapArg !== "string" || typeof catalogArg !== "string") {
        throw new Error("tap-verify requires --tap <justfixit-tap.json> and --catalog <dir>");
      }
      const tapPath = resolve(tapArg.trim());
      const descriptor = JSON.parse(readTapDescriptorFile(tapPath)) as CommunityTapDescriptor;
      const result = verifyTapCatalogCompliance(descriptor, catalogArg.trim());
      io.stdout(
        `Verified community tap '${result.descriptor.tap_id}' (${result.packageCount} package(s), namespaces: ${result.descriptor.allowed_namespace_prefixes.join(", ")})`,
      );
      io.stdout(`  catalog_sha384: ${result.verifiedCatalog.catalogSha384}`);
      io.stdout(
        "  note: publisher self-check only; the key was read from the descriptor beside the catalog. Consumers must pin the key out-of-band in catalog-policy.json.",
      );
      return 0;
    }

    throw new Error(`Unknown subcommand: ${cmd}`);
  } catch (err) {
    io.stderr(`error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

/**
 * Return true when `argv1` resolves to the same canonical file as `metaUrl`,
 * handling symlinks (e.g. `node_modules/.bin/cloud-ce-catalog`) and Windows casing.
 */
export function isMainModule(
  argv1: string | undefined,
  metaUrl: string,
): boolean {
  if (!argv1) {
    return false;
  }
  const canonical = (p: string): string => {
    try {
      return realpathSync(p);
    } catch {
      return resolve(p);
    }
  };
  const a = canonical(argv1);
  const b = canonical(fileURLToPath(metaUrl));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

if (typeof process !== "undefined" && isMainModule(process.argv[1], import.meta.url)) {
  process.exitCode = runCatalogCli(process.argv.slice(2));
}
