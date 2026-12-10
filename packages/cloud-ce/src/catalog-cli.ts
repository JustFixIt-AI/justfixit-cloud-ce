#!/usr/bin/env node
/**
 * `cloud-ce-catalog` — Runnable CLI for generating BYO Ed25519 catalog keys,
 * building domain-separated SHA-384 signed catalogs, and verifying catalogs
 * offline (`BUG-061` / `justfixit-cloud-ce#14` / `#115`).
 *
 * Subcommands:
 *   - `keygen --out-dir <dir> [--force]`
 *   - `build --source <dir> --out <dir> [--private-key <pem-path>]`
 *   - `verify --catalog <dir> --public-key <64-hex-or-file>`
 *
 * Security invariants:
 *   - Private keys are written with mode `0600`, never printed to stdout/stderr,
 *     and never written through symlinks.
 *   - `verify` enforces domain-separated Ed25519 signature verification
 *     (`justfixit-catalog-v2\n`) and checks every `.jfx` file's `sha384` hash on disk.
 */
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildSignedCatalog,
  generateSigningKeypair,
  verifyCatalogDirectory,
} from "./catalog-tools.js";

export interface CatalogCliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const USAGE = `Usage:
  cloud-ce-catalog keygen --out-dir <dir> [--force]
  cloud-ce-catalog build --source <dir> --out <dir> [--private-key <pem-file>]
  cloud-ce-catalog verify --catalog <dir> --public-key <64-hex-or-file>
  cloud-ce-catalog --help`;

function parseFlags(args: string[]): Map<string, string | boolean> {
  const flags = new Map<string, string | boolean>();
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--help" || token === "-h") {
      flags.set("help", true);
    } else if (token === "--force") {
      flags.set("force", true);
    } else if (
      token === "--out-dir" ||
      token === "--source" ||
      token === "--out" ||
      token === "--private-key" ||
      token === "--catalog" ||
      token === "--public-key"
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
  return flags;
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

    const flags = parseFlags(rest);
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

      const result = buildSignedCatalog(
        sourceArg.trim(),
        outArg.trim(),
        privateKeyPem,
      );
      io.stdout(
        `Built ${result.packageCount} package(s) -> ${result.catalogPath}`,
      );
      io.stdout(`  sha384: ${result.sha384}`);
      io.stdout(`  domain: ${JSON.stringify(result.signatureDomain)}`);
      io.stdout(`  signed: ${Boolean(result.ed25519Sig)}`);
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
