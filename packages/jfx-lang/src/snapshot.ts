/**
 * Pre-Execution Snapshot Provider for `@justfixit/jfx-lang`.
 *
 * Captures a fail-closed, pure `node:fs` pre-execution snapshot before any
 * real (`--execute`) JFX package execution mutates the host:
 *   1. Creates a private `0700` timestamped directory under a per-user root
 *      (`os.tmpdir()/justfixit-snapshots-<uid>/<pkg-id>-<timestamp>-<rand>` on
 *      POSIX, `os.tmpdir()/justfixit-snapshots/<pkg-id>-<timestamp>-<rand>` on
 *      Windows, or an explicitly supplied `baseDir`), validating directory
 *      ownership and permissions fail-closed on POSIX.
 *   2. Extracts local target file/config paths referenced by mutating steps in
 *      `pkg.execution.steps` (expanding leading `~` / `$HOME` / `${HOME}` and
 *      including `BACKUP_FILE` destinations), rejects any denied or sensitive
 *      path via `isDeniedOrSensitivePath`, and atomically copies existing
 *      regular files into `files/` with exclusive `O_CREAT | O_EXCL | O_NOFOLLOW`
 *      temp files and `0600` permissions (rejecting symlinks, non-regular files
 *      such as FIFOs/sockets, and files exceeding per-file or cumulative byte
 *      limits).
 *   3. Atomically writes `manifest.json` (`0600`) recording package identity,
 *      content hash, steps, and captured file checksums, then verifies both
 *      `manifest.json` and every copied backup file with `lstatSync` before
 *      returning.
 *   4. Performs best-effort cleanup of the newly created snapshot directory if
 *      any step fails so partial snapshots are not left orphaned.
 *
 * Security invariants:
 *   - NEVER invokes arbitrary shell commands or spawns child processes.
 *   - NEVER writes to `$HOME` by default (defaults strictly to `os.tmpdir()`).
 *   - Fails closed by throwing an `Error` if the snapshot root is a symlink,
 *     wrong-UID, or has unsafe permissions, if any target path is denied or a
 *     symlink/oversized/unreadable file, or if manifest verification fails.
 */

import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { expandHomePrefix } from "./config/denied-paths.js";
import { parseOperation } from "./parser.js";
import { isDeniedOrSensitivePath } from "./platform/validate.js";
import type { Platform } from "./interpreter.js";

// ── Constants ────────────────────────────────────────────────────

/** Default maximum size for a single captured target file (16 MiB). */
export const DEFAULT_SNAPSHOT_MAX_FILE_BYTES = 16 * 1024 * 1024;

/** Default maximum cumulative size across all captured files in one snapshot (64 MiB). */
export const DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;

/** Maximum length of the sanitized package-ID prefix in a snapshot directory name. */
const MAX_DIR_PREFIX_LEN = 64;

/** Maximum length of a sanitized backup file basename. */
const MAX_BACKUP_BASENAME_LEN = 80;

/**
 * JFX file-mutating operations mapped to the argument index(es) that identify
 * local filesystem paths whose pre-execution state should be captured.
 */
const FILE_TARGET_ARG_INDICES: Readonly<Record<string, readonly number[]>> = {
  DELETE_FILE: [0],
  MODIFY_CONFIG: [0],
  MOVE_FILE: [0, 1],
  COPY_FILE: [1],
  RESTORE_FILE: [0],
  SET_PERMISSIONS: [0],
  SET_PERMISSION: [0],
  BACKUP_FILE: [0, 1],
};

// ── Public Types ─────────────────────────────────────────────────

/** Mechanism used to capture a pre-execution snapshot. */
export type SnapshotMethod = "file-backup" | "os-restore-point" | "custom";

/** Verified record returned by a pre-execution snapshot provider. */
export interface PreExecutionSnapshot {
  /** Unique snapshot identifier. */
  id: string;
  /** ISO-8601 UTC timestamp when the snapshot was created. */
  createdAt: string;
  /** Host platform label (`windows`, `macos`, or `linux`). */
  platform: Platform;
  /** Absolute path to the `0700` backup directory on disk. */
  backupDir: string;
  /** Target resource paths captured in this snapshot. */
  capturedResources: string[];
  /** Snapshot capture method. */
  method: SnapshotMethod;
}

/**
 * Callback that captures a pre-execution snapshot for a JFX package.
 * Must throw if snapshot capture fails so callers fail closed.
 */
export type SnapshotProvider = (pkg: JfxPackage) => Promise<PreExecutionSnapshot>;

/** Optional configuration overrides for {@link createPreExecutionSnapshot}. */
export interface CreateSnapshotOptions {
  /**
   * Override the parent directory for snapshots.
   * Defaults to `join(os.tmpdir(), "justfixit-snapshots-<uid>")` on POSIX and
   * `join(os.tmpdir(), "justfixit-snapshots")` on Windows.
   */
  baseDir?: string;
  /** Override the platform recorded in the snapshot manifest (defaults to host OS). */
  platform?: Platform;
  /** Override home directory used when expanding leading `~` / `$HOME` / `${HOME}` paths. */
  homeDir?: string;
  /** Maximum size in bytes allowed for a single backed-up file (default 16 MiB). */
  maxFileBytes?: number;
  /** Maximum cumulative size in bytes across all backed-up files (default 64 MiB). */
  maxTotalBytes?: number;
}

/** Per-file entry stored inside `manifest.json`. */
export interface SnapshotFileEntry {
  originalPath: string;
  backupFile: string;
  sizeBytes: number;
  sha256: string;
  mode: number;
}

/** Per-directory metadata entry stored inside `manifest.json`. */
export interface SnapshotDirectoryEntry {
  originalPath: string;
  mode: number;
}

/** Full JSON schema persisted to `<backupDir>/manifest.json`. */
export interface SnapshotManifest {
  id: string;
  createdAt: string;
  platform: Platform;
  backupDir: string;
  method: SnapshotMethod;
  package_id: string;
  package_version: string;
  content_hash: string;
  steps_count: number;
  capturedResources: string[];
  files: SnapshotFileEntry[];
  directories: SnapshotDirectoryEntry[];
}

// ── Internal Helpers ─────────────────────────────────────────────

interface ExtractedTarget {
  raw: string;
  expanded: string;
}

function detectHostPlatform(): Platform {
  if (process.platform === "win32") return "windows";
  if (process.platform === "darwin") return "macos";
  return "linux";
}

function isPosixUidSupported(): boolean {
  return process.platform !== "win32" && typeof process.getuid === "function";
}

function defaultSnapshotRootDir(): string {
  const dirName = isPosixUidSupported()
    ? `justfixit-snapshots-${process.getuid!()}`
    : "justfixit-snapshots";
  return join(tmpdir(), dirName);
}

function sanitizeSegment(raw: string, fallback: string, maxLen: number): string {
  const cleaned = raw
    .replace(/[^a-zA-Z0-9._-]+/g, "_")
    .replace(/^\.+/, "")
    .replace(/\.+$/, "")
    .slice(0, maxLen);
  return cleaned.length > 0 && cleaned !== "." && cleaned !== ".." ? cleaned : fallback;
}

function formatCompactUtcTimestamp(date: Date): string {
  return date.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

/**
 * Write a file atomically via an exclusively created temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`),
 * setting permissions via `fchmodSync` on the open descriptor before closing and renaming.
 * Cleans up the temporary file on any error so no orphan `.tmp` remains.
 */
function writeFileAtomically(filePath: string, data: Buffer | string, mode: number): void {
  const tmpPath = `${filePath}.${randomBytes(8).toString("hex")}.tmp`;
  const openFlags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (fsConstants.O_NOFOLLOW ?? 0);

  const fd = openSync(tmpPath, openFlags, mode);
  try {
    const buf = typeof data === "string" ? Buffer.from(data, "utf-8") : data;
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) {
        throw new Error(`Short write while writing '${tmpPath}'`);
      }
      offset += written;
    }
    if (process.platform !== "win32") {
      fchmodSync(fd, mode);
    }
  } catch (err) {
    try {
      closeSync(fd);
    } catch {
      // Best-effort close before cleanup
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of failed temp file
    }
    throw err;
  }

  closeSync(fd);

  try {
    renameSync(tmpPath, filePath);
    if (process.platform !== "win32") {
      chmodSync(filePath, mode);
    }
  } catch (err) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file after failed rename
    }
    throw err;
  }
}

/**
 * Ensure the snapshot root directory exists, is not a symbolic link, and
 * satisfies POSIX ownership and permission invariants.
 */
function ensureSafeSnapshotRoot(baseDir: string, isDefaultBaseDir: boolean): void {
  let stats;
  try {
    stats = lstatSync(baseDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      mkdirSync(baseDir, { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") {
        chmodSync(baseDir, 0o700);
      }
      stats = lstatSync(baseDir);
    } else {
      throw err;
    }
  }

  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`Snapshot root path '${baseDir}' is a symlink or not a directory`);
  }

  if (isPosixUidSupported()) {
    const expectedUid = process.getuid!();
    if (stats.uid !== expectedUid) {
      throw new Error(
        `Snapshot root directory '${baseDir}' is owned by uid ${stats.uid}, expected ${expectedUid}`,
      );
    }

    if (isDefaultBaseDir) {
      if ((stats.mode & 0o077) !== 0) {
        chmodSync(baseDir, 0o700);
        const verified = lstatSync(baseDir);
        if (
          verified.isSymbolicLink() ||
          !verified.isDirectory() ||
          verified.uid !== expectedUid ||
          (verified.mode & 0o077) !== 0
        ) {
          throw new Error(
            `Snapshot root directory '${baseDir}' has unsafe permissions (0${(verified.mode & 0o777).toString(8)})`,
          );
        }
      }
    } else if ((stats.mode & 0o022) !== 0) {
      throw new Error(
        `Snapshot root directory '${baseDir}' has unsafe group/world-writable permissions (0${(stats.mode & 0o777).toString(8)})`,
      );
    }
  }
}

function collectExtractedTargets(pkg: JfxPackage, homeDir?: string): ExtractedTarget[] {
  const seen = new Set<string>();
  const targets: ExtractedTarget[] = [];

  const pushCandidate = (rawCandidate: string): void => {
    const trimmed = rawCandidate.trim();
    if (!trimmed) {
      return;
    }
    // Expand leading `~`, `$HOME`, `${HOME}` before filtering unresolved runtime `$var` placeholders.
    const expanded = expandHomePrefix(trimmed, homeDir);
    if (expanded.includes("$") || expanded.includes("*") || expanded.includes("?")) {
      return;
    }
    if (!seen.has(expanded)) {
      seen.add(expanded);
      targets.push({ raw: trimmed, expanded });
    }
  };

  for (const step of pkg.execution.steps ?? []) {
    if (!step || typeof step.op !== "string") {
      continue;
    }
    let parsed;
    try {
      parsed = parseOperation(step.op);
    } catch {
      continue;
    }

    const argIndices = FILE_TARGET_ARG_INDICES[parsed.type];
    if (!argIndices) {
      continue;
    }

    for (const idx of argIndices) {
      const candidate = parsed.args[idx];
      if (typeof candidate === "string" && candidate.trim().length > 0) {
        pushCandidate(candidate);
      }
    }

    // `BACKUP_FILE <src>` with omitted destination defaults to `<src>.bak`, which may overwrite an existing file.
    if (parsed.type === "BACKUP_FILE" && !parsed.args[1]?.trim() && parsed.args[0]?.trim()) {
      pushCandidate(`${parsed.args[0].trim()}.bak`);
    }
  }

  return targets;
}

/**
 * Extract deduplicated local target file/config paths referenced by mutating
 * operations in `pkg.execution.steps`.
 *
 * Expands leading `~` / `$HOME` / `${HOME}` prefixes before skipping unresolved
 * `$var` placeholders and wildcard literals (`*`, `?`). Also includes default
 * `<src>.bak` destinations for single-argument `BACKUP_FILE` steps.
 */
export function extractSnapshotTargetPaths(pkg: JfxPackage, homeDir?: string): string[] {
  return collectExtractedTargets(pkg, homeDir).map((t) => t.expanded);
}

/**
 * Open and read an existing regular file without following symlinks and within
 * strict byte ceilings.
 */
function readRegularFileBounded(
  targetPath: string,
  maxFileBytes: number,
  remainingTotalBytes: number,
): { buffer: Buffer; mode: number } {
  const effectiveCap = Math.min(maxFileBytes, remainingTotalBytes);
  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);

  let fd: number;
  try {
    fd = openSync(targetPath, openFlags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP") {
      throw new Error(
        `Refusing to capture symbolic link target '${targetPath}' in pre-execution snapshot`,
        { cause: err },
      );
    }
    throw new Error(
      `Failed to open target file '${targetPath}' for pre-execution snapshot: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  try {
    const fdStats = fstatSync(fd);
    if (!fdStats.isFile()) {
      throw new Error(`Target path '${targetPath}' is not a regular file`);
    }
    if (fdStats.size > maxFileBytes) {
      throw new Error(
        `Target file '${targetPath}' (${fdStats.size} bytes) exceeds per-file snapshot limit (${maxFileBytes} bytes)`,
      );
    }
    if (fdStats.size > remainingTotalBytes) {
      throw new Error(
        `Target file '${targetPath}' (${fdStats.size} bytes) exceeds cumulative snapshot size limit`,
      );
    }

    const chunks: Buffer[] = [];
    let totalRead = 0;
    const chunkSize = Math.min(64 * 1024, Math.max(1, effectiveCap + 1));
    const buf = Buffer.allocUnsafe(chunkSize);

    while (true) {
      const toRead = Math.min(buf.length, effectiveCap + 1 - totalRead);
      const bytesRead = readSync(fd, buf, 0, toRead, null);
      if (bytesRead === 0) {
        break;
      }
      totalRead += bytesRead;
      if (totalRead > effectiveCap) {
        throw new Error(
          `Target file '${targetPath}' grew beyond allowed snapshot byte limit (${effectiveCap} bytes)`,
        );
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    return {
      buffer: Buffer.concat(chunks, totalRead),
      mode: fdStats.mode & 0o777,
    };
  } finally {
    closeSync(fd);
  }
}

function validateByteLimit(name: string, value: number): number {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`Snapshot ${name} must be a positive integer (got ${value})`);
  }
  return value;
}

// ── Public API ───────────────────────────────────────────────────

/**
 * Create and verify a fail-closed pre-execution snapshot for a JFX package.
 *
 * Writes a timestamped `0700` backup directory under a per-user `os.tmpdir()`
 * snapshot root (or `options.baseDir`), rejects denied/sensitive paths,
 * atomically backs up any existing local regular files referenced by mutating
 * steps in `pkg.execution.steps`, writes an atomic `0600` `manifest.json`, and
 * verifies the manifest and backup files with `lstatSync` before returning.
 *
 * @param pkg Validated JFX package about to be executed.
 * @param options Optional snapshot directory, platform, homeDir, and size-cap overrides.
 * @returns Verified {@link PreExecutionSnapshot} metadata.
 * @throws Error whenever snapshot creation, target file capture, or manifest
 *         read-back verification fails (fail-closed).
 */
export async function createPreExecutionSnapshot(
  pkg: JfxPackage,
  options: CreateSnapshotOptions = {},
): Promise<PreExecutionSnapshot> {
  if (!pkg || typeof pkg.package_id !== "string" || pkg.package_id.trim().length === 0) {
    throw new Error("Cannot create pre-execution snapshot: invalid JFX package");
  }

  const maxFileBytes = validateByteLimit(
    "maxFileBytes",
    options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  );
  const maxTotalBytes = validateByteLimit(
    "maxTotalBytes",
    options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  );
  if (maxFileBytes > maxTotalBytes) {
    throw new Error("Snapshot maxFileBytes cannot exceed maxTotalBytes");
  }

  const platform = options.platform ?? detectHostPlatform();
  const isDefaultBaseDir = options.baseDir === undefined;
  const baseDir = resolve(options.baseDir ?? defaultSnapshotRootDir());

  ensureSafeSnapshotRoot(baseDir, isDefaultBaseDir);

  const now = new Date();
  const createdAt = now.toISOString();
  const safePkgId = sanitizeSegment(pkg.package_id, "package", MAX_DIR_PREFIX_LEN);
  const compactTs = formatCompactUtcTimestamp(now);
  const randHex = randomBytes(8).toString("hex");
  const dirName = `${safePkgId}-${compactTs}-${randHex}`;
  const snapshotId = `snap-${dirName}`;
  const backupDir = join(baseDir, dirName);

  // Defense-in-depth containment check against any unexpected path traversal.
  if (dirname(backupDir) !== baseDir) {
    throw new Error(`Refusing to create snapshot outside snapshot root '${baseDir}'`);
  }

  // Create the unique snapshot directory exclusively (fails if it somehow already exists).
  mkdirSync(backupDir, { mode: 0o700 });
  if (process.platform !== "win32") {
    chmodSync(backupDir, 0o700);
  }

  try {
    const candidateTargets = collectExtractedTargets(pkg, options.homeDir);
    const capturedResources: string[] = [];
    const files: SnapshotFileEntry[] = [];
    const directories: SnapshotDirectoryEntry[] = [];
    let totalCapturedBytes = 0;
    let filesDirCreated = false;
    const filesDir = join(backupDir, "files");

    for (const target of candidateTargets) {
      const targetPath = target.expanded;

      // Fail closed on denied or sensitive paths (check both raw and expanded forms).
      if (isDeniedOrSensitivePath(target.raw) || isDeniedOrSensitivePath(targetPath)) {
        throw new Error(
          `Refusing to capture denied or sensitive target path '${targetPath}' in pre-execution snapshot`,
        );
      }

      let targetStats;
      try {
        targetStats = lstatSync(targetPath);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ENOTDIR") {
          // Target does not exist yet on this host; nothing to copy.
          continue;
        }
        throw new Error(
          `Failed to inspect target path '${targetPath}' for pre-execution snapshot: ${err instanceof Error ? err.message : String(err)}`,
          { cause: err },
        );
      }

      if (targetStats.isSymbolicLink()) {
        throw new Error(
          `Refusing to capture symbolic link target '${targetPath}' in pre-execution snapshot`,
        );
      }

      if (targetStats.isDirectory()) {
        directories.push({
          originalPath: targetPath,
          mode: targetStats.mode & 0o777,
        });
        capturedResources.push(targetPath);
        continue;
      }

      if (!targetStats.isFile()) {
        throw new Error(
          `Refusing to capture non-regular target '${targetPath}' in pre-execution snapshot`,
        );
      }

      const remainingTotalBytes = maxTotalBytes - totalCapturedBytes;
      const { buffer, mode } = readRegularFileBounded(
        targetPath,
        maxFileBytes,
        remainingTotalBytes,
      );
      totalCapturedBytes += buffer.length;

      if (!filesDirCreated) {
        mkdirSync(filesDir, { mode: 0o700 });
        if (process.platform !== "win32") {
          chmodSync(filesDir, 0o700);
        }
        filesDirCreated = true;
      }

      const safeName = sanitizeSegment(basename(targetPath), "file", MAX_BACKUP_BASENAME_LEN);
      const relativeBackup = join("files", `${String(files.length).padStart(4, "0")}-${safeName}`);
      const backupFilePath = join(backupDir, relativeBackup);
      writeFileAtomically(backupFilePath, buffer, 0o600);

      const sha256 = createHash("sha256").update(buffer).digest("hex");
      files.push({
        originalPath: targetPath,
        backupFile: relativeBackup,
        sizeBytes: buffer.length,
        sha256,
        mode,
      });
      capturedResources.push(targetPath);
    }

    const manifest: SnapshotManifest = {
      id: snapshotId,
      createdAt,
      platform,
      backupDir,
      method: "file-backup",
      package_id: pkg.package_id,
      package_version: pkg.version,
      content_hash: pkg.signatures?.content_hash ?? "",
      steps_count: pkg.execution.steps.length,
      capturedResources,
      files,
      directories,
    };

    const manifestPath = join(backupDir, "manifest.json");
    writeFileAtomically(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 0o600);

    // Verify manifest.json and every backed-up file via lstatSync (rejecting symlinks) before returning.
    const manifestStats = lstatSync(manifestPath);
    if (manifestStats.isSymbolicLink() || !manifestStats.isFile()) {
      throw new Error(`Pre-execution snapshot manifest verification failed at '${manifestPath}'`);
    }

    const manifestRaw = readFileSync(manifestPath, "utf-8");
    const parsedManifest = JSON.parse(manifestRaw) as Partial<SnapshotManifest>;
    if (
      parsedManifest.id !== snapshotId ||
      parsedManifest.package_id !== pkg.package_id ||
      parsedManifest.backupDir !== backupDir ||
      !Array.isArray(parsedManifest.capturedResources) ||
      parsedManifest.capturedResources.length !== capturedResources.length
    ) {
      throw new Error(`Pre-execution snapshot manifest verification failed at '${manifestPath}'`);
    }

    for (const entry of files) {
      const backupFilePath = join(backupDir, entry.backupFile);
      const copiedStats = lstatSync(backupFilePath);
      if (copiedStats.isSymbolicLink() || !copiedStats.isFile() || copiedStats.size !== entry.sizeBytes) {
        throw new Error(
          `Pre-execution snapshot verification failed for backup file '${backupFilePath}'`,
        );
      }
    }

    return {
      id: snapshotId,
      createdAt,
      platform,
      backupDir,
      capturedResources,
      method: "file-backup",
    };
  } catch (err) {
    // Best-effort cleanup so failed snapshots do not leave orphaned partial directories behind.
    try {
      rmSync(backupDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }
}
