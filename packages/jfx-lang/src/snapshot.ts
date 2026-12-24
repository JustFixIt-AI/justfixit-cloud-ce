/**
 * Pre-Execution Snapshot & Restore Engine for `@justfixit/jfx-lang`.
 *
 * Captures a fail-closed pre-execution snapshot before any real JFX package
 * execution mutates the host, supports lazy just-in-time capture of `$var`
 * resolved targets during execution, and provides a fail-closed restore engine:
 *   1. Creates a private `0700` timestamped directory under a per-user root
 *      (`os.tmpdir()/justfixit-snapshots-<uid>/<pkg-id>-<timestamp>-<rand>` on
 *      POSIX, `os.tmpdir()/justfixit-snapshots/<pkg-id>-<timestamp>-<rand>` on
 *      Windows, or an explicitly supplied `baseDir`), validating directory
 *      ownership and permissions fail-closed on POSIX.
 *   2. Scans `pkg.execution.pre_flight`, `pkg.execution.steps`, and
 *      `pkg.execution.post_flight` to capture resource-typed pre-op state:
 *      - Files & Directories: recursive bounded directory backup (rejecting
 *        symlinks, enforcing `maxFileBytes`, `maxTotalBytes`, and `maxFiles`),
 *        SHA-256 checksums, POSIX modes, and `existed: boolean` (recording
 *        non-existent creation targets so restore deletes newly created paths).
 *      - Registry (`SET_REGISTRY`, `DELETE_REGISTRY`): typed read-only
 *        `reg.exe query` or injectable `SnapshotStateReader`, persisted in
 *        `manifest.json` and `state/registry-*.json`.
 *      - Services (`START/STOP/RESTART/ENABLE/DISABLE_SERVICE`): `sc.exe`
 *        (Windows), `launchctl print` (macOS), `systemctl show` (Linux), or
 *        injectable `SnapshotStateReader`.
 *      - DNS (`SET_DNS_SERVER`): `netsh.exe` / `networksetup` / `resolvectl` or
 *        injectable `SnapshotStateReader`.
 *      - Packages (`INSTALL/UNINSTALL/UPDATE/REPAIR_PACKAGE`): `winget.exe` /
 *        `brew` / `dpkg-query` / `rpm` or injectable `SnapshotStateReader`.
 *      - Uncapturable / Irreversible Ops (`CLEAR_TEMP_FILES`,
 *        `CLEAR_BROWSER_CACHE`, `CLEAR_THUMBNAIL_CACHE`,
 *        `RESET_WINDOWS_UPDATE_CACHE`, `CLEAR_PRINT_QUEUE`, `RUN_SYSTEM_TOOL`):
 *        explicitly recorded in `manifest.uncapturableOps[]`; fails closed when
 *        uncapturable mutating ops appear with zero captured targets and no
 *        `allowBestEffortCacheClear` acknowledgement.
 *   3. Atomically writes `manifest.json` (`0600`) and verifies all files with
 *      `lstatSync` before returning.
 *   4. `restorePreExecutionSnapshot(backupDir, options?)` verifies `backupDir`
 *      ownership / `0700` / non-symlink invariants, parses `manifest.json`,
 *      verifies SHA-256 checksums of all backed-up files and re-checks denied
 *      paths BEFORE touching live targets, then restores in reverse order.
 */

import { execFile as nodeExecFile } from "node:child_process";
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
  readdirSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isIP } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { JfxPackage, JfxStep } from "@justfixit/shared-types";
import { expandHomePrefix } from "./config/denied-paths.js";
import { assertSafeJcsJsonText } from "./jcs-guard.js";
import { parseOperation, type JFXOperation } from "./parser.js";
import {
  hasControlChar,
  isBlockedMutatingRegistryKey,
  isBlockedSystemdTargetUnit,
  isCriticalService,
  isDeniedOrSensitivePath,
  isUnconditionallyCriticalService,
  validateAdapterName,
  validateConfigKey,
  validateDnsServer,
  validateIdentifier,
  validateMutatingWindowsRegistryPath,
  validatePackageOperand,
  validateServiceOperand,
  validateWindowsRegistryPath,
} from "./platform/validate.js";
import type { Platform } from "./interpreter.js";

// ── Constants ────────────────────────────────────────────────────

/** Default maximum size for a single captured target file (16 MiB). */
export const DEFAULT_SNAPSHOT_MAX_FILE_BYTES = 16 * 1024 * 1024;

/** Default maximum cumulative size across all captured files in one snapshot (64 MiB). */
export const DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;

/** Default maximum number of regular files captured in one snapshot. */
export const DEFAULT_SNAPSHOT_MAX_FILES = 500;

/** Windows registry types permitted in snapshot restore manifests. */
const ALLOWED_RESTORE_REG_TYPES = new Set([
  "REG_SZ",
  "REG_EXPAND_SZ",
  "REG_MULTI_SZ",
  "REG_DWORD",
  "REG_QWORD",
  "REG_BINARY",
  "REG_NONE",
]);

function normalizeSafeRestoreMode(mode: unknown, label: string): number {
  if (typeof mode !== "number" || !Number.isInteger(mode) || mode < 0 || mode > 0o777) {
    throw new Error(
      `Snapshot manifest ${label} has invalid or unsafe permission mode: ${String(mode)} (must be integer 0..0o777)`,
    );
  }
  return mode & 0o777;
}

function normalizeAndValidateRegType(regType: unknown, label: string): string {
  if (regType === undefined) {
    return "REG_SZ";
  }
  if (typeof regType !== "string") {
    throw new Error(`Snapshot manifest ${label} has non-string registry type`);
  }
  const upper = regType.trim().toUpperCase();
  if (!ALLOWED_RESTORE_REG_TYPES.has(upper)) {
    throw new Error(`Snapshot manifest ${label} has disallowed registry type '${regType}'`);
  }
  return upper;
}

const MAX_RESTORE_REG_VALUE_NAME_LEN = 256;
const MAX_RESTORE_REG_DATA_LEN = 32_768;

function validateRestoreRegistryValueName(raw: unknown, label: string): string {
  if (
    typeof raw !== "string" ||
    raw.trim().length === 0 ||
    raw.length > MAX_RESTORE_REG_VALUE_NAME_LEN ||
    hasControlChar(raw)
  ) {
    throw new Error(`Snapshot manifest ${label} has invalid registry value name`);
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith("/") || trimmed.startsWith("-")) {
    throw new Error(
      `Snapshot manifest ${label} has disallowed registry flag-prefix value name '${raw}'`,
    );
  }
  return raw;
}

function validateRestoreRegistryData(raw: unknown, label: string): string {
  if (typeof raw !== "string" || raw.length > MAX_RESTORE_REG_DATA_LEN || hasControlChar(raw)) {
    throw new Error(`Snapshot manifest ${label} has invalid registry data value`);
  }
  return raw;
}

/** Default timeout for read-only state probe commands (10s). */
const DEFAULT_STATE_QUERY_TIMEOUT_MS = 10_000;

/** Default timeout for live restore commands (30s). */
const DEFAULT_RESTORE_COMMAND_TIMEOUT_MS = 30_000;

/** Maximum stdout/stderr buffer for state/restore child processes (1 MiB). */
const MAX_CHILD_OUTPUT_BYTES = 1024 * 1024;

/** Maximum length of the sanitized package-ID prefix in a snapshot directory name. */
const MAX_DIR_PREFIX_LEN = 64;

/** Maximum length of a sanitized backup file basename. */
const MAX_BACKUP_BASENAME_LEN = 80;

interface FileTargetRule {
  index: number;
  isCreation: boolean;
  expectDir: boolean;
}

/**
 * JFX file/directory-mutating operations mapped to argument descriptors.
 * `isCreation` marks targets that may not exist before execution and should be
 * deleted during restore when `existed === false`.
 */
const FILE_TARGET_RULES: Readonly<Record<string, readonly FileTargetRule[]>> = {
  DELETE_FILE: [{ index: 0, isCreation: false, expectDir: false }],
  MODIFY_CONFIG: [{ index: 0, isCreation: true, expectDir: false }],
  MOVE_FILE: [
    { index: 0, isCreation: false, expectDir: false },
    { index: 1, isCreation: true, expectDir: false },
  ],
  COPY_FILE: [{ index: 1, isCreation: true, expectDir: false }],
  CREATE_DIRECTORY: [{ index: 0, isCreation: true, expectDir: true }],
  RESTORE_FILE: [{ index: 0, isCreation: true, expectDir: false }],
  SET_PERMISSIONS: [{ index: 0, isCreation: false, expectDir: false }],
  SET_PERMISSION: [{ index: 0, isCreation: false, expectDir: false }],
  BACKUP_FILE: [
    { index: 0, isCreation: false, expectDir: false },
    { index: 1, isCreation: true, expectDir: false },
  ],
};

const SERVICE_MUTATING_OPS = new Set([
  "START_SERVICE",
  "STOP_SERVICE",
  "RESTART_SERVICE",
  "ENABLE_SERVICE",
  "DISABLE_SERVICE",
]);

const PACKAGE_MUTATING_OPS = new Set([
  "INSTALL_PACKAGE",
  "UNINSTALL_PACKAGE",
  "UPDATE_PACKAGE",
  "REPAIR_PACKAGE",
]);

const UNCAPTURABLE_OP_REASONS: Readonly<Record<string, string>> = {
  CLEAR_TEMP_FILES: "irreversible-cache-clear",
  CLEAR_BROWSER_CACHE: "irreversible-cache-clear",
  CLEAR_THUMBNAIL_CACHE: "irreversible-cache-clear",
  RESET_WINDOWS_UPDATE_CACHE: "irreversible-cache-clear",
  CLEAR_PRINT_QUEUE: "irreversible-cache-clear",
  RUN_SYSTEM_TOOL: "opaque-system-tool",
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
  /** Target resource paths/identifiers captured in this snapshot. */
  capturedResources: string[];
  /** Snapshot capture method. */
  method: SnapshotMethod;
}

/**
 * Callback that captures a pre-execution snapshot for a JFX package.
 * Must throw if snapshot capture fails so callers fail closed.
 */
export type SnapshotProvider = (pkg: JfxPackage) => Promise<PreExecutionSnapshot>;

/** Pre-op Windows registry state returned by {@link SnapshotStateReader.readRegistry}. */
export interface SnapshotRegistryState {
  path: string;
  valueName?: string;
  existed: boolean;
  regType?: string;
  data?: string;
  values?: Array<{ valueName: string; regType: string; data: string }>;
}

/** Pre-op service state returned by {@link SnapshotStateReader.readService}. */
export interface SnapshotServiceState {
  name: string;
  activeState: string;
  startMode: string;
  existed?: boolean;
}

/** Pre-op DNS adapter state returned by {@link SnapshotStateReader.readDns}. */
export interface SnapshotDnsState {
  adapter: string;
  mode: "dhcp" | "static";
  servers: string[];
}

/** Pre-op package state returned by {@link SnapshotStateReader.readPackage}. */
export interface SnapshotPackageState {
  name: string;
  installed: boolean;
  previousVersion?: string;
}

/**
 * Injectable read-only system state reader for deterministic cross-platform
 * unit testing of registry, service, DNS, and package snapshot capture.
 */
export interface SnapshotStateReader {
  readRegistry?(query: { path: string; valueName?: string }): Promise<SnapshotRegistryState>;
  readService?(query: { name: string; platform: Platform }): Promise<SnapshotServiceState>;
  readDns?(query: { adapter: string; platform: Platform }): Promise<SnapshotDnsState>;
  readPackage?(query: { name: string; platform: Platform }): Promise<SnapshotPackageState>;
}

/**
 * Injectable state restorer for deterministic cross-platform unit testing of
 * registry, service, DNS, and package restore operations.
 */
export interface SnapshotStateRestorer {
  restoreRegistry?(entry: SnapshotRegistryEntry): Promise<void>;
  restoreService?(entry: SnapshotServiceEntry, platform: Platform): Promise<void>;
  restoreDns?(entry: SnapshotDnsEntry, platform: Platform): Promise<void>;
  restorePackage?(entry: SnapshotPackageEntry, platform: Platform): Promise<string | void>;
}

/** Minimal `execFile` runner signature for deterministic OS command testing. */
export type SnapshotExecFileRunner = (
  file: string,
  args: readonly string[],
  options: { timeout: number; maxBuffer: number },
  callback: (
    error: (Error & { code?: number | string | null; killed?: boolean }) | null,
    stdout: string | Buffer,
    stderr: string | Buffer,
  ) => void,
) => void;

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
  /** Maximum number of regular files allowed in one snapshot (default 500). */
  maxFiles?: number;
  /**
   * Explicit acknowledgement permitting packages containing only uncapturable
   * cache-clear / system-tool mutations with zero captured state.
   */
  allowBestEffortCacheClear?: boolean;
  /** Injectable state reader for deterministic cross-platform testing. */
  stateReader?: SnapshotStateReader;
  /** Injectable `execFile` implementation for testing OS state queries. */
  execFileFn?: SnapshotExecFileRunner;
}

/** Per-file entry stored inside `manifest.json`. */
export interface SnapshotFileEntry {
  originalPath: string;
  backupFile: string;
  sizeBytes: number;
  sha256: string;
  mode: number;
  existed?: boolean;
}

/** Per-directory metadata entry stored inside `manifest.json`. */
export interface SnapshotDirectoryEntry {
  originalPath: string;
  mode: number;
  existed?: boolean;
}

/** Per-registry entry stored inside `manifest.json` and `state/registry-*.json`. */
export interface SnapshotRegistryEntry extends SnapshotRegistryState {
  stateFile?: string;
}

/** Per-service entry stored inside `manifest.json`. */
export interface SnapshotServiceEntry extends SnapshotServiceState {
  platform?: Platform;
}

/** Per-DNS adapter entry stored inside `manifest.json`. */
export interface SnapshotDnsEntry extends SnapshotDnsState {
  platform?: Platform;
}

/** Per-package entry stored inside `manifest.json`. */
export interface SnapshotPackageEntry extends SnapshotPackageState {
  opType?: string;
  platform?: Platform;
}

/** Explicit record of an uncapturable or irreversible operation in the package. */
export interface SnapshotUncapturableOp {
  section: "pre_flight" | "steps" | "post_flight";
  step: number;
  opType: string;
  op: string;
  reason: string;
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
  registry?: SnapshotRegistryEntry[];
  services?: SnapshotServiceEntry[];
  dns?: SnapshotDnsEntry[];
  packages?: SnapshotPackageEntry[];
  uncapturableOps?: SnapshotUncapturableOp[];
}

/** Live snapshot session supporting just-in-time capture of `$var`-resolved targets. */
export interface SnapshotSession {
  snapshot: PreExecutionSnapshot;
  captureDynamicTarget(op: JFXOperation, rawOpString?: string): Promise<void>;
}

/** Actionable package restore command emitted by {@link restorePreExecutionSnapshot}. */
export interface PackageRestorePlanItem {
  name: string;
  installed: boolean;
  previousVersion?: string;
  action: "uninstall" | "reinstall" | "downgrade";
  executable: string;
  args: string[];
  commandText: string;
  executed: boolean;
  note?: string;
}

/** Record of a single planned or executed restore action. */
export interface RestoreActionRecord {
  kind: "file" | "directory" | "delete-created" | "registry" | "service" | "dns" | "package";
  target: string;
  action: string;
  executed: boolean;
}

/** Options for {@link restorePreExecutionSnapshot}. */
export interface RestoreSnapshotOptions {
  /** Preview restore actions after full verification without mutating the host. */
  dryRun?: boolean;
  /** Override target platform (defaults to `manifest.platform`). */
  platform?: Platform;
  /** Injectable state restorer for deterministic cross-platform testing. */
  stateRestorer?: SnapshotStateRestorer;
  /** Injectable `execFile` implementation for testing OS restore commands. */
  execFileFn?: SnapshotExecFileRunner;
  /** Execute generated package restore commands when using default OS executor (default `false`, emits plan). */
  executePackageRestore?: boolean;
  /** Maximum size in bytes allowed for a single backup file (default 16 MiB). */
  maxFileBytes?: number;
  /** Maximum cumulative size in bytes across all backup files (default 64 MiB). */
  maxTotalBytes?: number;
}

/** Result returned by {@link restorePreExecutionSnapshot}. */
export interface RestoreSnapshotResult {
  snapshotId: string;
  backupDir: string;
  platform: Platform;
  dryRun: boolean;
  verifiedFiles: number;
  actions: RestoreActionRecord[];
  packageRestorePlan: PackageRestorePlanItem[];
  uncapturableOps: SnapshotUncapturableOp[];
}

// ── Internal Helpers ─────────────────────────────────────────────

interface ExtractedFileTarget {
  raw: string;
  expanded: string;
  isCreation: boolean;
  expectDir: boolean;
}

interface PackageStepRef {
  section: "pre_flight" | "steps" | "post_flight";
  step: number;
  op: string;
}

interface ExecOutput {
  exitCode: number | null;
  enoent: boolean;
  stdout: string;
  stderr: string;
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

function hasParentTraversal(rawPath: string): boolean {
  return rawPath.split(/[/\\]/).some((seg) => seg === "..");
}

function hasUnresolvedPlaceholder(val: string): boolean {
  return val.includes("$") || val.includes("*") || val.includes("?");
}

function assertSafeTargetPath(rawPath: string, expandedPath: string): void {
  if (expandedPath.includes("\0") || rawPath.includes("\0")) {
    throw new Error(`Refusing target path with NUL byte: '${expandedPath}'`);
  }
  if (hasParentTraversal(rawPath) || hasParentTraversal(expandedPath)) {
    throw new Error(`Refusing target path containing '..' traversal: '${expandedPath}'`);
  }
  if (isDeniedOrSensitivePath(rawPath) || isDeniedOrSensitivePath(expandedPath)) {
    throw new Error(
      `Refusing to capture denied or sensitive target path '${expandedPath}' in pre-execution snapshot`,
    );
  }
}

function collectPackageSteps(pkg: JfxPackage): PackageStepRef[] {
  const refs: PackageStepRef[] = [];
  const pushSection = (
    section: "pre_flight" | "steps" | "post_flight",
    items: readonly (JfxStep | string)[] | undefined,
  ): void => {
    if (!Array.isArray(items)) return;
    items.forEach((item, idx) => {
      if (typeof item === "string") {
        if (item.trim().length > 0) {
          refs.push({ section, step: idx + 1, op: item });
        }
      } else if (item && typeof item.op === "string" && item.op.trim().length > 0) {
        refs.push({ section, step: typeof item.step === "number" ? item.step : idx + 1, op: item.op });
      }
    });
  };

  pushSection("pre_flight", pkg.execution?.pre_flight);
  pushSection("steps", pkg.execution?.steps);
  pushSection("post_flight", pkg.execution?.post_flight);
  return refs;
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

/**
 * Validate an existing snapshot directory (must exist, be a non-symlink directory,
 * owned by current UID on POSIX, and strictly `0700`).
 */
function assertSafeExistingBackupDir(backupDir: string): void {
  let stats;
  try {
    stats = lstatSync(backupDir);
  } catch (err) {
    throw new Error(
      `Snapshot directory '${backupDir}' is missing or unreadable: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`Snapshot directory '${backupDir}' is a symlink or not a directory`);
  }

  if (isPosixUidSupported()) {
    const expectedUid = process.getuid!();
    if (stats.uid !== expectedUid) {
      throw new Error(
        `Snapshot directory '${backupDir}' is owned by uid ${stats.uid}, expected ${expectedUid}`,
      );
    }
    if ((stats.mode & 0o077) !== 0) {
      throw new Error(
        `Snapshot directory '${backupDir}' has unsafe permissions (0${(stats.mode & 0o777).toString(8)}), expected 0700`,
      );
    }
  }
}

function assertSafeChildSubdir(dirPath: string, expectedLabel: string): void {
  let stats;
  try {
    stats = lstatSync(dirPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return;
    }
    throw err;
  }
  if (stats.isSymbolicLink() || !stats.isDirectory()) {
    throw new Error(`Snapshot ${expectedLabel} path '${dirPath}' is a symlink or not a directory`);
  }
  if (isPosixUidSupported()) {
    const expectedUid = process.getuid!();
    if (stats.uid !== expectedUid) {
      throw new Error(`Snapshot ${expectedLabel} directory '${dirPath}' has wrong owner uid ${stats.uid}`);
    }
    if ((stats.mode & 0o077) !== 0) {
      throw new Error(
        `Snapshot ${expectedLabel} directory '${dirPath}' has unsafe permissions (0${(stats.mode & 0o777).toString(8)})`,
      );
    }
  }
}

function resolveContainedBackupPath(baseDir: string, expectedSubdir: string, relPath: string): string {
  if (typeof relPath !== "string" || relPath.trim().length === 0 || relPath.includes("\0")) {
    throw new Error(`Invalid backup relative path '${String(relPath)}'`);
  }
  if (isAbsolute(relPath) || hasParentTraversal(relPath)) {
    throw new Error(`Unsafe backup path traversal '${relPath}'`);
  }
  const container = resolve(baseDir, expectedSubdir);
  const full = resolve(baseDir, relPath);
  const relToContainer = relative(container, full);
  if (
    relToContainer === "" ||
    relToContainer.startsWith("..") ||
    isAbsolute(relToContainer) ||
    !full.startsWith(container + sep)
  ) {
    throw new Error(`Backup entry '${relPath}' escapes snapshot subdirectory '${expectedSubdir}'`);
  }
  return full;
}

function collectFileTargetsFromOp(
  parsed: JFXOperation,
  homeDir: string | undefined,
): { targets: ExtractedFileTarget[]; hasDynamicVar: boolean } {
  const rules = FILE_TARGET_RULES[parsed.type];
  if (!rules) {
    return { targets: [], hasDynamicVar: false };
  }

  const targets: ExtractedFileTarget[] = [];
  let hasDynamicVar = false;

  for (const rule of rules) {
    const candidate = parsed.args[rule.index];
    if (typeof candidate !== "string" || candidate.trim().length === 0) {
      continue;
    }
    const trimmed = candidate.trim();
    const expanded = expandHomePrefix(trimmed, homeDir);
    if (hasUnresolvedPlaceholder(expanded)) {
      if (expanded.includes("$")) {
        hasDynamicVar = true;
      }
      continue;
    }
    targets.push({
      raw: trimmed,
      expanded,
      isCreation: rule.isCreation,
      expectDir: rule.expectDir,
    });
  }

  // `BACKUP_FILE <src>` with omitted destination defaults to `<src>.bak`.
  if (parsed.type === "BACKUP_FILE" && !parsed.args[1]?.trim() && parsed.args[0]?.trim()) {
    const rawBak = `${parsed.args[0].trim()}.bak`;
    const expandedBak = expandHomePrefix(rawBak, homeDir);
    if (hasUnresolvedPlaceholder(expandedBak)) {
      if (expandedBak.includes("$")) {
        hasDynamicVar = true;
      }
    } else {
      targets.push({
        raw: rawBak,
        expanded: expandedBak,
        isCreation: true,
        expectDir: false,
      });
    }
  }

  return { targets, hasDynamicVar };
}

/**
 * Extract deduplicated local target file/directory paths referenced by mutating
 * operations in `pkg.execution` (`pre_flight`, `steps`, and `post_flight`).
 *
 * Expands leading `~` / `$HOME` / `${HOME}` prefixes before skipping unresolved
 * `$var` placeholders and wildcard literals (`*`, `?`). Also includes default
 * `<src>.bak` destinations for single-argument `BACKUP_FILE` steps.
 */
export function extractSnapshotTargetPaths(pkg: JfxPackage, homeDir?: string): string[] {
  const seen = new Set<string>();
  const paths: string[] = [];

  for (const stepRef of collectPackageSteps(pkg)) {
    let parsed: JFXOperation;
    try {
      parsed = parseOperation(stepRef.op);
    } catch {
      continue;
    }
    const { targets } = collectFileTargetsFromOp(parsed, homeDir);
    for (const target of targets) {
      if (!seen.has(target.expanded)) {
        seen.add(target.expanded);
        paths.push(target.expanded);
      }
    }
  }

  return paths;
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

function validatePositiveIntLimit(name: string, value: number): number {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`Snapshot ${name} must be a positive integer (got ${value})`);
  }
  return value;
}

function runExecFile(
  execFileFn: SnapshotExecFileRunner,
  executable: string,
  args: readonly string[],
  timeoutMs = DEFAULT_STATE_QUERY_TIMEOUT_MS,
): Promise<ExecOutput> {
  return new Promise((resolvePromise) => {
    execFileFn(
      executable,
      args,
      { timeout: timeoutMs, maxBuffer: MAX_CHILD_OUTPUT_BYTES },
      (error, stdout, stderr) => {
        const out = stdout?.toString() ?? "";
        const err = stderr?.toString() ?? "";
        if (!error) {
          resolvePromise({ exitCode: 0, enoent: false, stdout: out, stderr: err });
          return;
        }
        const errCode = error.code;
        if (errCode === "ENOENT") {
          resolvePromise({ exitCode: null, enoent: true, stdout: out, stderr: err || error.message });
          return;
        }
        resolvePromise({
          exitCode: typeof errCode === "number" ? errCode : 1,
          enoent: false,
          stdout: out,
          stderr: err || error.message,
        });
      },
    );
  });
}

// ── Default Read-Only OS State Readers ───────────────────────────

function parseRegQueryOutput(
  path: string,
  valueName: string | undefined,
  stdout: string,
): SnapshotRegistryState {
  const entries: Array<{ valueName: string; regType: string; data: string }> = [];
  for (const line of stdout.split(/\r?\n/)) {
    const match = /^\s{4}(\S+)\s+(REG_[A-Z0-9_]+)\s*(.*)$/.exec(line);
    if (!match) continue;
    entries.push({
      valueName: match[1],
      regType: match[2],
      data: match[3] ?? "",
    });
  }

  if (valueName !== undefined) {
    const lowerTarget = valueName.toLowerCase();
    const matched = entries.find((e) => e.valueName.toLowerCase() === lowerTarget);
    if (!matched) {
      return { path, valueName, existed: false };
    }
    return {
      path,
      valueName: matched.valueName,
      existed: true,
      regType: matched.regType,
      data: matched.data,
    };
  }

  return {
    path,
    existed: true,
    regType: "KEY",
    values: entries,
  };
}

async function readRegistryDefault(
  query: { path: string; valueName?: string },
  execFileFn: SnapshotExecFileRunner,
): Promise<SnapshotRegistryState> {
  const args =
    query.valueName !== undefined
      ? ["query", query.path, "/v", query.valueName]
      : ["query", query.path];
  const res = await runExecFile(execFileFn, "reg.exe", args);
  if (res.enoent) {
    throw new Error(`Registry snapshot query failed: 'reg.exe' is not available on this host`);
  }
  if (res.exitCode !== 0) {
    const combined = `${res.stderr}\n${res.stdout}`;
    if (res.exitCode === 1 || /unable to find/i.test(combined)) {
      return { path: query.path, valueName: query.valueName, existed: false };
    }
    throw new Error(`Registry query failed for '${query.path}': ${combined.trim()}`);
  }
  return parseRegQueryOutput(query.path, query.valueName, res.stdout);
}

function normalizeWindowsStartType(raw: string): string {
  const upper = raw.trim().toUpperCase();
  if (upper.includes("AUTO_START")) return "auto";
  if (upper.includes("DEMAND_START")) return "demand";
  if (upper.includes("DISABLED")) return "disabled";
  if (upper.includes("BOOT_START")) return "boot";
  if (upper.includes("SYSTEM_START")) return "system";
  return upper.toLowerCase() || "unknown";
}

async function readServiceDefault(
  query: { name: string; platform: Platform },
  execFileFn: SnapshotExecFileRunner,
): Promise<SnapshotServiceState> {
  const { name, platform } = query;

  if (platform === "windows") {
    const queryRes = await runExecFile(execFileFn, "sc.exe", ["query", name]);
    if (queryRes.enoent) {
      throw new Error(`Service snapshot query failed: 'sc.exe' is not available on this host`);
    }
    if (queryRes.exitCode === 1060 || /does not exist as an installed service/i.test(queryRes.stdout + queryRes.stderr)) {
      return { name, activeState: "not-found", startMode: "unknown", existed: false };
    }
    if (queryRes.exitCode !== 0) {
      throw new Error(`sc.exe query failed for '${name}': ${(queryRes.stderr || queryRes.stdout).trim()}`);
    }
    const stateMatch = /STATE\s*:\s*\d+\s+([A-Z_]+)/i.exec(queryRes.stdout);
    const activeState = stateMatch ? stateMatch[1].toLowerCase() : "unknown";

    const qcRes = await runExecFile(execFileFn, "sc.exe", ["qc", name]);
    if (qcRes.exitCode !== 0) {
      throw new Error(`sc.exe qc failed for '${name}': ${(qcRes.stderr || qcRes.stdout).trim()}`);
    }
    const startMatch = /START_TYPE\s*:\s*\d+\s+([A-Z_]+)/i.exec(qcRes.stdout);
    const startMode = startMatch ? normalizeWindowsStartType(startMatch[1]) : "unknown";

    return { name, activeState, startMode, existed: true };
  }

  if (platform === "macos") {
    const printRes = await runExecFile(execFileFn, "launchctl", ["print", `system/${name}`]);
    if (printRes.enoent) {
      throw new Error(`Service snapshot query failed: 'launchctl' is not available on this host`);
    }
    if (printRes.exitCode !== 0) {
      if (printRes.exitCode === 113 || /could not find service/i.test(printRes.stderr + printRes.stdout)) {
        return { name, activeState: "not-found", startMode: "unknown", existed: false };
      }
      throw new Error(`launchctl print failed for '${name}': ${(printRes.stderr || printRes.stdout).trim()}`);
    }
    const stateMatch = /^\s*state\s*=\s*(.+)$/im.exec(printRes.stdout);
    const rawState = stateMatch ? stateMatch[1].trim().toLowerCase() : "unknown";
    const activeState =
      rawState === "running" ? "running" : rawState === "not running" || rawState === "waiting" ? "stopped" : rawState;
    const disabledMatch = /^\s*disabled\s*=\s*(true|false|1|0)/im.exec(printRes.stdout);
    const startMode =
      disabledMatch && (disabledMatch[1] === "true" || disabledMatch[1] === "1") ? "disabled" : "enabled";
    return { name, activeState, startMode, existed: true };
  }

  // Linux: `systemctl show -p ActiveState,UnitFileState --value -- <name>`
  const sysRes = await runExecFile(execFileFn, "systemctl", [
    "show",
    "-p",
    "ActiveState,UnitFileState",
    "--value",
    "--",
    name,
  ]);
  if (sysRes.enoent) {
    throw new Error(`Service snapshot query failed: 'systemctl' is not available on this host`);
  }
  if (sysRes.exitCode !== 0) {
    throw new Error(`systemctl show failed for '${name}': ${(sysRes.stderr || sysRes.stdout).trim()}`);
  }
  const lines = sysRes.stdout.split(/\r?\n/);
  const activeState = lines[0]?.trim() || "unknown";
  const startMode = lines[1]?.trim() || "unknown";
  return { name, activeState, startMode, existed: true };
}

function extractIpsFromText(text: string): string[] {
  const ips: string[] = [];
  for (const token of text.split(/\s+/)) {
    const cleaned = token.trim().replace(/,+$/, "");
    if (cleaned && isIP(cleaned) !== 0 && !ips.includes(cleaned)) {
      ips.push(cleaned);
    }
  }
  return ips;
}

async function readDnsDefault(
  query: { adapter: string; platform: Platform },
  execFileFn: SnapshotExecFileRunner,
): Promise<SnapshotDnsState> {
  const { adapter, platform } = query;

  if (platform === "windows") {
    const res = await runExecFile(execFileFn, "netsh.exe", [
      "interface",
      "ip",
      "show",
      "dnsservers",
      adapter,
    ]);
    if (res.enoent) {
      throw new Error(`DNS snapshot query failed: 'netsh.exe' is not available on this host`);
    }
    if (res.exitCode !== 0) {
      throw new Error(`netsh.exe DNS query failed for '${adapter}': ${(res.stderr || res.stdout).trim()}`);
    }
    if (/configured through dhcp/i.test(res.stdout)) {
      return { adapter, mode: "dhcp", servers: [] };
    }
    const servers = extractIpsFromText(res.stdout);
    return { adapter, mode: servers.length > 0 ? "static" : "dhcp", servers };
  }

  if (platform === "macos") {
    const res = await runExecFile(execFileFn, "networksetup", ["-getdnsservers", adapter]);
    if (res.enoent) {
      throw new Error(`DNS snapshot query failed: 'networksetup' is not available on this host`);
    }
    if (res.exitCode !== 0) {
      throw new Error(`networksetup -getdnsservers failed for '${adapter}': ${(res.stderr || res.stdout).trim()}`);
    }
    if (/aren't any dns servers/i.test(res.stdout)) {
      return { adapter, mode: "dhcp", servers: [] };
    }
    const servers = extractIpsFromText(res.stdout);
    return { adapter, mode: servers.length > 0 ? "static" : "dhcp", servers };
  }

  // Linux: `resolvectl dns <adapter>`
  const res = await runExecFile(execFileFn, "resolvectl", ["dns", adapter]);
  if (res.enoent) {
    throw new Error(`DNS snapshot query failed: 'resolvectl' is not available on this host`);
  }
  if (res.exitCode !== 0) {
    throw new Error(`resolvectl dns failed for '${adapter}': ${(res.stderr || res.stdout).trim()}`);
  }
  const colonIdx = res.stdout.indexOf(":");
  const rhs = colonIdx >= 0 ? res.stdout.slice(colonIdx + 1) : res.stdout;
  const servers = extractIpsFromText(rhs);
  return { adapter, mode: servers.length > 0 ? "static" : "dhcp", servers };
}

async function readPackageDefault(
  query: { name: string; platform: Platform },
  execFileFn: SnapshotExecFileRunner,
): Promise<SnapshotPackageState> {
  const { name, platform } = query;

  if (platform === "windows") {
    const res = await runExecFile(execFileFn, "winget.exe", [
      "list",
      "--id",
      name,
      "--exact",
      "--accept-source-agreements",
    ]);
    if (res.enoent) {
      throw new Error(`Package snapshot query failed: 'winget.exe' is not available on this host`);
    }
    if (res.exitCode !== 0) {
      return { name, installed: false };
    }
    const lowerName = name.toLowerCase();
    for (const line of res.stdout.split(/\r?\n/)) {
      if (line.toLowerCase().includes(lowerName)) {
        const cols = line.trim().split(/\s{2,}/);
        const version = cols.length >= 3 ? cols[2]?.trim() : undefined;
        return {
          name,
          installed: true,
          ...(version ? { previousVersion: version } : {}),
        };
      }
    }
    return { name, installed: true };
  }

  if (platform === "macos") {
    const res = await runExecFile(execFileFn, "brew", ["list", "--versions", "--", name]);
    if (res.enoent) {
      throw new Error(`Package snapshot query failed: 'brew' is not available on this host`);
    }
    if (res.exitCode !== 0) {
      return { name, installed: false };
    }
    const tokens = res.stdout.trim().split(/\s+/);
    const previousVersion = tokens.length >= 2 ? tokens[1] : undefined;
    return {
      name,
      installed: true,
      ...(previousVersion ? { previousVersion } : {}),
    };
  }

  // Linux: try `dpkg-query` first, then fall back to `rpm` if dpkg-query is absent.
  const dpkgRes = await runExecFile(execFileFn, "dpkg-query", [
    "-W",
    "-f=${Status}\\t${Version}\\n",
    "--",
    name,
  ]);
  if (!dpkgRes.enoent) {
    if (dpkgRes.exitCode !== 0) {
      return { name, installed: false };
    }
    const [status = "", version = ""] = dpkgRes.stdout.trim().split("\t");
    if (!status.includes("installed")) {
      return { name, installed: false };
    }
    return {
      name,
      installed: true,
      ...(version.trim() ? { previousVersion: version.trim() } : {}),
    };
  }

  const rpmRes = await runExecFile(execFileFn, "rpm", [
    "-q",
    "--queryformat",
    "%{VERSION}-%{RELEASE}",
    "--",
    name,
  ]);
  if (rpmRes.enoent) {
    throw new Error(
      `Package snapshot query failed: neither 'dpkg-query' nor 'rpm' is available on this host`,
    );
  }
  if (rpmRes.exitCode !== 0) {
    return { name, installed: false };
  }
  const rpmVersion = rpmRes.stdout.trim();
  return {
    name,
    installed: true,
    ...(rpmVersion ? { previousVersion: rpmVersion } : {}),
  };
}

// ── Snapshot Capture Engine ──────────────────────────────────────

interface CaptureContext {
  backupDir: string;
  platform: Platform;
  homeDir?: string;
  maxFileBytes: number;
  maxTotalBytes: number;
  maxFiles: number;
  stateReader?: SnapshotStateReader;
  execFileFn: SnapshotExecFileRunner;
  manifest: SnapshotManifest;
  totalCapturedBytes: number;
  backedUpFileCount: number;
  filesDirCreated: boolean;
  stateDirCreated: boolean;
  seenFilePaths: Set<string>;
  seenDirPaths: Set<string>;
  seenRegistryKeys: Set<string>;
  seenServices: Set<string>;
  seenDnsAdapters: Set<string>;
  seenPackages: Set<string>;
  seenUncapturable: Set<string>;
  deferredDynamicOps: number;
}

function ensureSubdir(backupDir: string, name: string): string {
  const dirPath = join(backupDir, name);
  try {
    const existing = lstatSync(dirPath);
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new Error(`Snapshot subdirectory '${dirPath}' is a symlink or not a directory`);
    }
    if (process.platform !== "win32") {
      chmodSync(dirPath, 0o700);
    }
    return dirPath;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
  mkdirSync(dirPath, { mode: 0o700 });
  if (process.platform !== "win32") {
    chmodSync(dirPath, 0o700);
  }
  return dirPath;
}

function captureSingleRegularFile(
  ctx: CaptureContext,
  targetPath: string,
): void {
  if (ctx.seenFilePaths.has(targetPath)) {
    return;
  }
  if (ctx.backedUpFileCount >= ctx.maxFiles) {
    throw new Error(
      `Snapshot exceeds maximum file count limit (${ctx.maxFiles} files) while capturing '${targetPath}'`,
    );
  }

  const remainingTotalBytes = ctx.maxTotalBytes - ctx.totalCapturedBytes;
  const { buffer, mode } = readRegularFileBounded(
    targetPath,
    ctx.maxFileBytes,
    remainingTotalBytes,
  );
  ctx.totalCapturedBytes += buffer.length;
  ctx.backedUpFileCount += 1;

  if (!ctx.filesDirCreated) {
    ensureSubdir(ctx.backupDir, "files");
    ctx.filesDirCreated = true;
  }

  const safeName = sanitizeSegment(basename(targetPath), "file", MAX_BACKUP_BASENAME_LEN);
  const relativeBackup = join(
    "files",
    `${String(ctx.manifest.files.length).padStart(4, "0")}-${safeName}`,
  );
  const backupFilePath = join(ctx.backupDir, relativeBackup);
  writeFileAtomically(backupFilePath, buffer, 0o600);

  const sha256 = createHash("sha256").update(buffer).digest("hex");
  ctx.manifest.files.push({
    originalPath: targetPath,
    backupFile: relativeBackup,
    sizeBytes: buffer.length,
    sha256,
    mode,
    existed: true,
  });
  ctx.seenFilePaths.add(targetPath);
  if (!ctx.manifest.capturedResources.includes(targetPath)) {
    ctx.manifest.capturedResources.push(targetPath);
  }
}

function captureDirectoryRecursive(
  ctx: CaptureContext,
  rootDirPath: string,
): void {
  const stack: string[] = [rootDirPath];
  const visitedInodes = new Set<string>();

  while (stack.length > 0) {
    const currentDir = stack.pop()!;
    assertSafeTargetPath(currentDir, currentDir);

    // bigint: 64-bit NTFS file IDs lose precision as numbers, so distinct directories could collide.
    const dirStats = lstatSync(currentDir, { bigint: true });
    if (dirStats.isSymbolicLink()) {
      throw new Error(
        `Refusing to capture symbolic link directory '${currentDir}' in pre-execution snapshot`,
      );
    }
    if (!dirStats.isDirectory()) {
      throw new Error(`Expected directory at '${currentDir}' during snapshot capture`);
    }

    const inodeKey = `${dirStats.dev}:${dirStats.ino}`;
    if (visitedInodes.has(inodeKey)) {
      continue;
    }
    visitedInodes.add(inodeKey);

    if (!ctx.seenDirPaths.has(currentDir)) {
      ctx.manifest.directories.push({
        originalPath: currentDir,
        mode: Number(dirStats.mode & 0o777n),
        existed: true,
      });
      ctx.seenDirPaths.add(currentDir);
      if (!ctx.manifest.capturedResources.includes(currentDir)) {
        ctx.manifest.capturedResources.push(currentDir);
      }
    }

    const entries = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      const childPath = join(currentDir, entry.name);
      assertSafeTargetPath(childPath, childPath);

      if (entry.isSymbolicLink()) {
        throw new Error(
          `Refusing to capture symbolic link target '${childPath}' in pre-execution snapshot`,
        );
      }
      const childStats = lstatSync(childPath);
      if (childStats.isSymbolicLink()) {
        throw new Error(
          `Refusing to capture symbolic link target '${childPath}' in pre-execution snapshot`,
        );
      }
      if (childStats.isDirectory()) {
        stack.push(childPath);
      } else if (childStats.isFile()) {
        captureSingleRegularFile(ctx, childPath);
      } else {
        throw new Error(
          `Refusing to capture non-regular target '${childPath}' in pre-execution snapshot`,
        );
      }
    }
  }
}

function captureFileOrDirectoryTarget(
  ctx: CaptureContext,
  target: ExtractedFileTarget,
): void {
  const targetPath = target.expanded;
  assertSafeTargetPath(target.raw, targetPath);

  if (ctx.seenFilePaths.has(targetPath) || ctx.seenDirPaths.has(targetPath)) {
    return;
  }

  let targetStats;
  try {
    targetStats = lstatSync(targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") {
      if (!target.isCreation) {
        // Non-creation target (e.g., DELETE_FILE / SET_PERMISSIONS on absent file): nothing to back up.
        return;
      }
      if (target.expectDir) {
        ctx.manifest.directories.push({
          originalPath: targetPath,
          mode: 0,
          existed: false,
        });
        ctx.seenDirPaths.add(targetPath);
      } else {
        ctx.manifest.files.push({
          originalPath: targetPath,
          backupFile: "",
          sizeBytes: 0,
          sha256: "",
          mode: 0,
          existed: false,
        });
        ctx.seenFilePaths.add(targetPath);
      }
      if (!ctx.manifest.capturedResources.includes(targetPath)) {
        ctx.manifest.capturedResources.push(targetPath);
      }
      return;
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
    captureDirectoryRecursive(ctx, targetPath);
    return;
  }

  if (!targetStats.isFile()) {
    throw new Error(
      `Refusing to capture non-regular target '${targetPath}' in pre-execution snapshot`,
    );
  }

  captureSingleRegularFile(ctx, targetPath);
}

async function captureOperationState(
  ctx: CaptureContext,
  parsed: JFXOperation,
  stepRef: PackageStepRef,
): Promise<void> {
  // 1. File & directory operations
  if (parsed.type in FILE_TARGET_RULES) {
    const { targets, hasDynamicVar } = collectFileTargetsFromOp(parsed, ctx.homeDir);
    if (hasDynamicVar) {
      ctx.deferredDynamicOps += 1;
    }
    for (const target of targets) {
      captureFileOrDirectoryTarget(ctx, target);
    }
    return;
  }

  // 2. Registry operations (SET_REGISTRY, DELETE_REGISTRY)
  if (parsed.type === "SET_REGISTRY" || parsed.type === "DELETE_REGISTRY") {
    const rawKey = parsed.args[0]?.trim() ?? "";
    const rawValueName = parsed.type === "SET_REGISTRY" ? parsed.args[1]?.trim() : undefined;
    if (
      !rawKey ||
      hasUnresolvedPlaceholder(rawKey) ||
      (rawValueName !== undefined && hasUnresolvedPlaceholder(rawValueName))
    ) {
      ctx.deferredDynamicOps += 1;
      return;
    }
    const keyPath = validateWindowsRegistryPath(rawKey);
    const valueName = rawValueName !== undefined ? validateConfigKey(rawValueName) : undefined;
    if (isBlockedMutatingRegistryKey(keyPath, valueName)) {
      throw new Error(
        `Refusing to capture blocked security-critical registry key '${keyPath}${valueName ? `\\${valueName}` : ""}'`,
      );
    }

    const dedupKey = `${keyPath.toLowerCase()}\0${(valueName ?? "").toLowerCase()}`;
    if (ctx.seenRegistryKeys.has(dedupKey)) {
      return;
    }

    const state = ctx.stateReader?.readRegistry
      ? await ctx.stateReader.readRegistry({ path: keyPath, valueName })
      : await readRegistryDefault({ path: keyPath, valueName }, ctx.execFileFn);

    if (!ctx.stateDirCreated) {
      ensureSubdir(ctx.backupDir, "state");
      ctx.stateDirCreated = true;
    }
    const registryList = (ctx.manifest.registry ??= []);
    const relStateFile = join(
      "state",
      `registry-${String(registryList.length).padStart(4, "0")}.json`,
    );
    const statePayload: SnapshotRegistryState = {
      path: state.path,
      ...(state.valueName !== undefined ? { valueName: state.valueName } : {}),
      existed: state.existed,
      ...(state.regType !== undefined ? { regType: state.regType } : {}),
      ...(state.data !== undefined ? { data: state.data } : {}),
      ...(state.values !== undefined ? { values: state.values } : {}),
    };
    writeFileAtomically(
      join(ctx.backupDir, relStateFile),
      `${JSON.stringify(statePayload, null, 2)}\n`,
      0o600,
    );

    const entry: SnapshotRegistryEntry = {
      ...statePayload,
      stateFile: relStateFile,
    };
    registryList.push(entry);
    ctx.seenRegistryKeys.add(dedupKey);
    const label = valueName ? `${keyPath}\\${valueName}` : keyPath;
    if (!ctx.manifest.capturedResources.includes(label)) {
      ctx.manifest.capturedResources.push(label);
    }
    return;
  }

  // 3. Service operations (START/STOP/RESTART/ENABLE/DISABLE_SERVICE)
  if (SERVICE_MUTATING_OPS.has(parsed.type)) {
    const rawName = parsed.args[0]?.trim() ?? "";
    if (!rawName || hasUnresolvedPlaceholder(rawName)) {
      ctx.deferredDynamicOps += 1;
      return;
    }
    const name = validateIdentifier(rawName, "service name");
    const dedupKey = name.toLowerCase();
    if (ctx.seenServices.has(dedupKey)) {
      return;
    }

    const state = ctx.stateReader?.readService
      ? await ctx.stateReader.readService({ name, platform: ctx.platform })
      : await readServiceDefault({ name, platform: ctx.platform }, ctx.execFileFn);

    const servicesList = (ctx.manifest.services ??= []);
    servicesList.push({
      name: state.name,
      activeState: state.activeState,
      startMode: state.startMode,
      ...(state.existed !== undefined ? { existed: state.existed } : {}),
      platform: ctx.platform,
    });
    ctx.seenServices.add(dedupKey);
    const label = `service:${name}`;
    if (!ctx.manifest.capturedResources.includes(label)) {
      ctx.manifest.capturedResources.push(label);
    }
    return;
  }

  // 4. DNS operations (SET_DNS_SERVER)
  if (parsed.type === "SET_DNS_SERVER") {
    const rawAdapter = parsed.args[0]?.trim() ?? "";
    const rawServer = parsed.args[1]?.trim() ?? "";
    if (
      !rawAdapter ||
      hasUnresolvedPlaceholder(rawAdapter) ||
      hasUnresolvedPlaceholder(rawServer)
    ) {
      ctx.deferredDynamicOps += 1;
      return;
    }
    const adapter = validateAdapterName(rawAdapter);
    const dedupKey = adapter.toLowerCase();
    if (ctx.seenDnsAdapters.has(dedupKey)) {
      return;
    }

    const state = ctx.stateReader?.readDns
      ? await ctx.stateReader.readDns({ adapter, platform: ctx.platform })
      : await readDnsDefault({ adapter, platform: ctx.platform }, ctx.execFileFn);

    const dnsList = (ctx.manifest.dns ??= []);
    dnsList.push({
      adapter: state.adapter,
      mode: state.mode,
      servers: [...state.servers],
      platform: ctx.platform,
    });
    ctx.seenDnsAdapters.add(dedupKey);
    const label = `dns:${adapter}`;
    if (!ctx.manifest.capturedResources.includes(label)) {
      ctx.manifest.capturedResources.push(label);
    }
    return;
  }

  // 5. Package operations (INSTALL/UNINSTALL/UPDATE/REPAIR_PACKAGE)
  if (PACKAGE_MUTATING_OPS.has(parsed.type)) {
    const rawPkgName = parsed.args[0]?.trim() ?? "";
    if (!rawPkgName || hasUnresolvedPlaceholder(rawPkgName)) {
      ctx.deferredDynamicOps += 1;
      return;
    }
    const name = validateIdentifier(rawPkgName, "package name");
    const dedupKey = name.toLowerCase();
    if (ctx.seenPackages.has(dedupKey)) {
      return;
    }

    const state = ctx.stateReader?.readPackage
      ? await ctx.stateReader.readPackage({ name, platform: ctx.platform })
      : await readPackageDefault({ name, platform: ctx.platform }, ctx.execFileFn);

    const packagesList = (ctx.manifest.packages ??= []);
    packagesList.push({
      name: state.name,
      installed: state.installed,
      ...(state.previousVersion !== undefined ? { previousVersion: state.previousVersion } : {}),
      opType: parsed.type,
      platform: ctx.platform,
    });
    ctx.seenPackages.add(dedupKey);
    const label = `package:${name}`;
    if (!ctx.manifest.capturedResources.includes(label)) {
      ctx.manifest.capturedResources.push(label);
    }
    return;
  }

  // 6. Uncapturable / irreversible operations
  if (parsed.type in UNCAPTURABLE_OP_REASONS) {
    const uncapturableKey = `${stepRef.section}:${stepRef.step}:${stepRef.op}`;
    if (ctx.seenUncapturable.has(uncapturableKey)) {
      return;
    }
    ctx.seenUncapturable.add(uncapturableKey);
    const list = (ctx.manifest.uncapturableOps ??= []);
    list.push({
      section: stepRef.section,
      step: stepRef.step,
      opType: parsed.type,
      op: stepRef.op,
      reason: UNCAPTURABLE_OP_REASONS[parsed.type],
    });
  }
}

function writeAndVerifyManifest(ctx: CaptureContext): void {
  const manifestPath = join(ctx.backupDir, "manifest.json");
  writeFileAtomically(manifestPath, `${JSON.stringify(ctx.manifest, null, 2)}\n`, 0o600);

  const manifestStats = lstatSync(manifestPath);
  if (manifestStats.isSymbolicLink() || !manifestStats.isFile()) {
    throw new Error(`Pre-execution snapshot manifest verification failed at '${manifestPath}'`);
  }

  const manifestRaw = readFileSync(manifestPath, "utf-8");
  const parsedManifest = JSON.parse(manifestRaw) as Partial<SnapshotManifest>;
  if (
    parsedManifest.id !== ctx.manifest.id ||
    parsedManifest.package_id !== ctx.manifest.package_id ||
    parsedManifest.backupDir !== ctx.manifest.backupDir ||
    !Array.isArray(parsedManifest.capturedResources) ||
    parsedManifest.capturedResources.length !== ctx.manifest.capturedResources.length
  ) {
    throw new Error(`Pre-execution snapshot manifest verification failed at '${manifestPath}'`);
  }

  for (const entry of ctx.manifest.files) {
    if (entry.existed === false) {
      continue;
    }
    const backupFilePath = join(ctx.backupDir, entry.backupFile);
    const copiedStats = lstatSync(backupFilePath);
    if (
      copiedStats.isSymbolicLink() ||
      !copiedStats.isFile() ||
      copiedStats.size !== entry.sizeBytes
    ) {
      throw new Error(
        `Pre-execution snapshot verification failed for backup file '${backupFilePath}'`,
      );
    }
  }

  for (const regEntry of ctx.manifest.registry ?? []) {
    if (regEntry.stateFile) {
      const stateFilePath = join(ctx.backupDir, regEntry.stateFile);
      const stateStats = lstatSync(stateFilePath);
      if (stateStats.isSymbolicLink() || !stateStats.isFile()) {
        throw new Error(
          `Pre-execution snapshot verification failed for registry state file '${stateFilePath}'`,
        );
      }
    }
  }
}

function buildCaptureContextFromManifest(
  manifest: SnapshotManifest,
  options: CreateSnapshotOptions,
): CaptureContext {
  const maxFileBytes = validatePositiveIntLimit(
    "maxFileBytes",
    options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  );
  const maxTotalBytes = validatePositiveIntLimit(
    "maxTotalBytes",
    options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  );
  const maxFiles = validatePositiveIntLimit(
    "maxFiles",
    options.maxFiles ?? DEFAULT_SNAPSHOT_MAX_FILES,
  );
  if (maxFileBytes > maxTotalBytes) {
    throw new Error("Snapshot maxFileBytes cannot exceed maxTotalBytes");
  }

  const totalCapturedBytes = manifest.files.reduce(
    (sum, f) => sum + (f.existed === false ? 0 : f.sizeBytes),
    0,
  );
  const backedUpFileCount = manifest.files.filter((f) => f.existed !== false).length;

  return {
    backupDir: manifest.backupDir,
    platform: options.platform ?? manifest.platform,
    homeDir: options.homeDir,
    maxFileBytes,
    maxTotalBytes,
    maxFiles,
    stateReader: options.stateReader,
    execFileFn: options.execFileFn ?? (nodeExecFile as unknown as SnapshotExecFileRunner),
    manifest,
    totalCapturedBytes,
    backedUpFileCount,
    filesDirCreated: backedUpFileCount > 0,
    stateDirCreated: (manifest.registry?.length ?? 0) > 0,
    seenFilePaths: new Set(manifest.files.map((f) => f.originalPath)),
    seenDirPaths: new Set(manifest.directories.map((d) => d.originalPath)),
    seenRegistryKeys: new Set(
      (manifest.registry ?? []).map(
        (r) => `${r.path.toLowerCase()}\0${(r.valueName ?? "").toLowerCase()}`,
      ),
    ),
    seenServices: new Set((manifest.services ?? []).map((s) => s.name.toLowerCase())),
    seenDnsAdapters: new Set((manifest.dns ?? []).map((d) => d.adapter.toLowerCase())),
    seenPackages: new Set((manifest.packages ?? []).map((p) => p.name.toLowerCase())),
    seenUncapturable: new Set(
      (manifest.uncapturableOps ?? []).map((u) => `${u.section}:${u.step}:${u.op}`),
    ),
    deferredDynamicOps: 0,
  };
}

// ── Public Capture & Session APIs ────────────────────────────────

/**
 * Create a verified pre-execution snapshot session supporting both initial
 * static capture (`pre_flight`, `steps`, `post_flight`) and lazy just-in-time
 * capture for `$var`-resolved targets via {@link SnapshotSession.captureDynamicTarget}.
 */
export async function createSnapshotSession(
  pkg: JfxPackage,
  options: CreateSnapshotOptions = {},
): Promise<SnapshotSession> {
  if (!pkg || typeof pkg.package_id !== "string" || pkg.package_id.trim().length === 0) {
    throw new Error("Cannot create pre-execution snapshot: invalid JFX package");
  }

  const maxFileBytes = validatePositiveIntLimit(
    "maxFileBytes",
    options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  );
  const maxTotalBytes = validatePositiveIntLimit(
    "maxTotalBytes",
    options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  );
  const maxFiles = validatePositiveIntLimit(
    "maxFiles",
    options.maxFiles ?? DEFAULT_SNAPSHOT_MAX_FILES,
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

  mkdirSync(backupDir, { mode: 0o700 });
  if (process.platform !== "win32") {
    chmodSync(backupDir, 0o700);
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
    capturedResources: [],
    files: [],
    directories: [],
    registry: [],
    services: [],
    dns: [],
    packages: [],
    uncapturableOps: [],
  };

  const ctx = buildCaptureContextFromManifest(manifest, {
    ...options,
    platform,
    maxFileBytes,
    maxTotalBytes,
    maxFiles,
  });

  try {
    const stepRefs = collectPackageSteps(pkg);
    for (const stepRef of stepRefs) {
      let parsed: JFXOperation;
      try {
        parsed = parseOperation(stepRef.op);
      } catch {
        continue;
      }
      await captureOperationState(ctx, parsed, stepRef);
    }

    // Fail closed when uncapturable mutating ops are present with zero captured
    // targets (and no deferred `$var` targets) unless explicitly acknowledged.
    const hasUncapturableOps = (ctx.manifest.uncapturableOps?.length ?? 0) > 0;
    const hasCapturedState = ctx.manifest.capturedResources.length > 0;
    if (
      hasUncapturableOps &&
      !hasCapturedState &&
      ctx.deferredDynamicOps === 0 &&
      options.allowBestEffortCacheClear !== true
    ) {
      const opNames = ctx.manifest.uncapturableOps!.map((u) => u.opType).join(", ");
      throw new Error(
        `Refusing pre-execution snapshot with zero captured state for uncapturable mutating operation(s) [${opNames}] unless allowBestEffortCacheClear is acknowledged`,
      );
    }

    writeAndVerifyManifest(ctx);

    const snapshot: PreExecutionSnapshot = {
      id: snapshotId,
      createdAt,
      platform,
      backupDir,
      capturedResources: [...ctx.manifest.capturedResources],
      method: "file-backup",
    };

    return {
      snapshot,
      async captureDynamicTarget(op: JFXOperation, rawOpString?: string): Promise<void> {
        const prevCount = ctx.manifest.capturedResources.length;
        const prevUncapCount = ctx.manifest.uncapturableOps?.length ?? 0;
        await captureOperationState(ctx, op, {
          section: "steps",
          step: 0,
          op: rawOpString ?? `${op.type} ${op.args.join(" ")}`.trim(),
        });
        if (
          ctx.manifest.capturedResources.length !== prevCount ||
          (ctx.manifest.uncapturableOps?.length ?? 0) !== prevUncapCount
        ) {
          writeAndVerifyManifest(ctx);
          snapshot.capturedResources.splice(
            0,
            snapshot.capturedResources.length,
            ...ctx.manifest.capturedResources,
          );
        }
      },
    };
  } catch (err) {
    try {
      rmSync(backupDir, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
    throw err;
  }
}

/**
 * Attach a lazy dynamic-capture session to an existing verified snapshot directory
 * on disk (used when an outer gate created the snapshot before invoking the interpreter).
 */
export function attachSnapshotSession(
  backupDir: string,
  options: CreateSnapshotOptions = {},
): SnapshotSession {
  const resolvedDir = resolve(backupDir);
  assertSafeExistingBackupDir(resolvedDir);
  assertSafeChildSubdir(join(resolvedDir, "files"), "files");
  assertSafeChildSubdir(join(resolvedDir, "state"), "state");

  const manifestPath = join(resolvedDir, "manifest.json");
  const manifestRaw = readRegularFileBounded(
    manifestPath,
    options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
    options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  );
  const manifest = JSON.parse(manifestRaw.buffer.toString("utf-8")) as SnapshotManifest;
  if (!manifest || typeof manifest.id !== "string" || typeof manifest.backupDir !== "string") {
    throw new Error(`Invalid snapshot manifest at '${manifestPath}'`);
  }

  const ctx = buildCaptureContextFromManifest(manifest, options);
  const snapshot: PreExecutionSnapshot = {
    id: manifest.id,
    createdAt: manifest.createdAt,
    platform: manifest.platform,
    backupDir: manifest.backupDir,
    capturedResources: [...manifest.capturedResources],
    method: manifest.method,
  };

  return {
    snapshot,
    async captureDynamicTarget(op: JFXOperation, rawOpString?: string): Promise<void> {
      const prevCount = ctx.manifest.capturedResources.length;
      const prevUncapCount = ctx.manifest.uncapturableOps?.length ?? 0;
      await captureOperationState(ctx, op, {
        section: "steps",
        step: 0,
        op: rawOpString ?? `${op.type} ${op.args.join(" ")}`.trim(),
      });
      if (
        ctx.manifest.capturedResources.length !== prevCount ||
        (ctx.manifest.uncapturableOps?.length ?? 0) !== prevUncapCount
      ) {
        writeAndVerifyManifest(ctx);
        snapshot.capturedResources.splice(
          0,
          snapshot.capturedResources.length,
          ...ctx.manifest.capturedResources,
        );
      }
    },
  };
}

/**
 * Create and verify a fail-closed pre-execution snapshot for a JFX package.
 *
 * Scans `pre_flight`, `steps`, and `post_flight`, captures files, recursive
 * bounded directories, registry keys/values, service states, DNS adapter configs,
 * and package versions, writes `manifest.json` (`0600`), and verifies all files
 * before returning.
 */
export async function createPreExecutionSnapshot(
  pkg: JfxPackage,
  options: CreateSnapshotOptions = {},
): Promise<PreExecutionSnapshot> {
  const session = await createSnapshotSession(pkg, options);
  return session.snapshot;
}

// ── Fail-Closed Restore Engine ───────────────────────────────────

function assertSafeLiveRestoreTarget(targetPath: string): void {
  const resolved = resolve(targetPath);
  try {
    const stats = lstatSync(resolved);
    if (stats.isSymbolicLink()) {
      throw new Error(`Refusing restore onto symbolic link target '${resolved}'`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  // Resolve deepest existing ancestor to catch symlinked parent dirs pointing to denied paths
  // while remaining compatible with OS-level aliases such as macOS `/var -> private/var`.
  let ancestor = dirname(resolved);
  while (true) {
    try {
      lstatSync(ancestor);
      const realAncestor = realpathSync(ancestor);
      const rel = relative(ancestor, resolved);
      const realTarget = rel ? resolve(realAncestor, rel) : realAncestor;
      assertSafeTargetPath(realTarget, realTarget);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = dirname(ancestor);
        if (parent === ancestor) {
          break;
        }
        ancestor = parent;
        continue;
      }
      throw err;
    }
  }
}

function readAndVerifySnapshotManifest(
  backupDir: string,
  maxFileBytes: number,
  maxTotalBytes: number,
): SnapshotManifest {
  assertSafeExistingBackupDir(backupDir);
  assertSafeChildSubdir(join(backupDir, "files"), "files");
  assertSafeChildSubdir(join(backupDir, "state"), "state");

  const manifestPath = join(backupDir, "manifest.json");
  const manifestStats = lstatSync(manifestPath);
  if (manifestStats.isSymbolicLink() || !manifestStats.isFile()) {
    throw new Error(`Snapshot manifest '${manifestPath}' is a symlink or not a regular file`);
  }
  if (isPosixUidSupported()) {
    if (manifestStats.uid !== process.getuid!()) {
      throw new Error(`Snapshot manifest '${manifestPath}' has unexpected owner uid ${manifestStats.uid}`);
    }
    if ((manifestStats.mode & 0o077) !== 0) {
      throw new Error(
        `Snapshot manifest '${manifestPath}' has unsafe permissions (0${(manifestStats.mode & 0o777).toString(8)})`,
      );
    }
  }

  const { buffer } = readRegularFileBounded(manifestPath, maxFileBytes, maxTotalBytes);
  let parsed: unknown;
  try {
    const rawManifestText = buffer.toString("utf-8");
    assertSafeJcsJsonText(rawManifestText);
    parsed = JSON.parse(rawManifestText);
  } catch (err) {
    throw new Error(
      `Invalid JSON in snapshot manifest '${manifestPath}': ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Malformed snapshot manifest object at '${manifestPath}'`);
  }
  const manifest = parsed as SnapshotManifest;
  if (
    typeof manifest.id !== "string" ||
    manifest.id.trim().length === 0 ||
    typeof manifest.platform !== "string" ||
    !Array.isArray(manifest.files) ||
    !Array.isArray(manifest.directories)
  ) {
    throw new Error(`Snapshot manifest '${manifestPath}' is missing required fields`);
  }

  return manifest;
}

function buildPackageRestorePlanItem(
  entry: SnapshotPackageEntry,
  platform: Platform,
): PackageRestorePlanItem {
  if (!entry.installed) {
    if (platform === "windows") {
      const args = ["uninstall", "--id", entry.name, "--silent"];
      return {
        name: entry.name,
        installed: false,
        action: "uninstall",
        executable: "winget.exe",
        args,
        commandText: `winget.exe ${args.join(" ")}`,
        executed: false,
      };
    }
    if (platform === "macos") {
      const args = ["uninstall", "--", entry.name];
      return {
        name: entry.name,
        installed: false,
        action: "uninstall",
        executable: "brew",
        args,
        commandText: `brew ${args.join(" ")}`,
        executed: false,
      };
    }
    const args = ["remove", "-y", "--", entry.name];
    return {
      name: entry.name,
      installed: false,
      action: "uninstall",
      executable: "apt-get",
      args,
      commandText: `apt-get ${args.join(" ")}`,
      executed: false,
    };
  }

  const action: "reinstall" | "downgrade" = entry.previousVersion ? "downgrade" : "reinstall";
  if (platform === "windows") {
    const args = entry.previousVersion
      ? [
          "install",
          "--id",
          entry.name,
          "--version",
          entry.previousVersion,
          "--exact",
          "--source",
          "winget",
          "--silent",
        ]
      : ["install", "--id", entry.name, "--exact", "--source", "winget", "--silent"];
    return {
      name: entry.name,
      installed: true,
      ...(entry.previousVersion ? { previousVersion: entry.previousVersion } : {}),
      action,
      executable: "winget.exe",
      args,
      commandText: `winget.exe ${args.join(" ")}`,
      executed: false,
    };
  }
  if (platform === "macos") {
    const args = ["install", "--", entry.name];
    return {
      name: entry.name,
      installed: true,
      ...(entry.previousVersion ? { previousVersion: entry.previousVersion } : {}),
      action,
      executable: "brew",
      args,
      commandText: `brew ${args.join(" ")}`,
      executed: false,
      ...(entry.previousVersion
        ? { note: `Previous version was ${entry.previousVersion}` }
        : {}),
    };
  }
  const pkgSpec = entry.previousVersion ? `${entry.name}=${entry.previousVersion}` : entry.name;
  const args = ["install", "-y", "--", pkgSpec];
  return {
    name: entry.name,
    installed: true,
    ...(entry.previousVersion ? { previousVersion: entry.previousVersion } : {}),
    action,
    executable: "apt-get",
    args,
    commandText: `apt-get ${args.join(" ")}`,
    executed: false,
  };
}

function regValueSelectorArgs(valueName: string): string[] {
  return valueName.trim().toLowerCase() === "(default)" ? ["/ve"] : ["/v", valueName];
}

async function restoreRegistryDefault(
  entry: SnapshotRegistryEntry,
  execFileFn: SnapshotExecFileRunner,
): Promise<void> {
  if (!entry.existed) {
    const args =
      entry.valueName !== undefined
        ? ["delete", entry.path, ...regValueSelectorArgs(entry.valueName), "/f"]
        : ["delete", entry.path, "/f"];
    const res = await runExecFile(execFileFn, "reg.exe", args, DEFAULT_RESTORE_COMMAND_TIMEOUT_MS);
    if (res.enoent) {
      throw new Error("Registry restore failed: 'reg.exe' is not available on this host");
    }
    if (res.exitCode !== 0 && !/unable to find/i.test(res.stderr + res.stdout)) {
      throw new Error(`Registry delete failed for '${entry.path}': ${(res.stderr || res.stdout).trim()}`);
    }
    return;
  }

  if (entry.valueName !== undefined) {
    const args = [
      "add",
      entry.path,
      ...regValueSelectorArgs(entry.valueName),
      "/t",
      normalizeAndValidateRegType(entry.regType, `registry '${entry.path}'`),
      "/d",
      entry.data ?? "",
      "/f",
    ];
    const res = await runExecFile(execFileFn, "reg.exe", args, DEFAULT_RESTORE_COMMAND_TIMEOUT_MS);
    if (res.enoent) {
      throw new Error("Registry restore failed: 'reg.exe' is not available on this host");
    }
    if (res.exitCode !== 0) {
      throw new Error(`Registry add failed for '${entry.path}': ${(res.stderr || res.stdout).trim()}`);
    }
    return;
  }

  for (const val of entry.values ?? []) {
    const args = [
      "add",
      entry.path,
      ...regValueSelectorArgs(val.valueName),
      "/t",
      normalizeAndValidateRegType(val.regType, `registry '${entry.path}\\${val.valueName}'`),
      "/d",
      val.data,
      "/f",
    ];
    const res = await runExecFile(execFileFn, "reg.exe", args, DEFAULT_RESTORE_COMMAND_TIMEOUT_MS);
    if (res.enoent) {
      throw new Error("Registry restore failed: 'reg.exe' is not available on this host");
    }
    if (res.exitCode !== 0) {
      throw new Error(
        `Registry value restore failed for '${entry.path}\\${val.valueName}': ${(res.stderr || res.stdout).trim()}`,
      );
    }
  }
}

async function restoreServiceDefault(
  entry: SnapshotServiceEntry,
  platform: Platform,
  execFileFn: SnapshotExecFileRunner,
): Promise<void> {
  if (entry.existed === false || entry.activeState === "not-found") {
    return;
  }

  if (platform === "windows") {
    const startParam =
      entry.startMode === "auto"
        ? "start=auto"
        : entry.startMode === "demand"
          ? "start=demand"
          : entry.startMode === "disabled"
            ? "start=disabled"
            : null;
    if (startParam) {
      const cfgRes = await runExecFile(
        execFileFn,
        "sc.exe",
        ["config", entry.name, startParam],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (cfgRes.enoent) {
        throw new Error("Service restore failed: 'sc.exe' is not available on this host");
      }
      if (cfgRes.exitCode !== 0) {
        throw new Error(
          `sc.exe config failed for '${entry.name}': ${(cfgRes.stderr || cfgRes.stdout).trim()}`,
        );
      }
    }
    if (entry.activeState === "running") {
      const res = await runExecFile(
        execFileFn,
        "sc.exe",
        ["start", entry.name],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.exitCode !== 0 && res.exitCode !== 1056) {
        throw new Error(`sc.exe start failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`);
      }
    } else if (entry.activeState === "stopped") {
      const res = await runExecFile(
        execFileFn,
        "sc.exe",
        ["stop", entry.name],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.exitCode !== 0 && res.exitCode !== 1062) {
        throw new Error(`sc.exe stop failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`);
      }
    }
    return;
  }

  if (platform === "macos") {
    if (entry.startMode === "enabled" || entry.startMode === "disabled") {
      const verb = entry.startMode === "enabled" ? "enable" : "disable";
      const res = await runExecFile(
        execFileFn,
        "launchctl",
        [verb, `system/${entry.name}`],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.enoent) {
        throw new Error("Service restore failed: 'launchctl' is not available on this host");
      }
      if (res.exitCode !== 0) {
        throw new Error(
          `launchctl ${verb} failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`,
        );
      }
    }
    if (entry.activeState === "running" || entry.activeState === "stopped") {
      const verb = entry.activeState === "running" ? "start" : "stop";
      const res = await runExecFile(
        execFileFn,
        "launchctl",
        [verb, entry.name],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.enoent) {
        throw new Error("Service restore failed: 'launchctl' is not available on this host");
      }
      if (res.exitCode !== 0) {
        throw new Error(
          `launchctl ${verb} failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`,
        );
      }
    }
    return;
  }

  // Linux
  if (entry.startMode === "enabled" || entry.startMode === "disabled") {
    const res = await runExecFile(
      execFileFn,
      "systemctl",
      [entry.startMode === "enabled" ? "enable" : "disable", "--", entry.name],
      DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
    );
    if (res.enoent) {
      throw new Error("Service restore failed: 'systemctl' is not available on this host");
    }
    if (res.exitCode !== 0) {
      throw new Error(
        `systemctl ${entry.startMode} failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`,
      );
    }
  }
  if (entry.activeState === "active" || entry.activeState === "running") {
    const res = await runExecFile(
      execFileFn,
      "systemctl",
      ["start", "--", entry.name],
      DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
    );
    if (res.exitCode !== 0) {
      throw new Error(`systemctl start failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`);
    }
  } else if (entry.activeState === "inactive" || entry.activeState === "stopped") {
    const res = await runExecFile(
      execFileFn,
      "systemctl",
      ["stop", "--", entry.name],
      DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
    );
    if (res.exitCode !== 0) {
      throw new Error(`systemctl stop failed for '${entry.name}': ${(res.stderr || res.stdout).trim()}`);
    }
  }
}

async function restoreDnsDefault(
  entry: SnapshotDnsEntry,
  platform: Platform,
  execFileFn: SnapshotExecFileRunner,
): Promise<void> {
  if (platform === "windows") {
    if (entry.mode === "dhcp" || entry.servers.length === 0) {
      const res = await runExecFile(
        execFileFn,
        "netsh.exe",
        ["interface", "ip", "set", "dns", entry.adapter, "dhcp"],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.enoent) {
        throw new Error("DNS restore failed: 'netsh.exe' is not available on this host");
      }
      if (res.exitCode !== 0) {
        throw new Error(`netsh.exe DHCP DNS restore failed: ${(res.stderr || res.stdout).trim()}`);
      }
      return;
    }

    const first = await runExecFile(
      execFileFn,
      "netsh.exe",
      ["interface", "ip", "set", "dns", entry.adapter, "static", entry.servers[0]],
      DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
    );
    if (first.enoent) {
      throw new Error("DNS restore failed: 'netsh.exe' is not available on this host");
    }
    if (first.exitCode !== 0) {
      throw new Error(`netsh.exe static DNS restore failed: ${(first.stderr || first.stdout).trim()}`);
    }
    for (let i = 1; i < entry.servers.length; i++) {
      const addRes = await runExecFile(
        execFileFn,
        "netsh.exe",
        ["interface", "ip", "add", "dns", entry.adapter, entry.servers[i], `index=${i + 1}`],
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (addRes.exitCode !== 0) {
        throw new Error(
          `netsh.exe add secondary DNS failed: ${(addRes.stderr || addRes.stdout).trim()}`,
        );
      }
    }
    return;
  }

  if (platform === "macos") {
    const args =
      entry.mode === "dhcp" || entry.servers.length === 0
        ? ["-setdnsservers", entry.adapter, "Empty"]
        : ["-setdnsservers", entry.adapter, ...entry.servers];
    const res = await runExecFile(
      execFileFn,
      "networksetup",
      args,
      DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
    );
    if (res.enoent) {
      throw new Error("DNS restore failed: 'networksetup' is not available on this host");
    }
    if (res.exitCode !== 0) {
      throw new Error(`networksetup DNS restore failed: ${(res.stderr || res.stdout).trim()}`);
    }
    return;
  }

  // Linux
  const args =
    entry.mode === "dhcp" || entry.servers.length === 0
      ? ["revert", entry.adapter]
      : ["dns", entry.adapter, ...entry.servers];
  const res = await runExecFile(
    execFileFn,
    "resolvectl",
    args,
    DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
  );
  if (res.enoent) {
    throw new Error("DNS restore failed: 'resolvectl' is not available on this host");
  }
  if (res.exitCode !== 0) {
    throw new Error(`resolvectl DNS restore failed: ${(res.stderr || res.stdout).trim()}`);
  }
}

/**
 * Verify and restore a pre-execution snapshot fail-closed.
 *
 * Pre-verification phase (before ANY live host mutation):
 *   1. Validates `backupDir` is a non-symlink `0700` directory owned by the
 *      current UID (on POSIX), and validates `files/` and `state/`.
 *   2. Reads and validates `manifest.json`.
 *   3. Re-checks denied/sensitive paths and `..` traversal on every entry.
 *   4. Verifies SHA-256 checksums and non-symlink status of every backed-up file.
 *   5. Checks that live target paths are not symlinks.
 *
 * Restore phase (skipped when `options.dryRun === true`):
 *   - Restores in reverse order: removes newly created files/dirs where
 *     `existed === false`, recreates/restores existing directories & files
 *     atomically with `chmod`, restores registry values/types, service start-mode
 *     and running state, DNS adapter config, and emits actionable package
 *     restore plans/commands.
 */
export async function restorePreExecutionSnapshot(
  backupDir: string,
  options: RestoreSnapshotOptions = {},
): Promise<RestoreSnapshotResult> {
  if (typeof backupDir !== "string" || backupDir.trim().length === 0) {
    throw new Error("Cannot restore snapshot: backupDir must be a non-empty path");
  }

  const maxFileBytes = validatePositiveIntLimit(
    "maxFileBytes",
    options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES,
  );
  const maxTotalBytes = validatePositiveIntLimit(
    "maxTotalBytes",
    options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES,
  );
  if (maxFileBytes > maxTotalBytes) {
    throw new Error("Snapshot maxFileBytes cannot exceed maxTotalBytes");
  }

  const resolvedBackupDir = resolve(backupDir);
  const manifest = readAndVerifySnapshotManifest(resolvedBackupDir, maxFileBytes, maxTotalBytes);
  const platform = options.platform ?? manifest.platform;
  const dryRun = options.dryRun === true;
  const execFileFn = options.execFileFn ?? (nodeExecFile as unknown as SnapshotExecFileRunner);

  // ── Phase 1: Full Pre-Verification (Zero live mutations) ──

  const verifiedFileBuffers = new Map<string, Buffer>();
  let remainingTotalBytes = maxTotalBytes;
  let verifiedFiles = 0;

  for (const fileEntry of manifest.files) {
    if (typeof fileEntry.originalPath !== "string" || fileEntry.originalPath.trim().length === 0) {
      throw new Error("Snapshot manifest contains a file entry with empty originalPath");
    }
    assertSafeTargetPath(fileEntry.originalPath, fileEntry.originalPath);
    assertSafeLiveRestoreTarget(fileEntry.originalPath);

    if (fileEntry.existed !== false) {
      if (fileEntry.mode !== undefined) {
        normalizeSafeRestoreMode(fileEntry.mode, `file '${fileEntry.originalPath}'`);
      }
      const backupFilePath = resolveContainedBackupPath(
        resolvedBackupDir,
        "files",
        fileEntry.backupFile,
      );
      const { buffer } = readRegularFileBounded(backupFilePath, maxFileBytes, remainingTotalBytes);
      remainingTotalBytes -= buffer.length;
      if (buffer.length !== fileEntry.sizeBytes) {
        throw new Error(
          `Snapshot backup file '${backupFilePath}' size mismatch (expected ${fileEntry.sizeBytes}, got ${buffer.length})`,
        );
      }
      const actualSha256 = createHash("sha256").update(buffer).digest("hex");
      if (actualSha256 !== fileEntry.sha256) {
        throw new Error(
          `Snapshot backup file '${backupFilePath}' failed SHA-256 verification (expected ${fileEntry.sha256}, got ${actualSha256})`,
        );
      }
      verifiedFileBuffers.set(fileEntry.backupFile, buffer);
      verifiedFiles += 1;
    }
  }

  for (const dirEntry of manifest.directories) {
    if (typeof dirEntry.originalPath !== "string" || dirEntry.originalPath.trim().length === 0) {
      throw new Error("Snapshot manifest contains a directory entry with empty originalPath");
    }
    assertSafeTargetPath(dirEntry.originalPath, dirEntry.originalPath);
    assertSafeLiveRestoreTarget(dirEntry.originalPath);
    if (dirEntry.existed !== false && dirEntry.mode !== undefined) {
      normalizeSafeRestoreMode(dirEntry.mode, `directory '${dirEntry.originalPath}'`);
    }
  }

  for (const regEntry of manifest.registry ?? []) {
    const valName =
      regEntry.valueName !== undefined
        ? validateRestoreRegistryValueName(regEntry.valueName, `registry '${regEntry.path}'`)
        : undefined;
    const keyPath = validateMutatingWindowsRegistryPath(regEntry.path, {
      isDelete: !regEntry.existed && valName === undefined,
      valueName: valName,
      writeValue: regEntry.data,
    });
    if (isBlockedMutatingRegistryKey(keyPath, valName)) {
      throw new Error(`Snapshot manifest contains blocked registry key '${keyPath}'`);
    }
    if (regEntry.existed) {
      if (regEntry.regType !== undefined) {
        const isKeyLevelMarker =
          regEntry.valueName === undefined &&
          typeof regEntry.regType === "string" &&
          regEntry.regType.trim().toUpperCase() === "KEY";
        if (!isKeyLevelMarker) {
          normalizeAndValidateRegType(regEntry.regType, `registry '${keyPath}'`);
        }
      }
      if (regEntry.valueName !== undefined && regEntry.data !== undefined) {
        validateRestoreRegistryData(regEntry.data, `registry '${keyPath}\\${valName ?? ""}'`);
      }
      for (const val of regEntry.values ?? []) {
        const entryValName = validateRestoreRegistryValueName(
          val.valueName,
          `registry '${keyPath}' entry`,
        );
        normalizeAndValidateRegType(val.regType, `registry '${keyPath}\\${entryValName}'`);
        validateRestoreRegistryData(val.data, `registry '${keyPath}\\${entryValName}'`);
        validateMutatingWindowsRegistryPath(keyPath, {
          isDelete: false,
          valueName: entryValName,
          writeValue: val.data,
        });
        if (isBlockedMutatingRegistryKey(keyPath, entryValName)) {
          throw new Error(
            `Snapshot manifest contains blocked registry value '${keyPath}\\${entryValName}'`,
          );
        }
      }
    }
    if (regEntry.stateFile) {
      const stateFilePath = resolveContainedBackupPath(
        resolvedBackupDir,
        "state",
        regEntry.stateFile,
      );
      readRegularFileBounded(stateFilePath, maxFileBytes, maxTotalBytes);
    }
  }

  for (const svcEntry of manifest.services ?? []) {
    const svcName = validateServiceOperand(svcEntry.name);
    if (isBlockedSystemdTargetUnit(svcName)) {
      throw new Error(`Snapshot manifest references blocked systemd unit '${svcName}'`);
    }
    const stopsOrDisables =
      svcEntry.startMode === "disabled" ||
      svcEntry.activeState === "stopped" ||
      svcEntry.activeState === "inactive";
    if (
      isUnconditionallyCriticalService(svcName) ||
      (isCriticalService(svcName) && stopsOrDisables)
    ) {
      throw new Error(`Snapshot manifest references protected critical service '${svcName}'`);
    }
  }

  for (const dnsEntry of manifest.dns ?? []) {
    validateAdapterName(dnsEntry.adapter);
    if (dnsEntry.mode === "static") {
      for (const server of dnsEntry.servers) {
        validateDnsServer(server, platform === "macos");
      }
    }
  }

  for (const pkgEntry of manifest.packages ?? []) {
    validatePackageOperand(pkgEntry.name);
  }

  // ── Phase 2: Build Action Plan & Execute in Reverse Order ──

  const actions: RestoreActionRecord[] = [];
  const packageRestorePlan: PackageRestorePlanItem[] = [];

  const reversedFiles = [...manifest.files].reverse();
  const reversedDirs = [...manifest.directories].reverse();

  // 2a. Remove newly created files (`existed === false`) in reverse order.
  for (const fileEntry of reversedFiles) {
    if (fileEntry.existed !== false) continue;
    actions.push({
      kind: "delete-created",
      target: fileEntry.originalPath,
      action: "remove newly created path",
      executed: !dryRun,
    });
    if (!dryRun) {
      assertSafeLiveRestoreTarget(fileEntry.originalPath);
      try {
        const liveStats = lstatSync(fileEntry.originalPath);
        if (liveStats.isSymbolicLink()) {
          throw new Error(`Refusing to remove symbolic link '${fileEntry.originalPath}'`);
        }
        if (liveStats.isDirectory()) {
          rmSync(fileEntry.originalPath, { recursive: true, force: true });
        } else {
          unlinkSync(fileEntry.originalPath);
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
    }
  }

  // 2b. Remove newly created directories (`existed === false`) in reverse order.
  for (const dirEntry of reversedDirs) {
    if (dirEntry.existed !== false) continue;
    actions.push({
      kind: "delete-created",
      target: dirEntry.originalPath,
      action: "remove newly created directory",
      executed: !dryRun,
    });
    if (!dryRun) {
      assertSafeLiveRestoreTarget(dirEntry.originalPath);
      try {
        const liveStats = lstatSync(dirEntry.originalPath);
        if (liveStats.isSymbolicLink()) {
          throw new Error(`Refusing to remove symbolic link '${dirEntry.originalPath}'`);
        }
        rmSync(dirEntry.originalPath, { recursive: true, force: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
    }
  }

  // 2c. Ensure pre-existing directories exist (shallow-to-deep) before writing files.
  if (!dryRun) {
    for (const dirEntry of manifest.directories) {
      if (dirEntry.existed === false) continue;
      assertSafeLiveRestoreTarget(dirEntry.originalPath);
      mkdirSync(dirEntry.originalPath, { recursive: true, mode: 0o755 });
    }
  }

  // 2d. Restore pre-existing files in reverse order.
  for (const fileEntry of reversedFiles) {
    if (fileEntry.existed === false) continue;
    actions.push({
      kind: "file",
      target: fileEntry.originalPath,
      action: `restore ${fileEntry.sizeBytes} bytes (mode 0${(fileEntry.mode & 0o777).toString(8)})`,
      executed: !dryRun,
    });
    if (!dryRun) {
      assertSafeLiveRestoreTarget(fileEntry.originalPath);
      const parentDir = dirname(fileEntry.originalPath);
      mkdirSync(parentDir, { recursive: true, mode: 0o755 });
      try {
        const liveStats = lstatSync(fileEntry.originalPath);
        if (liveStats.isSymbolicLink() || liveStats.isDirectory()) {
          throw new Error(
            `Refusing to overwrite symlink or directory at '${fileEntry.originalPath}'`,
          );
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }
      const buf = verifiedFileBuffers.get(fileEntry.backupFile);
      if (!buf) {
        throw new Error(`Internal error: verified buffer missing for '${fileEntry.backupFile}'`);
      }
      writeFileAtomically(
        fileEntry.originalPath,
        buf,
        fileEntry.mode !== undefined
          ? normalizeSafeRestoreMode(fileEntry.mode, `file '${fileEntry.originalPath}'`)
          : 0o644,
      );
    }
  }

  // 2e. Restore permissions on pre-existing directories in reverse order (deepest-first).
  for (const dirEntry of reversedDirs) {
    if (dirEntry.existed === false) continue;
    actions.push({
      kind: "directory",
      target: dirEntry.originalPath,
      action: `restore directory mode 0${(dirEntry.mode & 0o777).toString(8)}`,
      executed: !dryRun,
    });
    if (!dryRun && process.platform !== "win32") {
      assertSafeLiveRestoreTarget(dirEntry.originalPath);
      chmodSync(
        dirEntry.originalPath,
        normalizeSafeRestoreMode(dirEntry.mode, `directory '${dirEntry.originalPath}'`),
      );
    }
  }

  // 2f. Restore registry entries in reverse order.
  for (const regEntry of [...(manifest.registry ?? [])].reverse()) {
    const label = regEntry.valueName ? `${regEntry.path}\\${regEntry.valueName}` : regEntry.path;
    actions.push({
      kind: "registry",
      target: label,
      action: regEntry.existed
        ? `restore ${regEntry.regType ?? "KEY"}=${regEntry.data ?? "<values>"}`
        : "delete created registry entry",
      executed: !dryRun,
    });
    if (!dryRun) {
      if (options.stateRestorer?.restoreRegistry) {
        await options.stateRestorer.restoreRegistry(regEntry);
      } else {
        await restoreRegistryDefault(regEntry, execFileFn);
      }
    }
  }

  // 2g. Restore service states in reverse order.
  for (const svcEntry of [...(manifest.services ?? [])].reverse()) {
    actions.push({
      kind: "service",
      target: svcEntry.name,
      action: `restore activeState=${svcEntry.activeState}, startMode=${svcEntry.startMode}`,
      executed: !dryRun,
    });
    if (!dryRun) {
      if (options.stateRestorer?.restoreService) {
        await options.stateRestorer.restoreService(svcEntry, platform);
      } else {
        await restoreServiceDefault(svcEntry, platform, execFileFn);
      }
    }
  }

  // 2h. Restore DNS adapter configs in reverse order.
  for (const dnsEntry of [...(manifest.dns ?? [])].reverse()) {
    actions.push({
      kind: "dns",
      target: dnsEntry.adapter,
      action:
        dnsEntry.mode === "dhcp"
          ? "restore DHCP DNS"
          : `restore static DNS [${dnsEntry.servers.join(", ")}]`,
      executed: !dryRun,
    });
    if (!dryRun) {
      if (options.stateRestorer?.restoreDns) {
        await options.stateRestorer.restoreDns(dnsEntry, platform);
      } else {
        await restoreDnsDefault(dnsEntry, platform, execFileFn);
      }
    }
  }

  // 2i. Emit actionable package restore plans (and execute via restorer when supplied/requested).
  for (const pkgEntry of [...(manifest.packages ?? [])].reverse()) {
    const planItem = buildPackageRestorePlanItem(pkgEntry, platform);
    if (!dryRun && options.stateRestorer?.restorePackage) {
      const customNote = await options.stateRestorer.restorePackage(pkgEntry, platform);
      planItem.executed = true;
      if (typeof customNote === "string" && customNote.trim().length > 0) {
        planItem.note = customNote;
      }
    } else if (!dryRun && options.executePackageRestore === true) {
      const res = await runExecFile(
        execFileFn,
        planItem.executable,
        planItem.args,
        DEFAULT_RESTORE_COMMAND_TIMEOUT_MS,
      );
      if (res.enoent) {
        throw new Error(
          `Package restore failed: '${planItem.executable}' is not available on this host`,
        );
      }
      if (res.exitCode !== 0) {
        throw new Error(
          `Package restore failed for '${pkgEntry.name}': ${(res.stderr || res.stdout).trim()}`,
        );
      }
      planItem.executed = true;
    }
    packageRestorePlan.push(planItem);
    actions.push({
      kind: "package",
      target: pkgEntry.name,
      action: planItem.commandText,
      executed: planItem.executed,
    });
  }

  return {
    snapshotId: manifest.id,
    backupDir: resolvedBackupDir,
    platform,
    dryRun,
    verifiedFiles,
    actions,
    packageRestorePlan,
    uncapturableOps: manifest.uncapturableOps ?? [],
  };
}
