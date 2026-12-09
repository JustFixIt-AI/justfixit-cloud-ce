/**
 * Pluggable Durable Snapshot Persistence (`SnapshotStore` + `FileSnapshotStore`)
 * for IoT `ExecutionAgent` Plugins (`BUG-054`).
 *
 * Security invariants:
 * - `FileSnapshotStore` creates its root directory with `0o700`, writes every
 *   snapshot atomically via unique temp file (`wx`, `0o600`) + `chmodSync(0o600)`
 *   + `renameSync`, rejects symlinks (`lstatSync` + `realpathSync` containment),
 *   validates `snapshot_id` syntax, and enforces bounded retention (`1..1000`).
 * - Enables rollback recovery across agent process restarts instead of losing
 *   pre-change router/printer/smart-home/mobile snapshots in ephemeral memory.
 */
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { IoTAgentError, type AgentSnapshotRecord } from "./types.js";

const SAFE_SNAPSHOT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const DEFAULT_MAX_SNAPSHOTS = 100;
const MAX_ALLOWED_SNAPSHOTS = 1_000;
const MAX_SNAPSHOT_FILE_BYTES = 4 * 1024 * 1024; // 4 MiB

/**
 * Pluggable snapshot persistence contract consumed by `BaseIoTExecutionAgent`.
 */
export interface SnapshotStore<TState = unknown> {
  /** Persist a captured snapshot record durably. */
  save(record: AgentSnapshotRecord<TState>): Promise<void> | void;
  /** Retrieve a persisted snapshot record by ID, or `undefined` if absent. */
  get(
    snapshotId: string,
  ): Promise<AgentSnapshotRecord<TState> | undefined> | AgentSnapshotRecord<TState> | undefined;
  /** Optional deletion hook for cleanup/pruning. */
  delete?(snapshotId: string): Promise<void> | void;
  /** Optional listing hook returning persisted snapshot IDs. */
  listIds?(): Promise<string[]> | string[];
}

/** Configuration options for {@link FileSnapshotStore}. */
export interface FileSnapshotStoreOptions {
  /** Directory path where atomic `0600` JSON snapshot files are stored. */
  directory: string;
  /** Maximum snapshots retained on disk (default: 100, bounds: 1..1000). */
  maxSnapshots?: number;
}

function assertSafeSnapshotId(snapshotId: string): string {
  if (typeof snapshotId !== "string") {
    throw new IoTAgentError("INVALID_ARGUMENT", "snapshot_id must be a string");
  }
  const trimmed = snapshotId.trim();
  if (!SAFE_SNAPSHOT_ID_RE.test(trimmed) || trimmed.includes("..")) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `Invalid snapshot_id "${trimmed}"`,
    );
  }
  return trimmed;
}

function isStrictlyInside(rootReal: string, candidateReal: string): boolean {
  const rel = relative(rootReal, candidateReal);
  return rel !== "" && !rel.startsWith("..") && !rel.startsWith(sep);
}

function tryLstat(targetPath: string): Stats | null {
  try {
    return lstatSync(targetPath);
  } catch (err) {
    if ((err as { code?: string })?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

function assertSafeRootDir(dirPath: string): string {
  const resolved = resolve(dirPath);
  const lst = tryLstat(resolved);
  if (lst !== null) {
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `Snapshot store directory must be a real non-symlink directory: ${resolved}`,
      );
    }
  } else {
    mkdirSync(resolved, { recursive: true, mode: 0o700 });
  }
  try {
    chmodSync(resolved, 0o700);
  } catch {
    // Best-effort on platforms without POSIX mode bits.
  }
  return realpathSync(resolved);
}

/**
 * Durable filesystem-backed `SnapshotStore` with atomic rename writes, `0600`
 * file permissions, symlink containment guards, and bounded retention.
 */
export class FileSnapshotStore<TState = unknown> implements SnapshotStore<TState> {
  private readonly rootReal: string;
  private readonly maxSnapshots: number;

  constructor(options: FileSnapshotStoreOptions) {
    if (!options?.directory || typeof options.directory !== "string") {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        "FileSnapshotStore requires a non-empty directory path",
      );
    }
    const maxSnaps = options.maxSnapshots ?? DEFAULT_MAX_SNAPSHOTS;
    if (!Number.isSafeInteger(maxSnaps) || maxSnaps < 1 || maxSnaps > MAX_ALLOWED_SNAPSHOTS) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `maxSnapshots must be an integer between 1 and ${MAX_ALLOWED_SNAPSHOTS}`,
      );
    }
    this.rootReal = assertSafeRootDir(options.directory);
    this.maxSnapshots = maxSnaps;
  }

  /** Return the canonical directory path storing snapshot files. */
  public getDirectory(): string {
    return this.rootReal;
  }

  save(record: AgentSnapshotRecord<TState>): void {
    const safeId = assertSafeSnapshotId(record.snapshot_id);
    const finalPath = join(this.rootReal, `${safeId}.json`);
    const existing = tryLstat(finalPath);
    if (existing !== null && (existing.isSymbolicLink() || !existing.isFile())) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `Refusing to overwrite symlinked or non-regular snapshot file: ${safeId}`,
      );
    }

    const serialized = `${JSON.stringify(record, null, 2)}\n`;
    if (new TextEncoder().encode(serialized).byteLength > MAX_SNAPSHOT_FILE_BYTES) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `Snapshot "${safeId}" exceeds maximum size (${MAX_SNAPSHOT_FILE_BYTES} bytes)`,
      );
    }

    const tmpPath = join(
      this.rootReal,
      `.${safeId}.${randomBytes(8).toString("hex")}.tmp`,
    );
    try {
      writeFileSync(tmpPath, serialized, { encoding: "utf8", mode: 0o600, flag: "wx" });
      try {
        chmodSync(tmpPath, 0o600);
      } catch {
        // Best-effort on non-POSIX filesystems.
      }
      renameSync(tmpPath, finalPath);
    } catch (err) {
      try {
        if (tryLstat(tmpPath) !== null) unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure after write/rename error.
      }
      throw err;
    }

    this.pruneOldSnapshots();
  }

  get(snapshotId: string): AgentSnapshotRecord<TState> | undefined {
    let safeId: string;
    try {
      safeId = assertSafeSnapshotId(snapshotId);
    } catch {
      return undefined;
    }
    const targetPath = join(this.rootReal, `${safeId}.json`);
    const st = tryLstat(targetPath);
    if (st === null || st.isSymbolicLink() || !st.isFile() || st.size > MAX_SNAPSHOT_FILE_BYTES) {
      return undefined;
    }
    const real = realpathSync(targetPath);
    if (!isStrictlyInside(this.rootReal, real)) {
      return undefined;
    }
    try {
      const parsed = JSON.parse(readFileSync(real, "utf8")) as AgentSnapshotRecord<TState>;
      if (!parsed || parsed.snapshot_id !== safeId) {
        return undefined;
      }
      return parsed;
    } catch {
      return undefined;
    }
  }

  delete(snapshotId: string): void {
    const safeId = assertSafeSnapshotId(snapshotId);
    const targetPath = join(this.rootReal, `${safeId}.json`);
    const st = tryLstat(targetPath);
    if (st === null) return;
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `Refusing to delete non-regular/symlinked snapshot: ${safeId}`,
      );
    }
    const real = realpathSync(targetPath);
    if (!isStrictlyInside(this.rootReal, real)) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `Snapshot path escaped store directory: ${safeId}`,
      );
    }
    unlinkSync(real);
  }

  listIds(): string[] {
    const entries = readdirSync(this.rootReal);
    const ids: string[] = [];
    for (const entry of entries) {
      if (!entry.endsWith(".json") || entry.startsWith(".")) continue;
      const full = join(this.rootReal, entry);
      try {
        const st = lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        ids.push(entry.slice(0, -".json".length));
      } catch {
        continue;
      }
    }
    return ids.sort();
  }

  private pruneOldSnapshots(): void {
    const entries: Array<{ path: string; capturedAt: string; mtimeMs: number }> = [];
    for (const entry of readdirSync(this.rootReal)) {
      if (!entry.endsWith(".json") || entry.startsWith(".")) continue;
      const full = join(this.rootReal, entry);
      try {
        const st = lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        let capturedAt = "";
        if (st.size <= MAX_SNAPSHOT_FILE_BYTES) {
          try {
            const parsed = JSON.parse(readFileSync(full, "utf8")) as {
              captured_at?: string;
            };
            capturedAt = typeof parsed.captured_at === "string" ? parsed.captured_at : "";
          } catch {
            capturedAt = "";
          }
        }
        entries.push({ path: full, capturedAt, mtimeMs: st.mtimeMs });
      } catch {
        continue;
      }
    }
    if (entries.length <= this.maxSnapshots) return;

    entries.sort((a, b) => {
      if (a.capturedAt && b.capturedAt && a.capturedAt !== b.capturedAt) {
        return a.capturedAt.localeCompare(b.capturedAt);
      }
      return a.mtimeMs - b.mtimeMs;
    });

    const toRemove = entries.length - this.maxSnapshots;
    for (let i = 0; i < toRemove; i++) {
      try {
        unlinkSync(entries[i].path);
      } catch {
        // Ignore concurrent unlink during retention pruning.
      }
    }
  }
}

/**
 * Bounded in-memory `SnapshotStore` used ONLY when `allowEphemeralSnapshots: true`
 * is explicitly opted in for dev/tests.
 */
export class InMemorySnapshotStore<TState = unknown> implements SnapshotStore<TState> {
  private readonly records = new Map<string, AgentSnapshotRecord<TState>>();
  private readonly maxSnapshots: number;

  constructor(maxSnapshots = DEFAULT_MAX_SNAPSHOTS) {
    if (!Number.isSafeInteger(maxSnapshots) || maxSnapshots < 1 || maxSnapshots > MAX_ALLOWED_SNAPSHOTS) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `maxSnapshots must be an integer between 1 and ${MAX_ALLOWED_SNAPSHOTS}`,
      );
    }
    this.maxSnapshots = maxSnapshots;
  }

  save(record: AgentSnapshotRecord<TState>): void {
    const safeId = assertSafeSnapshotId(record.snapshot_id);
    while (this.records.size >= this.maxSnapshots) {
      const oldest = this.records.keys().next().value;
      if (oldest === undefined) break;
      this.records.delete(oldest);
    }
    this.records.set(safeId, record);
  }

  get(snapshotId: string): AgentSnapshotRecord<TState> | undefined {
    return this.records.get(snapshotId);
  }

  delete(snapshotId: string): void {
    this.records.delete(snapshotId);
  }

  listIds(): string[] {
    return Array.from(this.records.keys());
  }
}
