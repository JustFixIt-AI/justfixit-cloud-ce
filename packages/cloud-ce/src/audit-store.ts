/**
 * Persistent, zero-dependency, symlink-safe outcome audit ledger for
 * `@justfixit/cloud-ce` Small Business / Team Repair Hub (OSS-3 / ADR-031).
 *
 * When `dataDir` is omitted, stores outcomes strictly in memory (preserving
 * backwards-compatible behavior). When `dataDir` is configured, persists
 * records to `<dataDir>/outcomes.jsonl` (mode `0600`) and reloads up to
 * `maxRecords` valid entries on startup so audit history survives restarts.
 */

import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  existsSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";

export type AuditOutcomeValue =
  | "success"
  | "failure"
  | "partial"
  | "rollback"
  | "timeout"
  | "skipped";

export interface StoredOutcomeRecord {
  execution_id: string;
  fix_id: string;
  problem_id?: string;
  outcome: AuditOutcomeValue;
  health_delta: number;
  execution_time_seconds?: number;
  actor?: string;
  recorded_at: string;
}

export interface OutcomeQueryOptions {
  /** Strict scope: when defined (even empty) only records whose actor equals it exactly are returned. */
  restrictToActor?: string;
  actor?: string;
  fixId?: string;
  outcome?: string;
  limit?: number;
}

const VALID_OUTCOMES = new Set<string>([
  "success",
  "failure",
  "partial",
  "rollback",
  "timeout",
  "skipped",
]);

function assertSafePath(targetPath: string): void {
  try {
    if (lstatSync(targetPath).isSymbolicLink()) {
      throw new Error(`Refusing to access symlink audit path: ${targetPath}`);
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}

/** Exact name `rotate()` generates: `outcomes-<ISO stamp with dashes>-<8 hex>.jsonl`. */
const ARCHIVE_NAME = /^outcomes-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[0-9a-f]{8}\.jsonl$/;

/** Read a regular file owned by this process's user, never following a symlink. */
function readRegularFile(targetPath: string): Buffer {
  // Opened first and checked afterwards, so every check covers the file that is read. O_NONBLOCK keeps a FIFO from hanging.
  const fd = openSync(targetPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd, { bigint: true });
    if (!st.isFile()) throw new Error("not a regular file");
    const uid = process.getuid?.();
    if (uid !== undefined && st.uid !== BigInt(uid)) throw new Error("not owned by the service user");
    // Windows has no O_NOFOLLOW: the path itself must be the opened file, not a link to it.
    const entry = lstatSync(targetPath, { bigint: true });
    if (entry.isSymbolicLink() || entry.ino !== st.ino) throw new Error("path is a symlink or was replaced");
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Neutralize spreadsheet formula injection (CWE-1236) and format as RFC 4180 CSV field.
 */
function csvCell(value: unknown): string {
  const raw = value === undefined || value === null ? "" : String(value);
  const safe = /^\s*[=+\-@]|^[\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

function isValidStoredRecord(obj: Partial<StoredOutcomeRecord>): obj is StoredOutcomeRecord {
  return (
    typeof obj.execution_id === "string" &&
    typeof obj.fix_id === "string" &&
    typeof obj.outcome === "string" &&
    VALID_OUTCOMES.has(obj.outcome) &&
    typeof obj.health_delta === "number" &&
    Number.isFinite(obj.health_delta) &&
    typeof obj.recorded_at === "string" &&
    (obj.actor === undefined || typeof obj.actor === "string") &&
    (obj.problem_id === undefined || typeof obj.problem_id === "string") &&
    (obj.execution_time_seconds === undefined ||
      (typeof obj.execution_time_seconds === "number" && Number.isFinite(obj.execution_time_seconds)))
  );
}

export function isAuditOutcomeValue(value: string): value is AuditOutcomeValue {
  return VALID_OUTCOMES.has(value);
}

export class OutcomeAuditStore {
  private diskLines = 0;
  private readonly perActorMax: number;
  private readonly records: StoredOutcomeRecord[] = [];
  private readonly maxRecords: number;
  private readonly maxFileBytes: number;
  private readonly filePath: string | null;
  private readonly rotateStepHook: ((step: "tmp-written" | "archived") => void) | undefined;

  constructor(
    options: {
      dataDir?: string;
      maxRecords?: number;
      maxFileBytes?: number;
      perActorMaxRecords?: number;
      /** Test seam: invoked between rotation steps; throwing simulates a crash/failure at that point. */
      rotateStepHook?: (step: "tmp-written" | "archived") => void;
    } = {},
  ) {
    this.rotateStepHook = options.rotateStepHook;
    this.maxRecords = options.maxRecords ?? 1000;
    this.maxFileBytes = options.maxFileBytes ?? 32 * 1024 * 1024;
    this.perActorMax = Math.max(1, options.perActorMaxRecords ?? Math.ceil(this.maxRecords / 2));
    const rawDir = options.dataDir?.trim();
    if (!rawDir) {
      this.filePath = null;
      return;
    }

    const dir = resolve(rawDir);
    assertSafePath(dir);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const filePath = join(dir, "outcomes.jsonl");
    assertSafePath(filePath);
    this.filePath = filePath;
    this.recoverLiveFile(dir, filePath);

    if (existsSync(filePath)) {
      try {
        chmodSync(filePath, 0o600);
      } catch {
        // Best-effort on filesystems without POSIX mode bits
      }
      const text = readFileSync(filePath, "utf8");
      for (const line of text.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        this.diskLines += 1;
        try {
          const obj = JSON.parse(trimmed) as Partial<StoredOutcomeRecord>;
          if (isValidStoredRecord(obj)) this.pushMemory(obj);
        } catch {
          // Skip malformed historical lines safely without crashing startup
        }
      }
      // A crash can leave a partial last line; end it so the next record starts on its own line
      if (text && !text.endsWith("\n")) this.writeLive("\n");
      if (this.diskLines > this.maxRecords) this.safeRotate();
    }
  }

  /**
   * Crash recovery: drop stale rotation temp files; if the live file is missing or empty and an
   * archive exists, restore the live file from the newest archive (archives hold full history).
   */
  private recoverLiveFile(dir: string, filePath: string): void {
    const names = readdirSync(dir);
    for (const name of names) {
      if (/^outcomes\.jsonl\.tmp-[0-9a-f]+$/.test(name)) {
        try {
          unlinkSync(join(dir, name));
        } catch {
          // Best-effort cleanup
        }
      }
    }
    const liveMissingOrEmpty = !existsSync(filePath) || statSync(filePath).size === 0;
    if (!liveMissingOrEmpty) return;
    const archives = names.filter((n) => ARCHIVE_NAME.test(n)).sort().reverse();
    let body: Buffer | undefined;
    for (const name of archives) {
      try {
        body = readRegularFile(join(dir, name));
        break;
      } catch (err) {
        console.error(`audit recovery skipped ${name}: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    if (!body) return;
    const tmp = `${filePath}.tmp-${randomBytes(4).toString("hex")}`;
    writeFileSync(tmp, body, { mode: 0o600, flag: "wx" });
    renameSync(tmp, filePath);
  }

  private safeRotate(): void {
    try {
      this.rotate();
    } catch (err) {
      console.error(`audit rotation failed (will retry): ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  /**
   * Crash-safe rotation: (1) write the bounded window to a temp file, (2) keep the old live file as
   * the full archive via hard link (copy fallback), (3) atomically rename the temp file over
   * `outcomes.jsonl`. At every step the live file or a complete archive exists, so no record is lost.
   */
  private rotate(): void {
    if (!this.filePath) return;
    assertSafePath(this.filePath);
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const suffix = randomBytes(4).toString("hex");
    const archive = join(dirname(this.filePath), `outcomes-${stamp}-${suffix}.jsonl`);
    const tmp = `${this.filePath}.tmp-${suffix}`;
    const lines = this.windowLines();
    const body = lines.join("\n");
    let archived = false;
    try {
      writeFileSync(tmp, body ? `${body}\n` : "", { encoding: "utf8", mode: 0o600, flag: "wx" });
      this.rotateStepHook?.("tmp-written");
      if (existsSync(this.filePath)) {
        try {
          linkSync(this.filePath, archive);
        } catch {
          copyFileSync(this.filePath, archive);
        }
        archived = true;
        try {
          chmodSync(archive, 0o600);
        } catch {
          // Best-effort on filesystems without POSIX mode bits
        }
      }
      this.rotateStepHook?.("archived");
      renameSync(tmp, this.filePath);
    } catch (err) {
      try {
        unlinkSync(tmp);
      } catch {
        // tmp may not exist
      }
      if (archived) {
        try {
          unlinkSync(archive);
        } catch {
          // Duplicate archive is harmless; the live file is untouched
        }
      }
      throw err;
    }
    this.diskLines = lines.length;
  }

  private evictOldestOf(predicate: (r: StoredOutcomeRecord) => boolean): void {
    const idx = this.records.findIndex(predicate);
    if (idx >= 0) this.records.splice(idx, 1);
  }

  /** Bounded window with a per-actor quota so one actor cannot evict another actor's records. */
  private pushMemory(record: StoredOutcomeRecord): void {
    const key = record.actor ?? "";
    const countOf = (k: string) => this.records.reduce((n, r) => n + ((r.actor ?? "") === k ? 1 : 0), 0);
    if (countOf(key) >= this.perActorMax) {
      this.evictOldestOf((r) => (r.actor ?? "") === key);
    }
    if (this.records.length >= this.maxRecords) {
      const counts = new Map<string, number>();
      for (const r of this.records) counts.set(r.actor ?? "", (counts.get(r.actor ?? "") ?? 0) + 1);
      let heaviest = key;
      let heaviestCount = -1;
      for (const [k, c] of counts) {
        if (c > heaviestCount) {
          heaviest = k;
          heaviestCount = c;
        }
      }
      this.evictOldestOf((r) => (r.actor ?? "") === heaviest);
    }
    this.records.push(record);
  }

  get isPersistent(): boolean {
    return this.filePath !== null;
  }

  get size(): number {
    return this.records.length;
  }

  append(record: StoredOutcomeRecord): void {
    if (this.filePath) {
      assertSafePath(this.filePath);
      const line = `${JSON.stringify(record)}\n`;
      if (this.liveFileBytes() + Buffer.byteLength(line) > this.maxFileBytes) this.safeRotate();
      this.writeLive(line);
      try {
        chmodSync(this.filePath, 0o600);
      } catch {
        // Best-effort on filesystems without POSIX mode bits
      }
      this.diskLines += 1;
    }
    this.pushMemory(record);
    if (this.filePath && this.diskLines > this.maxRecords * 2) this.safeRotate();
  }

  /** Append to the live file without ever following a symlink. */
  private writeLive(text: string): void {
    const fd = openSync(
      this.filePath as string,
      constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0),
      0o600,
    );
    try {
      writeFileSync(fd, text);
    } finally {
      closeSync(fd);
    }
  }

  private liveFileBytes(): number {
    return this.filePath && existsSync(this.filePath) ? statSync(this.filePath).size : 0;
  }

  /** Newest records that fit in half the byte cap, so a rotation always leaves room to append. */
  private windowLines(): string[] {
    const lines: string[] = [];
    let bytes = 0;
    for (let i = this.records.length - 1; i >= 0; i -= 1) {
      const line = JSON.stringify(this.records[i]);
      bytes += Buffer.byteLength(line) + 1;
      if (bytes > this.maxFileBytes / 2) break;
      lines.unshift(line);
    }
    return lines;
  }

  all(): readonly StoredOutcomeRecord[] {
    return this.records;
  }

  distinctActors(): number {
    const actors = new Set<string>();
    for (const r of this.records) {
      if (r.actor) actors.add(r.actor);
    }
    return actors.size;
  }

  query(options: OutcomeQueryOptions = {}): StoredOutcomeRecord[] {
    const actorFilter = options.actor?.trim();
    const fixFilter = options.fixId?.trim();
    const outcomeFilter = options.outcome?.trim();
    const limit = Math.max(
      1,
      Math.min(this.maxRecords, Math.floor(options.limit ?? this.maxRecords)),
    );

    const filtered: StoredOutcomeRecord[] = [];
    for (const r of this.records) {
      if (options.restrictToActor !== undefined && r.actor !== options.restrictToActor) continue;
      if (actorFilter && r.actor !== actorFilter) continue;
      if (fixFilter && r.fix_id !== fixFilter) continue;
      if (outcomeFilter && r.outcome !== outcomeFilter) continue;
      filtered.push(r);
    }
    if (filtered.length <= limit) return filtered;
    return filtered.slice(filtered.length - limit);
  }

  summaryCounts(): {
    success: number;
    failure: number;
    partial: number;
    rollback: number;
    timeout?: number;
    skipped?: number;
  } {
    const counts: {
      success: number;
      failure: number;
      partial: number;
      rollback: number;
      timeout?: number;
      skipped?: number;
    } = { success: 0, failure: 0, partial: 0, rollback: 0 };
    for (const o of this.records) {
      if (o.outcome === "timeout" || o.outcome === "skipped") {
        counts[o.outcome] = (counts[o.outcome] ?? 0) + 1;
      } else {
        counts[o.outcome] += 1;
      }
    }
    return counts;
  }

  static toCsv(records: readonly StoredOutcomeRecord[]): string {
    const header = [
      "recorded_at",
      "actor",
      "execution_id",
      "fix_id",
      "problem_id",
      "outcome",
      "health_delta",
      "execution_time_seconds",
    ].join(",");
    const rows = records.map((r) =>
      [
        csvCell(r.recorded_at),
        csvCell(r.actor ?? ""),
        csvCell(r.execution_id),
        csvCell(r.fix_id),
        csvCell(r.problem_id ?? ""),
        csvCell(r.outcome),
        csvCell(r.health_delta),
        csvCell(r.execution_time_seconds ?? ""),
      ].join(","),
    );
    return [header, ...rows].join("\n") + "\n";
  }
}
