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
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from "node:fs";
import { join, resolve } from "node:path";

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

/**
 * Neutralize spreadsheet formula injection (CWE-1236) and format as RFC 4180 CSV field.
 */
function csvCell(value: unknown): string {
  const raw = value === undefined || value === null ? "" : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

export class OutcomeAuditStore {
  private readonly records: StoredOutcomeRecord[] = [];
  private readonly maxRecords: number;
  private readonly maxFileBytes: number;
  private readonly filePath: string | null;

  constructor(options: { dataDir?: string; maxRecords?: number; maxFileBytes?: number } = {}) {
    this.maxRecords = options.maxRecords ?? 1000;
    this.maxFileBytes = options.maxFileBytes ?? 32 * 1024 * 1024;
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

    if (existsSync(filePath)) {
      const text = readFileSync(filePath, "utf8");
      const lines = text.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const obj = JSON.parse(trimmed) as Partial<StoredOutcomeRecord>;
          if (
            typeof obj.execution_id === "string" &&
            typeof obj.fix_id === "string" &&
            typeof obj.outcome === "string" &&
            VALID_OUTCOMES.has(obj.outcome) &&
            typeof obj.health_delta === "number" &&
            Number.isFinite(obj.health_delta) &&
            typeof obj.recorded_at === "string"
          ) {
            this.pushMemory(obj as StoredOutcomeRecord);
          }
        } catch {
          // Skip malformed historical lines safely without crashing startup
        }
      }
    }
  }

  private pushMemory(record: StoredOutcomeRecord): void {
    if (this.records.length >= this.maxRecords) {
      this.records.shift();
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
    this.pushMemory(record);
    if (!this.filePath) return;
    assertSafePath(this.filePath);
    const line = `${JSON.stringify(record)}\n`;
    const open = (): number =>
      openSync(
        this.filePath as string,
        fsConstants.O_WRONLY | fsConstants.O_APPEND | fsConstants.O_CREAT | (fsConstants.O_NOFOLLOW ?? 0),
        0o600,
      );
    let fd = open();
    try {
      if (fstatSync(fd).size + Buffer.byteLength(line) > this.maxFileBytes) {
        closeSync(fd);
        renameSync(this.filePath, `${this.filePath}.${Date.now()}`);
        fd = open();
      }
      writeSync(fd, line);
    } finally {
      closeSync(fd);
    }
    try {
      chmodSync(this.filePath, 0o600);
    } catch {
      // Best-effort on filesystems without POSIX mode bits
    }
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
