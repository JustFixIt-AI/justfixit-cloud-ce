/**
 * Hash-chained, symlink-safe, `0600` append-only JSONL witness log (ADR-033).
 *
 * Each entry binds to the prior entry via SHA-256 over canonical JSON:
 *   entry_hash = sha256(canonicalJson(entryWithoutEntryHash))
 * Genesis `prev_hash` is 64 zeroes.
 */

import {
  chmodSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeSync,
  constants as fsConstants,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { canonicalJson, isHex64, sha256Hex, timingSafeHexEqual } from "./verify.js";

export const GENESIS_PREV_HASH = "0".repeat(64);

export type AlertSeverity = "warning" | "critical";

export type WitnessAlertCode =
  | "EQUIVOCATION_SAME_SEQUENCE"
  | "ROLLBACK_DETECTED"
  | "INVALID_CATALOG_SEQUENCE"
  | "INVALID_CATALOG_SIGNATURE"
  | "INVALID_REVOCATIONS_SIGNATURE"
  | "INVALID_POINTER_SIGNATURE"
  | "MANIFEST_SHA256_MISMATCH"
  | "MANIFEST_ALIAS_PARITY_DRIFT"
  | "MIRROR_DIVERGENCE"
  | "MIRROR_STALE"
  | "CATALOG_EXPIRED"
  | "CATALOG_EXPIRING_SOON"
  | "ENDPOINT_UNREACHABLE";

export interface WitnessAlert {
  code: WitnessAlertCode;
  severity: AlertSeverity;
  endpoint: string;
  message: string;
  details?: Record<string, unknown>;
}

export interface MirrorObservation {
  url: string;
  reachable: boolean;
  catalog_dir?: string;
  catalog_sequence?: number;
  catalog_sha256?: string;
  signature_valid?: boolean;
  error?: string;
}

export interface WitnessLogEntryBody {
  schema_version: 1;
  seq: number;
  prev_hash: string;
  checked_at: string;
  primary_url: string;
  manifest_alias_url?: string;
  trusted_public_key_hex: string;
  catalog_dir?: string;
  catalog_sequence?: number;
  catalog_sha256?: string;
  catalog_expires_at?: string;
  package_count?: number;
  has_revocations?: boolean;
  signature_valid?: boolean;
  alias_manifest_sha256?: string;
  alias_catalog_dir?: string;
  alias_catalog_sha256?: string;
  mirrors: MirrorObservation[];
  alerts: WitnessAlert[];
}

export interface WitnessLogEntry extends WitnessLogEntryBody {
  entry_hash: string;
}

export interface LogVerificationResult {
  valid: boolean;
  entries: WitnessLogEntry[];
  error?: string;
  maxSequence: number;
  seenBySequence: Map<number, Set<string>>;
  lastEntryHash: string;
}

function assertNotSymlink(filePath: string): void {
  if (!existsSync(filePath)) return;
  const st = lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to access symlinked witness log: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Witness log path is not a regular file: ${filePath}`);
  }
}

export function computeEntryHash(body: WitnessLogEntryBody): string {
  return sha256Hex(canonicalJson(body));
}

function indexEntries(entries: WitnessLogEntry[]): {
  maxSequence: number;
  seenBySequence: Map<number, Set<string>>;
  lastEntryHash: string;
} {
  let maxSequence = 0;
  const seenBySequence = new Map<number, Set<string>>();
  for (const e of entries) {
    if (typeof e.catalog_sequence === "number" && e.catalog_sequence > 0) {
      if (e.catalog_sequence > maxSequence) {
        maxSequence = e.catalog_sequence;
      }
      if (typeof e.catalog_sha256 === "string" && isHex64(e.catalog_sha256)) {
        const set = seenBySequence.get(e.catalog_sequence) ?? new Set<string>();
        set.add(e.catalog_sha256.toLowerCase());
        seenBySequence.set(e.catalog_sequence, set);
      }
    }
    for (const m of e.mirrors ?? []) {
      if (
        m.signature_valid === true &&
        typeof m.catalog_sequence === "number" &&
        m.catalog_sequence > 0 &&
        typeof m.catalog_sha256 === "string" &&
        isHex64(m.catalog_sha256)
      ) {
        const set = seenBySequence.get(m.catalog_sequence) ?? new Set<string>();
        set.add(m.catalog_sha256.toLowerCase());
        seenBySequence.set(m.catalog_sequence, set);
      }
    }
  }
  const lastEntryHash =
    entries.length > 0 ? entries[entries.length - 1].entry_hash : GENESIS_PREV_HASH;
  return { maxSequence, seenBySequence, lastEntryHash };
}

/**
 * Load and cryptographically verify the entire hash-chained `witness-log.jsonl`.
 * If the file does not exist yet, returns `{ valid: true, entries: [], ... }`.
 */
export function verifyWitnessLogChain(
  logPath: string,
  options: { requireExists?: boolean } = {},
): LogVerificationResult {
  const abs = resolve(logPath);
  if (!existsSync(abs)) {
    if (options.requireExists) {
      return {
        valid: false,
        entries: [],
        error: `Witness log file does not exist: ${abs}`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: GENESIS_PREV_HASH,
      };
    }
    return {
      valid: true,
      entries: [],
      maxSequence: 0,
      seenBySequence: new Map(),
      lastEntryHash: GENESIS_PREV_HASH,
    };
  }

  try {
    assertNotSymlink(abs);
  } catch (err) {
    return {
      valid: false,
      entries: [],
      error: err instanceof Error ? err.message : String(err),
      maxSequence: 0,
      seenBySequence: new Map(),
      lastEntryHash: GENESIS_PREV_HASH,
    };
  }

  const raw = readFileSync(abs, "utf8");
  const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const entries: WitnessLogEntry[] = [];
  let expectedPrev = GENESIS_PREV_HASH;

  for (let i = 0; i < lines.length; i++) {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(lines[i]) as Record<string, unknown>;
    } catch {
      return {
        valid: false,
        entries,
        error: `Invalid JSON on line ${i + 1}`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: expectedPrev,
      };
    }

    const expectedSeq = i + 1;
    if (parsed.schema_version !== 1 || parsed.seq !== expectedSeq) {
      return {
        valid: false,
        entries,
        error: `Sequence mismatch on line ${i + 1} (expected seq=${expectedSeq}, got ${String(parsed.seq)})`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: expectedPrev,
      };
    }
    if (typeof parsed.prev_hash !== "string" || !timingSafeHexEqual(parsed.prev_hash, expectedPrev)) {
      return {
        valid: false,
        entries,
        error: `Hash chain break on line ${i + 1} (prev_hash mismatch)`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: expectedPrev,
      };
    }
    if (typeof parsed.entry_hash !== "string" || !isHex64(parsed.entry_hash)) {
      return {
        valid: false,
        entries,
        error: `Missing or invalid entry_hash on line ${i + 1}`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: expectedPrev,
      };
    }

    const { entry_hash: recordedHash, ...rest } = parsed;
    const recomputed = computeEntryHash(rest as unknown as WitnessLogEntryBody);
    if (!timingSafeHexEqual(recordedHash, recomputed)) {
      return {
        valid: false,
        entries,
        error: `Entry hash tampered on line ${i + 1} (expected ${recomputed}, got ${recordedHash})`,
        maxSequence: 0,
        seenBySequence: new Map(),
        lastEntryHash: expectedPrev,
      };
    }

    const entry = parsed as unknown as WitnessLogEntry;
    entries.push(entry);
    expectedPrev = entry.entry_hash;
  }

  return {
    valid: true,
    entries,
    ...indexEntries(entries),
  };
}

/**
 * Append a new hash-chained entry to `witness-log.jsonl` with mode `0600`,
 * refusing symlinks via `O_NOFOLLOW` where supported plus `lstatSync`.
 */
export function appendWitnessLogEntry(
  logPath: string,
  prevState: { nextSeq: number; prevHash: string },
  bodyFields: Omit<WitnessLogEntryBody, "schema_version" | "seq" | "prev_hash">,
): WitnessLogEntry {
  const abs = resolve(logPath);
  mkdirSync(dirname(abs), { recursive: true });
  assertNotSymlink(abs);

  const body: WitnessLogEntryBody = {
    schema_version: 1,
    seq: prevState.nextSeq,
    prev_hash: prevState.prevHash,
    ...bodyFields,
  };
  const entry: WitnessLogEntry = {
    ...body,
    entry_hash: computeEntryHash(body),
  };

  const noFollow = typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0;
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | noFollow;
  const fd = openSync(abs, flags, 0o600);
  try {
    writeSync(fd, `${JSON.stringify(entry)}\n`, undefined, "utf8");
  } finally {
    closeSync(fd);
  }
  try {
    chmodSync(abs, 0o600);
  } catch {
    // Best-effort on filesystems without POSIX chmod semantics
  }
  return entry;
}
