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
  linkSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
  constants as fsConstants,
} from "node:fs";
import { randomBytes } from "node:crypto";
import { hostname } from "node:os";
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
  | "POINTER_MISMATCH"
  | "POINTER_WITHHELD"
  | "REVOCATIONS_WITHHELD"
  | "REVOCATIONS_ROLLBACK"
  | "REVOCATIONS_EQUIVOCATION"
  | "INVALID_REVOCATIONS_SEQUENCE"
  | "LOG_INTEGRITY_FAILURE"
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
  revocations_sha256?: string;
  revocations_sequence?: number;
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
  catalog_signature_valid?: boolean;
  revocations_sha256?: string;
  /** Written only with a verified `revocations_sha256`; absent in older entries. */
  revocations_sequence?: number;
  catalog_expires_at?: string;
  package_count?: number;
  has_revocations?: boolean;
  /** Written by earlier releases of this package; superseded by `catalog_signature_valid`. */
  signature_valid?: boolean;
  /** True only when the signature verified; absent when the pointer was unreachable or invalid, and in older entries. */
  has_pointer?: boolean;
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

/**
 * Sticky: once a verified catalog came with verified revocations, they may never disappear.
 * `revocations_sha256` is only written after the list's signature verified.
 * Covers lists without a recorded sequence; `revocationsBaseline` covers the rest.
 */
export function hadVerifiedRevocations(entries: readonly WitnessLogEntry[]): boolean {
  return entries.some(
    (e) =>
      primarySignatureVerified(e) &&
      typeof e.revocations_sha256 === "string",
  );
}

export interface RevocationsBaseline {
  maxSequence: number;
  /** First hash recorded per sequence, so a conflicting list keeps alerting after it was logged itself. */
  firstShaBySequence: Map<number, string>;
}

/** The list carries its own signature, so verified lists count whatever the state of the catalog beside them. */
export function revocationsBaseline(entries: readonly WitnessLogEntry[]): RevocationsBaseline {
  let maxSequence = 0;
  const firstShaBySequence = new Map<number, string>();
  for (const { revocations_sequence: seq, revocations_sha256: sha } of entries.flatMap((e) => [e, ...(e.mirrors ?? [])])) {
    if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 1 || typeof sha !== "string") continue;
    maxSequence = Math.max(maxSequence, seq);
    if (!firstShaBySequence.has(seq)) firstShaBySequence.set(seq, sha);
  }
  return { maxSequence, firstShaBySequence };
}

/** The pointer is optional, so only its latest recorded state matters. */
export function lastRecordedPointerState(entries: readonly WitnessLogEntry[]): boolean | undefined {
  return entries.filter((e) => typeof e.has_pointer === "boolean").at(-1)?.has_pointer;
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

export class WitnessLogIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WitnessLogIntegrityError";
  }
}

/** Legacy entries (written before `catalog_signature_valid`) are verified only if no primary signature alert was recorded. */
function primarySignatureVerified(e: WitnessLogEntry): boolean {
  if (typeof e.catalog_signature_valid === "boolean") return e.catalog_signature_valid;
  if (typeof e.catalog_sha256 !== "string") return false;
  return !(e.alerts ?? []).some(
    (a) => a.code === "INVALID_CATALOG_SIGNATURE" && a.endpoint === e.primary_url,
  );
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
    if (
      primarySignatureVerified(e) &&
      Number.isSafeInteger(e.catalog_sequence) &&
      (e.catalog_sequence as number) > 0
    ) {
      const seq = e.catalog_sequence as number;
      if (seq > maxSequence) {
        maxSequence = seq;
      }
      if (typeof e.catalog_sha256 === "string" && isHex64(e.catalog_sha256)) {
        const set = seenBySequence.get(seq) ?? new Set<string>();
        set.add(e.catalog_sha256.toLowerCase());
        seenBySequence.set(seq, set);
      }
    }
    for (const m of e.mirrors ?? []) {
      if (
        m.signature_valid === true &&
        Number.isSafeInteger(m.catalog_sequence) &&
        (m.catalog_sequence as number) > 0 &&
        typeof m.catalog_sha256 === "string" &&
        isHex64(m.catalog_sha256)
      ) {
        const mseq = m.catalog_sequence as number;
        if (mseq > maxSequence) {
          maxSequence = mseq;
        }
        const set = seenBySequence.get(mseq) ?? new Set<string>();
        set.add(m.catalog_sha256.toLowerCase());
        seenBySequence.set(mseq, set);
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

  const current = verifyWitnessLogChain(abs);
  if (
    !current.valid ||
    current.entries.length + 1 !== prevState.nextSeq ||
    !timingSafeHexEqual(current.lastEntryHash, prevState.prevHash)
  ) {
    throw new WitnessLogIntegrityError(
      "Witness log changed since it was verified (concurrent writer or tampering); refusing to append",
    );
  }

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

const LOCK_GRACE_MS = 5_000;
/** A pid means nothing on another host or container, so those locks only go stale by age. */
const FOREIGN_HOST_LOCK_MAX_AGE_MS = 60 * 60_000;
const heldLockTokens = new Set<string>();

interface LockRecord {
  pid: number;
  nonce: string;
  started_at: string;
  host?: string;
}

function parseLock(raw: string): LockRecord | null {
  try {
    const v = JSON.parse(raw) as Partial<LockRecord>;
    if (Number.isInteger(v.pid) && typeof v.nonce === "string" && v.nonce.length > 0) {
      return v as LockRecord;
    }
  } catch {
    // unparsable
  }
  return null;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function lockOlderThan(lockPath: string, maxAgeMs: number): boolean {
  try {
    return Date.now() - statSync(lockPath).mtimeMs > maxAgeMs;
  } catch {
    return false;
  }
}

function lockIsStale(raw: string, lockPath: string): boolean {
  const rec = parseLock(raw);
  if (!rec) return lockOlderThan(lockPath, LOCK_GRACE_MS);
  if (rec.host !== undefined && rec.host !== hostname()) return lockOlderThan(lockPath, FOREIGN_HOST_LOCK_MAX_AGE_MS);
  if (rec.pid === process.pid) return !heldLockTokens.has(rec.nonce);
  return !pidAlive(rec.pid);
}

function tryCreateLock(lockPath: string, token: string): boolean {
  const tmp = `${lockPath}.${token}.tmp`;
  writeFileSync(
    tmp,
    JSON.stringify({
      pid: process.pid,
      nonce: token,
      started_at: new Date().toISOString(),
      host: hostname(),
    } satisfies LockRecord),
    { mode: 0o600, flag: "wx" },
  );
  try {
    linkSync(tmp, lockPath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw err;
  } finally {
    rmSync(tmp, { force: true });
  }
}

/** Atomically move a stale lock aside, re-check what was actually moved, and restore it if it turned out live. */
function reclaimStaleLock(lockPath: string, token: string, seenRaw: string): void {
  const aside = `${lockPath}.stale.${token}`;
  try {
    renameSync(lockPath, aside);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
    throw err;
  }
  let movedRaw = "";
  try {
    movedRaw = readFileSync(aside, "utf8");
  } catch {
    // fall through to restore attempt below
  }
  if (movedRaw !== seenRaw && !lockIsStale(movedRaw, aside)) {
    try {
      linkSync(aside, lockPath);
    } catch {
      // someone else already holds a fresh lock; the displaced live holder will fail its ownership check
    }
  }
  rmSync(aside, { force: true });
}

function acquireWitnessLogLock(lockPath: string, token: string): void {
  for (let attempt = 0; attempt < 5; attempt++) {
    if (tryCreateLock(lockPath, token)) return;
    let raw: string;
    try {
      raw = readFileSync(lockPath, "utf8");
    } catch {
      continue;
    }
    if (!lockIsStale(raw, lockPath)) break;
    reclaimStaleLock(lockPath, token, raw);
  }
  throw new WitnessLogIntegrityError(
    `Witness log is locked by another running check (${lockPath}); refusing to run concurrently`,
  );
}

function releaseWitnessLogLock(lockPath: string, token: string): void {
  try {
    const rec = parseLock(readFileSync(lockPath, "utf8"));
    if (rec?.nonce === token) rmSync(lockPath, { force: true });
  } catch {
    // already gone
  }
}

/**
 * Hold an exclusive `<log>.lock` token file (host, pid + random nonce, created atomically via temp file + link)
 * for the duration of `fn`. Stale locks (dead pid, our pid with an unknown nonce, empty/unparsable
 * beyond a short grace period, or from another host and over an hour old) are reclaimed via atomic rename; release only removes our own token.
 */
export async function withWitnessLogLock<T>(logPath: string, fn: () => Promise<T>): Promise<T> {
  const abs = resolve(logPath);
  mkdirSync(dirname(abs), { recursive: true });
  const lockPath = `${abs}.lock`;
  const token = randomBytes(16).toString("hex");
  heldLockTokens.add(token);
  try {
    acquireWitnessLogLock(lockPath, token);
    try {
      return await fn();
    } finally {
      releaseWitnessLogLock(lockPath, token);
    }
  } finally {
    heldLockTokens.delete(token);
  }
}
