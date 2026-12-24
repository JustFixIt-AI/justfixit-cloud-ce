#!/usr/bin/env node
/**
 * CLI entrypoint for `@justfixit/witness-node` (ADR-033).
 *
 * Commands:
 *   once        Run one transparency witness check and append to witness-log.jsonl
 *               Exit codes: 0 = clean (warnings allowed), 2 = critical alert, 1 = error
 *   watch       Run periodic checks until SIGINT/SIGTERM
 *   verify-log  Verify the full hash chain of witness-log.jsonl
 *               Exit codes: 0 = valid, 2 = tampered/invalid, 1 = missing/error
 */

import { verifyWitnessLogChain, WitnessLogIntegrityError } from "./log.js";
import { OFFICIAL_PUBLIC_KEY_HEX } from "./verify.js";
import { runWitnessCheck } from "./witness.js";

const DEFAULT_PRIMARY_URL = "https://updates.justfixit.ai";
const DEFAULT_LOG_PATH = "./witness-log.jsonl";
const DEFAULT_INTERVAL_SECONDS = 3600;
const DEFAULT_EXPIRY_WARN_DAYS = 30;
/** Node timers overflow past 2^31-1 ms and then fire immediately. */
const MAX_INTERVAL_SECONDS = 2_147_483;

interface ParsedArgs {
  command: string;
  flags: Map<string, string[]>;
  booleans: Set<string>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const command = argv[0] ?? "help";
  const flags = new Map<string, string[]>();
  const booleans = new Set<string>();
  const boolFlags = new Set(["allow-insecure-localhost", "webhook-on-warning", "help"]);
  const valueFlags = new Set([
    "primary",
    "manifest-alias",
    "mirror",
    "log",
    "pubkey",
    "expiry-warn-days",
    "interval-seconds",
    "webhook-url",
  ]);

  for (let i = 1; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      throw new Error(`Unexpected positional argument: ${token}`);
    }
    const name = token.slice(2);
    if (!boolFlags.has(name) && !valueFlags.has(name)) {
      throw new Error(`Unknown flag: --${name}`);
    }
    if (boolFlags.has(name)) {
      booleans.add(name);
      continue;
    }
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      throw new Error(`Flag --${name} requires a value`);
    }
    const list = flags.get(name) ?? [];
    list.push(next);
    flags.set(name, list);
    i += 1;
  }
  return { command, flags, booleans };
}

function getString(flags: Map<string, string[]>, name: string, envVar: string, fallback: string): string {
  const vals = flags.get(name);
  if (vals && vals.length > 0) return vals[vals.length - 1];
  const envVal = process.env[envVar];
  if (envVal && envVal.trim()) return envVal.trim();
  return fallback;
}

function getOptionalString(flags: Map<string, string[]>, name: string, envVar: string): string | undefined {
  const vals = flags.get(name);
  if (vals && vals.length > 0) return vals[vals.length - 1];
  const envVal = process.env[envVar];
  if (envVal && envVal.trim()) return envVal.trim();
  return undefined;
}

function getMirrorUrls(flags: Map<string, string[]>): string[] {
  const out: string[] = [];
  for (const val of flags.get("mirror") ?? []) {
    for (const part of val.split(",")) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  if (out.length === 0 && process.env.WITNESS_MIRROR_URLS) {
    for (const part of process.env.WITNESS_MIRROR_URLS.split(",")) {
      const trimmed = part.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function getPositiveNumber(raw: string, label: string): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Invalid ${label}: ${raw} (must be > 0)`);
  }
  return n;
}

function printUsage(): void {
  process.stdout.write(
    [
      "Usage: justfixit-witness <once|watch|verify-log> [options]",
      "",
      "Options:",
      "  --primary <url>                Primary catalog CDN (default: https://updates.justfixit.ai)",
      "  --manifest-alias <url>         Secondary manifest alias to parity-check",
      "  --mirror <url>                 Volunteer mirror URL to cross-check (repeatable or comma-separated)",
      "  --log <path>                   Append-only JSONL witness log (default: ./witness-log.jsonl)",
      "  --pubkey <hex>                 Override pinned 64-hex Ed25519 catalog public key",
      "  --expiry-warn-days <days>      Warn when catalog expires within N days (default: 30)",
      "  --interval-seconds <sec>       Poll interval for `watch` mode (default: 3600)",
      "  --webhook-url <https://...>    SSRF-guarded webhook for alerts",
      "  --webhook-on-warning           Also send webhook for warning-level alerts",
      "  --allow-insecure-localhost     Allow http://localhost / 127.0.0.1 for local testing",
      "",
      "Exit codes:",
      "  once:       0 = clean (warnings allowed), 2 = critical alert, 1 = error/tampered log",
      "  verify-log: 0 = valid hash chain, 2 = invalid/tampered chain, 1 = missing/error",
      "",
    ].join("\n"),
  );
}

async function runOnceCommand(parsed: ParsedArgs): Promise<number> {
  const primaryUrl = getString(parsed.flags, "primary", "WITNESS_PRIMARY_URL", DEFAULT_PRIMARY_URL);
  const manifestAliasUrl = getOptionalString(parsed.flags, "manifest-alias", "WITNESS_MANIFEST_ALIAS_URL");
  const mirrorUrls = getMirrorUrls(parsed.flags);
  const logPath = getString(parsed.flags, "log", "WITNESS_LOG_PATH", DEFAULT_LOG_PATH);
  const pubKeyHex = getString(parsed.flags, "pubkey", "WITNESS_PUBLIC_KEY_HEX", OFFICIAL_PUBLIC_KEY_HEX);
  const expiryWarnDays = getPositiveNumber(
    getString(parsed.flags, "expiry-warn-days", "WITNESS_EXPIRY_WARN_DAYS", String(DEFAULT_EXPIRY_WARN_DAYS)),
    "expiry-warn-days",
  );
  const webhookUrl = getOptionalString(parsed.flags, "webhook-url", "WITNESS_WEBHOOK_URL");
  const allowInsecure =
    parsed.booleans.has("allow-insecure-localhost") || process.env.WITNESS_ALLOW_INSECURE_LOCALHOST === "1";
  const webhookOnWarning =
    parsed.booleans.has("webhook-on-warning") || process.env.WITNESS_WEBHOOK_ON_WARNING === "1";

  const result = await runWitnessCheck({
    primaryUrl,
    manifestAliasUrl,
    mirrorUrls,
    logPath,
    trustedPublicKeyHex: pubKeyHex,
    expiryWarnDays,
    webhookUrl,
    webhookOnWarning,
    allowInsecureLocalhost: allowInsecure,
  });

  process.stdout.write(`${JSON.stringify(result.entry, null, 2)}\n`);
  if (result.webhookError) {
    process.stderr.write(`Webhook delivery error: ${result.webhookError}\n`);
  }
  return result.hasCriticalAlert ? 2 : 0;
}

async function runWatchCommand(parsed: ParsedArgs): Promise<number> {
  const intervalSeconds = getPositiveNumber(
    getString(parsed.flags, "interval-seconds", "WITNESS_INTERVAL_SECONDS", String(DEFAULT_INTERVAL_SECONDS)),
    "interval-seconds",
  );
  if (intervalSeconds < 1 || intervalSeconds > MAX_INTERVAL_SECONDS) {
    throw new Error(`Invalid interval-seconds: ${intervalSeconds} (must be between 1 and ${MAX_INTERVAL_SECONDS})`);
  }
  let stopping = false;
  let timer: NodeJS.Timeout | undefined;
  let resolveSleep: (() => void) | undefined;

  const stop = () => {
    stopping = true;
    if (timer) clearTimeout(timer);
    if (resolveSleep) resolveSleep();
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);

  while (!stopping) {
    try {
      const code = await runOnceCommand(parsed);
      if (code === 2) {
        process.stderr.write("witness: CRITICAL alert recorded in log\n");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      process.stderr.write(`witness error: ${msg}\n`);
      if (err instanceof WitnessLogIntegrityError || /integrity verification|symlink|changed since it was verified|locked by another/i.test(msg)) {
        return 1;
      }
    }
    if (stopping) break;
    await new Promise<void>((res) => {
      resolveSleep = res;
      timer = setTimeout(res, intervalSeconds * 1000);
    });
  }
  return 0;
}

function runVerifyLogCommand(parsed: ParsedArgs): number {
  const logPath = getString(parsed.flags, "log", "WITNESS_LOG_PATH", DEFAULT_LOG_PATH);
  const res = verifyWitnessLogChain(logPath, { requireExists: true });
  if (!res.valid) {
    if (res.error?.startsWith("Witness log file does not exist")) {
      process.stderr.write(`${res.error}\n`);
      return 1;
    }
    process.stdout.write(`${JSON.stringify({ valid: false, error: res.error, entries: res.entries.length })}\n`);
    return 2;
  }
  process.stdout.write(
    `${JSON.stringify({
      valid: true,
      entries: res.entries.length,
      max_sequence: res.maxSequence,
      last_entry_hash: res.lastEntryHash,
    })}\n`,
  );
  return 0;
}

async function main(): Promise<void> {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.command === "help" || parsed.command === "-h" || parsed.command === "--help" || parsed.booleans.has("help")) {
    printUsage();
    process.exitCode = 0;
    return;
  }
  if (parsed.command === "once") {
    process.exitCode = await runOnceCommand(parsed);
    return;
  }
  if (parsed.command === "watch") {
    process.exitCode = await runWatchCommand(parsed);
    return;
  }
  if (parsed.command === "verify-log") {
    process.exitCode = runVerifyLogCommand(parsed);
    return;
  }
  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`justfixit-witness: ${msg}\n`);
  process.exitCode = 1;
});
