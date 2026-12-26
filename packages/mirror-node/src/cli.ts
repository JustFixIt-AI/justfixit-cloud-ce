#!/usr/bin/env node
/**
 * `justfixit-mirror` CLI — Volunteer signed read-only catalog mirror (OSS-1 / ADR-029).
 *
 * Subcommands:
 *   sync  [--upstream <url>] [--data-dir <dir>] [--public-key <hex>] [--allow-insecure-localhost]
 *   serve [--host <ip>] [--port <n>] [--data-dir <dir>] [--sync-interval-seconds <n>] [--upstream <url>] [--public-key <hex>]
 *   check --url <mirror-url> [--public-key <hex>] [--allow-insecure-localhost]
 */

import { checkMirrorHealth } from "./check.js";
import { createMirrorServer } from "./server.js";
import { syncMirrorOnce } from "./sync.js";
import { OFFICIAL_PUBLIC_KEY_HEX } from "./verify.js";

const DEFAULT_UPSTREAM = "https://updates.justfixit.ai";
const DEFAULT_DATA_DIR = "./data";
const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8090;
/** Node timers overflow past 2^31-1 ms and then fire immediately. */
const MAX_INTERVAL_SECONDS = 2_147_483;

function readFlag(args: readonly string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function parseIntervalSeconds(raw: string): number {
  const n = /^\d+$/.test(raw.trim()) ? Number(raw) : Number.NaN;
  if (!(n <= MAX_INTERVAL_SECONDS)) {
    throw new Error(`Invalid sync-interval-seconds: ${raw} (must be a whole number from 0 to ${MAX_INTERVAL_SECONDS})`);
  }
  return n;
}

function hasFlag(args: readonly string[], name: string): boolean {
  return args.includes(name);
}

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);

  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "Usage: justfixit-mirror <command> [options]",
        "",
        "Commands:",
        "  sync   Pull and verify a signed snapshot from upstream",
        "  serve  Run the hardened read-only HTTP mirror server (with optional background sync)",
        "  check  Independently verify any live mirror URL",
        "",
        "Environment defaults:",
        "  MIRROR_UPSTREAM_URL   (default: https://updates.justfixit.ai)",
        "  MIRROR_DATA_DIR       (default: ./data)",
        "  MIRROR_PUBLIC_KEY_HEX (default: official JustFixIt production key)",
        "  MIRROR_HOST           (default: 127.0.0.1)",
        "  MIRROR_PORT           (default: 8090)",
        "  MIRROR_SYNC_INTERVAL_SECONDS (default: 0 = no background sync; e.g. 21600 for 6h)",
      ].join("\n"),
    );
    return cmd ? 0 : 1;
  }

  if (cmd === "sync") {
    const upstreamBaseUrl =
      readFlag(rest, "--upstream") ?? process.env.MIRROR_UPSTREAM_URL ?? DEFAULT_UPSTREAM;
    const dataDir = readFlag(rest, "--data-dir") ?? process.env.MIRROR_DATA_DIR ?? DEFAULT_DATA_DIR;
    const trustedPublicKeyHex =
      readFlag(rest, "--public-key") ?? process.env.MIRROR_PUBLIC_KEY_HEX ?? OFFICIAL_PUBLIC_KEY_HEX;
    const allowInsecureLocalhost = hasFlag(rest, "--allow-insecure-localhost");

    const status = await syncMirrorOnce({
      upstreamBaseUrl,
      dataDir,
      trustedPublicKeyHex,
      allowInsecureLocalhost,
    });
    console.log(JSON.stringify(status, null, 2));
    return 0;
  }

  if (cmd === "check") {
    const url = readFlag(rest, "--url");
    if (!url) {
      console.error("Missing required --url <mirror-url>");
      return 1;
    }
    const trustedPublicKeyHex =
      readFlag(rest, "--public-key") ?? process.env.MIRROR_PUBLIC_KEY_HEX ?? OFFICIAL_PUBLIC_KEY_HEX;
    const allowInsecureLocalhost = hasFlag(rest, "--allow-insecure-localhost");

    const report = await checkMirrorHealth({
      url,
      trustedPublicKeyHex,
      allowInsecureLocalhost,
    });
    console.log(JSON.stringify(report, null, 2));
    return report.ok ? 0 : 1;
  }

  if (cmd === "serve") {
    const dataDir = readFlag(rest, "--data-dir") ?? process.env.MIRROR_DATA_DIR ?? DEFAULT_DATA_DIR;
    const host = readFlag(rest, "--host") ?? process.env.MIRROR_HOST ?? DEFAULT_HOST;
    const port = Number.parseInt(
      readFlag(rest, "--port") ?? process.env.MIRROR_PORT ?? String(DEFAULT_PORT),
      10,
    );
    const intervalSec = parseIntervalSeconds(
      readFlag(rest, "--sync-interval-seconds") ?? (process.env.MIRROR_SYNC_INTERVAL_SECONDS?.trim() || "0"),
    );
    const upstreamBaseUrl =
      readFlag(rest, "--upstream") ?? process.env.MIRROR_UPSTREAM_URL ?? DEFAULT_UPSTREAM;
    const trustedPublicKeyHex =
      readFlag(rest, "--public-key") ?? process.env.MIRROR_PUBLIC_KEY_HEX ?? OFFICIAL_PUBLIC_KEY_HEX;
    const allowInsecureLocalhost = hasFlag(rest, "--allow-insecure-localhost");

    const server = createMirrorServer({ dataDir });
    await new Promise<void>((resolveListen) => server.listen(port, host, resolveListen));
    console.log(`justfixit-mirror listening on http://${host}:${port} (dataDir=${dataDir})`);

    let timer: NodeJS.Timeout | undefined;
    if (intervalSec > 0) {
      let syncInFlight = false;
      const runSync = async () => {
        if (syncInFlight) return;
        syncInFlight = true;
        try {
          const st = await syncMirrorOnce({
            upstreamBaseUrl,
            dataDir,
            trustedPublicKeyHex,
            allowInsecureLocalhost,
          });
          console.log(
            `[mirror-sync] OK dir=${st.active_catalog_dir} seq=${st.catalog_sequence} pkgs=${st.package_count} (dl=${st.packages_downloaded}, reused=${st.packages_reused})`,
          );
        } catch (err) {
          console.error(
            `[mirror-sync] ERROR (keeping previous verified snapshot): ${err instanceof Error ? err.message : String(err)}`,
          );
        } finally {
          syncInFlight = false;
        }
      };
      await runSync();
      timer = setInterval(() => {
        void runSync();
      }, intervalSec * 1000);
      timer.unref();
    }

    const shutdown = () => {
      if (timer) clearInterval(timer);
      server.close(() => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  return 1;
}

main()
  .then((code) => {
    if (code !== 0) process.exit(code);
  })
  .catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
