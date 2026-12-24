import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import {
  chmodSync,
  existsSync,
  utimesSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  CATALOG_SIG_DOMAIN_V1,
  CATALOG_SIG_DOMAIN_V2,
  OFFICIAL_PUBLIC_KEY_HEX,
  POINTER_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  runWitnessCheck,
  sha256Hex,
  appendWitnessLogEntry,
  WitnessLogIntegrityError,
  withWitnessLogLock,
  isDisallowedIpAddress,
  validateWebhookUrl,
  verifyWitnessLogChain,
} from "../dist/index.js";

function makeKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubHex = spki.subarray(spki.length - 32).toString("hex");
  return {
    pubHex,
    signV1: (bytes: Buffer) => sign(null, Buffer.concat([CATALOG_SIG_DOMAIN_V1, bytes]), privateKey).toString("hex"),
    signV2: (bytes: Buffer) => {
      const digest = createHash("sha384").update(bytes).digest();
      return sign(null, Buffer.concat([CATALOG_SIG_DOMAIN_V2, digest]), privateKey).toString("hex");
    },
    signRev: (bytes: Buffer) => sign(null, Buffer.concat([REVOCATIONS_SIG_DOMAIN_V1, bytes]), privateKey).toString("hex"),
    signPtr: (bytes: Buffer) => sign(null, Buffer.concat([POINTER_SIG_DOMAIN_V1, bytes]), privateKey).toString("hex"),
  };
}

function makeCatalog(seq: number, expiresAt: string, pkgCount = 2) {
  const packages: Record<string, unknown> = {};
  for (let i = 0; i < pkgCount; i++) {
    packages[`com.example.pkg-${i}`] = { latest: "1.0.0", versions: { "1.0.0": { hash: `sha256:${"a".repeat(64)}` } } };
  }
  const body = Buffer.from(
    JSON.stringify({ version: 1, sequence: seq, expires_at: expiresAt, packages }),
    "utf8",
  );
  return { body, sha256: sha256Hex(body) };
}

function makeManifest(baseUrl: string, dir: string, catalogSha256: string) {
  return Buffer.from(
    JSON.stringify({
      components: {
        catalog: {
          version: dir,
          url: `${baseUrl}/releases/${dir}/catalog.json`,
          sha256: catalogSha256,
        },
      },
    }),
    "utf8",
  );
}

function createMockFetch(routes: Record<string, { status?: number; body: Buffer | string }>, webhooks?: Array<{ url: string; body: unknown }>) {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (init?.method === "POST" && webhooks) {
      webhooks.push({ url, body: JSON.parse(String(init.body)) });
      return new Response("ok", { status: 200 });
    }
    const route = routes[url];
    if (!route) {
      return new Response("not found", { status: 404 });
    }
    const status = route.status ?? 200;
    const body = typeof route.body === "string" ? Buffer.from(route.body, "utf8") : route.body;
    return new Response(new Uint8Array(body), { status });
  }) as typeof fetch;
}

function withTempDir(fn: (dir: string) => Promise<void> | void) {
  const dir = mkdtempSync(join(tmpdir(), "jfi-witness-test-"));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => rmSync(dir, { recursive: true, force: true }));
}

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const FUTURE_EXP = "2027-06-01T00:00:00Z";
const SOON_EXP = "2027-01-10T00:00:00Z";
const PAST_EXP = "2026-01-01T00:00:00Z";
const NOW_MS = Date.parse("2026-12-23T12:00:00Z");

describe("@justfixit/witness-node", () => {
  it("pins the official catalog/revocations Ed25519 key (not package key)", () => {
    assert.equal(
      OFFICIAL_PUBLIC_KEY_HEX,
      "14658a850f4cfccb2634aa596c4af7b56a3eee7e1158360c9687138e0c6943cc",
    );
  });

  it("verifies clean primary + alias parity + mirror (v2 sig + revocations) and maintains 0600 hash chain", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const cat = makeCatalog(100, FUTURE_EXP, 3);
      const rev = Buffer.from(JSON.stringify({ revoked: [] }), "utf8");
      const primary = "https://updates.example.org";
      const alias = "https://site.example.org/downloads/manifest.json";
      const mirror = "https://mirror.example.org";
      const manifest = makeManifest(primary, "catalog-v2026.12.23.100", cat.sha256);

      const fetchImpl = createMockFetch({
        [`${primary}/manifest.json`]: { body: manifest },
        [`${primary}/releases/catalog-v2026.12.23.100/catalog.json`]: { body: cat.body },
        [`${primary}/releases/catalog-v2026.12.23.100/catalog.json.sig`]: { body: kp.signV2(cat.body) },
        [`${primary}/releases/catalog-v2026.12.23.100/revocations.json`]: { body: rev },
        [`${primary}/releases/catalog-v2026.12.23.100/revocations.json.sig`]: { body: kp.signRev(rev) },
        [alias]: { body: manifest },
        [`${mirror}/manifest.json`]: { body: makeManifest(mirror, "catalog-v2026.12.23.100", cat.sha256) },
        [`${mirror}/releases/catalog-v2026.12.23.100/catalog.json`]: { body: cat.body },
        [`${mirror}/releases/catalog-v2026.12.23.100/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        [`${mirror}/releases/catalog-v2026.12.23.100/revocations.json`]: { body: rev },
        [`${mirror}/releases/catalog-v2026.12.23.100/revocations.json.sig`]: { body: kp.signRev(rev) },
      });

      const logPath = join(dir, "witness-log.jsonl");
      const r1 = await runWitnessCheck({
        primaryUrl: primary,
        manifestAliasUrl: alias,
        mirrorUrls: [mirror],
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl,
      });

      assert.equal(r1.hasCriticalAlert, false);
      assert.equal(r1.alerts.length, 0);
      assert.equal(r1.entry.seq, 1);
      assert.equal(r1.entry.package_count, 3);
      assert.equal(r1.entry.has_revocations, true);
      if (process.platform !== "win32") {
        // Windows NTFS does not model POSIX 0o600 file modes on statSync().mode.
        assert.equal(statSync(logPath).mode & 0o777, 0o600);
      }

      // Second run extends chain cleanly
      const r2 = await runWitnessCheck({
        primaryUrl: primary,
        manifestAliasUrl: alias,
        mirrorUrls: [mirror],
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS + 60_000,
        fetchImpl,
      });
      assert.equal(r2.entry.seq, 2);
      assert.equal(r2.entry.prev_hash, r1.entry.entry_hash);

      const verify = verifyWitnessLogChain(logPath, { requireExists: true });
      assert.equal(verify.valid, true);
      assert.equal(verify.entries.length, 2);
      assert.equal(verify.maxSequence, 100);
    });
  });

  it("detects equivocation (same sequence, different catalog hash) and dispatches webhook", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const catA = makeCatalog(200, FUTURE_EXP, 1);
      const catB = makeCatalog(200, FUTURE_EXP, 2);
      const logPath = join(dir, "witness-log.jsonl");
      const webhooks: Array<{ url: string; body: unknown }> = [];

      await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v2026.12.23.200", catA.sha256) },
          [`${primary}/releases/catalog-v2026.12.23.200/catalog.json`]: { body: catA.body },
          [`${primary}/releases/catalog-v2026.12.23.200/catalog.json.sig`]: { body: kp.signV1(catA.body) },
        }),
      });

      const r2 = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS + 1000,
        webhookUrl: "https://alerts.example.org/hook",
        lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
        fetchImpl: createMockFetch(
          {
            [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v2026.12.23.200", catB.sha256) },
            [`${primary}/releases/catalog-v2026.12.23.200/catalog.json`]: { body: catB.body },
            [`${primary}/releases/catalog-v2026.12.23.200/catalog.json.sig`]: { body: kp.signV1(catB.body) },
          },
          webhooks,
        ),
      });

      assert.equal(r2.hasCriticalAlert, true);
      assert.ok(r2.alerts.some((a) => a.code === "EQUIVOCATION_SAME_SEQUENCE"));
      assert.equal(r2.webhookDispatched, true);
      assert.equal(webhooks.length, 1);
    });
  });

  it("does not let an unsigned or wrongly signed catalog poison the sequence baseline", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const attacker = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");

      const forged = makeCatalog(999999999, FUTURE_EXP, 1);
      const r1 = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v999999999", forged.sha256) },
          [`${primary}/releases/catalog-v999999999/catalog.json`]: { body: forged.body },
          [`${primary}/releases/catalog-v999999999/catalog.json.sig`]: { body: attacker.signV1(forged.body) },
        }),
      });
      assert.ok(r1.alerts.some((a) => a.code === "INVALID_CATALOG_SIGNATURE"), JSON.stringify(r1.alerts.map((a) => a.code)));

      const real = makeCatalog(10, FUTURE_EXP, 1);
      const r2 = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v10", real.sha256) },
          [`${primary}/releases/catalog-v10/catalog.json`]: { body: real.body },
          [`${primary}/releases/catalog-v10/catalog.json.sig`]: { body: kp.signV1(real.body) },
        }),
      });
      const codes = new Set(r2.alerts.map((a) => a.code));
      assert.ok(!codes.has("ROLLBACK_DETECTED"), "forged sequence must not become the baseline");
      assert.ok(!codes.has("EQUIVOCATION_DETECTED"));
    });
  });

  it("alerts when a validly signed catalog has no usable sequence", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const cat = makeCatalog(0, FUTURE_EXP, 1);
      const r = await runWitnessCheck({
        primaryUrl: primary,
        logPath: join(dir, "witness-log.jsonl"),
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v1", cat.sha256) },
          [`${primary}/releases/catalog-v1/catalog.json`]: { body: cat.body },
          [`${primary}/releases/catalog-v1/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        }),
      });
      assert.ok(r.alerts.some((a) => a.code === "INVALID_CATALOG_SEQUENCE"));
    });
  });

  it("detects rollback, alias drift, mirror divergence/staleness, expiry, and invalid signatures", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const alias = "https://site.example.org/downloads/manifest.json";
      const badMirror = "https://bad-mirror.example.org";
      const staleMirror = "https://stale-mirror.example.org";
      const logPath = join(dir, "witness-log.jsonl");

      // Record seq=500 first
      const cat500 = makeCatalog(500, FUTURE_EXP, 1);
      await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v500", cat500.sha256) },
          [`${primary}/releases/catalog-v500/catalog.json`]: { body: cat500.body },
          [`${primary}/releases/catalog-v500/catalog.json.sig`]: { body: kp.signV1(cat500.body) },
        }),
      });

      // Now serve seq=400 (rollback), expired, invalid revocations sig, drifted alias, divergent & stale mirrors
      const cat400 = makeCatalog(400, PAST_EXP, 1);
      const cat400Fork = makeCatalog(400, PAST_EXP, 2);
      const cat300 = makeCatalog(300, FUTURE_EXP, 1);
      const badRev = Buffer.from(JSON.stringify({ revoked: ["x"] }), "utf8");
      const ptr = Buffer.from(JSON.stringify({ sequence: 399, expires_at: FUTURE_EXP }), "utf8");

      const r = await runWitnessCheck({
        primaryUrl: primary,
        manifestAliasUrl: alias,
        mirrorUrls: [badMirror, staleMirror],
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS + 1000,
        fetchImpl: createMockFetch({
          [`${primary}/catalog/current/pointer.json`]: { body: ptr },
          [`${primary}/catalog/current/pointer.json.sig`]: { body: kp.signPtr(ptr) },
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v400", cat400.sha256) },
          [`${primary}/releases/catalog-v400/catalog.json`]: { body: cat400.body },
          [`${primary}/releases/catalog-v400/catalog.json.sig`]: { body: kp.signV1(cat400.body) },
          [`${primary}/releases/catalog-v400/revocations.json`]: { body: badRev },
          [`${primary}/releases/catalog-v400/revocations.json.sig`]: { body: "00".repeat(64) },
          [alias]: { body: makeManifest(primary, "catalog-v401", cat400.sha256) },
          [`${badMirror}/manifest.json`]: { body: makeManifest(badMirror, "catalog-v400", cat400Fork.sha256) },
          [`${badMirror}/releases/catalog-v400/catalog.json`]: { body: cat400Fork.body },
          [`${badMirror}/releases/catalog-v400/catalog.json.sig`]: { body: kp.signV1(cat400Fork.body) },
          [`${staleMirror}/manifest.json`]: { body: makeManifest(staleMirror, "catalog-v300", cat300.sha256) },
          [`${staleMirror}/releases/catalog-v300/catalog.json`]: { body: cat300.body },
          [`${staleMirror}/releases/catalog-v300/catalog.json.sig`]: { body: kp.signV1(cat300.body) },
        }),
      });

      const codes = new Set(r.alerts.map((a) => a.code));
      assert.ok(codes.has("ROLLBACK_DETECTED"));
      assert.ok(codes.has("CATALOG_EXPIRED"));
      assert.ok(codes.has("INVALID_REVOCATIONS_SIGNATURE"));
      assert.ok(codes.has("MANIFEST_ALIAS_PARITY_DRIFT"));
      assert.ok(codes.has("MIRROR_DIVERGENCE"));
      assert.ok(codes.has("MIRROR_STALE"));
    });
  });

  it("warns on expiring-soon catalog and fails closed on tampered log or symlink", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const cat = makeCatalog(10, SOON_EXP, 1);
      const logPath = join(dir, "witness-log.jsonl");

      const r = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        expiryWarnDays: 30,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v10", cat.sha256) },
          [`${primary}/releases/catalog-v10/catalog.json`]: { body: cat.body },
          [`${primary}/releases/catalog-v10/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        }),
      });

      assert.equal(r.hasCriticalAlert, false);
      assert.ok(r.alerts.some((a) => a.code === "CATALOG_EXPIRING_SOON" && a.severity === "warning"));

      // Tamper the log line and confirm verification + subsequent check fail closed
      const tampered = readFileSync(logPath, "utf8").replace('"package_count":1', '"package_count":9');
      writeFileSync(logPath, tampered, "utf8");
      chmodSync(logPath, 0o600);
      assert.equal(verifyWitnessLogChain(logPath).valid, false);
      await assert.rejects(
        () =>
          runWitnessCheck({
            primaryUrl: primary,
            logPath,
            trustedPublicKeyHex: kp.pubHex,
            nowMs: NOW_MS,
            fetchImpl: createMockFetch({}),
          }),
        /integrity verification/i,
      );

      // Symlink refusal
      const realTarget = join(dir, "target.jsonl");
      const linkPath = join(dir, "link.jsonl");
      writeFileSync(realTarget, "", "utf8");
      symlinkSync(realTarget, linkPath);
      assert.equal(verifyWitnessLogChain(linkPath).valid, false);
    });
  });

  it("blocks SSRF webhook targets (http, loopback, private, link-local, IPv4-mapped IPv6)", async () => {
    await assert.rejects(() => validateWebhookUrl("http://hooks.example.org/a"), /https/);
    await assert.rejects(
      () => validateWebhookUrl("https://hooks.example.org/a", { lookupFn: async () => [{ address: "127.0.0.1", family: 4 }] }),
      /disallowed IP/,
    );
    await assert.rejects(
      () => validateWebhookUrl("https://hooks.example.org/a", { lookupFn: async () => [{ address: "10.0.0.5", family: 4 }] }),
      /disallowed IP/,
    );
    await assert.rejects(
      () => validateWebhookUrl("https://hooks.example.org/a", { lookupFn: async () => [{ address: "169.254.169.254", family: 4 }] }),
      /disallowed IP/,
    );
    await assert.rejects(
      () => validateWebhookUrl("https://hooks.example.org/a", { lookupFn: async () => [{ address: "::ffff:192.168.1.1", family: 6 }] }),
      /disallowed IP/,
    );
    const ok = await validateWebhookUrl("https://hooks.example.org/a", {
      lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
    });
    assert.equal(ok.hostname, "hooks.example.org");
  });
  it("does not let a forged primary catalog poison the log or trigger later false rollback", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");
      const routesFor = (seq: number, sigOk: boolean, dirName: string) => {
        const cat = makeCatalog(seq, FUTURE_EXP, 1);
        return createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, dirName, cat.sha256) },
          [`${primary}/releases/${dirName}/catalog.json`]: { body: cat.body },
          [`${primary}/releases/${dirName}/catalog.json.sig`]: { body: sigOk ? kp.signV1(cat.body) : "00".repeat(64) },
        });
      };
      const forged = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: routesFor(9_000_000, false, "catalog-v9000000"),
      });
      assert.ok(forged.alerts.some((a) => a.code === "INVALID_CATALOG_SIGNATURE"));
      assert.equal(forged.entry.catalog_signature_valid, false);
      assert.equal(verifyWitnessLogChain(logPath).maxSequence, 0);

      const legit = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS + 1000,
        fetchImpl: routesFor(10, true, "catalog-v10"),
      });
      assert.equal(legit.hasCriticalAlert, false);
      assert.equal(verifyWitnessLogChain(logPath).maxSequence, 10);
    });
  });

  it("fails closed on missing sequence, missing manifest sha256, bad pointer expiry and pointer mismatch", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const noSeq = Buffer.from(JSON.stringify({ version: 1, expires_at: FUTURE_EXP, packages: {} }), "utf8");
      const manifest = Buffer.from(
        JSON.stringify({ components: { catalog: { url: `${primary}/releases/catalog-v1/catalog.json` } } }),
        "utf8",
      );
      const ptr = Buffer.from(JSON.stringify({ sequence: 7 }), "utf8");
      const r = await runWitnessCheck({
        primaryUrl: primary,
        logPath: join(dir, "witness-log.jsonl"),
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/catalog/current/pointer.json`]: { body: ptr },
          [`${primary}/catalog/current/pointer.json.sig`]: { body: kp.signPtr(ptr) },
          [`${primary}/manifest.json`]: { body: manifest },
          [`${primary}/releases/catalog-v1/catalog.json`]: { body: noSeq },
          [`${primary}/releases/catalog-v1/catalog.json.sig`]: { body: kp.signV1(noSeq) },
        }),
      });
      const messages = r.alerts.map((a) => `${a.code}:${a.message}`);
      assert.ok(messages.some((m) => m.startsWith("INVALID_CATALOG_SEQUENCE")));
      assert.ok(messages.some((m) => m.startsWith("MANIFEST_SHA256_MISMATCH") && m.includes("missing")));
      assert.ok(messages.some((m) => m.startsWith("INVALID_POINTER_SIGNATURE") && m.includes("expires_at")));
      assert.equal(r.hasCriticalAlert, true);
    });
  });

  it("refuses to append when the log changed since verification", async () => {
    await withTempDir(async (dir) => {
      const logPath = join(dir, "witness-log.jsonl");
      const fields = {
        checked_at: "2026-12-23T12:00:00.000Z",
        primary_url: "https://updates.example.org",
        trusted_public_key_hex: "00".repeat(32),
        mirrors: [],
        alerts: [],
      };
      const first = appendWitnessLogEntry(logPath, { nextSeq: 1, prevHash: "0".repeat(64) }, fields);
      appendWitnessLogEntry(logPath, { nextSeq: 2, prevHash: first.entry_hash }, fields);
      assert.throws(
        () => appendWitnessLogEntry(logPath, { nextSeq: 2, prevHash: first.entry_hash }, fields),
        /changed since it was verified/,
      );
      assert.equal(verifyWitnessLogChain(logPath).entries.length, 2);
    });
  });

  it("rejects NAT64, 6to4, Teredo and IPv4-compatible IPv6 forms of private addresses", () => {
    for (const ip of ["64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b:1::1", "2002:c0a8:101::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::7f00:1", "::a00:1", "fec0::1"]) {
      assert.equal(isDisallowedIpAddress(ip), true, ip);
    }
    assert.equal(isDisallowedIpAddress("2606:4700:4700::1111"), false);
    assert.equal(isDisallowedIpAddress("64:ff9b::808:808"), false);
  });
  it("still detects rollback against legacy log entries that lack catalog_signature_valid", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");
      const base = {
        checked_at: "2026-12-23T11:00:00.000Z",
        primary_url: primary,
        trusted_public_key_hex: kp.pubHex,
        mirrors: [],
      };
      const legacyBad = appendWitnessLogEntry(logPath, { nextSeq: 1, prevHash: "0".repeat(64) }, {
        ...base,
        catalog_sequence: 9_000_000,
        catalog_sha256: "b".repeat(64),
        alerts: [{ code: "INVALID_CATALOG_SIGNATURE", severity: "critical", endpoint: primary, message: "forged" }],
      });
      appendWitnessLogEntry(logPath, { nextSeq: 2, prevHash: legacyBad.entry_hash }, {
        ...base,
        catalog_sequence: 500,
        catalog_sha256: "a".repeat(64),
        alerts: [],
      });
      assert.equal(verifyWitnessLogChain(logPath).maxSequence, 500);

      const cat = makeCatalog(400, FUTURE_EXP, 1);
      const r = await runWitnessCheck({
        primaryUrl: primary,
        logPath,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v400", cat.sha256) },
          [`${primary}/releases/catalog-v400/catalog.json`]: { body: cat.body },
          [`${primary}/releases/catalog-v400/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        }),
      });
      assert.ok(r.alerts.some((a) => a.code === "ROLLBACK_DETECTED"));
    });
  });

  it("still dispatches the webhook with collected alerts when the log append is refused", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");
      const cat = makeCatalog(400, PAST_EXP, 1);
      const webhooks: Array<{ url: string; body: unknown }> = [];
      const inner = createMockFetch(
        {
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v400", cat.sha256) },
          [`${primary}/releases/catalog-v400/catalog.json`]: { body: cat.body },
          [`${primary}/releases/catalog-v400/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        },
        webhooks,
      );
      let injected = false;
      const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
        if (!injected && init?.method !== "POST") {
          injected = true;
          appendWitnessLogEntry(logPath, { nextSeq: 1, prevHash: "0".repeat(64) }, {
            checked_at: "2026-12-23T11:00:00.000Z",
            primary_url: primary,
            trusted_public_key_hex: kp.pubHex,
            mirrors: [],
            alerts: [],
          });
        }
        return inner(input, init);
      }) as typeof fetch;
      await assert.rejects(
        runWitnessCheck({
          primaryUrl: primary,
          logPath,
          trustedPublicKeyHex: kp.pubHex,
          nowMs: NOW_MS,
          webhookUrl: "https://alerts.example.org/hook",
          lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
          fetchImpl,
        }),
        WitnessLogIntegrityError,
      );
      assert.equal(webhooks.length, 1);
      const codes = ((webhooks[0].body as { alerts: Array<{ code: string }> }).alerts).map((a) => a.code);
      assert.ok(codes.includes("LOG_INTEGRITY_FAILURE"));
      assert.ok(codes.includes("CATALOG_EXPIRED"));
      assert.equal(existsSync(`${logPath}.lock`), false);
    });
  });

  it("serializes runs with an exclusive lock and reclaims a stale lock", async () => {
    await withTempDir(async (dir) => {
      const logPath = join(dir, "witness-log.jsonl");
      await withWitnessLogLock(logPath, async () => {
        await assert.rejects(withWitnessLogLock(logPath, async () => undefined), WitnessLogIntegrityError);
      });
      assert.equal(existsSync(`${logPath}.lock`), false);
      writeFileSync(`${logPath}.lock`, JSON.stringify({ pid: 999999999, nonce: "dead", started_at: "x" }));
      await withWitnessLogLock(logPath, async () => undefined);
      assert.equal(existsSync(`${logPath}.lock`), false);
    });
  });

  it("alerts when a mirror serves verified revocations the primary does not, or different ones", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const mirror = "https://mirror.example.org";
      const cat = makeCatalog(100, FUTURE_EXP, 1);
      const revA = Buffer.from(JSON.stringify({ revoked: [] }), "utf8");
      const revB = Buffer.from(JSON.stringify({ revoked: ["x"] }), "utf8");
      const common = {
        [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v100", cat.sha256) },
        [`${primary}/releases/catalog-v100/catalog.json`]: { body: cat.body },
        [`${primary}/releases/catalog-v100/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        [`${mirror}/manifest.json`]: { body: makeManifest(mirror, "catalog-v100", cat.sha256) },
        [`${mirror}/releases/catalog-v100/catalog.json`]: { body: cat.body },
        [`${mirror}/releases/catalog-v100/catalog.json.sig`]: { body: kp.signV1(cat.body) },
        [`${mirror}/releases/catalog-v100/revocations.json`]: { body: revB },
        [`${mirror}/releases/catalog-v100/revocations.json.sig`]: { body: kp.signRev(revB) },
      };
      const noPrimaryRev = await runWitnessCheck({
        primaryUrl: primary,
        mirrorUrls: [mirror],
        logPath: join(dir, "a.jsonl"),
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch(common),
      });
      assert.ok(noPrimaryRev.alerts.some((a) => a.code === "MIRROR_DIVERGENCE" && a.severity === "critical"));

      const differing = await runWitnessCheck({
        primaryUrl: primary,
        mirrorUrls: [mirror],
        logPath: join(dir, "b.jsonl"),
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          ...common,
          [`${primary}/releases/catalog-v100/revocations.json`]: { body: revA },
          [`${primary}/releases/catalog-v100/revocations.json.sig`]: { body: kp.signRev(revA) },
        }),
      });
      assert.ok(differing.alerts.some((a) => a.code === "MIRROR_DIVERGENCE" && a.message.includes("differs")));
      assert.equal(differing.entry.revocations_sha256, sha256Hex(revA));
    });
  });
  it("treats unverifiable primary revocations as divergence when a mirror verified its own", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const mirror = "https://mirror.example.org";
      const cat = makeCatalog(100, FUTURE_EXP, 1);
      const rev = Buffer.from(JSON.stringify({ revoked: [] }), "utf8");
      const r = await runWitnessCheck({
        primaryUrl: primary,
        mirrorUrls: [mirror],
        logPath: join(dir, "a.jsonl"),
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
        fetchImpl: createMockFetch({
          [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v100", cat.sha256) },
          [`${primary}/releases/catalog-v100/catalog.json`]: { body: cat.body },
          [`${primary}/releases/catalog-v100/catalog.json.sig`]: { body: kp.signV1(cat.body) },
          [`${primary}/releases/catalog-v100/revocations.json`]: { body: rev },
          [`${primary}/releases/catalog-v100/revocations.json.sig`]: { body: "00".repeat(64) },
          [`${mirror}/manifest.json`]: { body: makeManifest(mirror, "catalog-v100", cat.sha256) },
          [`${mirror}/releases/catalog-v100/catalog.json`]: { body: cat.body },
          [`${mirror}/releases/catalog-v100/catalog.json.sig`]: { body: kp.signV1(cat.body) },
          [`${mirror}/releases/catalog-v100/revocations.json`]: { body: rev },
          [`${mirror}/releases/catalog-v100/revocations.json.sig`]: { body: kp.signRev(rev) },
        }),
      });
      assert.ok(r.alerts.some((a) => a.code === "MIRROR_DIVERGENCE" && a.severity === "critical"));
    });
  });

  it("dispatches the webhook when the existing log fails verification or the lock cannot be acquired", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const hook = {
        webhookUrl: "https://alerts.example.org/hook",
        lookupFn: async () => [{ address: "93.184.216.34", family: 4 }],
        primaryUrl: primary,
        trustedPublicKeyHex: kp.pubHex,
        nowMs: NOW_MS,
      };
      const badLog = join(dir, "bad.jsonl");
      writeFileSync(badLog, "not json\n");
      const hooks1: Array<{ url: string; body: unknown }> = [];
      await assert.rejects(
        runWitnessCheck({ ...hook, logPath: badLog, fetchImpl: createMockFetch({}, hooks1) }),
        /integrity verification/,
      );
      assert.equal(hooks1.length, 1);
      assert.ok(JSON.stringify(hooks1[0].body).includes("LOG_INTEGRITY_FAILURE"));

      const lockedLog = join(dir, "locked.jsonl");
      writeFileSync(`${lockedLog}.lock`, JSON.stringify({ pid: process.ppid, nonce: "other", started_at: "x" }));
      const hooks2: Array<{ url: string; body: unknown }> = [];
      await assert.rejects(
        runWitnessCheck({ ...hook, logPath: lockedLog, fetchImpl: createMockFetch({}, hooks2) }),
        WitnessLogIntegrityError,
      );
      assert.equal(hooks2.length, 1);
      assert.ok(JSON.stringify(hooks2[0].body).includes("LOG_INTEGRITY_FAILURE"));
    });
  });

  it("classifies empty/unparsable, own-pid-foreign-nonce and dead-pid locks as stale only when appropriate", async () => {
    await withTempDir(async (dir) => {
      const old = new Date(Date.now() - 60_000);
      const plantLock = (name: string, content: string, aged: boolean) => {
        const logPath = join(dir, `${name}.jsonl`);
        const lock = `${logPath}.lock`;
        writeFileSync(lock, content);
        if (aged) utimesSync(lock, old, old);
        return { lock, run: () => withWitnessLogLock(logPath, async () => undefined) };
      };

      await assert.rejects(plantLock("fresh-empty", "", false).run(), WitnessLogIntegrityError);
      for (const stale of [
        plantLock("old-empty", "", true),
        plantLock("old-unparsable", "{not json", true),
        plantLock("own-pid", JSON.stringify({ pid: process.pid, nonce: "not-ours", started_at: "x" }), false),
      ]) {
        await stale.run();
        assert.equal(existsSync(stale.lock), false);
      }
    });
  });

  it("keeps a recent lock from another host even when the pid matches or looks dead, and reclaims an old one", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jfi-witness-host-"));
    try {
      const logPath = join(dir, "log.jsonl");
      const lock = `${logPath}.lock`;
      for (const pid of [process.pid, 999999999]) {
        writeFileSync(lock, JSON.stringify({ pid, nonce: "other", started_at: "x", host: "another-container" }));
        await assert.rejects(withWitnessLogLock(logPath, async () => undefined), WitnessLogIntegrityError);
      }
      const old = new Date(Date.now() - 2 * 60 * 60_000);
      utimesSync(lock, old, old);
      await withWitnessLogLock(logPath, async () => undefined);
      assert.equal(existsSync(lock), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("only releases a lock that still holds its own token", async () => {
    await withTempDir(async (dir) => {
      const logPath = join(dir, "witness-log.jsonl");
      const lock = `${logPath}.lock`;
      const foreign = JSON.stringify({ pid: process.ppid, nonce: "someone-else", started_at: "x" });
      await withWitnessLogLock(logPath, async () => {
        writeFileSync(lock, foreign);
      });
      assert.equal(readFileSync(lock, "utf8"), foreign);
    });
  });

  it("alerts when the alias manifest catalog sha256 is missing or malformed", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const alias = "https://site.example.org/downloads/manifest.json";
      const cat = makeCatalog(100, FUTURE_EXP, 1);
      const url = `${primary}/releases/catalog-v100/catalog.json`;
      for (const [i, catalog] of [{ url }, { url, sha256: "not-a-hash" }].entries()) {
        const r = await runWitnessCheck({
          primaryUrl: primary,
          manifestAliasUrl: alias,
          logPath: join(dir, `${i}.jsonl`),
          trustedPublicKeyHex: kp.pubHex,
          nowMs: NOW_MS,
          fetchImpl: createMockFetch({
            [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v100", cat.sha256) },
            [url]: { body: cat.body },
            [`${url}.sig`]: { body: kp.signV1(cat.body) },
            [alias]: { body: JSON.stringify({ components: { catalog } }) },
          }),
        });
        assert.deepEqual(
          r.alerts.map((a) => [a.code, a.severity, a.endpoint]),
          [["MANIFEST_ALIAS_PARITY_DRIFT", "critical", alias]],
        );
      }
    });
  });

  it("alerts critically on every check while previously verified revocations are withheld", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");
      const rev = Buffer.from(JSON.stringify({ revoked: [] }), "utf8");
      const run = (seq: number, revSig?: string, forged = false, revSigStatus = 200) => {
        const cat = makeCatalog(seq, FUTURE_EXP, 1);
        const base = `${primary}/releases/catalog-v${seq}`;
        return runWitnessCheck({
          primaryUrl: primary,
          logPath,
          trustedPublicKeyHex: kp.pubHex,
          nowMs: NOW_MS,
          fetchImpl: createMockFetch({
            [`${primary}/manifest.json`]: { body: makeManifest(primary, `catalog-v${seq}`, cat.sha256) },
            [`${base}/catalog.json`]: { body: cat.body },
            [`${base}/catalog.json.sig`]: { body: forged ? "00".repeat(64) : kp.signV1(cat.body) },
            ...(revSig
              ? { [`${base}/revocations.json`]: { body: rev }, [`${base}/revocations.json.sig`]: { body: revSig, status: revSigStatus } }
              : {}),
          }),
        });
      };
      const withheld = (r: Awaited<ReturnType<typeof run>>) =>
        r.alerts.filter((a) => a.code === "REVOCATIONS_WITHHELD").map((a) => a.severity);

      // Neither a forged catalog nor an unverifiable revocation list establishes a baseline.
      await run(1, kp.signRev(rev), true);
      await run(1, "00".repeat(64));
      await run(1, kp.signRev(rev), false, 503);
      assert.deepEqual(withheld(await run(1)), []);

      await run(2, kp.signRev(rev));
      assert.deepEqual(withheld(await run(3)), ["critical"]);
      assert.deepEqual(withheld(await run(3)), ["critical"]);
      assert.deepEqual(withheld(await run(4, kp.signRev(rev))), []);
      assert.equal(verifyWitnessLogChain(logPath).valid, true);
    });
  });

  it("warns once when pointer.json disappears and warns when it is unreachable, accepting older log entries", async () => {
    await withTempDir(async (dir) => {
      const kp = makeKeypair();
      const primary = "https://updates.example.org";
      const logPath = join(dir, "witness-log.jsonl");
      const cat = makeCatalog(100, FUTURE_EXP, 1);
      const base = `${primary}/releases/catalog-v100`;
      const ptrUrl = `${primary}/catalog/current/pointer.json`;
      const ptr = Buffer.from(JSON.stringify({ catalog_base_url: base, sequence: 100, expires_at: FUTURE_EXP }), "utf8");
      const routes = {
        [`${primary}/manifest.json`]: { body: makeManifest(primary, "catalog-v100", cat.sha256) },
        [`${base}/catalog.json`]: { body: cat.body },
        [`${base}/catalog.json.sig`]: { body: kp.signV1(cat.body) },
      };
      const without = createMockFetch(routes);
      const withPtr = createMockFetch({ ...routes, [ptrUrl]: { body: ptr }, [`${ptrUrl}.sig`]: { body: kp.signPtr(ptr) } });
      const failing = (message: string) =>
        (async (input: string | URL | Request, init?: RequestInit) => {
          if (String(input) === ptrUrl) throw new TypeError(message);
          return without(input, init);
        }) as typeof fetch;
      const run = async (fetchImpl: typeof fetch) => {
        const r = await runWitnessCheck({
          primaryUrl: primary, logPath, trustedPublicKeyHex: kp.pubHex, nowMs: NOW_MS, fetchImpl,
        });
        return { has: r.entry.has_pointer, alerts: r.alerts.map((a) => `${a.severity}:${a.code}`) };
      };

      // An entry written before `has_pointer` existed.
      appendWitnessLogEntry(logPath, { nextSeq: 1, prevHash: "0".repeat(64) }, {
        checked_at: "2026-12-23T11:00:00.000Z",
        primary_url: primary,
        trusted_public_key_hex: kp.pubHex,
        catalog_sequence: 100,
        catalog_sha256: cat.sha256,
        mirrors: [],
        alerts: [],
      });
      assert.deepEqual(await run(without), { has: false, alerts: [] });
      assert.deepEqual(await run(withPtr), { has: true, alerts: [] });
      for (const message of ["fetch failed", "This operation was aborted", "terminated"]) {
        assert.deepEqual(await run(failing(message)), { has: undefined, alerts: ["warning:ENDPOINT_UNREACHABLE"] });
      }
      assert.deepEqual(await run(without), { has: false, alerts: ["warning:POINTER_WITHHELD"] });
      assert.deepEqual(await run(without), { has: false, alerts: [] });
      assert.equal(verifyWitnessLogChain(logPath).valid, true);
    });
  });

  it("watch rejects intervals that are non-numeric or overflow the timer", async () => {
    await withTempDir(async (dir) => {
      const args = (interval: string) => [
        CLI, "watch", "--primary", "http://127.0.0.1:1", "--allow-insecure-localhost",
        "--log", join(dir, "witness-log.jsonl"), "--interval-seconds", interval,
      ];
      for (const bad of ["2147484", "Infinity", "abc", "60s", "0"]) {
        const res = spawnSync(process.execPath, args(bad), { encoding: "utf8", timeout: 5_000 });
        assert.equal(res.status, 1, `interval ${bad}`);
        assert.match(res.stderr, /Invalid interval-seconds/);
      }
      const ok = spawn(process.execPath, args("2147483"), { stdio: ["ignore", "pipe", "ignore"] });
      const exited = once(ok, "exit");
      try {
        await once(ok.stdout, "data", { signal: AbortSignal.timeout(5_000) });
      } finally {
        ok.kill("SIGKILL");
        await exited;
      }
    });
  });
});
