import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  chmodSync,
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
import {
  CATALOG_SIG_DOMAIN_V1,
  CATALOG_SIG_DOMAIN_V2,
  OFFICIAL_PUBLIC_KEY_HEX,
  POINTER_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  runWitnessCheck,
  sha256Hex,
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
});
