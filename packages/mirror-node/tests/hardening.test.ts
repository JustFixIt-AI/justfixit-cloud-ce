import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { createServer, type Server } from "node:http";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CATALOG_SIG_DOMAIN_V1,
  MANIFEST_SIG_DOMAIN_V1,
  POINTER_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  checkMirrorHealth,
  createMirrorServer,
  sha256Hex,
  syncMirrorOnce,
} from "../dist/index.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const PKG_ID = "com.example.dns.flush";
const pkgBytes = Buffer.from(`{"jfx_version":"1.0","package_id":"${PKG_ID}"}`, "utf8");

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  return {
    pubKeyHex: spki.subarray(spki.length - 32).toString("hex"),
    sig: (domain: Buffer, payload: Buffer) =>
      sign(null, Buffer.concat([domain, payload]), privateKey).toString("hex"),
  };
}

async function listen(server: Server): Promise<string> {
  await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
  return `http://127.0.0.1:${addr.port}`;
}

async function close(server: Server): Promise<void> {
  await new Promise<void>((res, rej) => server.close((err) => (err ? rej(err) : res())));
}

interface UpstreamState {
  seq: number;
  expiresAt: string;
  withRevocations: boolean;
  revocations: { sequence?: number; revoked_content_hashes: string[] };
  withSigV2: boolean;
  pointer: "none" | "http500" | "malformed" | "signed";
  pointerSeq: unknown;
  pointerBaseUrl?: unknown;
  packages: boolean;
  manifestSig: "none" | "valid" | "invalid";
  manifestCatalog: Record<string, unknown>;
  manifestTop?: Record<string, unknown>;
  manifestRaw?: string;
}

function startUpstream(kp: ReturnType<typeof keypair>, st: UpstreamState): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    const dir = `catalog-v2026.12.23.${st.seq}`;
    const hash = `sha256:${sha256Hex(pkgBytes)}`;
    const catalog = Buffer.from(
      JSON.stringify({
        version: 1,
        sequence: st.seq,
        expires_at: st.expiresAt,
        packages: st.packages ? { [PKG_ID]: { latest: "1.0.0", versions: { "1.0.0": { hash } } } } : {},
      }),
    );
    const revocations = Buffer.from(JSON.stringify({ schema_version: 1, ...st.revocations, revoked_packages: [] }));
    const send = (code: number, body: Buffer | string = "") => {
      res.writeHead(code);
      res.end(body);
    };
    const pointerObj: Record<string, unknown> = {
      sequence: st.pointerSeq,
      expires_at: "2099-01-01T00:00:00Z",
    };
    if (st.pointerBaseUrl === undefined) {
      pointerObj.catalog_base_url = `https://updates.justfixit.ai/releases/${dir}`;
    } else if (st.pointerBaseUrl !== null) {
      pointerObj.catalog_base_url = st.pointerBaseUrl;
    }
    const pointerBody = Buffer.from(JSON.stringify(pointerObj));
    if (path === "/catalog/current/pointer.json") {
      if (st.pointer === "signed") return send(200, pointerBody);
      if (st.pointer === "http500") return send(500);
      if (st.pointer === "malformed") return send(200, "{not json");
      return send(404);
    }
    if (path === "/catalog/current/pointer.json.sig") {
      if (st.pointer === "signed") return send(200, kp.sig(POINTER_SIG_DOMAIN_V1, pointerBody));
      return st.pointer === "malformed" ? send(200, kp.sig(POINTER_SIG_DOMAIN_V1, Buffer.from("{not json"))) : send(404);
    }
    const manifest = Buffer.from(
      st.manifestRaw ??
        JSON.stringify({
          ...st.manifestTop,
          components: {
            catalog: {
              url: `https://updates.justfixit.ai/releases/${dir}/catalog.json`,
              sha256: sha256Hex(catalog),
              ...st.manifestCatalog,
            },
          },
        }),
    );
    if (path === "/manifest.json") return send(200, manifest);
    if (path === "/manifest.json.sig" && st.manifestSig !== "none") {
      return send(200, st.manifestSig === "valid" ? kp.sig(MANIFEST_SIG_DOMAIN_V1, manifest) : "0".repeat(128));
    }
    if (path === `/releases/${dir}/catalog.json`) return send(200, catalog);
    if (path === `/releases/${dir}/catalog.json.sig`) return send(200, kp.sig(CATALOG_SIG_DOMAIN_V1, catalog));
    if (path === `/releases/${dir}/catalog.json.sig.v2` && st.withSigV2) return send(200, '{"v":2}');
    if (path === `/releases/${dir}/revocations.json` && st.withRevocations) return send(200, revocations);
    if (path === `/releases/${dir}/revocations.json.sig` && st.withRevocations) {
      return send(200, kp.sig(REVOCATIONS_SIG_DOMAIN_V1, revocations));
    }
    if (path === `/releases/${dir}/packages/${PKG_ID}/1.0.0.jfx`) return send(200, pkgBytes);
    return send(404);
  });
  return listen(server).then((url) => ({ server, url }));
}

const baseState = (): UpstreamState => ({
  seq: 1,
  expiresAt: "2099-01-01T00:00:00Z",
  withRevocations: true,
  revocations: { sequence: 1, revoked_content_hashes: [] },
  withSigV2: true,
  pointer: "none",
  pointerSeq: 1,
  packages: true,
  manifestSig: "none",
  manifestCatalog: {},
});

const MANIFEST_PATHS = ["/manifest.json", "/manifest.json.sig"];
const NEVER_MANIFEST_PATHS = [
  "/catalog/current/manifest.json",
  "/catalog/current/manifest.json.sig",
  "/releases/catalog-v2026.12.23.1/manifest.json",
  "/releases/catalog-v2026.12.23.1/manifest.json.sig",
];

async function assertStatuses(url: string, paths: string[], expected: number): Promise<void> {
  for (const path of paths) {
    for (const method of ["GET", "HEAD"]) {
      assert.equal((await fetch(`${url}${path}`, { method })).status, expected, `${method} ${path}`);
    }
  }
}

/** Promotion swaps a directory symlink, which the README documents as POSIX-only. */
const posixOnly = { skip: process.platform === "win32" };

test("pointer errors other than 404 fail closed and keep the previous snapshot", async () => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-ptr-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 1);
    st.seq = 2;
    st.pointer = "http500";
    await assert.rejects(() => syncMirrorOnce(opts), /HTTP 500/);
    st.pointer = "malformed";
    await assert.rejects(() => syncMirrorOnce(opts), SyntaxError);
    st.pointer = "none";
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 2);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("optional sidecars absent upstream are removed from the new generation; current swaps atomically via symlink", async () => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-sidecar-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  let mirror: Server | null = null;
  try {
    await syncMirrorOnce(opts);
    const current = join(dataDir, "catalog", "current");
    assert.equal(lstatSync(current).isSymbolicLink(), true);
    assert.equal(existsSync(join(current, "revocations.json")), true);
    assert.equal(existsSync(join(current, "catalog.json.sig.v2")), true);

    st.seq = 2;
    st.withSigV2 = false;
    await syncMirrorOnce(opts);
    assert.equal(existsSync(join(current, "revocations.json")), true);
    assert.equal(existsSync(join(current, "catalog.json.sig.v2")), false);
    assert.equal(readdirSync(join(dataDir, "catalog", "generations")).length, 1);

    mirror = createMirrorServer({ dataDir });
    const mirrorUrl = await listen(mirror);
    assert.equal((await fetch(`${mirrorUrl}/revocations.json`)).status, 200);
    assert.equal((await fetch(`${mirrorUrl}/catalog.json.sig.v2`)).status, 404);
  } finally {
    if (mirror) await close(mirror);
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("corrupt mirror-status.json refuses to reset the anti-rollback watermark", async () => {
  const kp = keypair();
  const { server, url } = await startUpstream(kp, baseState());
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-corrupt-"));
  try {
    writeFileSync(join(dataDir, "mirror-status.json"), "{truncated");
    await assert.rejects(
      () => syncMirrorOnce({ upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true }),
      /anti-rollback watermark/,
    );
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("/health returns 503 once the active catalog has expired", async () => {
  const kp = keypair();
  const st = baseState();
  st.expiresAt = "2021-01-01T00:00:00Z";
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-health-"));
  let mirror: Server | null = null;
  try {
    await syncMirrorOnce({
      upstreamBaseUrl: url,
      dataDir,
      trustedPublicKeyHex: kp.pubKeyHex,
      allowInsecureLocalhost: true,
      nowMs: Date.parse("2020-06-01T00:00:00Z"),
    });
    mirror = createMirrorServer({ dataDir });
    const mirrorUrl = await listen(mirror);
    assert.equal((await fetch(`${mirrorUrl}/health`)).status, 503);
  } finally {
    if (mirror) await close(mirror);
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("checkMirrorHealth rejects oversized bodies and empty catalogs", async () => {
  const kp = keypair();
  const huge = createServer((_req, res) => {
    res.writeHead(200);
    const chunk = Buffer.alloc(1024 * 1024, 0x41);
    let sent = 0;
    const pump = () => {
      while (sent < 40) {
        sent += 1;
        if (!res.write(chunk)) return void res.once("drain", pump);
      }
      res.end();
    };
    pump();
  });
  const hugeUrl = await listen(huge);
  const st = baseState();
  st.packages = false;
  const { server: emptyUp, url: emptyUrl } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-empty-"));
  let mirror: Server | null = null;
  try {
    const big = await checkMirrorHealth({ url: hugeUrl, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true });
    assert.equal(big.ok, false);
    assert.match(big.errors.join(";"), /exceeds/);

    await syncMirrorOnce({ upstreamBaseUrl: emptyUrl, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true });
    mirror = createMirrorServer({ dataDir });
    const mirrorUrl = await listen(mirror);
    const empty = await checkMirrorHealth({ url: mirrorUrl, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true });
    assert.equal(empty.ok, false);
    assert.match(empty.errors.join(";"), /zero packages/);
  } finally {
    if (mirror) await close(mirror);
    huge.closeAllConnections();
    await close(huge);
    await close(emptyUp);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a validly signed but older, altered or unsequenced revocation list cannot replace the served one", async () => {
  const kp = keypair();
  const st = baseState();
  st.revocations = { sequence: 5, revoked_content_hashes: ["sha256:aa", "sha256:bb"] };
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-revrollback-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  const served = () => JSON.parse(readFileSync(join(dataDir, "catalog", "current", "revocations.json"), "utf8"));
  try {
    await syncMirrorOnce(opts);
    st.seq = 2;
    st.revocations = { sequence: 4, revoked_content_hashes: [] };
    await assert.rejects(() => syncMirrorOnce(opts), /rollback rejected/);
    st.revocations = { sequence: 5, revoked_content_hashes: [] };
    await assert.rejects(() => syncMirrorOnce(opts), /without a new sequence/);
    st.revocations = { revoked_content_hashes: [] };
    await assert.rejects(() => syncMirrorOnce(opts), /missing revocations sequence/);
    assert.equal(served().sequence, 5);
    assert.equal(served().revoked_content_hashes.length, 2);

    st.revocations = { sequence: 6, revoked_content_hashes: ["sha256:aa", "sha256:bb", "sha256:cc"] };
    await syncMirrorOnce(opts);
    assert.equal(served().sequence, 6);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("revocations dropped upstream are rejected once a snapshot had them (revocation-bypass guard)", async () => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-revdrop-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    const first = await syncMirrorOnce(opts);
    assert.equal(first.has_revocations, true);
    st.seq = 2;
    st.withRevocations = false;
    await assert.rejects(() => syncMirrorOnce(opts), /revocations/i);
    assert.equal(existsSync(join(dataDir, "catalog", "current", "revocations.json")), true);
    assert.equal(JSON.parse(readFileSync(join(dataDir, "mirror-status.json"), "utf8")).catalog_sequence, 1);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("catalog sequence is bound to the verified pointer sequence", async () => {
  const kp = keypair();
  const st = baseState();
  st.pointer = "signed";
  st.seq = 2;
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-ptrseq-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    st.pointerSeq = 5;
    await assert.rejects(() => syncMirrorOnce(opts), /pointer sequence/i);
    st.pointerSeq = 1;
    await assert.rejects(() => syncMirrorOnce(opts), /does not match the verified pointer sequence/i);
    st.pointerSeq = "7";
    await assert.rejects(() => syncMirrorOnce(opts), /invalid sequence/i);
    st.pointerSeq = 2;
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 2);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a validly signed catalog with the same sequence but different content is rejected", async () => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-equivocation-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  const servedSha = () => sha256Hex(readFileSync(join(dataDir, "catalog", "current", "catalog.json")));
  try {
    const first = await syncMirrorOnce(opts);
    assert.equal((await syncMirrorOnce(opts)).catalog_sha256, first.catalog_sha256);

    st.packages = false;
    await assert.rejects(() => syncMirrorOnce(opts), /Catalog changed without a new sequence/);
    assert.equal(servedSha(), first.catalog_sha256);

    st.seq = 2;
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 2);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("serve rejects sync intervals that are non-numeric or overflow the timer", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-interval-"));
  const args = (interval: string) => [
    CLI, "serve", "--port", "0", "--data-dir", dataDir, "--upstream", "http://127.0.0.1:1",
    "--allow-insecure-localhost", "--sync-interval-seconds", interval,
  ];
  try {
    for (const bad of ["2147484", "abc", "60s", "-5", "1.5", ""]) {
      const res = spawnSync(process.execPath, args(bad), { encoding: "utf8", timeout: 5_000 });
      assert.equal(res.status, 1, `interval ${JSON.stringify(bad)}: ${res.stdout}`);
      assert.match(res.stderr, /Invalid sync-interval-seconds/);
    }
    const ok = spawn(process.execPath, args("2147483"), { stdio: ["ignore", "pipe", "ignore"] });
    try {
      const [line] = await once(ok.stdout, "data", { signal: AbortSignal.timeout(5_000) });
      assert.match(String(line), /listening/);
    } finally {
      ok.kill("SIGKILL");
    }
  } finally {
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a validly signed but older pointer is rejected even when the catalog sequence is current", async () => {
  const kp = keypair();
  const st: UpstreamState = { ...baseState(), seq: 5, pointer: "signed", pointerSeq: 5 };
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-ptr-rollback-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 5);
    st.pointerSeq = 4;
    await assert.rejects(() => syncMirrorOnce(opts), /pointer rollback rejected/i);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("an unsigned manifest is never served but a signed pointer and catalog still sync", posixOnly, async (t) => {
  const kp = keypair();
  const st = baseState();
  st.pointer = "signed";
  st.manifestSig = "valid";
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-unsigned-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  const warn = t.mock.method(console, "warn", () => {});
  const mirror = createMirrorServer({ dataDir });
  try {
    await syncMirrorOnce(opts);
    const mirrorUrl = await listen(mirror);
    await assertStatuses(mirrorUrl, MANIFEST_PATHS, 200);
    await assertStatuses(mirrorUrl, NEVER_MANIFEST_PATHS, 404);
    assert.equal(warn.mock.callCount(), 0);

    st.seq = 5;
    st.pointerSeq = 5;
    st.manifestSig = "none";
    st.manifestCatalog = { url: "https://evil.example/releases/catalog-v9/catalog.json", sha256: "f".repeat(64) };
    const status = await syncMirrorOnce(opts);
    assert.equal(status.catalog_sequence, 5);
    assert.equal(status.active_catalog_dir, "catalog-v2026.12.23.5");
    assert.match(String(warn.mock.calls[0]?.arguments[0]), /manifest\.json.*will not be served/);
    assert.equal(existsSync(join(dataDir, "catalog", "current", "manifest.json")), false);
    await assertStatuses(mirrorUrl, [...MANIFEST_PATHS, ...NEVER_MANIFEST_PATHS], 404);

    st.manifestRaw = "{not json";
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 5);
    const report = await checkMirrorHealth({ url: mirrorUrl, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true });
    assert.equal(report.ok, true, report.errors.join("; "));
  } finally {
    await close(mirror);
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("an unsigned manifest may only be a discovery hint", posixOnly, async (t) => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-hint-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  const warn = t.mock.method(console, "warn", () => {});
  try {
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 1);
    assert.equal(warn.mock.callCount(), 1);
    assert.equal(existsSync(join(dataDir, "catalog", "current", "manifest.json")), false);
    st.manifestCatalog = { sha256: "f".repeat(64) };
    await assert.rejects(() => syncMirrorOnce(opts), /SHA-256 mismatch vs manifest/);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a badly signed manifest, or a signed one that disagrees with the catalog, fails closed", posixOnly, async () => {
  const kp = keypair();
  const st = baseState();
  st.manifestSig = "valid";
  st.manifestCatalog = { sequence: 1 };
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-disagree-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  const manifestPath = join(dataDir, "catalog", "current", "manifest.json");
  try {
    await syncMirrorOnce(opts);
    const kept = readFileSync(manifestPath);
    st.seq = 2;
    st.pointerSeq = 2;
    for (const pointer of ["signed", "none"] as const) {
      st.pointer = pointer;
      st.manifestSig = "invalid";
      st.manifestCatalog = {};
      await assert.rejects(() => syncMirrorOnce(opts), /manifest\.json Ed25519 signature verification FAILED/);

      st.manifestSig = "valid";
      const cases: Array<[Record<string, unknown>, RegExp]> = [
        [{ sha256: undefined }, /sha256/],
        [{ sha256: "placeholder-dev-mode" }, /sha256/],
        [{ sha256: "f".repeat(64) }, /sha-?256/i],
        [{ sequence: 1 }, /sequence/],
        [{ sequence: "2" }, /sequence/],
        [{ url: undefined }, /url|discover/],
        [{ url: "http://updates.justfixit.ai/releases/catalog-v2026.12.23.2/catalog.json" }, /url/],
        [{ url: "https://updates.justfixit.ai/releases/catalog-v2026.12.23.2/packages/evil" }, /url/],
      ];
      if (pointer === "signed") {
        cases.push([{ url: "https://updates.justfixit.ai/releases/catalog-v9/catalog.json" }, /directory/]);
      }
      for (const [override, message] of cases) {
        st.manifestCatalog = override;
        await assert.rejects(() => syncMirrorOnce(opts), message, `${pointer} ${JSON.stringify(override)}`);
      }
    }
    assert.deepEqual(readFileSync(manifestPath), kept);
    assert.equal(JSON.parse(readFileSync(join(dataDir, "mirror-status.json"), "utf8")).catalog_sequence, 1);

    st.manifestCatalog = { sequence: 2 };
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 2);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("an expired or rolled back signed manifest fails closed, and the watermark survives an unsigned one", posixOnly, async (t) => {
  const kp = keypair();
  const st = baseState();
  st.pointer = "signed";
  st.manifestSig = "valid";
  st.manifestTop = { sequence: 7, expires_at: "2099-01-01T00:00:00Z" };
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-replay-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  t.mock.method(console, "warn", () => {});
  const assertRejected = async () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ sequence: 8, expires_at: "2020-01-01T00:00:00Z" }, /manifest\.json expired/],
      [{ sequence: 8, expires_at: null }, /manifest\.json expired/],
      [{ sequence: 6 }, /manifest\.json rollback/],
      [{}, /manifest\.json rollback/],
      [{ sequence: 0 }, /manifest\.json has an invalid sequence/],
      [{ sequence: "8" }, /manifest\.json has an invalid sequence/],
    ];
    for (const [top, message] of cases) {
      st.manifestTop = top;
      await assert.rejects(() => syncMirrorOnce(opts), message, JSON.stringify(top));
    }
  };
  try {
    assert.equal((await syncMirrorOnce(opts)).manifest_sequence, 7);
    await assertRejected();

    st.manifestSig = "none";
    const unsigned = await syncMirrorOnce(opts);
    assert.equal(unsigned.manifest_sha256, undefined);
    assert.equal(unsigned.manifest_sequence, 7);
    st.manifestSig = "valid";
    await assertRejected();

    st.manifestTop = { sequence: 8, expires_at: "2099-01-01T00:00:00Z" };
    assert.equal((await syncMirrorOnce(opts)).manifest_sequence, 8);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("a manifest stored by an older mirror version is not served after a restart", async () => {
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-legacy-"));
  const current = join(dataDir, "catalog", "current");
  const manifest = Buffer.from('{"components":{}}');
  mkdirSync(current, { recursive: true });
  writeFileSync(join(current, "manifest.json"), manifest);
  writeFileSync(join(current, "manifest.json.sig"), "opaque");
  const writeStatus = (extra: object) =>
    writeFileSync(
      join(dataDir, "mirror-status.json"),
      JSON.stringify({ active_catalog_dir: "catalog-v2026.12.23.1", catalog_sequence: 1, ...extra }),
    );
  writeStatus({});
  const mirror = createMirrorServer({ dataDir });
  try {
    const mirrorUrl = await listen(mirror);
    await assertStatuses(mirrorUrl, [...MANIFEST_PATHS, ...NEVER_MANIFEST_PATHS], 404);
    writeStatus({ manifest_sha256: "f".repeat(64) });
    await assertStatuses(mirrorUrl, MANIFEST_PATHS, 404);
    writeStatus({ manifest_sha256: sha256Hex(manifest) });
    await assertStatuses(mirrorUrl, MANIFEST_PATHS, 200);
  } finally {
    await close(mirror);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("checkMirrorHealth rejects a mirror that serves an unverified or mismatched manifest", async () => {
  const kp = keypair();
  const hash = `sha256:${sha256Hex(pkgBytes)}`;
  const catalog = Buffer.from(
    JSON.stringify({
      version: 1,
      sequence: 1,
      expires_at: "2099-01-01T00:00:00Z",
      packages: { [PKG_ID]: { latest: "1.0.0", versions: { "1.0.0": { hash } } } },
    }),
  );
  const manifestFor = (sha256: string, top: object = {}) =>
    Buffer.from(
      JSON.stringify({
        ...top,
        components: { catalog: { url: "https://updates.justfixit.ai/releases/catalog-v1/catalog.json", sha256 } },
      }),
    );
  const files: Record<string, Buffer | string | undefined> = {
    "/catalog/current/catalog.json": catalog,
    "/catalog/current/catalog.json.sig": kp.sig(CATALOG_SIG_DOMAIN_V1, catalog),
    "/releases/catalog-v1/catalog.json": catalog,
    [`/packages/${PKG_ID}/1.0.0.jfx`]: pkgBytes,
    "/mirror-status.json": JSON.stringify({ active_catalog_dir: "catalog-v1" }),
  };
  const mirror = createServer((req, res) => {
    const body = files[req.url ?? "/"];
    res.writeHead(body === undefined ? 404 : 200);
    res.end(body);
  });
  const url = await listen(mirror);
  const check = () => checkMirrorHealth({ url, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true });
  const setManifest = (body: Buffer, sig?: string) => {
    files["/manifest.json"] = body;
    files["/manifest.json.sig"] = sig;
  };
  try {
    assert.equal((await check()).ok, true);

    const good = manifestFor(sha256Hex(catalog));
    setManifest(good);
    assert.match((await check()).errors.join(";"), /manifest\.json without a signature/);
    setManifest(good, "0".repeat(128));
    assert.match((await check()).errors.join(";"), /manifest\.json Ed25519/);
    const bad = manifestFor("f".repeat(64));
    setManifest(bad, kp.sig(MANIFEST_SIG_DOMAIN_V1, bad));
    assert.match((await check()).errors.join(";"), /sha256/);

    setManifest(good, kp.sig(MANIFEST_SIG_DOMAIN_V1, good));
    assert.equal((await check()).ok, true);
    files["/mirror-status.json"] = JSON.stringify({ active_catalog_dir: "catalog-v2" });
    assert.match((await check()).errors.join(";"), /directory/);

    files["/mirror-status.json"] = undefined;
    assert.equal((await check()).ok, true);
    files["/releases/catalog-v1/catalog.json"] = undefined;
    assert.match((await check()).errors.join(";"), /catalog-v1.*verified catalog/);
    files["/releases/catalog-v1/catalog.json"] = catalog;
    files["/mirror-status.json"] = JSON.stringify({ active_catalog_dir: "catalog-v1" });

    const expired = manifestFor(sha256Hex(catalog), { expires_at: "2020-01-01T00:00:00Z" });
    setManifest(expired, kp.sig(MANIFEST_SIG_DOMAIN_V1, expired));
    assert.match((await check()).errors.join(";"), /manifest\.json expired/);

    files["/manifest.json"] = undefined;
    files["/manifest.json.sig"] = undefined;
    for (const path of ["/catalog/current/manifest.json", "/releases/catalog-v1/manifest.json"]) {
      assert.equal((await check()).ok, true);
      files[path] = good;
      assert.ok((await check()).errors.includes(`Mirror serves ${path} without a signature`), path);
      files[path] = undefined;
    }
  } finally {
    await close(mirror);
  }
});

test("revocations rollback and equivocation are rejected via mirror-status watermark even if served file is missing", async () => {
  const kp = keypair();
  const st = baseState();
  st.revocations = { sequence: 5, revoked_content_hashes: ["sha256:aa", "sha256:bb"] };
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-revwatermark-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    const first = await syncMirrorOnce(opts);
    assert.equal(first.revocations_sequence, 5);
    assert.match(first.revocations_sha256 ?? "", /^[0-9a-f]{64}$/);

    // Simulate losing catalog/current (symlink + generation) while mirror-status.json survives.
    rmSync(join(dataDir, "catalog"), { recursive: true, force: true });
    assert.equal(existsSync(join(dataDir, "catalog", "current", "revocations.json")), false);

    st.seq = 2;
    st.revocations = { sequence: 4, revoked_content_hashes: [] };
    await assert.rejects(() => syncMirrorOnce(opts), /Revocations rollback rejected.*< previous 5/);

    st.revocations = { sequence: 5, revoked_content_hashes: [] };
    await assert.rejects(() => syncMirrorOnce(opts), /Revocations changed without a new sequence \(5\)/);

    st.revocations = { sequence: 6, revoked_content_hashes: ["sha256:aa", "sha256:bb", "sha256:cc"] };
    const updated = await syncMirrorOnce(opts);
    assert.equal(updated.revocations_sequence, 6);
    assert.notEqual(updated.revocations_sha256, first.revocations_sha256);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("signed pointer missing or invalid catalog_base_url fails closed without falling back to manifest discovery", async () => {
  const kp = keypair();
  const st = baseState();
  st.pointer = "signed";
  st.seq = 2;
  st.pointerSeq = 2;
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-ptrurl-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    for (const bad of [null, "", "   ", 123, "https://updates.justfixit.ai/invalid"]) {
      st.pointerBaseUrl = bad;
      await assert.rejects(
        () => syncMirrorOnce(opts),
        /catalog_base_url|immutable catalog directory/i,
        `bad=${JSON.stringify(bad)}`,
      );
    }
    assert.equal(existsSync(join(dataDir, "mirror-status.json")), false);

    st.pointerBaseUrl = undefined;
    assert.equal((await syncMirrorOnce(opts)).catalog_sequence, 2);
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("readPreviousStatus rejects non-positive or non-integer catalog_sequence values", async () => {
  const kp = keypair();
  const st = baseState();
  const { server, url } = await startUpstream(kp, st);
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-badseq-"));
  const opts = { upstreamBaseUrl: url, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    for (const badSeq of [0, -1, 1.5, "1"]) {
      writeFileSync(
        join(dataDir, "mirror-status.json"),
        JSON.stringify({ active_catalog_dir: "catalog-v2026.12.23.1", catalog_sequence: badSeq }),
      );
      await assert.rejects(
        () => syncMirrorOnce(opts),
        /invalid catalog_sequence/i,
        `badSeq=${JSON.stringify(badSeq)}`,
      );
    }
  } finally {
    await close(server);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
