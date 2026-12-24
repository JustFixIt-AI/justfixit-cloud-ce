import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { once } from "node:events";
import { createServer, type Server } from "node:http";
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CATALOG_SIG_DOMAIN_V1,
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
  packages: boolean;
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
    const pointerBody = Buffer.from(
      JSON.stringify({
        catalog_base_url: `https://updates.justfixit.ai/releases/${dir}`,
        sequence: st.pointerSeq,
        expires_at: "2099-01-01T00:00:00Z",
      }),
    );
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
    if (path === "/manifest.json") {
      return send(
        200,
        JSON.stringify({
          components: {
            catalog: {
              url: `https://updates.justfixit.ai/releases/${dir}/catalog.json`,
              sha256: sha256Hex(catalog),
            },
          },
        }),
      );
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
});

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
