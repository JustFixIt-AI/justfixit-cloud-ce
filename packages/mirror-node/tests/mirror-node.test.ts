import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer, request as httpRequest, type Server } from "node:http";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CATALOG_SIG_DOMAIN_V1,
  CATALOG_SIG_DOMAIN_V2,
  POINTER_SIG_DOMAIN_V1,
  REVOCATIONS_SIG_DOMAIN_V1,
  checkMirrorHealth,
  createMirrorServer,
  isSafeCatalogDirName,
  isValidBaseUrl,
  sha256Hex,
  sha384Hex,
  syncMirrorOnce,
  verifyCatalogSignature,
  verifyPackageDigest,
  verifyPointerSignature,
  verifyRevocationsSignature,
} from "../dist/index.js";

function genKeypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubKeyHex = spki.subarray(spki.length - 32).toString("hex");
  return {
    pubKeyHex,
    signDomain(domain: Buffer, payload: Buffer): string {
      return sign(null, Buffer.concat([domain, payload]), privateKey).toString("hex");
    },
    signCatalogV2(payload: Buffer): string {
      const digest = createHash("sha384").update(payload).digest();
      return sign(null, Buffer.concat([CATALOG_SIG_DOMAIN_V2, digest]), privateKey).toString("hex");
    },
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

test("signature and digest verification helpers enforce domains and constant-time checks", () => {
  const kp = genKeypair();
  const body = Buffer.from('{"version":1}', "utf8");

  const sigV1 = kp.signDomain(CATALOG_SIG_DOMAIN_V1, body);
  const sigV2 = kp.signCatalogV2(body);
  const revSig = kp.signDomain(REVOCATIONS_SIG_DOMAIN_V1, body);
  const ptrSig = kp.signDomain(POINTER_SIG_DOMAIN_V1, body);

  assert.equal(verifyCatalogSignature(body, sigV1, kp.pubKeyHex), true);
  assert.equal(verifyCatalogSignature(body, sigV2, kp.pubKeyHex), true);
  assert.equal(verifyCatalogSignature(body, revSig, kp.pubKeyHex), false); // cross-domain rejected
  assert.equal(verifyCatalogSignature(Buffer.from("tampered"), sigV1, kp.pubKeyHex), false);

  assert.equal(verifyRevocationsSignature(body, revSig, kp.pubKeyHex), true);
  assert.equal(verifyRevocationsSignature(body, sigV1, kp.pubKeyHex), false);

  assert.equal(verifyPointerSignature(body, ptrSig, kp.pubKeyHex), true);
  assert.equal(verifyPointerSignature(body, sigV1, kp.pubKeyHex), false);

  assert.equal(verifyPackageDigest(body, `sha256:${sha256Hex(body)}`), true);
  assert.equal(verifyPackageDigest(body, `sha384:${sha384Hex(body)}`), true);
  assert.equal(verifyPackageDigest(body, `sha256:${"0".repeat(64)}`), false);
  assert.equal(verifyPackageDigest(body, `md5:${"0".repeat(32)}`), false);

  assert.equal(isSafeCatalogDirName("catalog-v2026.12.23.1535"), true);
  assert.equal(isSafeCatalogDirName("catalog-v2026.12.23b"), false);
  assert.equal(isSafeCatalogDirName("../evil"), false);
  assert.equal(isSafeCatalogDirName("catalog-v2026.10.03"), true);
  assert.equal(isSafeCatalogDirName("catalog-v1"), true);
  assert.equal(isSafeCatalogDirName("catalog-v1..2"), false);
  assert.equal(isSafeCatalogDirName("catalog-v1."), false);

  assert.equal(isValidBaseUrl("https://mirror.example.org"), true);
  assert.equal(isValidBaseUrl("http://mirror.example.org", true), false);
  assert.equal(isValidBaseUrl("http://127.0.0.1:8090", true), true);
  assert.equal(isValidBaseUrl("https://user:pass@mirror.example.org"), false);
  assert.equal(isValidBaseUrl("https://mirror.example.org?q=1"), false);
  assert.equal(isValidBaseUrl("https://mirror.example.org#frag"), false);
});

test("full E2E: mock upstream -> sync -> serve -> check -> rollback/expiry/tamper rejection preserves LKG", async () => {
  const kp = genKeypair();
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-e2e-"));
  const pkgBytes = Buffer.from('{"jfx_version":"1.0","package_id":"com.example.dns.flush"}', "utf8");
  const pkgHash = `sha256:${sha256Hex(pkgBytes)}`;

  const makeCatalog = (seq: number, expiresAt: string) => {
    const raw = Buffer.from(
      JSON.stringify({
        version: 1,
        updated_at: "2026-12-23T12:00:00Z",
        sequence: seq,
        expires_at: expiresAt,
        packages: {
          "com.example.dns.flush": {
            latest: "1.0.0",
            versions: {
              "1.0.0": { hash: pkgHash },
            },
          },
        },
      }),
      "utf8",
    );
    return { raw, sig: kp.signDomain(CATALOG_SIG_DOMAIN_V1, raw), sha: sha256Hex(raw) };
  };

  let activeCat = makeCatalog(10, "2028-01-01T00:00:00Z");
  let activeDir = "catalog-v2026.12.23.10";
  let servedPkg = pkgBytes;
  const revRaw = Buffer.from('{"schema_version":1,"sequence":1,"revoked_content_hashes":[],"revoked_packages":[]}', "utf8");
  const revSig = kp.signDomain(REVOCATIONS_SIG_DOMAIN_V1, revRaw);

  const upstream = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    if (path === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          components: {
            catalog: {
              version: activeDir.replace("catalog-v", ""),
              url: `https://updates.justfixit.ai/releases/${activeDir}/catalog.json`,
              sha256: activeCat.sha,
            },
          },
        }),
      );
      return;
    }
    if (path === `/releases/${activeDir}/catalog.json`) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(activeCat.raw);
      return;
    }
    if (path === `/releases/${activeDir}/catalog.json.sig`) {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(activeCat.sig);
      return;
    }
    if (path === `/releases/${activeDir}/revocations.json`) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(revRaw);
      return;
    }
    if (path === `/releases/${activeDir}/revocations.json.sig`) {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end(revSig);
      return;
    }
    if (path === `/releases/${activeDir}/packages/com.example.dns.flush/1.0.0.jfx`) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(servedPkg);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  const upstreamUrl = await listen(upstream);
  let mirrorServer: Server | null = null;
  try {
    // 1. Initial verified sync
    const st1 = await syncMirrorOnce({
      upstreamBaseUrl: upstreamUrl,
      dataDir,
      trustedPublicKeyHex: kp.pubKeyHex,
      allowInsecureLocalhost: true,
    });
    assert.equal(st1.catalog_sequence, 10);
    assert.equal(st1.package_count, 1);
    assert.equal(st1.packages_downloaded, 1);
    assert.equal(st1.packages_reused, 0);
    assert.equal(st1.has_revocations, true);

    // 2. Re-sync reuses verified package without re-downloading
    const st2 = await syncMirrorOnce({
      upstreamBaseUrl: upstreamUrl,
      dataDir,
      trustedPublicKeyHex: kp.pubKeyHex,
      allowInsecureLocalhost: true,
    });
    assert.equal(st2.packages_downloaded, 0);
    assert.equal(st2.packages_reused, 1);

    // 3. Serve & verify HTTP contract
    mirrorServer = createMirrorServer({ dataDir });
    const mirrorUrl = await listen(mirrorServer);

    const health = await fetch(`${mirrorUrl}/health`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).catalog_sequence, 10);

    // Root alias + ETag/304 + HEAD
    const catResp = await fetch(`${mirrorUrl}/catalog.json`);
    assert.equal(catResp.status, 200);
    assert.equal(catResp.headers.get("cache-control"), "public, max-age=60, must-revalidate");
    const etag = catResp.headers.get("etag") ?? "";
    assert.ok(etag.length > 4);
    assert.equal((await fetch(`${mirrorUrl}/catalog.json`, { headers: { "If-None-Match": etag } })).status, 304);
    assert.equal((await fetch(`${mirrorUrl}/catalog.json`, { method: "HEAD" })).status, 200);

    // Immutable release route
    const immResp = await fetch(`${mirrorUrl}/releases/${activeDir}/packages/com.example.dns.flush/1.0.0.jfx`);
    assert.equal(immResp.status, 200);
    assert.equal(immResp.headers.get("cache-control"), "public, max-age=86400, immutable");
    assert.deepEqual(Buffer.from(await immResp.arrayBuffer()), pkgBytes);

    // Method hardening + raw wire path traversal (%2e%2e) + symlink escape
    assert.equal((await fetch(`${mirrorUrl}/catalog.json`, { method: "POST" })).status, 405);
    const rawTraversalStatus = await new Promise<number>((res, rej) => {
      const parsed = new URL(mirrorUrl);
      const req = httpRequest(
        {
          hostname: parsed.hostname,
          port: parsed.port,
          path: "/releases/%2e%2e/etc/passwd",
          method: "GET",
        },
        (r) => {
          r.resume();
          res(r.statusCode ?? 0);
        },
      );
      req.on("error", rej);
      req.end();
    });
    assert.equal(rawTraversalStatus, 400);

    const outsideSecret = join(tmpdir(), `jfi-outside-${Date.now()}.txt`);
    writeFileSync(outsideSecret, "secret", "utf8");
    const linkTarget = join(dataDir, "catalog", "current", "freshness.json");
    symlinkSync(outsideSecret, linkTarget);
    try {
      assert.equal((await fetch(`${mirrorUrl}/catalog/current/freshness.json`)).status, 404);
    } finally {
      rmSync(outsideSecret, { force: true });
      rmSync(linkTarget, { force: true });
    }

    // Independent checkMirrorHealth passes
    const checkOk = await checkMirrorHealth({
      url: mirrorUrl,
      trustedPublicKeyHex: kp.pubKeyHex,
      allowInsecureLocalhost: true,
    });
    assert.equal(checkOk.ok, true, `Expected healthy mirror, got: ${checkOk.errors.join("; ")}`);
    assert.equal(checkOk.sample_package_checked, "com.example.dns.flush@1.0.0");

    // 4. Rollback (sequence 9 < 10) rejected & LKG preserved
    activeDir = "catalog-v2026.12.23.09";
    activeCat = makeCatalog(9, "2028-01-01T00:00:00Z");
    await assert.rejects(
      () =>
        syncMirrorOnce({
          upstreamBaseUrl: upstreamUrl,
          dataDir,
          trustedPublicKeyHex: kp.pubKeyHex,
          allowInsecureLocalhost: true,
        }),
      /rollback rejected/,
    );

    // 5. Expired catalog (sequence 11, past expires_at) rejected & LKG preserved
    activeDir = "catalog-v2026.12.23.11";
    activeCat = makeCatalog(11, "2020-01-01T00:00:00Z");
    await assert.rejects(
      () =>
        syncMirrorOnce({
          upstreamBaseUrl: upstreamUrl,
          dataDir,
          trustedPublicKeyHex: kp.pubKeyHex,
          allowInsecureLocalhost: true,
        }),
      /expired/,
    );

    // 6. Tampered package bytes (sequence 12) rejected & LKG preserved
    activeDir = "catalog-v2026.12.23.12";
    activeCat = makeCatalog(12, "2028-01-01T00:00:00Z");
    servedPkg = Buffer.from("TAMPERED", "utf8");
    await assert.rejects(
      () =>
        syncMirrorOnce({
          upstreamBaseUrl: upstreamUrl,
          dataDir,
          trustedPublicKeyHex: kp.pubKeyHex,
          allowInsecureLocalhost: true,
        }),
      /digest mismatch/,
    );

    // LKG snapshot (sequence 10) is completely untouched
    const statusAfterFailures = JSON.parse(readFileSync(join(dataDir, "mirror-status.json"), "utf8"));
    assert.equal(statusAfterFailures.catalog_sequence, 10);
  } finally {
    if (mirrorServer) await close(mirrorServer);
    await close(upstream);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("fail-closed: vanished revocations and same-sequence/different-hash catalogs are rejected", async () => {
  const kp = genKeypair();
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-failclosed-"));
  const makeCatalog = (seq: number, marker: string) => {
    const raw = Buffer.from(
      JSON.stringify({ version: 1, sequence: seq, expires_at: "2028-01-01T00:00:00Z", marker, packages: {} }),
      "utf8",
    );
    return { raw, sig: kp.signDomain(CATALOG_SIG_DOMAIN_V1, raw), sha: sha256Hex(raw) };
  };
  const revRaw = Buffer.from('{"sequence":1,"revoked":[]}', "utf8");
  const revSig = kp.signDomain(REVOCATIONS_SIG_DOMAIN_V1, revRaw);

  let cat = makeCatalog(10, "a");
  let dir = "catalog-v2026.12.23.10";
  let serveRevocations = true;

  const upstream = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    const send = (code: number, body?: Buffer | string) => {
      res.writeHead(code);
      res.end(body);
    };
    if (path === "/manifest.json") {
      return send(
        200,
        JSON.stringify({
          components: {
            catalog: { version: dir.replace("catalog-v", ""), url: `https://updates.justfixit.ai/releases/${dir}/catalog.json`, sha256: cat.sha },
          },
        }),
      );
    }
    if (path === `/releases/${dir}/catalog.json`) return send(200, cat.raw);
    if (path === `/releases/${dir}/catalog.json.sig`) return send(200, cat.sig);
    if (serveRevocations && path === `/releases/${dir}/revocations.json`) return send(200, revRaw);
    if (serveRevocations && path === `/releases/${dir}/revocations.json.sig`) return send(200, revSig);
    return send(404);
  });
  const upstreamUrl = await listen(upstream);
  const opts = { upstreamBaseUrl: upstreamUrl, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    const st1 = await syncMirrorOnce(opts);
    assert.equal(st1.has_revocations, true);

    // Same sequence, different catalog bytes: equivocation must be rejected.
    cat = makeCatalog(10, "b");
    await assert.rejects(() => syncMirrorOnce(opts), /equivocation/i);

    // Newer sequence but revocations vanished: must be rejected, not silently dropped.
    cat = makeCatalog(11, "c");
    dir = "catalog-v2026.12.23.11";
    serveRevocations = false;
    await assert.rejects(() => syncMirrorOnce(opts), /revocations\.json disappeared/);

    // Revocations present again: sync succeeds.
    serveRevocations = true;
    const st3 = await syncMirrorOnce(opts);
    assert.equal(st3.catalog_sequence, 11);
  } finally {
    await close(upstream);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test("fail-closed: a vanished pointer and a corrupt status file are rejected", async () => {
  const kp = genKeypair();
  const dataDir = mkdtempSync(join(tmpdir(), "jfi-mirror-pointer-"));
  const dir = "catalog-v2026.12.23.20";
  const catRaw = Buffer.from(
    JSON.stringify({ version: 1, sequence: 20, expires_at: "2028-01-01T00:00:00Z", packages: {} }),
    "utf8",
  );
  const catSig = kp.signDomain(CATALOG_SIG_DOMAIN_V1, catRaw);
  const ptrRaw = Buffer.from(
    JSON.stringify({ sequence: 20, expires_at: "2028-01-01T00:00:00Z", catalog_base_url: `https://updates.justfixit.ai/releases/${dir}` }),
    "utf8",
  );
  const ptrSig = kp.signDomain(POINTER_SIG_DOMAIN_V1, ptrRaw);
  let servePointer = true;
  const upstream = createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://localhost").pathname;
    const send = (code: number, body?: Buffer | string) => {
      res.writeHead(code);
      res.end(body);
    };
    if (servePointer && path === "/catalog/current/pointer.json") return send(200, ptrRaw);
    if (servePointer && path === "/catalog/current/pointer.json.sig") return send(200, ptrSig);
    if (path === `/releases/${dir}/catalog.json`) return send(200, catRaw);
    if (path === `/releases/${dir}/catalog.json.sig`) return send(200, catSig);
    return send(404);
  });
  const upstreamUrl = await listen(upstream);
  const opts = { upstreamBaseUrl: upstreamUrl, dataDir, trustedPublicKeyHex: kp.pubKeyHex, allowInsecureLocalhost: true };
  try {
    await syncMirrorOnce(opts);
    servePointer = false;
    await assert.rejects(() => syncMirrorOnce(opts), /pointer\.json disappeared/);
    // Legacy status file without has_pointer, but a pointer already on disk: still fail closed.
    const statusPath = join(dataDir, "mirror-status.json");
    const legacy = JSON.parse(readFileSync(statusPath, "utf8")) as Record<string, unknown>;
    delete legacy.has_pointer;
    writeFileSync(statusPath, JSON.stringify(legacy));
    await assert.rejects(() => syncMirrorOnce(opts), /pointer\.json disappeared/);
    servePointer = true;
    writeFileSync(join(dataDir, "mirror-status.json"), "{not json");
    await assert.rejects(() => syncMirrorOnce(opts), /mirror-status\.json is corrupt/);
  } finally {
    await close(upstream);
    rmSync(dataDir, { recursive: true, force: true });
  }
});
