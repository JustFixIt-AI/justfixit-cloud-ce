import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { AddressInfo } from "node:net";
import {
  buildSignedCatalog,
  createCloudCeServer,
  generateSigningKeypair,
  signArtifactBytes,
  validateOllamaUrl,
  verifyArtifactBytes,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeSampleJfx(dir: string) {
  const pkg = {
    jfx_version: "1.0",
    package_id: "com.example.dns.flush",
    version: "1.0.0",
    metadata: {
      name: "Flush DNS Cache",
      description: "Clears stale DNS entries when Wi-Fi or web pages fail to resolve",
      author: "community",
      platform: ["windows", "macos"],
      category: "network",
      risk_level: "low",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: ["dns", "network", "wifi"],
      tier: "community",
    },
    diagnostics: { detection_rules: ["dns failure"], applies_when: "ANY" },
    prerequisites: [],
    execution: { steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }] },
    rollback: { steps: [] },
    verification: { success_criteria: ["dns resolves"] },
  };
  writeFileSync(
    join(dir, "com.example.dns.flush.jfx"),
    `${JSON.stringify(pkg, null, 2)}\n`,
    "utf8",
  );
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

async function startServer(options: Parameters<typeof createCloudCeServer>[0]) {
  const server = createCloudCeServer(options);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

describe("catalog-tools (BYO Ed25519 signing & catalog builder)", () => {
  it("generates a valid Ed25519 keypair, signs, verifies, and rejects tampering", () => {
    const kp = generateSigningKeypair();
    expect(kp.publicKeyHex).toMatch(/^[0-9a-f]{64}$/);
    const payload = Buffer.from('{"version":1}', "utf8");
    const sig = signArtifactBytes(payload, kp.privateKeyPem);
    expect(sig).toMatch(/^[0-9a-f]{128}$/);
    expect(verifyArtifactBytes(payload, sig, kp.publicKeyHex)).toBe(true);
    expect(
      verifyArtifactBytes(Buffer.from('{"version":2}', "utf8"), sig, kp.publicKeyHex),
    ).toBe(false);
  });

  it("builds a signed catalog and rejects unsafe package_id traversal", () => {
    const src = makeTempDir("jfx-src-");
    const out = makeTempDir("jfx-out-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();

    const built = buildSignedCatalog(src, out, kp.privateKeyPem);
    expect(built.packageCount).toBe(1);
    expect(built.ed25519Sig).toMatch(/^[0-9a-f]{128}$/);
    expect(built.catalog.packages["com.example.dns.flush"]?.latest).toBe("1.0.0");

    const badSrc = makeTempDir("jfx-bad-");
    mkdirSync(badSrc, { recursive: true });
    writeFileSync(
      join(badSrc, "evil.jfx"),
      JSON.stringify({ package_id: "../escape", version: "1.0.0" }),
    );
    expect(() => buildSignedCatalog(badSrc, makeTempDir("jfx-bad-out-"))).toThrow(
      /Unsafe package_id/,
    );

    // Reject prototype-property package_id collisions (`constructor`)
    const protoSrc = makeTempDir("jfx-proto-");
    writeFileSync(
      join(protoSrc, "proto.jfx"),
      JSON.stringify({ package_id: "constructor", version: "1.0.0" }),
    );
    expect(() => buildSignedCatalog(protoSrc, makeTempDir("jfx-proto-out-"))).toThrow(
      /Unsafe package_id/,
    );

    // Ignore symlinked source files pointing outside sourceDir
    const outsideDir = makeTempDir("jfx-outside-");
    const outsideFile = join(outsideDir, "secret.jfx");
    writeFileSync(
      outsideFile,
      JSON.stringify({ package_id: "com.outside.leak", version: "1.0.0" }),
    );
    const symSrc = makeTempDir("jfx-sym-src-");
    symlinkSync(outsideFile, join(symSrc, "leak.jfx"));
    const symBuilt = buildSignedCatalog(symSrc, makeTempDir("jfx-sym-out-"));
    expect(symBuilt.packageCount).toBe(0);
  });

  it("blocks cloud metadata/link-local SSRF targets in validateOllamaUrl", () => {
    expect(validateOllamaUrl("http://127.0.0.1:11434")).toBe("http://127.0.0.1:11434");
    expect(() => validateOllamaUrl("http://169.254.169.254")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://metadata.google.internal")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://user:pass@127.0.0.1:11434")).toThrow(/credentials/);
    expect(() => validateOllamaUrl("file:///etc/passwd")).toThrow(/Unsupported/);
  });
});

describe("JustFixIt Cloud CE server", () => {
  it("fails closed on /api/v1/* when neither apiKey nor allowAnonymous is set", async () => {
    const srv = await startServer({});
    try {
      const health = await fetch(`${srv.baseUrl}/health`);
      expect(health.status).toBe(200);
      const search = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`);
      expect(search.status).toBe(503);
    } finally {
      await srv.close();
    }
  });

  it("enforces Bearer auth, serves ETag/304 signed catalog, blocks traversal, and runs diagnose -> getFix -> executeFix -> outcome", async () => {
    const src = makeTempDir("jfx-srv-src-");
    const cat = makeTempDir("jfx-srv-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    const apiKey = "test-api-key";
    const srv = await startServer({
      catalogDir: cat,
      apiKey,
      ollamaBaseUrl: "http://127.0.0.1:11434",
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({ response: "Try clearing GPU shader cache." }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )) as typeof fetch,
    });

    try {
      // Console HTML with strict CSP (no unsafe-inline, explicit form-action 'none')
      const home = await fetch(`${srv.baseUrl}/`);
      expect(home.status).toBe(200);
      const csp = home.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("form-action 'none'");
      expect(csp).not.toContain("unsafe-inline");
      expect(await home.text()).toContain("JustFixIt Cloud Community Edition");

      // Symlink planted inside catalog packages dir must NOT be served
      const outside = makeTempDir("jfx-sym-escape-");
      const secretFile = join(outside, "secret.jfx");
      writeFileSync(secretFile, '{"leaked":true}');
      mkdirSync(join(cat, "packages", "com.evil.sym"), { recursive: true });
      symlinkSync(secretFile, join(cat, "packages", "com.evil.sym", "1.0.0.jfx"));
      const symResp = await fetch(`${srv.baseUrl}/packages/com.evil.sym/1.0.0.jfx`);
      expect(symResp.status).toBe(404);

      // Malformed percent-encoding in /api/v1/fix/:problemId returns 400 (not 500)
      const badEnc = await fetch(`${srv.baseUrl}/api/v1/fix/%E0%A4%A`, {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      expect(badEnc.status).toBe(400);

      // Static catalog + ETag 304
      const catResp = await fetch(`${srv.baseUrl}/catalog.json`);
      expect(catResp.status).toBe(200);
      const catBytes = Buffer.from(await catResp.arrayBuffer());
      const etag = catResp.headers.get("etag");
      expect(etag).toBeTruthy();
      const cat304 = await fetch(`${srv.baseUrl}/catalog.json`, {
        headers: { "If-None-Match": etag! },
      });
      expect(cat304.status).toBe(304);

      // Detached Ed25519 signature at /catalog.json.sig (ADR-018, BUG-045)
      const sigResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(sigResp.status).toBe(200);
      expect(sigResp.headers.get("content-type")).toContain("text/plain");
      const sigEtag = sigResp.headers.get("etag");
      expect(sigEtag).toBeTruthy();
      const sigHex = (await sigResp.text()).trim();
      expect(sigHex).toMatch(/^[0-9a-f]{128}$/);
      expect(verifyArtifactBytes(catBytes, sigHex, kp.publicKeyHex)).toBe(true);
      const sig304 = await fetch(`${srv.baseUrl}/catalog.json.sig`, {
        headers: { "If-None-Match": sigEtag! },
      });
      expect(sig304.status).toBe(304);

      // Static package download + traversal rejection
      const pkgOk = await fetch(
        `${srv.baseUrl}/packages/com.example.dns.flush/1.0.0.jfx`,
      );
      expect(pkgOk.status).toBe(200);
      const pkgBad = await fetch(
        `${srv.baseUrl}/packages/..%2Fsecret/1.0.0.jfx`,
      );
      expect(pkgBad.status).toBe(400);

      // Unauthorized rejected
      const unauth = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`);
      expect(unauth.status).toBe(401);

      const authHeaders = {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      };

      // Search
      const searchResp = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`, {
        headers: authHeaders,
      });
      expect(searchResp.status).toBe(200);
      const searchJson = (await searchResp.json()) as { total: number };
      expect(searchJson.total).toBe(1);

      // Diagnose (catalog-first hit)
      const diagResp = await fetch(`${srv.baseUrl}/api/v1/diagnose`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          system_state: { os: { platform: "windows" }, symptoms: ["dns failure"] },
        }),
      });
      expect(diagResp.status).toBe(200);
      const diagJson = (await diagResp.json()) as { fix_package_id: string };
      expect(diagJson.fix_package_id).toBe("com.example.dns.flush");

      // Diagnose (catalog miss -> BYO Ollama fallback)
      const llmResp = await fetch(`${srv.baseUrl}/api/v1/diagnose`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          symptoms: ["strange shader flicker"],
          platform: "linux",
        }),
      });
      expect(llmResp.status).toBe(200);
      const llmJson = (await llmResp.json()) as {
        fix_package_id: string | null;
        diagnosis: string;
      };
      expect(llmJson.fix_package_id).toBeNull();
      expect(llmJson.diagnosis).toContain("GPU shader cache");

      // Get fix + single-use confirmation token
      const fixResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.dns.flush?agent_id=agent-1`,
        { headers: authHeaders },
      );
      expect(fixResp.status).toBe(200);
      const fixJson = (await fixResp.json()) as { confirmation_token: string };
      expect(fixJson.confirmation_token).toMatch(/^[0-9a-f]{64}$/);

      // Execute fix succeeds once
      const execResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          user_confirmed: true,
          agent_id: "agent-1",
          confirmation_token: fixJson.confirmation_token,
        }),
      });
      expect(execResp.status).toBe(200);
      const execJson = (await execResp.json()) as {
        execution_id: string;
        approved: boolean;
      };
      expect(execJson.approved).toBe(true);

      // Replaying the same confirmation token MUST fail closed (403)
      const replayResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          user_confirmed: true,
          agent_id: "agent-1",
          confirmation_token: fixJson.confirmation_token,
        }),
      });
      expect(replayResp.status).toBe(403);

      // Report outcome + summary
      const outResp = await fetch(`${srv.baseUrl}/api/v1/outcome`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          execution_id: execJson.execution_id,
          fix_id: "com.example.dns.flush",
          problem_id: "com.example.dns.flush",
          outcome: "success",
          health_delta: 20,
          execution_time_seconds: 4,
        }),
      });
      expect(outResp.status).toBe(200);

      const sumResp = await fetch(`${srv.baseUrl}/api/v1/outcomes/summary`, {
        headers: authHeaders,
      });
      expect(await sumResp.json()).toEqual({
        total: 1,
        counts: { success: 1, failure: 0, partial: 0, rollback: 0 },
      });
    } finally {
      await srv.close();
    }
  });

  it("returns 404 on GET /catalog.json.sig when absent or when symlinked outside catalogDir (BUG-045)", async () => {
    const src = makeTempDir("jfx-unsigned-src-");
    const cat = makeTempDir("jfx-unsigned-cat-");
    writeSampleJfx(src);
    // Build unsigned catalog (no catalog.json.sig written)
    buildSignedCatalog(src, cat);

    const srv = await startServer({ catalogDir: cat, allowAnonymous: true });
    try {
      const missingResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(missingResp.status).toBe(404);

      // Planting a symlink at catalog.json.sig pointing outside catalogDir must still fail closed (404)
      const outside = makeTempDir("jfx-sig-escape-");
      const secretSig = join(outside, "secret.sig");
      writeFileSync(secretSig, "aa".repeat(64), "utf8");
      symlinkSync(secretSig, join(cat, "catalog.json.sig"));

      const symlinkResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(symlinkResp.status).toBe(404);
    } finally {
      await srv.close();
    }
  });
});
