import { describe, it, expect, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  OutcomeAuditStore,
  buildFleetPolicyBundle,
  buildRevokedPackages,
  buildCloudCeOptionsFromEnv,
  createCloudCeServer,
  generateSigningKeypair,
  parseAdminActorsEnv,
  validateFleetCatalogUrl,
} from "../src/index.js";
import { runCatalogCli } from "../src/catalog-cli.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeSecret(): string {
  return randomBytes(32).toString("hex");
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("OSS-3 Small Business / Team Private Repair Hub", () => {
  it("persists actor-attributed audit outcomes across restarts, filters, and neutralizes CSV formula injection", async () => {
    const dataDir = makeTempDir("jfi-smb-audit-");
    const secret = makeSecret();
    const aliceKey = `jfx_alice_${randomBytes(12).toString("hex")}`;
    const bobKey = `jfx_bob_${randomBytes(12).toString("hex")}`;
    const primaryKey = `jfx_primary_${randomBytes(12).toString("hex")}`;

    // Server instance 1
    const s1 = createCloudCeServer({
      apiKey: primaryKey,
      apiKeys: { alice: aliceKey, bob: bobKey },
      adminActors: ["bob"],
      confirmationSecret: secret,
      dataDir,
    });
    await new Promise<void>((r) => s1.listen(0, "127.0.0.1", r));
    const addr1 = s1.address();
    if (!addr1 || typeof addr1 === "string") throw new Error("Expected TCP address");
    const base1 = `http://127.0.0.1:${addr1.port}`;

    try {
      const r1 = await fetch(`${base1}/api/v1/outcome`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${aliceKey}`,
        },
        body: JSON.stringify({
          execution_id: "exec-1",
          fix_id: "=HYPERLINK(\"https://evil.example\")",
          outcome: "success",
          health_delta: 20,
        }),
      });
      expect(r1.status).toBe(200);

      const r2 = await fetch(`${base1}/api/v1/outcome`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${bobKey}`,
        },
        body: JSON.stringify({
          execution_id: "exec-2",
          fix_id: "com.corp.spooler-reset",
          outcome: "rollback",
          health_delta: -5,
        }),
      });
      expect(r2.status).toBe(200);
    } finally {
      await new Promise<void>((r, j) => s1.close((e) => (e ? j(e) : r())));
    }

    // Server instance 2 reloads persisted outcomes.jsonl
    const s2 = createCloudCeServer({
      apiKey: primaryKey,
      apiKeys: { alice: aliceKey, bob: bobKey },
      adminActors: ["bob"],
      confirmationSecret: secret,
      dataDir,
    });
    await new Promise<void>((r) => s2.listen(0, "127.0.0.1", r));
    const addr2 = s2.address();
    if (!addr2 || typeof addr2 === "string") throw new Error("Expected TCP address");
    const base2 = `http://127.0.0.1:${addr2.port}`;

    try {
      const health = (await (await fetch(`${base2}/health`)).json()) as { audit_storage: string };
      expect(health.audit_storage).toBe("persistent");

      const filtered = (await (
        await fetch(`${base2}/api/v1/audit/outcomes?actor=actor:alice`, {
          headers: { Authorization: `Bearer ${aliceKey}` },
        })
      ).json()) as { total: number; outcomes: Array<{ actor: string; execution_id: string }> };
      expect(filtered.total).toBe(1);
      expect(filtered.outcomes[0].actor).toBe("actor:alice");
      expect(filtered.outcomes[0].execution_id).toBe("exec-1");

      // Non-admin actors cannot read other actors' records, and unfiltered reads are scoped to themselves.
      const forbidden = await fetch(`${base2}/api/v1/audit/outcomes?actor=actor:bob`, {
        headers: { Authorization: `Bearer ${aliceKey}` },
      });
      expect(forbidden.status).toBe(403);
      const scoped = (await (
        await fetch(`${base2}/api/v1/audit/outcomes`, { headers: { Authorization: `Bearer ${aliceKey}` } })
      ).json()) as { outcomes: Array<{ actor: string }> };
      expect(scoped.outcomes.every((o) => o.actor === "actor:alice")).toBe(true);

      const csvResp = await fetch(`${base2}/api/v1/audit/outcomes?format=csv`, {
        headers: { Authorization: `Bearer ${bobKey}` },
      });
      expect(csvResp.status).toBe(200);
      expect(csvResp.headers.get("content-type")).toContain("text/csv");
      const csvText = await csvResp.text();
      // Formula-triggering leading '=' MUST be prefixed with single quote
      expect(csvText).toContain("\"'=HYPERLINK");
      expect(csvText).toContain("com.corp.spooler-reset");

      // Invalid outcome filter is rejected
      expect(
        (
          await fetch(`${base2}/api/v1/audit/outcomes?outcome=bogus`, {
            headers: { Authorization: `Bearer ${primaryKey}` },
          })
        ).status,
      ).toBe(400);

      // Management console HTML escapes formula/HTML content
      const html = await (await fetch(`${base2}/`)).text();
      expect(html).not.toContain("actor:alice");
      expect(html).toContain("persistent (outcomes.jsonl)");
      expect(html).toContain("GET /api/v1/audit/outcomes?format=json|csv");
      // Unauthenticated console must not leak audit rows or actor identities
      expect(html).not.toContain("actor:alice");
      expect(html).not.toContain("com.corp.spooler-reset");
      expect(html).not.toContain("HYPERLINK");
    } finally {
      await new Promise<void>((r, j) => s2.close((e) => (e ? j(e) : r())));
    }
  });

  it.skipIf(process.platform === "win32")("refuses symlink outcomes.jsonl in OutcomeAuditStore", () => {
    const dir = makeTempDir("jfi-smb-sym-");
    const outside = join(makeTempDir("jfi-smb-out-"), "secret.jsonl");
    writeFileSync(outside, "", "utf8");
    symlinkSync(outside, join(dir, "outcomes.jsonl"));
    expect(() => new OutcomeAuditStore({ dataDir: dir })).toThrow(/symlink/i);
  });

  it("builds canary/revoked signed catalogs and generates HTTPS-only fleet-policy MDM bundles", () => {
    const keyDir = makeTempDir("jfi-smb-keys-");
    const catDir = makeTempDir("jfi-smb-cat-");
    const policyDir = makeTempDir("jfi-smb-pol-");
    const kp = generateSigningKeypair();
    const privPath = join(keyDir, "catalog-private.pem");
    writeFileSync(privPath, kp.privateKeyPem, "utf8");

    const sampleDir = resolve(__dirname, "../examples/sample-fixes");
    const out: string[] = [];
    const err: string[] = [];
    const buildCode = runCatalogCli(
      [
        "build",
        "--source",
        sampleDir,
        "--out",
        catDir,
        "--private-key",
        privPath,
        "--sequence",
        "7",
        "--ring",
        "canary",
        "--rollout-pct",
        "25",
        "--revoke",
        "com.corp.old@1.0.0",
      ],
      { stdout: (l) => out.push(l), stderr: (l) => err.push(l) },
    );
    expect(buildCode, err.join("\n")).toBe(0);

    const cat = JSON.parse(readFileSync(join(catDir, "catalog.json"), "utf8")) as {
      sequence: number;
      kill_switch?: { revoked_packages: Array<{ package_id: string; versions: string[]; reason: string }> };
      rollout?: { ring?: string; percentage?: number };
    };
    expect(cat.sequence).toBe(7);
    // Shape must match the agent's Rust serde schema (RevokedPackage / RolloutPolicy)
    expect(cat.kill_switch?.revoked_packages).toEqual([
      { package_id: "com.corp.old", versions: ["1.0.0"], reason: expect.any(String) },
    ]);
    expect(cat.rollout).toEqual({ ring: "canary", percentage: 25 });

    // fleet-policy CLI
    expect(() => validateFleetCatalogUrl("http://fixes.corp.local")).toThrow(/https/i);
    expect(() => validateFleetCatalogUrl("https://user:pass@fixes.corp.com")).toThrow(/credential/i);
    expect(validateFleetCatalogUrl("https://fixes.corp.com/catalog///")).toBe("https://fixes.corp.com/catalog");
    expect(validateFleetCatalogUrl("https://fixes.corp.com/")).toBe("https://fixes.corp.com");

    const bundle = buildFleetPolicyBundle({
      catalogUrl: "https://fixes.corp.com",
      publicKeyHex: kp.publicKeyHex,
      orgName: "Acme Corp IT",
    });
    expect(bundle.windowsPowerShell).toContain("JustFixItPolicy");
    expect(bundle.macosShell).toContain("/Library/Application Support/JustFixItPolicy");
    expect(bundle.linuxShell).toContain("/etc/justfixit");

    // The agent's CatalogPolicyConfig refuses unknown fields, so these are the only ones allowed
    expect(JSON.parse(bundle.catalogPolicyJson)).toEqual({
      self_hosted_catalog_url: "https://fixes.corp.com",
      self_hosted_public_key: kp.publicKeyHex,
    });
    for (const script of [bundle.windowsPowerShell, bundle.macosShell, bundle.linuxShell]) {
      expect(script).toContain(bundle.catalogPolicyJson.trimEnd());
      expect(script).not.toContain("schema_version");
    }

    const polErr: string[] = [];
    const polCode = runCatalogCli(
      [
        "fleet-policy",
        "--url",
        "https://fixes.corp.com",
        "--public-key",
        kp.publicKeyHex,
        "--org",
        "Acme Corp IT",
        "--out-dir",
        policyDir,
      ],
      { stdout: () => {}, stderr: (l) => polErr.push(l) },
    );
    expect(polCode, polErr.join("\n")).toBe(0);
    expect(existsSync(join(policyDir, "catalog-policy.json"))).toBe(true);
    expect(existsSync(join(policyDir, "install-policy-windows.ps1"))).toBe(true);
    expect(existsSync(join(policyDir, "install-policy-macos.sh"))).toBe(true);
    expect(existsSync(join(policyDir, "install-policy-linux.sh"))).toBe(true);
  });

  it("emits Rust-compatible rollout rings and rejects malformed revoke specs fail-closed", () => {
    expect(buildRevokedPackages(["com.corp.a@1.0.0", "com.corp.a@1.1.0", "com.corp.b@2.0.0-rc.1"])).toEqual([
      { package_id: "com.corp.a", versions: ["1.0.0", "1.1.0"], reason: expect.any(String) },
      { package_id: "com.corp.b", versions: ["2.0.0-rc.1"], reason: expect.any(String) },
    ]);
    for (const bad of ["com.corp.a", "com.corp.a@", "@1.0.0", "com.corp.a@latest", "../x@1.0.0"]) {
      expect(() => buildRevokedPackages([bad]), bad).toThrow(/Invalid revoke spec/);
    }

    const keyDir = makeTempDir("jfi-smb-ring-keys-");
    const kp = generateSigningKeypair();
    const privPath = join(keyDir, "catalog-private.pem");
    writeFileSync(privPath, kp.privateKeyPem, "utf8");
    const sampleDir = resolve(__dirname, "../examples/sample-fixes");
    for (const [flag, expected] of [
      ["early", "early_access"],
      ["general", "production"],
      ["early_access", "early_access"],
    ] as const) {
      const catDir = makeTempDir("jfi-smb-ring-cat-");
      const err: string[] = [];
      const code = runCatalogCli(
        ["build", "--source", sampleDir, "--out", catDir, "--private-key", privPath, "--ring", flag],
        { stdout: () => {}, stderr: (l) => err.push(l) },
      );
      expect(code, err.join("\n")).toBe(0);
      const cat = JSON.parse(readFileSync(join(catDir, "catalog.json"), "utf8")) as { rollout?: { ring?: string } };
      expect(cat.rollout?.ring).toBe(expected);
    }
    const badCode = runCatalogCli(
      ["build", "--source", sampleDir, "--out", makeTempDir("jfi-smb-ring-bad-"), "--private-key", privPath, "--revoke", "nonsense"],
      { stdout: () => {}, stderr: () => {} },
    );
    expect(badCode).not.toBe(0);
  });

  it("refuses audit export in anonymous mode", async () => {
    const s = createCloudCeServer({ allowAnonymous: true, confirmationSecret: makeSecret() });
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    const addr = s.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    try {
      const resp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/audit/outcomes`);
      expect(resp.status).toBe(403);
    } finally {
      await new Promise<void>((r, j) => s.close((e) => (e ? j(e) : r())));
    }
  });

  it("audit store: failed disk write leaves no phantom record; reload validates fields; tightens mode; rotates", () => {
    const dir = makeTempDir("jfi-smb-store-");
    const rec = (n: number, extra: Record<string, unknown> = {}) => ({
      execution_id: `e${n}`,
      fix_id: "f",
      outcome: "success" as const,
      health_delta: 1,
      recorded_at: "2026-12-24T00:00:00Z",
      ...extra,
    });

    // reload validation + pre-existing file mode tightening
    const file = join(dir, "outcomes.jsonl");
    writeFileSync(
      file,
      [JSON.stringify(rec(1)), JSON.stringify(rec(2, { actor: 123 })), JSON.stringify(rec(3, { execution_time_seconds: "x" }))].join("\n") + "\n",
      { mode: 0o644 },
    );
    chmodSync(file, 0o644);
    const loaded = new OutcomeAuditStore({ dataDir: dir });
    expect(loaded.size).toBe(1);
    if (process.platform !== "win32") {
      expect(statSync(file).mode & 0o777).toBe(0o600);
    }

    // failed disk write must not add an in-memory record
    const brokenDir = makeTempDir("jfi-smb-broken-");
    const broken = new OutcomeAuditStore({ dataDir: brokenDir });
    rmSync(join(brokenDir, "outcomes.jsonl"), { force: true });
    mkdirSync(join(brokenDir, "outcomes.jsonl"));
    expect(() => broken.append(rec(9))).toThrow();
    expect(broken.size).toBe(0);

    // rotation archives the FULL file instead of discarding history; window stays bounded
    const rotDir = makeTempDir("jfi-smb-rot-");
    const rot = new OutcomeAuditStore({ dataDir: rotDir, maxRecords: 3 });
    for (let i = 0; i < 20; i++) rot.append(rec(i, { actor: i % 2 ? "a" : "b" }));
    const files = readdirSync(rotDir);
    const archives = files.filter((f) => /^outcomes-.+\.jsonl$/.test(f));
    expect(archives.length).toBeGreaterThan(0);
    const seen = new Set<string>();
    for (const f of files.filter((n) => n.endsWith(".jsonl"))) {
      for (const line of readFileSync(join(rotDir, f), "utf8").split("\n").filter(Boolean)) {
        seen.add((JSON.parse(line) as { execution_id: string }).execution_id);
      }
      if (process.platform !== "win32") expect(statSync(join(rotDir, f)).mode & 0o777).toBe(0o600);
    }
    for (let i = 0; i < 20; i++) expect(seen.has(`e${i}`), `e${i}`).toBe(true);
    expect(rot.size).toBeLessThanOrEqual(3);
    expect(new OutcomeAuditStore({ dataDir: rotDir, maxRecords: 3 }).size).toBeLessThanOrEqual(3);
  });

  it("audit rotation is crash-safe: failure at any step loses no record, never fails the request, and restart recovers", () => {
    const rec = (n: number) => ({
      execution_id: `e${n}`,
      fix_id: "f",
      outcome: "success" as const,
      health_delta: 1,
      recorded_at: "2026-12-24T00:00:00Z",
    });
    const allIds = (dir: string) => {
      const ids = new Set<string>();
      for (const f of readdirSync(dir).filter((n) => /^outcomes.*\.jsonl$/.test(n))) {
        for (const line of readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean)) {
          ids.add((JSON.parse(line) as { execution_id: string }).execution_id);
        }
      }
      return ids;
    };
    for (const failAt of ["tmp-written", "archived"] as const) {
      const dir = makeTempDir(`jfi-smb-crash-${failAt}-`);
      const store = new OutcomeAuditStore({
        dataDir: dir,
        maxRecords: 3,
        rotateStepHook: (step) => {
          if (step === failAt) throw new Error(`simulated crash at ${step}`);
        },
      });
      // rotation triggers once diskLines > 6; failures must not throw out of append()
      for (let i = 0; i < 12; i++) expect(() => store.append(rec(i))).not.toThrow();
      const ids = allIds(dir);
      for (let i = 0; i < 12; i++) expect(ids.has(`e${i}`), `${failAt} e${i}`).toBe(true);
      expect(existsSync(join(dir, "outcomes.jsonl"))).toBe(true);
      expect(readdirSync(dir).filter((n) => n.includes(".tmp-"))).toEqual([]);
      // restart still loads from the intact live file
      expect(new OutcomeAuditStore({ dataDir: dir, maxRecords: 3 }).size).toBeGreaterThan(0);
    }

    // live file lost after the archive step (crash before rename): restart restores from newest archive
    const dir = makeTempDir("jfi-smb-recover-");
    const seed = new OutcomeAuditStore({ dataDir: dir, maxRecords: 3 });
    for (let i = 0; i < 4; i++) seed.append(rec(i));
    const live = join(dir, "outcomes.jsonl");
    writeFileSync(join(dir, "outcomes-2026-12-24T00-00-00-000Z-aaaaaaaa.jsonl"), readFileSync(live, "utf8"), { mode: 0o600 });
    writeFileSync(`${live}.tmp-deadbeef`, "partial", { mode: 0o600 });
    rmSync(live);
    const recovered = new OutcomeAuditStore({ dataDir: dir, maxRecords: 10 });
    expect(recovered.size).toBe(4);
    expect(existsSync(`${live}.tmp-deadbeef`)).toBe(false);
    // truncated (zero-length) live file is also recovered
    writeFileSync(live, "");
    expect(new OutcomeAuditStore({ dataDir: dir, maxRecords: 10 }).size).toBe(4);
  });

  it.skipIf(process.platform === "win32")("audit recovery ignores symlinked and foreign-named archives and falls back to the newest real one", () => {
    const line = (id: string) =>
      `${JSON.stringify({ execution_id: id, fix_id: "f", outcome: "success", health_delta: 1, recorded_at: "2026-12-24T00:00:00Z" })}\n`;
    const outside = join(makeTempDir("jfi-smb-outside-"), "planted.jsonl");
    writeFileSync(outside, line("planted"));

    const dir = makeTempDir("jfi-smb-symlink-archive-");
    writeFileSync(join(dir, "outcomes-2026-12-24T00-00-00-000Z-aaaaaaaa.jsonl"), line("genuine"));
    symlinkSync(outside, join(dir, "outcomes-2026-12-25T00-00-00-000Z-bbbbbbbb.jsonl"));
    writeFileSync(join(dir, "outcomes-zzz.jsonl"), line("foreign-name"));
    const store = new OutcomeAuditStore({ dataDir: dir, maxRecords: 10 });
    expect(store.query({}).map((r) => r.execution_id)).toEqual(["genuine"]);

    const onlyLink = makeTempDir("jfi-smb-only-symlink-");
    symlinkSync(outside, join(onlyLink, "outcomes-2026-12-25T00-00-00-000Z-bbbbbbbb.jsonl"));
    expect(new OutcomeAuditStore({ dataDir: onlyLink, maxRecords: 10 }).size).toBe(0);
  });

  it("a record appended after a crash-truncated last line survives the next restart", () => {
    const dir = makeTempDir("jfi-smb-partial-");
    const rec = (id: string) => ({ execution_id: id, fix_id: "f", outcome: "success" as const, health_delta: 1, recorded_at: "2026-12-24T00:00:00Z" });
    writeFileSync(join(dir, "outcomes.jsonl"), `${JSON.stringify(rec("first"))}\n{"execution_id":"tor`, { mode: 0o600 });
    new OutcomeAuditStore({ dataDir: dir, maxRecords: 10 }).append(rec("after-crash"));
    const ids = new OutcomeAuditStore({ dataDir: dir, maxRecords: 10 }).query({}).map((r) => r.execution_id).sort();
    expect(ids).toEqual(["after-crash", "first"]);
  });

  it("per-actor quota: one actor flooding cannot evict another actor's records; scope uses strict equality", () => {
    const store = new OutcomeAuditStore({ maxRecords: 10 });
    const rec = (n: number, actor: string) => ({
      execution_id: `e${n}`,
      fix_id: "f",
      outcome: "success" as const,
      health_delta: 1,
      recorded_at: "2026-12-24T00:00:00Z",
      actor,
    });
    for (let i = 0; i < 3; i++) store.append(rec(i, "actor:bob"));
    for (let i = 100; i < 160; i++) store.append(rec(i, "actor:alice"));
    expect(store.query({ restrictToActor: "actor:bob" }).map((r) => r.execution_id)).toEqual(["e0", "e1", "e2"]);
    expect(store.query({ restrictToActor: "actor:alice" }).length).toBeLessThanOrEqual(5);
    expect(store.size).toBeLessThanOrEqual(10);
    expect(store.query({ restrictToActor: "actor:bob " }).length).toBe(0);
    expect(store.query({ restrictToActor: "actor:bob", actor: "actor:alice" }).length).toBe(0);
  });

  it("export admin status comes from the matched key, not the resolver output; blank resolved actors are rejected", async () => {
    const aliceKey = `jfx_alice_${randomBytes(12).toString("hex")}`;
    const bobKey = `jfx_bob_${randomBytes(12).toString("hex")}`;
    const primaryKey = `jfx_primary_${randomBytes(12).toString("hex")}`;
    let aliceResolved = "actor:bob"; // spoofed resolver output naming an admin actor
    const s = createCloudCeServer({
      apiKey: primaryKey,
      apiKeys: { alice: aliceKey, bob: bobKey },
      confirmationSecret: makeSecret(),
      adminActors: ["bob"],
      resolveActor: (_req, def) =>
        def === "actor:alice" ? aliceResolved : def === "api-key:primary" ? "svc" : def,
    });
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    const addr = s.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const base = `http://127.0.0.1:${addr.port}`;
    const post = (key: string, id: string) =>
      fetch(`${base}/api/v1/outcome`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
        body: JSON.stringify({ execution_id: id, fix_id: "f", outcome: "success", health_delta: 1 }),
      });
    const ids = async (key: string) =>
      (
        (await (
          await fetch(`${base}/api/v1/audit/outcomes`, { headers: { Authorization: `Bearer ${key}` } })
        ).json()) as { outcomes: Array<{ execution_id: string }> }
      ).outcomes
        .map((o) => o.execution_id)
        .sort();
    try {
      expect((await post(primaryKey, "p1")).status).toBe(200);
      expect((await post(bobKey, "b1")).status).toBe(200);
      expect((await post(aliceKey, "a1")).status).toBe(200);
      // alice's resolver output names an admin actor, but her key is not an admin key
      expect(await ids(aliceKey)).not.toContain("p1");
      expect(await ids(primaryKey)).toEqual(["p1"]);
      expect(await ids(bobKey)).toEqual(["a1", "b1", "p1"]);

      aliceResolved = "   ";
      expect((await post(aliceKey, "a2")).status).toBe(403);
    } finally {
      await new Promise<void>((r, j) => s.close((e) => (e ? j(e) : r())));
    }
  });

  it("CSV neutralizes formulas preceded by whitespace", () => {
    const csv = OutcomeAuditStore.toCsv([
      { execution_id: " =cmd|x", fix_id: "f", outcome: "success", health_delta: 1, recorded_at: "t" },
    ]);
    expect(csv).toContain("' =cmd|x");
  });

  it("fleet-policy refuses catalog URLs and keys the agent would refuse", () => {
    for (const bad of [
      "https://fixes.corp.com/a%2eb",
      "https://fixes.corp.com/a%5Cb",
      "https://fixes.corp.com/a%00b",
      "https://my_host.corp.com",
      "https://fixes.corp.com./x",
      "https://fixes.corp.com:0",
      `https://fixes.corp.com/${"a".repeat(2048)}`,
    ]) {
      expect(() => validateFleetCatalogUrl(bad), bad).toThrow(/fleet catalog URL/i);
    }
    expect(validateFleetCatalogUrl("https://Fixes.Corp.com:443/x/?")).toBe("https://fixes.corp.com/x");
    expect(validateFleetCatalogUrl("https://fixes.corp.com\\x")).toBe("https://fixes.corp.com/x");

    const catalogUrl = "https://fixes.corp.com";
    expect(() => buildFleetPolicyBundle({ catalogUrl, publicKeyHex: "a".repeat(64) })).toThrow(/publicKeyHex/);
    // y = 2 is not on the Ed25519 curve
    expect(() => buildFleetPolicyBundle({ catalogUrl, publicKeyHex: `02${"0".repeat(62)}` })).toThrow(/publicKeyHex/);
    for (let i = 0; i < 20; i += 1) {
      const { publicKeyHex } = generateSigningKeypair();
      expect(() => buildFleetPolicyBundle({ catalogUrl, publicKeyHex })).not.toThrow();
    }
  });

  it("fleet installers write atomically via temp file, refuse symlinks, and do not corrupt quotes", () => {
    const bundle = buildFleetPolicyBundle({
      catalogUrl: "https://fixes.corp.com/o'brien",
      publicKeyHex: generateSigningKeypair().publicKeyHex,
    });
    expect(bundle.windowsPowerShell).toContain("o'brien");
    expect(bundle.windowsPowerShell).not.toContain("o''brien");
    expect(bundle.windowsPowerShell).toContain("ReparsePoint");
    const ps = bundle.windowsPowerShell;
    expect(ps).toContain('icacls $PolicyDir /L /setowner "*S-1-5-32-544"');
    expect(ps).toContain('icacls $PolicyDir /L /inheritance:r');
    // Windows PowerShell 5.1 `Set-Content -Encoding UTF8` writes a BOM the agent's parser rejects
    expect(ps).not.toMatch(/^\s*(Set-Content|Out-File|Add-Content)\b/m);
    expect(ps).toContain("[IO.File]::WriteAllText($Tmp, $Json, (New-Object Text.UTF8Encoding($false)))");
    expect(ps).not.toMatch(/^icacls (?!\$PolicyDir \/L )/m);
    expect(ps).not.toMatch(/New-Item[^\n]*-Force/);
    expect(ps).toContain("if (-not (Test-Path -LiteralPath $PolicyDir)) { New-Item -ItemType Directory -Path $PolicyDir | Out-Null }");
    // checks re-run after creation and before any icacls/Set-Acl (TOCTOU)
    const create = ps.indexOf("New-Item -ItemType Directory");
    const firstIcacls = ps.indexOf("icacls $PolicyDir");
    const firstSetAclCall = ps.indexOf("Set-ProtectedAcl $PolicyDir");
    const recheckReparse = ps.indexOf("Assert-NotReparsePoint $PolicyDir", create);
    const recheckOwner = ps.indexOf("Assert-TrustedOwner $PolicyDir", create);
    expect(recheckReparse).toBeGreaterThan(create);
    expect(recheckOwner).toBeGreaterThan(recheckReparse);
    expect(firstIcacls).toBeGreaterThan(recheckOwner);
    expect(firstSetAclCall).toBeGreaterThan(recheckOwner);
    expect(ps).toContain("Assert-TrustedOwner $PolicyDir");
    expect(ps).toContain("Assert-TrustedOwner $PolicyFile");
    expect(ps).toContain("SetAccessRuleProtection($true, $false)");
    expect(ps).toContain("Set-Acl -LiteralPath $Path -AclObject $Acl");
    expect((ps.match(/^icacls /gm) ?? []).length).toBe((ps.match(/\$LASTEXITCODE -ne 0/g) ?? []).length);
    expect(bundle.windowsPowerShell).toMatch(/Move-Item -LiteralPath \$Tmp -Destination \$PolicyFile/);
    expect(bundle.windowsPowerShell).not.toMatch(/Set-Content -Path \$PolicyFile/);
    expect(bundle.windowsPowerShell.indexOf("icacls")).toBeLessThan(bundle.windowsPowerShell.indexOf("Set-Content"));
    for (const sh of [bundle.macosShell, bundle.linuxShell]) {
      expect(sh).toContain('mktemp "$POLICY_DIR/.catalog-policy.XXXXXX"');
      expect(sh).toContain('mv -f "$TMP_FILE" "$POLICY_FILE"');
      expect(sh).toContain('[ ! -L "$POLICY_FILE" ]');
      expect(sh).not.toContain('cat > "$POLICY_FILE"');
    }
  });
});

describe("audit store file cap", () => {
  it("trims trailing slashes in linear time on hostile URLs", () => {
    const hostile = `https://fixes.corp.com/${"/".repeat(200_000)}x`;
    const started = Date.now();
    expect(() => validateFleetCatalogUrl(hostile)).toThrow(/exceeds 2048 characters/);
    expect(Date.now() - started).toBeLessThan(500);
  });

  it("rotates outcomes.jsonl instead of growing without bound", () => {
    const dir = mkdtempSync(join(tmpdir(), "audit-cap-"));
    try {
      const store = new OutcomeAuditStore({ dataDir: dir, maxFileBytes: 600 });
      for (let i = 0; i < 20; i += 1) {
        store.append({
          execution_id: `exec-${i}`,
          fix_id: "com.example.fix",
          outcome: "success",
          health_delta: 1,
          recorded_at: new Date(1_700_000_000_000 + i).toISOString(),
        } as never);
      }
      expect(statSync(join(dir, "outcomes.jsonl")).size).toBeLessThanOrEqual(600);
      expect(readdirSync(dir).some((f) => /^outcomes-.+\.jsonl$/.test(f))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("CLOUD_CE_ADMIN_ACTORS & strict Ed25519 torsion rejection", () => {
  it("parses CLOUD_CE_ADMIN_ACTORS from CSV or JSON and enforces per-actor apiKeys", () => {
    expect(parseAdminActorsEnv("bob, alice , bob")).toEqual(["bob", "alice"]);
    expect(parseAdminActorsEnv('["bob","carol"]')).toEqual(["bob", "carol"]);
    expect(() => parseAdminActorsEnv("bob,")).toThrow(/empty actor/);
    expect(() => parseAdminActorsEnv("[123]")).toThrow(/non-empty actor/);

    const opts = buildCloudCeOptionsFromEnv({
      CLOUD_CE_API_KEYS_JSON: JSON.stringify({ alice: "test_alice_key_1234", bob: "test_bob_key_1234" }),
      CLOUD_CE_ADMIN_ACTORS: "bob",
      CLOUD_CE_CONFIRMATION_SECRET: makeSecret(),
    });
    expect(opts.adminActors).toEqual(["bob"]);
    expect(() =>
      createCloudCeServer(
        buildCloudCeOptionsFromEnv({
          CLOUD_CE_API_KEY: "test_primary_key_1234",
          CLOUD_CE_ADMIN_ACTORS: "bob",
          CLOUD_CE_CONFIRMATION_SECRET: makeSecret(),
        }),
      ),
    ).toThrow(/adminActors requires per-actor apiKeys/);
  });

  it("rejects Ed25519 identity, small-order torsion, and non-canonical y>=p keys while accepting valid keys", () => {
    const weakOrInvalidKeys = [
      // Identity (0, 1)
      "0100000000000000000000000000000000000000000000000000000000000000",
      // Order 2 (0, -1)
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      // Order 4
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000080",
      // Order 8
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      // Non-canonical y = p + 5 (y >= p)
      "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for (const key of weakOrInvalidKeys) {
      expect(
        () => buildFleetPolicyBundle({ catalogUrl: "https://hub.example.com/cat", publicKeyHex: key }),
        `expected rejection for ${key}`,
      ).toThrow(/placeholder or not a valid Ed25519/);
    }
    const valid = generateSigningKeypair().publicKeyHex;
    expect(buildFleetPolicyBundle({ catalogUrl: "https://hub.example.com/cat", publicKeyHex: valid }).catalogPolicyJson).toContain(valid);
  });
});
