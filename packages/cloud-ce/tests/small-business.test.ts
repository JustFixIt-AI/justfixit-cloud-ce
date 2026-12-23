import { describe, it, expect, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  OutcomeAuditStore,
  buildFleetPolicyBundle,
  createCloudCeServer,
  generateSigningKeypair,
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

    // Server instance 1
    const s1 = createCloudCeServer({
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

      // Management console HTML escapes formula/HTML content
      const html = await (await fetch(`${base2}/`)).text();
      expect(html).not.toContain("actor:alice");
      expect(html).toContain("persistent (outcomes.jsonl)");
      expect(html).toContain("GET /api/v1/audit/outcomes?format=json|csv");
    } finally {
      await new Promise<void>((r, j) => s2.close((e) => (e ? j(e) : r())));
    }
  });

  it("refuses symlink outcomes.jsonl in OutcomeAuditStore", () => {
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
      kill_switch?: { revoked_packages: string[] };
      rollout?: { ring?: string; rollout_pct?: number };
    };
    expect(cat.sequence).toBe(7);
    expect(cat.kill_switch?.revoked_packages).toEqual(["com.corp.old@1.0.0"]);
    expect(cat.rollout).toEqual({ ring: "canary", rollout_pct: 25 });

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
});

describe("audit store file cap", () => {
  it("trims trailing slashes in linear time on hostile URLs", () => {
    const hostile = `https://fixes.corp.com/${"/".repeat(200_000)}x`;
    const started = Date.now();
    validateFleetCatalogUrl(hostile);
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
      expect(readdirSync(dir).some((f) => f.startsWith("outcomes.jsonl."))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
