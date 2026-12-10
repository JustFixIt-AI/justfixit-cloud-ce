/**
 * Deterministic parity tests verifying `packages/sdk/javascript/README.md`
 * matches the actual exported API surface of `@justfixit/sdk` and that its
 * documented constructor and client workflow execute cleanly against a stub
 * (`BUG-061` / `justfixit-cloud-ce#15`).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as sdk from "../src/index.js";
import type { SystemState } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const readmePath = resolve(here, "../README.md");

describe("@justfixit/sdk README API parity (BUG-061 / justfixit-cloud-ce#15)", () => {
  const readme = readFileSync(readmePath, "utf8");
  let originalFetch: typeof globalThis.fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("documents only real exported symbols and omits removed/phantom APIs and stale text", () => {
    // Every documented runtime export must actually exist on @justfixit/sdk
    const documentedRuntimeExports = [
      "JustFixItClient",
      "HOSTED_DEFAULT_BASE_URL",
      "JustFixItError",
      "AuthError",
      "ValidationError",
      "NetworkError",
      "RateLimitError",
      "TimeoutError",
      "BaseIoTExecutionAgent",
      "IoTAgentError",
      "NetworkSshSnmpAgent",
      "PrinterIppMdnsAgent",
      "SmartHomePairingAgent",
      "MobileCompanionAgent",
      "createConsentTokenIssuer",
      "FileSnapshotStore",
      "InMemorySnapshotStore",
      "resolveAndPinLanHost",
      "isStrictPrivateLanIp",
    ] as const;

    for (const symbol of documentedRuntimeExports) {
      expect(readme, `README should document ${symbol}`).toContain(symbol);
      expect(
        Object.prototype.hasOwnProperty.call(sdk, symbol),
        `SDK must export ${symbol}`,
      ).toBe(true);
    }

    // Must not document phantom/nonexistent symbols, stale invite text, or unpublished npm install
    const forbiddenSnippets = [
      "AuthenticationError",
      "AuthorizationError",
      "NotFoundError",
      "ServerError",
      "searchAll",
      "schemas.SystemState",
      "source access is by invitation",
      "npm install @justfixit/sdk",
      "yarn add @justfixit/sdk",
      "pnpm add @justfixit/sdk",
      "apiKey:",
    ];
    for (const forbidden of forbiddenSnippets) {
      expect(readme, `README must not contain '${forbidden}'`).not.toContain(
        forbidden,
      );
    }
  });

  it("executes the documented JustFixItClient constructor and 5-step API workflow against a deterministic stub", async () => {
    const requests: Array<{ url: string; method: string; auth: string | null }> = [];
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      requests.push({ url, method, auth: headers.get("authorization") });

      const respond = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });

      if (url.includes("/api/v1/search")) {
        return respond({
          results: [
            {
              package_id: "com.example.dns.flush",
              version: "1.0.0",
              name: "Flush DNS Resolver Cache",
              description: "Clears stale DNS entries",
              tier: "community",
              trust_level: "bronze",
              score: 80,
              success_rate: 1.0,
              execution_count: 1,
              platform: ["windows"],
              category: "network",
              risk_level: "low",
            },
          ],
          total: 1,
          page: 1,
        });
      }
      if (url.endsWith("/api/v1/diagnose")) {
        return respond({
          problems: [
            {
              id: "com.example.dns.flush",
              category: "network",
              title: "Flush DNS Resolver Cache",
              description: "DNS resolution failing",
              confidence: 0.85,
              severity: "medium",
              related_errors: ["dns resolution failing"],
            },
          ],
        });
      }
      if (url.includes("/api/v1/fix/com.example.dns.flush")) {
        return respond({
          recommended: {
            jfx_version: "1.0",
            package_id: "com.example.dns.flush",
            version: "1.0.0",
            metadata: {
              name: "Flush DNS Resolver Cache",
              description: "Clears stale DNS entries",
              author: "justfixit-community",
              platform: ["windows"],
              category: "network",
              risk_level: "low",
              estimated_time_minutes: 1,
              requires_reboot: false,
              tags: ["dns"],
            },
            signatures: { content_hash: "sha384:placeholder" },
            diagnostics: { detection_rules: [], applies_when: "ANY" },
            prerequisites: [],
            execution: { steps: [] },
            rollback: { steps: [] },
            verification: { success_criteria: [] },
          },
          alternatives: [],
          risk_score: 0.15,
          confirmation_token: "v2.stub.token",
        });
      }
      if (url.endsWith("/api/v1/fix/execute")) {
        return respond({
          execution_id: "exec_stub01",
          approved: true,
          risk_score: 0.15,
        });
      }
      if (url.endsWith("/api/v1/outcome")) {
        return respond({ acknowledged: true });
      }
      return new Response("Not Found", { status: 404 });
    }) as typeof fetch;

    const client = new sdk.JustFixItClient({
      api_key: "jfx_readme_stub_key_1234",
      base_url: "http://127.0.0.1:8080",
      max_retries: 0,
    });
    expect(client.getBaseUrl()).toBe("http://127.0.0.1:8080");

    const searchResult = await client.search("dns", {
      platform: "windows",
      limit: 10,
      offset: 0,
    });
    expect(searchResult.total).toBe(1);

    const state: SystemState = {
      os: { platform: "windows", version: "11", arch: "x64" },
      hardware: { cpu: "x86_64", ram_gb: 16 },
      software: [],
      services: [{ name: "Dnscache", status: "running" }],
      processes: [],
      errors: [],
      network: { connected: true, adapters: [] },
      disk: [{ drive: "C:", total_gb: 512, free_gb: 120, filesystem: "NTFS" }],
      symptoms: ["dns resolution failing"],
    };
    const diagnosis = await client.diagnose(state);
    expect(diagnosis.problems).toHaveLength(1);

    const fix = await client.getFix(diagnosis.problems[0].id, {
      agent_id: "agent-001",
    });
    expect(fix.confirmation_token).toBe("v2.stub.token");

    const execution = await client.executeFix(
      fix.recommended.package_id,
      fix.recommended.version,
      true,
      {
        agent_id: "agent-001",
        confirmation_token: fix.confirmation_token,
      },
    );
    expect(execution.approved).toBe(true);

    const report = await client.reportOutcome(
      fix.recommended.package_id,
      "success",
      15,
      {
        execution_id: execution.execution_id,
        problem_id: diagnosis.problems[0].id,
        execution_time_seconds: 3,
      },
    );
    expect(report.acknowledged).toBe(true);
    expect(requests).toHaveLength(5);
    expect(requests.every((r) => r.auth === "Bearer jfx_readme_stub_key_1234")).toBe(true);
  });
});
