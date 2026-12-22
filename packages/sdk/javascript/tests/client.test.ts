import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  JustFixItClient,
  AuthError,
  ValidationError,
  NetworkError,
  RateLimitError,
  TimeoutError,
} from "../src/index.js";
import type { SystemState, DiagnosisResult } from "../src/index.js";

// ─── Test helpers ───────────────────────────────────────────────

function mockFetch(
  response: { status: number; body?: unknown; headers?: Record<string, string> },
) {
  return vi.fn().mockResolvedValue({
    ok: response.status >= 200 && response.status < 300,
    status: response.status,
    statusText: response.status === 200 ? "OK" : "Error",
    headers: new Headers(response.headers ?? {}),
    json: () => Promise.resolve(response.body),
    text: () => Promise.resolve(JSON.stringify(response.body ?? "")),
  });
}

const sampleSystemState: SystemState = {
  os: { platform: "windows", version: "11", arch: "x64" },
  hardware: { cpu: "Intel i7", ram_gb: 16 },
  software: [{ name: "Office", version: "365" }],
  services: [{ name: "Spooler", status: "running" }],
  processes: [{ name: "explorer.exe", pid: 1234 }],
  errors: [
    {
      source: "EventLog",
      message: "Application crash",
      timestamp: "2024-01-01T00:00:00Z",
      severity: "error",
    },
  ],
  network: { connected: true, adapters: [] },
  disk: [{ drive: "C:", total_gb: 500, free_gb: 100, filesystem: "NTFS" }],
  symptoms: ["slow startup"],
};

const sampleDiagnosis: DiagnosisResult = {
  problems: [
    {
      id: "prob-001",
      category: "performance",
      title: "Slow startup",
      description: "Multiple startup programs detected",
      confidence: 0.85,
      severity: "medium",
      related_errors: [],
    },
  ],
  health_score: 72,
  timestamp: "2024-01-01T00:00:00Z",
};

function createClient(overrides?: Record<string, unknown>) {
  return new JustFixItClient({
    api_key: "jfx_test_key",
    base_url: "https://api.test.justfixit.ai",
    max_retries: 0,
    ...overrides,
  });
}

// ─── Tests ──────────────────────────────────────────────────────

describe("JustFixItClient", () => {
  let originalFetch: typeof globalThis.fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  // ── Constructor ──────────────────────────────────────────────

  describe("constructor", () => {
    const savedApiUrl = process.env.JUSTFIXIT_API_URL;

    beforeEach(() => {
      delete process.env.JUSTFIXIT_API_URL;
    });

    afterEach(() => {
      if (savedApiUrl === undefined) {
        delete process.env.JUSTFIXIT_API_URL;
      } else {
        process.env.JUSTFIXIT_API_URL = savedApiUrl;
      }
    });

    it("should throw AuthError if api_key is missing", () => {
      expect(
        () => new JustFixItClient({ api_key: "", base_url: "http://127.0.0.1:8080" }),
      ).toThrow(AuthError);
    });

    it("should fail closed with ValidationError when base_url and JUSTFIXIT_API_URL are unset and allowHostedDefault is not enabled", () => {
      expect(() => new JustFixItClient({ api_key: "jfx_key" })).toThrow(ValidationError);
      expect(() =>
        new JustFixItClient({ api_key: "jfx_key", base_url: "   " }),
      ).toThrow(ValidationError);
    });

    it("should reject unsupported non-http(s) base_url schemes", () => {
      expect(() =>
        new JustFixItClient({ api_key: "jfx_key", base_url: "file:///etc/passwd" }),
      ).toThrow(ValidationError);
      expect(() =>
        new JustFixItClient({ api_key: "jfx_key", base_url: "not-a-valid-url" }),
      ).toThrow(ValidationError);
    });

    it("should reject userinfo, query/fragment, hostless URLs, and metadata/link-local/unspecified hosts", () => {
      const badUrls = [
        "https://user:pass@api.example.com",
        "https://user@api.example.com",
        "https://api.example.com/v1?foo=bar",
        "https://api.example.com/v1?",
        "https://api.example.com/v1#section",
        "https://api.example.com/v1#",
        "http://:8080",
        "http://169.254.169.254",
        "http://169.254.10.20:8080",
        "http://metadata.google.internal",
        "http://metadata.goog",
        "http://metadata",
        "http://[fe80::1]:8080",
        "http://[febf::1]:8080",
        "http://[::ffff:169.254.169.254]",
        "http://[::ffff:a9fe:a9fe]",
        "http://0.0.0.0:8080",
        "http://[::]:8080",
      ];
      for (const bad of badUrls) {
        expect(
          () => new JustFixItClient({ api_key: "jfx_key", base_url: bad }),
          `expected ValidationError for ${bad}`,
        ).toThrow(ValidationError);
      }
    });

    it("should use explicit base_url or baseUrl verbatim (stripping trailing slashes)", () => {
      const c1 = new JustFixItClient({
        api_key: "jfx_key",
        base_url: "http://127.0.0.1:8080///",
      });
      expect(c1.getBaseUrl()).toBe("http://127.0.0.1:8080");

      const c2 = new JustFixItClient({
        api_key: "jfx_key",
        baseUrl: "https://ce.internal.example/custom/",
      });
      expect(c2.getBaseUrl()).toBe("https://ce.internal.example/custom");
    });

    it("should fall back to JUSTFIXIT_API_URL env var when base_url is omitted", () => {
      process.env.JUSTFIXIT_API_URL = "http://127.0.0.1:9090/";
      const client = new JustFixItClient({ api_key: "jfx_key" });
      expect(client.getBaseUrl()).toBe("http://127.0.0.1:9090");
    });

    it("should use hosted default only when allowHostedDefault / allow_hosted_default is explicitly true", () => {
      const c1 = new JustFixItClient({
        api_key: "jfx_key",
        allowHostedDefault: true,
      });
      expect(c1.getBaseUrl()).toBe("https://api.justfixit.ai");

      const c2 = new JustFixItClient({
        api_key: "jfx_key",
        allow_hosted_default: true,
      });
      expect(c2.getBaseUrl()).toBe("https://api.justfixit.ai");
    });
  });

  // ── diagnose ─────────────────────────────────────────────────

  describe("diagnose", () => {
    it("should POST system state and return DiagnosisResult", async () => {
      const mock = mockFetch({ status: 200, body: sampleDiagnosis });
      globalThis.fetch = mock;

      const client = createClient();
      const result = await client.diagnose(sampleSystemState);

      expect(result).toEqual(sampleDiagnosis);
      expect(mock).toHaveBeenCalledOnce();

      const [url, opts] = mock.mock.calls[0];
      expect(url).toBe("https://api.test.justfixit.ai/api/v1/diagnose");
      expect(opts.method).toBe("POST");
      expect(opts.headers["Authorization"]).toBe("Bearer jfx_test_key");
      const pkg = JSON.parse(
        readFileSync(new URL("../package.json", import.meta.url), "utf8"),
      ) as { version: string };
      expect(opts.headers["User-Agent"]).toBe(`@justfixit/sdk/${pkg.version}`);
      expect(JSON.parse(opts.body)).toEqual({ system_state: sampleSystemState });
    });
  });

  // ── getFix ───────────────────────────────────────────────────

  describe("getFix", () => {
    it("should GET /api/v1/fix/:problemId and return FixRecommendation", async () => {
      const fixRec = {
        recommended: { package_id: "pkg-001", version: "1.0.0" },
        alternatives: [],
        risk_score: 0.2,
        confirmation_token: "tok-123",
      };
      const mock = mockFetch({ status: 200, body: fixRec });
      globalThis.fetch = mock;

      const client = createClient();
      const result = await client.getFix("prob-001", {
        tier: "vendor",
        platform: "windows",
        agent_id: "agent-1",
      });

      expect(result).toEqual(fixRec);
      const [url, opts] = mock.mock.calls[0];
      expect(opts.method).toBe("GET");
      expect(url).toBe(
        "https://api.test.justfixit.ai/api/v1/fix/prob-001?tier=vendor&platform=windows&agent_id=agent-1",
      );
    });

    it("should omit query params when options are not provided", async () => {
      const mock = mockFetch({ status: 200, body: {} });
      globalThis.fetch = mock;

      const client = createClient();
      await client.getFix("prob-001");

      const [url, opts] = mock.mock.calls[0];
      expect(opts.method).toBe("GET");
      expect(url).toBe("https://api.test.justfixit.ai/api/v1/fix/prob-001");
    });
  });

  // ── executeFix ───────────────────────────────────────────────

  describe("executeFix", () => {
    it("should POST /api/v1/fix/execute with deterministic SHA-256 Idempotency-Key and return ExecutionResult", async () => {
      const execResult = {
        execution_id: "exec_12345678",
        approved: true,
        risk_score: 0.2,
      };
      const mock = mockFetch({ status: 200, body: execResult });
      globalThis.fetch = mock;

      const client = createClient();
      const result = await client.executeFix("pkg-001", "1.0.0", true, {
        agent_id: "agent-1",
        confirmation_token: "tok-123",
      });

      expect(result).toEqual(execResult);
      const [url, opts] = mock.mock.calls[0];
      expect(url).toBe("https://api.test.justfixit.ai/api/v1/fix/execute");
      expect(opts.method).toBe("POST");
      const expectedHash = createHash("sha256").update("tok-123").digest("hex");
      expect(opts.headers["Idempotency-Key"]).toBe(expectedHash);
      expect(opts.headers["Idempotency-Key"]).not.toContain("tok-123");
      const body = JSON.parse(opts.body);
      expect(body).toEqual({
        package_id: "pkg-001",
        version: "1.0.0",
        user_confirmed: true,
        agent_id: "agent-1",
        confirmation_token: "tok-123",
      });
    });

    it("generates a UUIDv4 Idempotency-Key fallback when confirmation_token is omitted", async () => {
      const mock = mockFetch({
        status: 200,
        body: { execution_id: "exec_1", approved: true, risk_score: 0.1 },
      });
      globalThis.fetch = mock;

      const client = createClient();
      await client.executeFix("pkg-001", "1.0.0", true);
      const [, opts] = mock.mock.calls[0];
      expect(opts.headers["Idempotency-Key"]).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
      );
    });

    it("NEVER retries POST /api/v1/fix/execute on 500, 429, or network failure even when client max_retries > 0", async () => {
      // 1. Server 500 with client default max_retries (3)
      const mock500 = mockFetch({ status: 500, body: "Internal error" });
      globalThis.fetch = mock500;
      const defaultClient = new JustFixItClient({
        api_key: "jfx_test_key",
        base_url: "https://api.test.justfixit.ai",
      });
      await expect(
        defaultClient.executeFix("pkg-001", "1.0.0", true, {
          confirmation_token: "tok-no-retry-500",
        }),
      ).rejects.toThrow(NetworkError);
      expect(mock500).toHaveBeenCalledTimes(1);

      // 2. Rate-limit 429 with explicit max_retries: 3
      const mock429 = mockFetch({ status: 429, headers: { "Retry-After": "1" } });
      globalThis.fetch = mock429;
      const retryClient = createClient({ max_retries: 3 });
      await expect(
        retryClient.executeFix("pkg-001", "1.0.0", true, {
          confirmation_token: "tok-no-retry-429",
        }),
      ).rejects.toThrow(RateLimitError);
      expect(mock429).toHaveBeenCalledTimes(1);

      // 3. Network drop with explicit max_retries: 3
      const mockDrop = vi.fn().mockRejectedValue(new TypeError("socket hang up"));
      globalThis.fetch = mockDrop;
      await expect(
        retryClient.executeFix("pkg-001", "1.0.0", true, {
          confirmation_token: "tok-no-retry-net",
        }),
      ).rejects.toThrow(NetworkError);
      expect(mockDrop).toHaveBeenCalledTimes(1);
    });
  });

  // ── search ───────────────────────────────────────────────────

  describe("search", () => {
    it("should GET /api/v1/search with query params and return SearchResult", async () => {
      const searchResult = {
        results: [
          {
            package_id: "pkg-001",
            name: "Office Repair",
            score: 92,
          },
        ],
        total: 1,
        page: 1,
      };
      const mock = mockFetch({ status: 200, body: searchResult });
      globalThis.fetch = mock;

      const client = createClient();
      const result = await client.search("office repair", {
        platform: "windows-11",
        min_score: 80,
      });

      expect(result).toEqual(searchResult);
      const [url, opts] = mock.mock.calls[0];
      expect(opts.method).toBe("GET");
      expect(url).toBe(
        "https://api.test.justfixit.ai/api/v1/search?q=office+repair&platform=windows-11&min_score=80",
      );
    });

    it("should only include provided query options", async () => {
      const mock = mockFetch({
        status: 200,
        body: { results: [], total: 0, page: 1 },
      });
      globalThis.fetch = mock;

      const client = createClient();
      await client.search("test");

      const [url, opts] = mock.mock.calls[0];
      expect(opts.method).toBe("GET");
      expect(url).toBe("https://api.test.justfixit.ai/api/v1/search?q=test");
    });
  });

  // ── reportOutcome ────────────────────────────────────────────

  describe("reportOutcome", () => {
    it("should POST /api/v1/outcome and return OutcomeReport", async () => {
      const outcomeReport = { acknowledged: true };
      const mock = mockFetch({ status: 200, body: outcomeReport });
      globalThis.fetch = mock;

      const client = createClient();
      const result = await client.reportOutcome("fix-001", "success", 23, {
        execution_id: "exec-001",
        problem_id: "prob-001",
        execution_time_seconds: 12,
      });

      expect(result).toEqual(outcomeReport);
      const [url, opts] = mock.mock.calls[0];
      expect(url).toBe("https://api.test.justfixit.ai/api/v1/outcome");
      expect(opts.method).toBe("POST");
      const body = JSON.parse(opts.body);
      expect(body).toEqual({
        execution_id: "exec-001",
        fix_id: "fix-001",
        problem_id: "prob-001",
        outcome: "success",
        health_delta: 23,
        execution_time_seconds: 12,
      });
    });
  });

  // ── Error handling ───────────────────────────────────────────

  describe("error handling", () => {
    it("should throw AuthError on 401", async () => {
      globalThis.fetch = mockFetch({ status: 401 });
      const client = createClient();
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        AuthError,
      );
    });

    it("should throw ValidationError on 400", async () => {
      globalThis.fetch = mockFetch({
        status: 400,
        body: { message: "Invalid system state" },
      });
      const client = createClient();
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        ValidationError,
      );
    });

    it("should throw RateLimitError on 429 after retries exhausted", async () => {
      globalThis.fetch = mockFetch({
        status: 429,
        headers: { "Retry-After": "1" },
      });
      const client = createClient({ max_retries: 0 });
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        RateLimitError,
      );
    });

    it("should throw NetworkError on 500 after retries exhausted", async () => {
      globalThis.fetch = mockFetch({ status: 500, body: "Internal error" });
      const client = createClient({ max_retries: 0 });
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        NetworkError,
      );
    });

    it("should throw NetworkError on fetch failure", async () => {
      globalThis.fetch = vi
        .fn()
        .mockRejectedValue(new TypeError("Failed to fetch"));
      const client = createClient({ max_retries: 0 });
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        NetworkError,
      );
    });
  });

  // ── Retry logic ──────────────────────────────────────────────

  describe("retry logic", () => {
    it("should retry on 500 and succeed on second attempt", async () => {
      const failResponse = {
        ok: false,
        status: 500,
        statusText: "Internal Server Error",
        headers: new Headers(),
        json: () => Promise.resolve({}),
        text: () => Promise.resolve("error"),
      };
      const successResponse = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: new Headers(),
        json: () => Promise.resolve(sampleDiagnosis),
        text: () => Promise.resolve(JSON.stringify(sampleDiagnosis)),
      };

      const mock = vi
        .fn()
        .mockResolvedValueOnce(failResponse)
        .mockResolvedValueOnce(successResponse);
      globalThis.fetch = mock;

      const client = createClient({ max_retries: 2 });
      const result = await client.diagnose(sampleSystemState);

      expect(result).toEqual(sampleDiagnosis);
      expect(mock).toHaveBeenCalledTimes(2);
    });

    it("should retry on 429 and succeed on second attempt", async () => {
      const rateLimitResponse = {
        ok: false,
        status: 429,
        statusText: "Too Many Requests",
        headers: new Headers({ "Retry-After": "1" }),
        json: () => Promise.resolve({}),
        text: () => Promise.resolve(""),
      };
      const successResponse = {
        ok: true,
        status: 200,
        statusText: "OK",
        headers: new Headers(),
        json: () => Promise.resolve(sampleDiagnosis),
        text: () => Promise.resolve(JSON.stringify(sampleDiagnosis)),
      };

      const mock = vi
        .fn()
        .mockResolvedValueOnce(rateLimitResponse)
        .mockResolvedValueOnce(successResponse);
      globalThis.fetch = mock;

      const client = createClient({ max_retries: 2 });
      const result = await client.diagnose(sampleSystemState);

      expect(result).toEqual(sampleDiagnosis);
      expect(mock).toHaveBeenCalledTimes(2);
    });
  });

  // ── Timeout ──────────────────────────────────────────────────

  describe("timeout", () => {
    it("should throw TimeoutError when request exceeds timeout", async () => {
      globalThis.fetch = vi.fn().mockImplementation(
        (_url: string, opts: { signal: AbortSignal }) =>
          new Promise((_resolve, reject) => {
            opts.signal.addEventListener("abort", () => {
              const err = new DOMException("The operation was aborted.", "AbortError");
              reject(err);
            });
          }),
      );

      const client = createClient({ timeout_ms: 50, max_retries: 0 });
      await expect(client.diagnose(sampleSystemState)).rejects.toThrow(
        TimeoutError,
      );
    });
  });

  // ── Request logging ──────────────────────────────────────────

  describe("request logging", () => {
    it("should log requests when log_requests is true", async () => {
      const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
      globalThis.fetch = mockFetch({ status: 200, body: sampleDiagnosis });

      const client = createClient({ log_requests: true });
      await client.diagnose(sampleSystemState);

      expect(logSpy).toHaveBeenCalledWith(
        expect.stringContaining("[justfixit-sdk] POST"),
      );
      expect(logSpy).toHaveBeenCalledWith(
        expect.stringContaining("[justfixit-sdk] Response: 200"),
      );
      logSpy.mockRestore();
    });
  });
});
