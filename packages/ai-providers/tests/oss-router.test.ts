import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_OSS_MODEL_POOL,
  OssFallbackRouter,
  OssRouterError,
  SlidingWindowCircuitBreaker,
  assertSafeJfxOutput,
  createOssFallbackRouter,
  isPrivateOrReservedIPv4,
  readBoundedResponseText,
  resolveAndValidateOssEndpointHost,
  validateOssEndpointUrl,
  type OssDnsLookupFn,
  type OssFetchFn,
  type OssModelEndpoint,
} from "../src/index.js";

const PUBLIC_DNS: OssDnsLookupFn = async () => [{ address: "93.184.216.34", family: 4 }];

function makeOpenAiReply(content: string, model = "test-model", status = 200): Response {
  return new Response(
    JSON.stringify({
      model,
      choices: [{ message: { content }, finish_reason: "stop" }],
      usage: { prompt_tokens: 120, completion_tokens: 80 },
    }),
    {
      status,
      headers: { "Content-Type": "application/json" },
    },
  );
}

const VALID_JFX_PACKAGE = JSON.stringify({
  jfx_version: "1.0",
  package_id: "net.dns.flush-cache",
  title: "Flush stale DNS resolver cache",
  steps: [
    { op: "CHECK_SERVICE", service: "Dnscache" },
    { op: "FLUSH_DNS" },
    {
      op: "VERIFY",
      inner: { op: "LOG", message: "DNS cache cleared cleanly" },
    },
  ],
});

const TEST_ENDPOINTS: OssModelEndpoint[] = DEFAULT_OSS_MODEL_POOL.map((ep) => ({
  ...ep,
  api_key: "test-placeholder-not-a-secret",
}));

describe("OssFallbackRouter — routing matrix (selectModelChain)", () => {
  it("routes jfx_generation to qwen-2.5-coder-7b first, then mistral-small-24b, then llama-3.3-70b", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    const chain = router.selectModelChain("jfx_generation", "jfx_generation", 0.05);
    expect(chain.map((m) => m.family)).toEqual([
      "qwen-2.5-coder-7b",
      "mistral-small-24b",
      "llama-3.3-70b",
    ]);
  });

  it("routes complex consensus to llama-3.3-70b first", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    const chain = router.selectModelChain("consensus", "complex", 0.05);
    expect(chain.map((m) => m.family)).toEqual([
      "llama-3.3-70b",
      "mistral-small-24b",
      "qwen-2.5-coder-7b",
    ]);
  });

  it("routes simple triage to mistral-small-24b first", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    const chain = router.selectModelChain("triage", "simple", 0.05);
    expect(chain.map((m) => m.family)).toEqual([
      "mistral-small-24b",
      "qwen-2.5-coder-7b",
      "llama-3.3-70b",
    ]);
  });

  it("routes moderate diagnosis to mistral-small-24b then llama-3.3-70b", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    const chain = router.selectModelChain("diagnosis", "moderate", 0.05);
    expect(chain.map((m) => m.family)).toEqual([
      "mistral-small-24b",
      "llama-3.3-70b",
      "qwen-2.5-coder-7b",
    ]);
  });

  it("downgrades complex requests to cost-optimized order when budget utilization >= 80%", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    const chain = router.selectModelChain("consensus", "complex", 0.05, {
      budgetUtilizationRatio: 0.85,
    });
    expect(chain.map((m) => m.family)).toEqual([
      "mistral-small-24b",
      "qwen-2.5-coder-7b",
      "llama-3.3-70b",
    ]);
  });

  it("filters out models exceeding budgetUsd or maxLatencyMs", () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });

    // Tight budget: llama-3.3-70b (~$0.0017 for 1500in/1024out) exceeds $0.0008,
    // while mistral-small-24b (~$0.000457) and qwen-2.5-coder-7b (~$0.000481) fit.
    const budgetChain = router.selectModelChain("consensus", "complex", 0.0008);
    expect(budgetChain.map((m) => m.family)).toEqual([
      "mistral-small-24b",
      "qwen-2.5-coder-7b",
    ]);

    // Latency ceiling 2_000ms keeps only mistral-small-24b (1_500ms SLO).
    const fastChain = router.selectModelChain("diagnosis", "moderate", 0.05, {
      maxLatencyMs: 2_000,
    });
    expect(fastChain.map((m) => m.family)).toEqual(["mistral-small-24b"]);
  });

  it("fails closed with zero cloud egress when privacyMode is local_only", async () => {
    const fetchMock = vi.fn<OssFetchFn>();
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
    });

    expect(
      router.selectModelChain("triage", "simple", 0.05, {
        privacyMode: "local_only",
      }),
    ).toEqual([]);

    await expect(
      router.complete({
        taskKind: "triage",
        complexity: "simple",
        budgetUsd: 0.05,
        privacyMode: "local_only",
        messages: [{ role: "user", content: "Wi-Fi adapter disconnected" }],
      }),
    ).rejects.toMatchObject({ code: "PRIVACY_EGRESS_BLOCKED" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects invalid budgetUsd and invalid token counts (NaN, Infinity, negative)", async () => {
    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
    });
    expect(() => router.selectModelChain("triage", "simple", -1)).toThrow(
      OssRouterError,
    );
    expect(() => router.selectModelChain("triage", "simple", Number.NaN)).toThrow(
      OssRouterError,
    );

    for (const bad of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() =>
        router.selectModelChain("triage", "simple", 0.05, {
          estimatedInputTokens: bad,
        }),
      ).toThrow(OssRouterError);
      expect(() =>
        router.selectModelChain("triage", "simple", 0.05, {
          estimatedOutputTokens: bad,
        }),
      ).toThrow(OssRouterError);
      await expect(
        router.complete({
          taskKind: "triage",
          complexity: "simple",
          budgetUsd: 0.05,
          maxTokens: bad,
          messages: [{ role: "user", content: "Check DNS" }],
        }),
      ).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    }
  });
});

describe("OssFallbackRouter — failover chain", () => {
  it("fails over from primary to fallback on HTTP 503 and enforces redirect: error", async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn<OssFetchFn>(async (input, init) => {
      const url = String(input);
      calls.push({ url, init });
      if (url.includes("api.together.xyz")) {
        return new Response("upstream overloaded", { status: 503 });
      }
      return makeOpenAiReply(VALID_JFX_PACKAGE, "mistral-small-24b-instruct");
    });

    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
    });

    const result = await router.complete<{ package_id: string }>({
      taskKind: "jfx_generation",
      complexity: "jfx_generation",
      budgetUsd: 0.05,
      messages: [{ role: "user", content: "Generate a JFX package to flush DNS cache" }],
    });

    expect(result.family).toBe("mistral-small-24b");
    expect(result.attempts).toBe(2);
    expect(result.jfx_guard_passed).toBe(true);
    expect(result.parsed?.package_id).toBe("net.dns.flush-cache");
    expect(calls).toHaveLength(2);
    expect(calls[0]?.init?.redirect).toBe("error");
    expect(calls[1]?.init?.redirect).toBe("error");
    expect(router.getCircuitState("oss-qwen-2.5-coder-7b").failures_in_window).toBe(1);
    expect(router.getCircuitState("oss-mistral-small-24b").failures_in_window).toBe(0);
  });

  it("throws ALL_PROVIDERS_FAILED when every eligible model fails", async () => {
    const fetchMock = vi.fn<OssFetchFn>(async () => {
      return new Response("rate limited", { status: 429 });
    });

    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
    });

    await expect(
      router.complete({
        taskKind: "triage",
        complexity: "simple",
        budgetUsd: 0.05,
        messages: [{ role: "user", content: "Printer offline" }],
      }),
    ).rejects.toMatchObject({ code: "ALL_PROVIDERS_FAILED" });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});

describe("SlidingWindowCircuitBreaker — open, half-open probe, and close lifecycle", () => {
  it("opens after N failures inside the sliding window and expires older failures", () => {
    let clock = 100_000;
    const breaker = new SlidingWindowCircuitBreaker({
      failureThreshold: 3,
      windowMs: 10_000,
      cooldownMs: 30_000,
      now: () => clock,
    });

    breaker.recordFailure("p1");
    clock += 4_000;
    breaker.recordFailure("p1");
    expect(breaker.getState("p1").status).toBe("closed");

    // Advance past windowMs for the first failure -> only 1 failure remains in window
    clock += 7_000;
    breaker.recordFailure("p1");
    expect(breaker.getState("p1").status).toBe("closed");
    expect(breaker.getState("p1").failures_in_window).toBe(2);

    // One more within window trips to open
    clock += 1_000;
    breaker.recordFailure("p1");
    expect(breaker.getState("p1").status).toBe("open");
    expect(breaker.canAttempt("p1")).toBe(false);
    expect(breaker.acquirePermit("p1")).toBe(false);
  });

  it("transitions open -> half_open after cooldown, allows single probe, and closes on success", () => {
    let clock = 500_000;
    const breaker = new SlidingWindowCircuitBreaker({
      failureThreshold: 2,
      windowMs: 60_000,
      cooldownMs: 20_000,
      now: () => clock,
    });

    breaker.recordFailure("p1");
    breaker.recordFailure("p1");
    expect(breaker.getState("p1").status).toBe("open");

    // Still inside cooldown
    clock += 19_999;
    expect(breaker.canAttempt("p1")).toBe(false);

    // Cooldown expired -> half_open admits exactly ONE probe
    clock += 1;
    expect(breaker.getState("p1").status).toBe("half_open");
    expect(breaker.acquirePermit("p1")).toBe(true);
    // Concurrent second probe must be blocked while first probe is in flight
    expect(breaker.acquirePermit("p1")).toBe(false);
    expect(breaker.canAttempt("p1")).toBe(false);

    // Probe succeeds -> closes and clears failures
    breaker.recordSuccess("p1");
    const closed = breaker.getState("p1");
    expect(closed.status).toBe("closed");
    expect(closed.failures_in_window).toBe(0);
    expect(closed.half_open_probe_in_flight).toBe(false);
  });

  it("re-opens immediately if the half-open probe fails", () => {
    let clock = 1_000_000;
    const breaker = new SlidingWindowCircuitBreaker({
      failureThreshold: 2,
      windowMs: 60_000,
      cooldownMs: 15_000,
      now: () => clock,
    });

    breaker.recordFailure("p1");
    breaker.recordFailure("p1");
    clock += 15_000;
    expect(breaker.acquirePermit("p1")).toBe(true);

    breaker.recordFailure("p1");
    const reopened = breaker.getState("p1");
    expect(reopened.status).toBe("open");
    expect(reopened.cooldown_until_ms).toBe(clock + 15_000);
    expect(breaker.canAttempt("p1")).toBe(false);
  });

  it("clamps backward clock jumps monotonically so open cooldowns cannot freeze", () => {
    let clock = 5_000_000;
    const breaker = new SlidingWindowCircuitBreaker({
      failureThreshold: 2,
      windowMs: 60_000,
      cooldownMs: 10_000,
      now: () => clock,
    });

    breaker.recordFailure("p1");
    breaker.recordFailure("p1");
    expect(breaker.getState("p1").status).toBe("open");

    // Simulate a sudden NTP backward jump of 1 hour -> clamped at 5_000_000
    clock -= 3_600_000;
    expect(breaker.getState("p1").status).toBe("open");
    expect(breaker.getState("p1").cooldown_until_ms).toBe(5_010_000);

    // Once clock reaches 5_010_000 again, cooldown expires cleanly
    clock = 5_010_000;
    expect(breaker.getState("p1").status).toBe("half_open");
    expect(breaker.acquirePermit("p1")).toBe(true);
  });

  it("integrates circuit breaker with OssFallbackRouter failover and half-open recovery", async () => {
    let clock = 2_000_000;
    let togetherHealthy = false;
    const fetchMock = vi.fn<OssFetchFn>(async (input) => {
      const url = String(input);
      if (url.includes("api.together.xyz")) {
        if (!togetherHealthy) {
          return new Response("down", { status: 503 });
        }
        return makeOpenAiReply(VALID_JFX_PACKAGE, "Qwen/Qwen2.5-Coder-7B-Instruct");
      }
      return makeOpenAiReply(VALID_JFX_PACKAGE, "mistral-small-24b-instruct");
    });

    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
      now: () => clock,
      circuitBreaker: { failureThreshold: 2, windowMs: 60_000, cooldownMs: 30_000 },
    });

    // Two failures trip qwen-2.5-coder-7b open (each falls over to mistral-small-24b)
    await router.complete({
      taskKind: "jfx_generation",
      complexity: "jfx_generation",
      budgetUsd: 0.05,
      messages: [{ role: "user", content: "Fix DNS" }],
    });
    await router.complete({
      taskKind: "jfx_generation",
      complexity: "jfx_generation",
      budgetUsd: 0.05,
      messages: [{ role: "user", content: "Fix DNS" }],
    });

    expect(router.getCircuitState("oss-qwen-2.5-coder-7b").status).toBe("open");
    // While open, selectModelChain skips qwen-2.5-coder-7b completely
    expect(
      router.selectModelChain("jfx_generation", "jfx_generation", 0.05).map((m) => m.family),
    ).toEqual(["mistral-small-24b", "llama-3.3-70b"]);

    // Advance past cooldown & recover Together endpoint -> half-open probe succeeds and closes
    clock += 30_000;
    togetherHealthy = true;
    const recovered = await router.complete({
      taskKind: "jfx_generation",
      complexity: "jfx_generation",
      budgetUsd: 0.05,
      messages: [{ role: "user", content: "Fix DNS" }],
    });
    expect(recovered.family).toBe("qwen-2.5-coder-7b");
    expect(router.getCircuitState("oss-qwen-2.5-coder-7b").status).toBe("closed");
  });
});

describe("OssFallbackRouter — SSRF validation & bounded response cap", () => {
  it.each([
    "http://api.mistral.ai/v1/chat/completions",
    "ftp://api.mistral.ai/v1/chat/completions",
    "https://user:pass@api.mistral.ai/v1/chat/completions",
    "https://localhost/v1/chat/completions",
    "https://sub.localhost/v1/chat/completions",
    "https://printer.local/v1/chat/completions",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://intranet/v1/chat/completions",
    "https://127.0.0.1/v1/chat/completions",
    "https://10.0.0.1/v1/chat/completions",
    "https://172.16.0.1/v1/chat/completions",
    "https://192.168.1.10/v1/chat/completions",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/v1/chat/completions",
    "https://[fe80::1]/v1/chat/completions",
    "https://[::ffff:127.0.0.1]/v1/chat/completions",
    "https://api.mistral.ai/v1\r\nX-Injected: 1",
  ])("rejects unsafe SSRF endpoint URL: %s", (badUrl) => {
    expect(() => validateOssEndpointUrl(badUrl)).toThrow(OssRouterError);
    try {
      validateOssEndpointUrl(badUrl);
    } catch (err) {
      expect((err as OssRouterError).code).toBe("SSRF_BLOCKED");
    }
  });

  it("blocks constructor registration of SSRF endpoints and non-ZDR endpoints", () => {
    const ssrfEndpoint: OssModelEndpoint = {
      ...TEST_ENDPOINTS[0]!,
      endpoint_url: "https://169.254.169.254/v1/chat/completions",
    };
    expect(() => new OssFallbackRouter({ endpoints: [ssrfEndpoint] })).toThrow(
      OssRouterError,
    );

    const nonZdrEndpoint: OssModelEndpoint = {
      ...TEST_ENDPOINTS[0]!,
      zero_data_retention: false,
    };
    expect(() => new OssFallbackRouter({ endpoints: [nonZdrEndpoint] })).toThrow(
      OssRouterError,
    );
  });

  it("rejects leading-zero octal IPv4 octets and normalizes allowedHosts case/trailing dots", () => {
    expect(isPrivateOrReservedIPv4("0127.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIPv4("010.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIPv4("00.0.0.1")).toBe(true);
    expect(isPrivateOrReservedIPv4("93.184.216.34")).toBe(false);

    const allowed = new Set(["API.MISTRAL.AI."]);
    expect(() =>
      validateOssEndpointUrl("https://api.mistral.ai/v1/chat/completions", {
        allowedHosts: allowed,
      }),
    ).not.toThrow();

    const router = createOssFallbackRouter({
      endpoints: [TEST_ENDPOINTS[2]!],
      allowedHosts: allowed,
      dnsLookup: PUBLIC_DNS,
    });
    expect(router.getEndpoints()).toHaveLength(1);
  });

  it("fails closed when DNS resolves a public hostname to a private or metadata IP before fetch", async () => {
    const rebindDns: OssDnsLookupFn = async () => [
      { address: "169.254.169.254", family: 4 },
    ];
    await expect(
      resolveAndValidateOssEndpointHost("api.mistral.ai", rebindDns),
    ).rejects.toMatchObject({ code: "SSRF_BLOCKED" });

    const fetchMock = vi.fn<OssFetchFn>();
    const router = createOssFallbackRouter({
      endpoints: [TEST_ENDPOINTS[2]!],
      dnsLookup: rebindDns,
      fetchFn: fetchMock,
    });

    await expect(
      router.complete({
        taskKind: "triage",
        complexity: "simple",
        budgetUsd: 0.05,
        messages: [{ role: "user", content: "Check DNS" }],
      }),
    ).rejects.toMatchObject({ code: "SSRF_BLOCKED" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("enforces bounded response cap on declared Content-Length and chunked streams", async () => {
    const oversizedHeaderResp = new Response("short", {
      status: 200,
      headers: { "content-length": "999999" },
    });
    await expect(readBoundedResponseText(oversizedHeaderResp, 1_024)).rejects.toMatchObject({
      code: "RESPONSE_TOO_LARGE",
    });

    let cancelled = false;
    let emitted = 0;
    const chunkedStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        emitted += 1;
        controller.enqueue(new Uint8Array(600).fill(65 + emitted));
      },
      cancel() {
        cancelled = true;
      },
    });
    const streamResp = new Response(chunkedStream, { status: 200 });
    await expect(readBoundedResponseText(streamResp, 1_024)).rejects.toMatchObject({
      code: "RESPONSE_TOO_LARGE",
    });
    expect(cancelled).toBe(true);
    expect(emitted).toBe(2);
  });

  it("rejects oversized response inside OssFallbackRouter.complete", async () => {
    const bigPayload = JSON.stringify({
      model: "mistral-small-24b-instruct",
      choices: [{ message: { content: "x".repeat(4_096) } }],
    });
    const fetchMock = vi.fn<OssFetchFn>(async () => new Response(bigPayload, { status: 200 }));
    const router = createOssFallbackRouter({
      endpoints: [TEST_ENDPOINTS[2]!],
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
      maxResponseBytes: 1_024,
    });

    await expect(
      router.complete({
        taskKind: "triage",
        complexity: "simple",
        budgetUsd: 0.05,
        messages: [{ role: "user", content: "Diagnose audio" }],
      }),
    ).rejects.toMatchObject({ code: "RESPONSE_TOO_LARGE" });
  });
});

describe("OssFallbackRouter — strict fail-closed JFX-only shell output guard", () => {
  it("accepts clean constrained JFX 1.0 JSON packages", () => {
    expect(() => assertSafeJfxOutput(VALID_JFX_PACKAGE)).not.toThrow();
    expect(() => assertSafeJfxOutput(JSON.parse(VALID_JFX_PACKAGE))).not.toThrow();
  });

  it.each([
    [
      "top-level RUN_COMMAND",
      JSON.stringify({ steps: [{ op: "RUN_COMMAND", command: "ipconfig /flushdns" }] }),
    ],
    [
      "nested IF RUN_COMMAND",
      JSON.stringify({
        steps: [
          {
            op: "IF",
            then: [{ op: "VERIFY", inner: { op: "RUN_COMMAND", args: ["whoami"] } }],
          },
        ],
      }),
    ],
    [
      "bash -c payload",
      JSON.stringify({ steps: [{ op: "LOG", message: "bash -c 'rm -rf /tmp/x'" }] }),
    ],
    [
      "powershell payload",
      JSON.stringify({
        steps: [{ op: "ROLLBACK", action: "powershell.exe -EncodedCommand ZQBjAGgAbwA=" }],
      }),
    ],
    [
      "cmd /c payload",
      JSON.stringify({ steps: [{ op: "LOG", message: "cmd /c del /f /q C:\\temp\\a" }] }),
    ],
    [
      "shell chaining metacharacters in execution field",
      JSON.stringify({ steps: [{ op: "RESTART_SERVICE", target: "Spooler && net user" }] }),
    ],
    [
      "subshell command substitution",
      JSON.stringify({ steps: [{ op: "LOG", message: "$(cat /etc/passwd)" }] }),
    ],
    [
      "split-field RUN_SYSTEM_TOOL POSIX bash via opcode/tool",
      JSON.stringify({
        steps: [{ opcode: "RUN_SYSTEM_TOOL", tool: "bash", args: ["-c", "id"] }],
      }),
    ],
    [
      "split-field RUN_SYSTEM_TOOL Windows cmd.exe via tool/argv",
      JSON.stringify({
        steps: [{ op: "RUN_SYSTEM_TOOL", tool: "cmd.exe", argv: ["/c", "whoami"] }],
      }),
    ],
    [
      "flag-combined POSIX bash -lc",
      JSON.stringify({ steps: [{ op: "LOG", message: "bash -lc 'whoami'" }] }),
    ],
    [
      "flag-combined POSIX sh -ec",
      JSON.stringify({ steps: [{ op: "LOG", message: "sh -ec 'echo hi'" }] }),
    ],
    [
      "flag-preceded POSIX bash --norc -c",
      JSON.stringify({ steps: [{ op: "LOG", message: "bash --norc -c 'id'" }] }),
    ],
    [
      "Windows cmd /k invocation",
      JSON.stringify({ steps: [{ op: "LOG", message: "cmd /k echo owned" }] }),
    ],
    [
      "Windows cmd.exe /d /c invocation",
      JSON.stringify({ steps: [{ op: "LOG", message: "cmd.exe /d /c dir" }] }),
    ],
    [
      "alternate POSIX binary path /usr/local/bin/bash",
      JSON.stringify({ steps: [{ op: "LOG", message: "/usr/local/bin/bash script.sh" }] }),
    ],
    [
      "Windows full path shell binary C:\\Windows\\System32\\cmd.exe",
      JSON.stringify({
        steps: [{ op: "LOG", message: "C:\\Windows\\System32\\cmd.exe /q" }],
      }),
    ],
  ])("rejects unsafe shell output: %s", (_label, unsafePayload) => {
    expect(() => assertSafeJfxOutput(unsafePayload)).toThrow(OssRouterError);
    try {
      assertSafeJfxOutput(unsafePayload);
    } catch (err) {
      expect((err as OssRouterError).code).toBe("UNSAFE_SHELL_OUTPUT");
    }
  });

  it("enforces assertSafeJfxOutput unconditionally when complexity is jfx_generation even if taskKind is diagnosis and enforceJfxGuard is false", async () => {
    const unsafeJfx = JSON.stringify({
      jfx_version: "1.0",
      steps: [{ opcode: "RUN_SYSTEM_TOOL", tool: "bash", args: ["-lc", "id"] }],
    });
    let capturedBody: Record<string, unknown> | undefined;
    const fetchMock = vi.fn<OssFetchFn>(async (_input, init) => {
      capturedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return makeOpenAiReply(unsafeJfx, "Qwen/Qwen2.5-Coder-7B-Instruct");
    });

    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
    });

    await expect(
      router.complete({
        taskKind: "diagnosis",
        complexity: "jfx_generation",
        budgetUsd: 0.05,
        enforceJfxGuard: false,
        messages: [{ role: "user", content: "Generate JFX fix" }],
      }),
    ).rejects.toMatchObject({ code: "UNSAFE_SHELL_OUTPUT" });
    expect(capturedBody?.response_format).toEqual({ type: "json_object" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("fails closed in complete() even when caller tries to set enforceJfxGuard: false on jfx_generation", async () => {
    const unsafeJfx = JSON.stringify({
      jfx_version: "1.0",
      steps: [{ op: "RUN_COMMAND", command: "powershell -Command Restart-Computer" }],
    });
    const fetchMock = vi.fn<OssFetchFn>(async () =>
      makeOpenAiReply(unsafeJfx, "Qwen/Qwen2.5-Coder-7B-Instruct"),
    );

    const router = createOssFallbackRouter({
      endpoints: TEST_ENDPOINTS,
      dnsLookup: PUBLIC_DNS,
      fetchFn: fetchMock,
    });

    await expect(
      router.complete({
        taskKind: "jfx_generation",
        complexity: "jfx_generation",
        budgetUsd: 0.05,
        enforceJfxGuard: false, // Must be ignored for jfx_generation!
        messages: [{ role: "user", content: "Generate JFX fix" }],
      }),
    ).rejects.toMatchObject({ code: "UNSAFE_SHELL_OUTPUT" });
    // Fail closed immediately on first unsafe response (do not leak or accept)
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
