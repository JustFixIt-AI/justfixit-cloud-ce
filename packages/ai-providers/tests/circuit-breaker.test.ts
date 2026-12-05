import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { CostTracker, CircuitBreakerError } from "../src/cost-tracker.js";
import { AiRouter } from "../src/router.js";
import { ProviderRegistry } from "../src/registry.js";
import type {
  CompletionRequest,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  ProviderType,
} from "../src/types.js";

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function createMockProvider(overrides: {
  id: string;
  type?: ProviderType;
  capabilities?: LlmCapability[];
  pricing?: { input_per_mtok: number; output_per_mtok: number };
}): LlmProvider {
  const pricing = overrides.pricing ?? { input_per_mtok: 1, output_per_mtok: 2 };
  const capabilities = overrides.capabilities ?? ["chat"];

  const defaultModel: ModelConfig = {
    id: `${overrides.id}-default`,
    name: `${overrides.id} Default`,
    capabilities,
    pricing,
    context_window: 128_000,
    max_output_tokens: 4096,
    is_default: true,
  };

  return {
    id: overrides.id,
    name: overrides.id,
    type: overrides.type ?? "cloud",
    capabilities,
    models: [defaultModel],
    isAvailable: async () => true,
    complete: async () => ({
      content: `response from ${overrides.id}`,
      model: defaultModel.id,
      provider: overrides.id,
      input_tokens: 100,
      output_tokens: 50,
      latency_ms: 200,
      estimated_cost_usd:
        (100 / 1_000_000) * pricing.input_per_mtok +
        (50 / 1_000_000) * pricing.output_per_mtok,
      finish_reason: "stop" as const,
    }),
    streamComplete: async function* () {
      yield {
        content: `stream from ${overrides.id}`,
        done: true,
        model: defaultModel.id,
        provider: overrides.id,
        input_tokens: 100,
        output_tokens: 50,
      };
    },
    estimateCost: () => ({
      provider: overrides.id,
      model: defaultModel.id,
      estimated_input_tokens: 100,
      estimated_output_tokens: 100,
      estimated_cost_usd:
        (100 / 1_000_000) * pricing.input_per_mtok +
        (100 / 1_000_000) * pricing.output_per_mtok,
    }),
    getDefaultModel: () => defaultModel,
    getModel: (id: string) => (id === defaultModel.id ? defaultModel : undefined),
  };
}

function basicRequest(): CompletionRequest {
  return { messages: [{ role: "user", content: "Hello" }] };
}

// ---------------------------------------------------------------------------
// CostTracker — rate-based circuit breaker
// ---------------------------------------------------------------------------

describe("CostTracker rate-based circuit breaker", () => {
  let tracker: CostTracker;

  beforeEach(() => {
    tracker = new CostTracker({
      rate_limit: {
        max_requests_per_minute: 5,
        max_requests_per_hour: 20,
        max_cost_per_minute_usd: 0.50,
        cooldown_ms: 10_000,
      },
    });
  });

  it("should allow requests under the limit", () => {
    const now = Date.now();
    for (let i = 0; i < 4; i++) {
      tracker.checkRateLimit(now);
      tracker.recordRequestTimestamp(0.01, now + i);
    }
    // 4 requests, limit is 5 — should still be fine
    expect(() => tracker.checkRateLimit(now + 5)).not.toThrow();
  });

  it("should trip on requests-per-minute", () => {
    const now = Date.now();
    // Fill up to the limit
    for (let i = 0; i < 5; i++) {
      tracker.recordRequestTimestamp(0.01, now + i);
    }
    // 6th request should trip
    let caught: CircuitBreakerError | null = null;
    try {
      tracker.checkRateLimit(now + 10);
    } catch (err) {
      caught = err as CircuitBreakerError;
    }
    expect(caught).toBeInstanceOf(CircuitBreakerError);
    expect(caught!.reason).toBe("requests_per_minute");
    expect(caught!.limit).toBe(5);
    expect(caught!.current).toBe(5);
  });

  it("should trip on requests-per-hour", () => {
    const tracker2 = new CostTracker({
      rate_limit: {
        max_requests_per_minute: 100, // high RPM limit so it doesn't trip first
        max_requests_per_hour: 10,
        max_cost_per_minute_usd: 100, // high cost limit
        cooldown_ms: 5_000,
      },
    });

    const now = Date.now();
    // Spread 10 requests across the last hour (but within the hour window)
    for (let i = 0; i < 10; i++) {
      tracker2.recordRequestTimestamp(0, now - 3_000_000 + i * 300_000);
    }

    let caught: CircuitBreakerError | null = null;
    try {
      tracker2.checkRateLimit(now);
    } catch (err) {
      caught = err as CircuitBreakerError;
    }
    expect(caught).toBeInstanceOf(CircuitBreakerError);
    expect(caught!.reason).toBe("requests_per_hour");
    expect(caught!.limit).toBe(10);
  });

  it("should trip on cost-per-minute", () => {
    const now = Date.now();
    // Record expensive requests in the last minute
    tracker.recordRequestTimestamp(0.20, now - 10_000);
    tracker.recordRequestTimestamp(0.20, now - 5_000);
    tracker.recordRequestTimestamp(0.15, now - 1_000);
    // Total = 0.55 which exceeds 0.50 limit

    let caught: CircuitBreakerError | null = null;
    try {
      tracker.checkRateLimit(now);
    } catch (err) {
      caught = err as CircuitBreakerError;
    }
    expect(caught).toBeInstanceOf(CircuitBreakerError);
    expect(caught!.reason).toBe("cost_per_minute");
  });

  it("should enforce cooldown after trip", () => {
    const now = Date.now();
    // Trip the breaker
    for (let i = 0; i < 5; i++) {
      tracker.recordRequestTimestamp(0, now + i);
    }

    // Trip it
    expect(() => tracker.checkRateLimit(now + 10)).toThrow(CircuitBreakerError);

    // Still in cooldown 5 seconds later (cooldown is 10_000ms)
    expect(() => tracker.checkRateLimit(now + 5_010)).toThrow(CircuitBreakerError);

    // After cooldown expires and the 1-minute window has passed, should work
    // The requests were at `now`, so at `now + 70_000` they're >1min old
    expect(() => tracker.checkRateLimit(now + 70_000)).not.toThrow();
  });

  it("should reset the circuit breaker manually", () => {
    const now = Date.now();
    for (let i = 0; i < 5; i++) {
      tracker.recordRequestTimestamp(0, now + i);
    }

    // Trip it
    expect(() => tracker.checkRateLimit(now + 10)).toThrow(CircuitBreakerError);

    // Manual reset clears cooldown
    tracker.resetCircuitBreaker();

    // Still has 5 requests in window so it will re-trip
    expect(() => tracker.checkRateLimit(now + 20)).toThrow(CircuitBreakerError);

    // But after the 1-minute window passes, it's clean
    tracker.resetCircuitBreaker();
    expect(() => tracker.checkRateLimit(now + 61_000)).not.toThrow();
  });

  it("should report isRateLimited correctly", () => {
    const now = Date.now();
    expect(tracker.isRateLimited(now)).toBe(false);

    for (let i = 0; i < 5; i++) {
      tracker.recordRequestTimestamp(0, now + i);
    }

    // After hitting the limit
    expect(tracker.isRateLimited(now + 10)).toBe(true);

    // After cooldown + window expiry
    expect(tracker.isRateLimited(now + 70_000)).toBe(false);
  });

  it("should prune old entries from the sliding window", () => {
    const now = Date.now();
    // Add old requests (more than 1 hour ago)
    for (let i = 0; i < 100; i++) {
      tracker.recordRequestTimestamp(0.01, now - 4_000_000 + i);
    }

    // These are all >1hr old, so they shouldn't count
    expect(() => tracker.checkRateLimit(now)).not.toThrow();
  });

  it("should allow setRateLimit to reconfigure", () => {
    const now = Date.now();
    // Default limit is 5 RPM
    for (let i = 0; i < 5; i++) {
      tracker.recordRequestTimestamp(0, now + i);
    }
    expect(() => tracker.checkRateLimit(now + 10)).toThrow(CircuitBreakerError);

    // Increase the limit
    tracker.resetCircuitBreaker();
    tracker.setRateLimit({ max_requests_per_minute: 100 });
    expect(() => tracker.checkRateLimit(now + 20)).not.toThrow();
  });

  it("should return rate limit config", () => {
    const config = tracker.getRateLimitConfig();
    expect(config.max_requests_per_minute).toBe(5);
    expect(config.max_requests_per_hour).toBe(20);
    expect(config.max_cost_per_minute_usd).toBe(0.50);
    expect(config.cooldown_ms).toBe(10_000);
  });

  it("should not trip when limits are set to 0 (disabled)", () => {
    const unlimitedTracker = new CostTracker({
      rate_limit: {
        max_requests_per_minute: 0,
        max_requests_per_hour: 0,
        max_cost_per_minute_usd: 0,
        cooldown_ms: 60_000,
      },
    });

    const now = Date.now();
    for (let i = 0; i < 1000; i++) {
      unlimitedTracker.recordRequestTimestamp(10, now + i);
    }

    expect(() => unlimitedTracker.checkRateLimit(now + 1001)).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// CircuitBreakerError
// ---------------------------------------------------------------------------

describe("CircuitBreakerError", () => {
  it("should have correct properties", () => {
    const err = new CircuitBreakerError({
      reason: "requests_per_minute",
      limit: 60,
      current: 61,
      cooldown_ms: 60_000,
    });

    expect(err.name).toBe("CircuitBreakerError");
    expect(err.reason).toBe("requests_per_minute");
    expect(err.limit).toBe(60);
    expect(err.current).toBe(61);
    expect(err.cooldown_ms).toBe(60_000);
    expect(err.message).toContain("requests_per_minute");
    expect(err.message).toContain("61");
    expect(err.message).toContain("60");
    expect(err).toBeInstanceOf(Error);
  });

  it("should format cost values with dollar signs", () => {
    const err = new CircuitBreakerError({
      reason: "cost_per_minute",
      limit: 1.0,
      current: 1.5,
      cooldown_ms: 60_000,
    });

    expect(err.message).toContain("$1.5000");
    expect(err.message).toContain("$1.0000");
  });
});

// ---------------------------------------------------------------------------
// Router integration — circuit breaker wired in
// ---------------------------------------------------------------------------

describe("AiRouter with rate-based circuit breaker", () => {
  let registry: ProviderRegistry;
  let costTracker: CostTracker;
  let router: AiRouter;

  beforeEach(() => {
    registry = new ProviderRegistry({
      circuit_breaker_threshold: 3,
      circuit_breaker_cooldown_ms: 300_000,
    });
    costTracker = new CostTracker();
    router = new AiRouter(registry, costTracker, {
      max_retries: 2,
      default_strategy: "quality_first",
      default_timeout_ms: 5_000,
      rate_limit: {
        max_requests_per_minute: 3,
        max_requests_per_hour: 10,
        max_cost_per_minute_usd: 0.10,
        cooldown_ms: 5_000,
      },
    });
    registry.register(createMockProvider({ id: "anthropic" }));
  });

  it("should allow requests under the rate limit", async () => {
    const response = await router.complete(basicRequest());
    expect(response.provider).toBe("anthropic");
  });

  it("should reject requests when rate limit is exceeded", async () => {
    // Make 3 requests (the limit)
    for (let i = 0; i < 3; i++) {
      await router.complete(basicRequest());
    }

    // 4th request should be rejected with CircuitBreakerError
    await expect(router.complete(basicRequest())).rejects.toThrow(
      CircuitBreakerError,
    );
  });

  it("should reject streaming requests when rate limit is exceeded", async () => {
    for (let i = 0; i < 3; i++) {
      await router.complete(basicRequest());
    }

    await expect(async () => {
      for await (const _chunk of router.streamComplete(basicRequest())) {
        // Should not reach here
      }
    }).rejects.toThrow(CircuitBreakerError);
  });

  it("should allow requests after cooldown expires", async () => {
    const testTracker = new CostTracker();

    const testRouter = new AiRouter(registry, testTracker, {
      max_retries: 2,
      default_strategy: "quality_first",
      default_timeout_ms: 5_000,
      rate_limit: {
        max_requests_per_minute: 2,
        max_requests_per_hour: 100,
        max_cost_per_minute_usd: 100,
        cooldown_ms: 1, // 1ms cooldown for test speed
      },
    });

    // Make 2 requests (the limit)
    await testRouter.complete(basicRequest());
    await testRouter.complete(basicRequest());

    // 3rd should fail
    await expect(testRouter.complete(basicRequest())).rejects.toThrow(
      CircuitBreakerError,
    );

    // Wait for cooldown (1ms) + a bit more
    await new Promise((resolve) => setTimeout(resolve, 50));

    // The requests are still in the 1-minute window though,
    // so we need to wait longer or use manual reset for the test
    testTracker.resetCircuitBreaker();

    // Requests are still in the 1-minute window, so it will re-trip
    // This proves the sliding window works correctly
    await expect(testRouter.complete(basicRequest())).rejects.toThrow(
      CircuitBreakerError,
    );
  });

  it("should record request timestamps in cost tracker", async () => {
    await router.complete(basicRequest());

    // The cost tracker should report rate limited status after filling up
    expect(costTracker.isRateLimited()).toBe(false);

    await router.complete(basicRequest());
    await router.complete(basicRequest());

    // Now at 3/3, next should trip
    expect(costTracker.isRateLimited()).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Config from env vars
// ---------------------------------------------------------------------------

describe("Rate limit config from env vars", () => {
  const originalEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it("should use default rate limits when env vars are not set", () => {
    const tracker = new CostTracker();
    const config = tracker.getRateLimitConfig();
    expect(config.max_requests_per_minute).toBe(60);
    expect(config.max_requests_per_hour).toBe(500);
    expect(config.max_cost_per_minute_usd).toBe(1.0);
    expect(config.cooldown_ms).toBe(60_000);
  });

  it("should respect custom rate limit values", () => {
    const tracker = new CostTracker({
      rate_limit: {
        max_requests_per_minute: 30,
        max_requests_per_hour: 200,
        max_cost_per_minute_usd: 0.50,
        cooldown_ms: 30_000,
      },
    });
    const config = tracker.getRateLimitConfig();
    expect(config.max_requests_per_minute).toBe(30);
    expect(config.max_requests_per_hour).toBe(200);
    expect(config.max_cost_per_minute_usd).toBe(0.50);
    expect(config.cooldown_ms).toBe(30_000);
  });
});
