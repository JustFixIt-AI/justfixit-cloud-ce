import { describe, it, expect, beforeEach, vi, afterEach } from "vitest";
import { AiRouter, AiRouterError } from "../src/router.js";
import { ProviderRegistry } from "../src/registry.js";
import { CostTracker } from "../src/cost-tracker.js";
import type {
  CompletionRequest,
  CompletionResponse,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  ProviderType,
  StreamChunk,
} from "../src/types.js";

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function createMockProvider(overrides: {
  id: string;
  name?: string;
  type?: ProviderType;
  capabilities?: LlmCapability[];
  models?: ModelConfig[];
  isAvailable?: () => Promise<boolean>;
  complete?: (req: CompletionRequest) => Promise<CompletionResponse>;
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

  const models = overrides.models ?? [defaultModel];
  const model = models[0];

  return {
    id: overrides.id,
    name: overrides.name ?? overrides.id,
    type: overrides.type ?? "cloud",
    capabilities,
    models,
    isAvailable: overrides.isAvailable ?? (async () => true),
    complete: overrides.complete ?? (async (_req: CompletionRequest) => ({
      content: `response from ${overrides.id}`,
      model: model.id,
      provider: overrides.id,
      input_tokens: 100,
      output_tokens: 50,
      latency_ms: 200,
      estimated_cost_usd:
        (100 / 1_000_000) * model.pricing.input_per_mtok +
        (50 / 1_000_000) * model.pricing.output_per_mtok,
      finish_reason: "stop" as const,
    })),
    streamComplete: async function* (_req: CompletionRequest) {
      yield {
        content: `stream from ${overrides.id}`,
        done: true,
        model: model.id,
        provider: overrides.id,
        input_tokens: 100,
        output_tokens: 50,
      };
    },
    estimateCost: (_req: CompletionRequest) => ({
      provider: overrides.id,
      model: model.id,
      estimated_input_tokens: 100,
      estimated_output_tokens: 100,
      estimated_cost_usd:
        (100 / 1_000_000) * model.pricing.input_per_mtok +
        (100 / 1_000_000) * model.pricing.output_per_mtok,
    }),
    getDefaultModel: () => model,
    getModel: (id: string) => models.find((m) => m.id === id),
  };
}

function basicRequest(
  overrides?: Partial<CompletionRequest>,
): CompletionRequest {
  return {
    messages: [{ role: "user", content: "Hello" }],
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("AiRouter", () => {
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
    });
  });

  afterEach(() => {
    registry.shutdown();
  });

  describe("basic routing", () => {
    it("should route to an available provider", async () => {
      registry.register(createMockProvider({ id: "anthropic" }));

      const response = await router.complete(basicRequest());
      expect(response.provider).toBe("anthropic");
      expect(response.content).toBe("response from anthropic");
    });

    it("should throw NO_PROVIDERS when no providers match", async () => {
      registry.register(
        createMockProvider({
          id: "basic",
          capabilities: ["chat"],
        }),
      );

      await expect(
        router.complete(
          basicRequest({ required_capabilities: ["vision", "embeddings"] }),
        ),
      ).rejects.toThrow(AiRouterError);

      try {
        await router.complete(
          basicRequest({ required_capabilities: ["vision", "embeddings"] }),
        );
      } catch (err) {
        expect((err as AiRouterError).code).toBe("NO_PROVIDERS");
      }
    });

    it("should route to provider matching required capabilities", async () => {
      registry.register(
        createMockProvider({
          id: "basic",
          capabilities: ["chat"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "vision",
          capabilities: ["chat", "vision"],
        }),
      );

      const response = await router.complete(
        basicRequest({ required_capabilities: ["chat", "vision"] }),
      );
      expect(response.provider).toBe("vision");
    });
  });

  describe("failover", () => {
    it("should failover to next provider on error", async () => {
      let callCount = 0;

      registry.register(
        createMockProvider({
          id: "failing",
          capabilities: ["chat"],
          complete: async () => {
            callCount++;
            throw new Error("provider down");
          },
        }),
      );
      registry.register(
        createMockProvider({
          id: "backup",
          capabilities: ["chat"],
        }),
      );

      const response = await router.complete(basicRequest());
      expect(callCount).toBe(1);
      expect(response.provider).toBe("backup");
    });

    it("should throw ALL_PROVIDERS_FAILED when all fail", async () => {
      registry.register(
        createMockProvider({
          id: "fail1",
          complete: async () => {
            throw new Error("fail1");
          },
        }),
      );
      registry.register(
        createMockProvider({
          id: "fail2",
          complete: async () => {
            throw new Error("fail2");
          },
        }),
      );

      await expect(router.complete(basicRequest())).rejects.toThrow(
        AiRouterError,
      );

      try {
        await router.complete(basicRequest());
      } catch (err) {
        expect((err as AiRouterError).code).toBe("ALL_PROVIDERS_FAILED");
      }
    });

    it("should record failures in the registry", async () => {
      registry.register(
        createMockProvider({
          id: "flaky",
          complete: async () => {
            throw new Error("flaky");
          },
        }),
      );
      registry.register(
        createMockProvider({ id: "stable" }),
      );

      await router.complete(basicRequest());

      const cb = registry.getCircuitBreaker("flaky");
      expect(cb?.failure_count).toBe(1);
    });
  });

  describe("routing strategies", () => {
    it("should rank by quality_first strategy", () => {
      // Anthropic should rank highest for quality
      registry.register(
        createMockProvider({
          id: "anthropic",
          capabilities: ["chat", "reasoning"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "groq",
          capabilities: ["chat", "fast_response"],
        }),
      );

      const candidates = router.rankCandidates(
        basicRequest({ routing: { strategy: "quality_first" } }),
      );
      expect(candidates[0].provider.id).toBe("anthropic");
    });

    it("should rank by cost_optimized strategy", () => {
      registry.register(
        createMockProvider({
          id: "expensive",
          pricing: { input_per_mtok: 10, output_per_mtok: 30 },
        }),
      );
      registry.register(
        createMockProvider({
          id: "cheap",
          pricing: { input_per_mtok: 0.1, output_per_mtok: 0.3 },
        }),
      );

      const candidates = router.rankCandidates(
        basicRequest({ routing: { strategy: "cost_optimized" } }),
      );
      expect(candidates[0].provider.id).toBe("cheap");
    });

    it("should rank by speed_first strategy", () => {
      registry.register(
        createMockProvider({
          id: "groq",
          capabilities: ["chat", "fast_response"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "anthropic",
          capabilities: ["chat", "reasoning"],
        }),
      );

      const candidates = router.rankCandidates(
        basicRequest({ routing: { strategy: "speed_first" } }),
      );
      expect(candidates[0].provider.id).toBe("groq");
    });

    it("should rank by local_first strategy", () => {
      registry.register(
        createMockProvider({
          id: "ollama",
          type: "local",
          capabilities: ["chat"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "anthropic",
          type: "cloud",
          capabilities: ["chat", "reasoning"],
        }),
      );

      const candidates = router.rankCandidates(
        basicRequest({ routing: { strategy: "local_first" } }),
      );
      expect(candidates[0].provider.id).toBe("ollama");
    });
  });

  describe("routing constraints", () => {
    it("should filter by provider whitelist", () => {
      registry.register(createMockProvider({ id: "anthropic" }));
      registry.register(createMockProvider({ id: "openai" }));
      registry.register(createMockProvider({ id: "groq" }));

      const candidates = router.rankCandidates(
        basicRequest({ routing: { providers: ["groq"] } }),
      );
      expect(candidates).toHaveLength(1);
      expect(candidates[0].provider.id).toBe("groq");
    });

    it("should filter by provider blacklist", () => {
      registry.register(createMockProvider({ id: "anthropic" }));
      registry.register(createMockProvider({ id: "openai" }));
      registry.register(createMockProvider({ id: "groq" }));

      const candidates = router.rankCandidates(
        basicRequest({ routing: { exclude_providers: ["anthropic", "openai"] } }),
      );
      expect(candidates).toHaveLength(1);
      expect(candidates[0].provider.id).toBe("groq");
    });

    it("should filter by model whitelist", () => {
      const model1: ModelConfig = {
        id: "model-a",
        name: "Model A",
        capabilities: ["chat"],
        pricing: { input_per_mtok: 1, output_per_mtok: 2 },
        context_window: 128_000,
        max_output_tokens: 4096,
        is_default: true,
      };
      const model2: ModelConfig = {
        id: "model-b",
        name: "Model B",
        capabilities: ["chat"],
        pricing: { input_per_mtok: 5, output_per_mtok: 15 },
        context_window: 200_000,
        max_output_tokens: 32_000,
      };

      registry.register(
        createMockProvider({
          id: "multi",
          capabilities: ["chat"],
          models: [model1, model2],
        }),
      );

      const candidates = router.rankCandidates(
        basicRequest({ routing: { models: ["model-b"] } }),
      );
      expect(candidates).toHaveLength(1);
      expect(candidates[0].model.id).toBe("model-b");
    });
  });

  describe("per-request estimated-cost ceiling", () => {
    it.each([null, NaN, Infinity, -Infinity, -0.01, "0", true, [], {}].map((value) => [value]))(
      "rejects invalid runtime ceiling %j before estimation or dispatch",
      async (value) => {
        const provider = createMockProvider({ id: "ollama", type: "local", pricing: { input_per_mtok: 0, output_per_mtok: 0 } });
        const estimate = vi.spyOn(provider, "estimateCost");
        const complete = vi.spyOn(provider, "complete");
        const stream = vi.spyOn(provider, "streamComplete");
        registry.register(provider);
        const request = basicRequest({ routing: { max_cost_usd: value as unknown as number } });
        const error = { name: "TypeError", message: "routing.max_cost_usd must be a finite nonnegative number" };

        expect(() => router.rankCandidates(request)).toThrow(error.message);
        expect(() => router.estimateCosts(request)).toThrow(error.message);
        await expect(router.complete(request)).rejects.toMatchObject(error);
        await expect(router.streamComplete(request).next()).rejects.toMatchObject(error);
        expect(estimate).not.toHaveBeenCalled();
        expect(complete).not.toHaveBeenCalled();
        expect(stream).not.toHaveBeenCalled();
      },
    );

    it("excludes a throwing estimator while retaining an affordable provider", async () => {
      const broken = createMockProvider({ id: "anthropic" });
      vi.spyOn(broken, "estimateCost").mockImplementation(() => { throw new Error("private upstream details"); });
      const complete = vi.spyOn(broken, "complete");
      const stream = vi.spyOn(broken, "streamComplete");
      registry.register(broken);
      registry.register(createMockProvider({ id: "ollama", type: "local", pricing: { input_per_mtok: 0, output_per_mtok: 0 } }));
      const request = basicRequest({ routing: { max_cost_usd: 0.01 } });

      expect((await router.complete(request)).provider).toBe("ollama");
      const chunks: StreamChunk[] = [];
      for await (const chunk of router.streamComplete(request)) chunks.push(chunk);
      expect(chunks.map((chunk) => chunk.provider)).toEqual(["ollama"]);
      expect(router.estimateCosts(request).map((estimate) => estimate.provider)).toEqual(["ollama"]);
      expect(complete).not.toHaveBeenCalled();
      expect(stream).not.toHaveBeenCalled();
    });

    it.each([NaN, Infinity, -Infinity, -1, "0", null].map((value) => [value]))("excludes invalid estimate %j under a ceiling", async (value) => {
      const provider = createMockProvider({ id: "anthropic" });
      const estimate = provider.estimateCost(basicRequest());
      vi.spyOn(provider, "estimateCost").mockReturnValue({ ...estimate, estimated_cost_usd: value as unknown as number });
      const complete = vi.spyOn(provider, "complete");
      registry.register(provider);
      const request = basicRequest({ routing: { max_cost_usd: 1 } });

      await expect(router.complete(request)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
      expect(router.estimateCosts(request)).toEqual([]);
      expect(complete).not.toHaveBeenCalled();
    });

    it("does not fail over a failed stream to an over-limit provider", async () => {
      const affordable = createMockProvider({ id: "ollama", type: "local", pricing: { input_per_mtok: 0, output_per_mtok: 0 } });
      vi.spyOn(affordable, "streamComplete").mockImplementation(async function* () {
        yield { content: "partial", done: false };
        throw new Error("stream failed");
      });
      const paid = createMockProvider({ id: "anthropic" });
      const paidStream = vi.spyOn(paid, "streamComplete");
      registry.register(affordable);
      registry.register(paid);
      const stream = router.streamComplete(basicRequest({ routing: { max_cost_usd: 0 } }));

      expect((await stream.next()).value?.content).toBe("partial");
      await expect(stream.next()).rejects.toThrow("stream failed");
      expect(paidStream).not.toHaveBeenCalled();
    });

    it("rejects the only over-limit provider before completion or streaming", async () => {
      const provider = createMockProvider({ id: "anthropic" });
      const complete = vi.spyOn(provider, "complete");
      const stream = vi.spyOn(provider, "streamComplete");
      registry.register(provider);
      const request = basicRequest({ routing: { max_cost_usd: 0.0001 } });

      await expect(router.complete(request)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
      await expect(router.streamComplete(request).next()).rejects.toMatchObject({ code: "NO_PROVIDERS" });
      expect(complete).not.toHaveBeenCalled();
      expect(stream).not.toHaveBeenCalled();
      expect(costTracker.recordCount).toBe(0);
    });

    it("allows only zero-estimated-cost candidates with a zero ceiling", async () => {
      const paid = createMockProvider({ id: "anthropic" });
      const paidComplete = vi.spyOn(paid, "complete");
      const paidStream = vi.spyOn(paid, "streamComplete");
      registry.register(paid);
      registry.register(createMockProvider({
        id: "ollama", type: "local",
        pricing: { input_per_mtok: 0, output_per_mtok: 0 },
      }));
      const request = basicRequest({ routing: { max_cost_usd: 0 } });

      expect((await router.complete(request)).provider).toBe("ollama");
      const chunks: StreamChunk[] = [];
      for await (const chunk of router.streamComplete(request)) chunks.push(chunk);
      expect(chunks.map((chunk) => chunk.provider)).toEqual(["ollama"]);
      expect(router.estimateCosts(request).map((estimate) => estimate.provider)).toEqual(["ollama"]);
      expect(paidComplete).not.toHaveBeenCalled();
      expect(paidStream).not.toHaveBeenCalled();
    });

    it("admits a candidate at the exact ceiling and preserves omitted-ceiling behavior", async () => {
      const provider = createMockProvider({ id: "anthropic" });
      registry.register(provider);
      const estimate = provider.estimateCost(basicRequest()).estimated_cost_usd;

      expect((await router.complete(basicRequest({ routing: { max_cost_usd: estimate } }))).provider).toBe("anthropic");
      expect((await router.complete(basicRequest())).provider).toBe("anthropic");
    });

    it("never fails over to an over-limit provider after an affordable failure", async () => {
      const fail = vi.fn().mockRejectedValue(new Error("unavailable"));
      registry.register(createMockProvider({
        id: "cheap", complete: fail,
        pricing: { input_per_mtok: 0, output_per_mtok: 0 },
      }));
      const expensive = createMockProvider({ id: "anthropic" });
      const dispatch = vi.spyOn(expensive, "complete");
      registry.register(expensive);

      await expect(router.complete(basicRequest({ routing: { max_cost_usd: 0.0001 } })))
        .rejects.toMatchObject({ code: "ALL_PROVIDERS_FAILED" });
      expect(fail).toHaveBeenCalledTimes(1);
      expect(dispatch).not.toHaveBeenCalled();
    });

    it("estimates each candidate model before admission", () => {
      const provider = createMockProvider({ id: "multi" });
      const cheapModel = { ...provider.models[0], id: "cheap" };
      const expensiveModel = { ...provider.models[0], id: "expensive" };
      const multi = { ...provider, models: [cheapModel, expensiveModel] };
      multi.estimateCost = vi.fn((request: CompletionRequest) => ({
        provider: "multi", model: request.model!,
        estimated_input_tokens: 100, estimated_output_tokens: 100,
        estimated_cost_usd: request.model === "cheap" ? 0.01 : 1,
      }));
      registry.register(multi);

      expect(router.rankCandidates(basicRequest({ routing: { max_cost_usd: 0.01 } }))
        .map((candidate) => candidate.model.id)).toEqual(["cheap"]);
      expect(multi.estimateCost).toHaveBeenCalledWith(expect.objectContaining({ model: "expensive" }));
    });
  });

  describe("cost tracking", () => {
    it("should record cost after successful completion", async () => {
      registry.register(createMockProvider({ id: "anthropic" }));

      await router.complete(basicRequest());

      expect(costTracker.recordCount).toBe(1);
    });

    it("should return cost estimates for all candidates", () => {
      registry.register(createMockProvider({ id: "anthropic" }));
      registry.register(createMockProvider({ id: "openai" }));

      const estimates = router.estimateCosts(basicRequest());
      expect(estimates).toHaveLength(2);
      for (const est of estimates) {
        expect(est.estimated_cost_usd).toBeGreaterThanOrEqual(0);
      }
    });

    it("should skip provider when budget would be exceeded", async () => {
      const expensiveProvider = createMockProvider({
        id: "expensive",
        pricing: { input_per_mtok: 1000, output_per_mtok: 2000 },
      });
      const cheapProvider = createMockProvider({
        id: "cheap",
        pricing: { input_per_mtok: 0.01, output_per_mtok: 0.01 },
      });

      registry.register(expensiveProvider);
      registry.register(cheapProvider);

      // Set a very low per-request budget via the router constructor
      const strictRouter = new AiRouter(registry, costTracker, {
        max_retries: 2,
        default_strategy: "quality_first",
        budget: { per_request_limit_usd: 0.0001 },
      });

      const response = await strictRouter.complete(basicRequest());
      expect(response.provider).toBe("cheap");
    });
  });

  describe("streaming", () => {
    it("should stream from the best provider", async () => {
      registry.register(createMockProvider({ id: "anthropic" }));

      const chunks: StreamChunk[] = [];
      for await (const chunk of router.streamComplete(basicRequest())) {
        chunks.push(chunk);
      }

      expect(chunks.length).toBeGreaterThan(0);
      expect(chunks[chunks.length - 1].done).toBe(true);
    });

    it("should throw when no providers match for streaming", async () => {
      await expect(async () => {
        for await (const _chunk of router.streamComplete(
          basicRequest({ required_capabilities: ["embeddings"] }),
        )) {
          // Should not reach here
        }
      }).rejects.toThrow(AiRouterError);
    });
  });

  describe("status", () => {
    it("should return router status", () => {
      registry.register(createMockProvider({ id: "anthropic" }));
      registry.register(createMockProvider({ id: "openai" }));

      const status = router.getStatus();
      expect(status.provider_count).toBe(2);
      expect(status.providers).toHaveLength(2);
      expect(status.config.default_strategy).toBe("quality_first");
    });
  });
});

describe("CostTracker", () => {
  let tracker: CostTracker;

  beforeEach(() => {
    tracker = new CostTracker();
  });

  it("should record and query costs", () => {
    tracker.record({
      content: "test",
      model: "claude-sonnet-4-6-20250514",
      provider: "anthropic",
      input_tokens: 1000,
      output_tokens: 500,
      latency_ms: 200,
      estimated_cost_usd: 0.01,
      finish_reason: "stop",
    });

    const oneHourAgo = new Date(Date.now() - 3_600_000);
    expect(tracker.getSpentSince(oneHourAgo)).toBe(0.01);
    expect(tracker.getRequestCount(oneHourAgo)).toBe(1);
  });

  it("should track cost by provider", () => {
    const oneHourAgo = new Date(Date.now() - 3_600_000);

    tracker.record({
      content: "test",
      model: "claude-sonnet-4-6-20250514",
      provider: "anthropic",
      input_tokens: 1000,
      output_tokens: 500,
      latency_ms: 200,
      estimated_cost_usd: 0.01,
      finish_reason: "stop",
    });

    tracker.record({
      content: "test",
      model: "gpt-4.1",
      provider: "openai",
      input_tokens: 500,
      output_tokens: 200,
      latency_ms: 150,
      estimated_cost_usd: 0.005,
      finish_reason: "stop",
    });

    const byProvider = tracker.getCostByProvider(oneHourAgo);
    expect(byProvider["anthropic"]).toBe(0.01);
    expect(byProvider["openai"]).toBe(0.005);
  });

  it("should enforce daily budget", () => {
    tracker.setBudget({ daily_limit_usd: 0.02 });

    tracker.record({
      content: "test",
      model: "test",
      provider: "test",
      input_tokens: 1000,
      output_tokens: 500,
      latency_ms: 200,
      estimated_cost_usd: 0.015,
      finish_reason: "stop",
    });

    expect(tracker.wouldExceedBudget(0.01)).toBe(true);
    expect(tracker.wouldExceedBudget(0.004)).toBe(false);
  });

  it("should enforce per-request budget", () => {
    tracker.setBudget({ per_request_limit_usd: 0.001 });

    expect(tracker.wouldExceedBudget(0.002)).toBe(true);
    expect(tracker.wouldExceedBudget(0.0005)).toBe(false);
  });

  it("should export metrics", () => {
    tracker.record({
      content: "test",
      model: "test",
      provider: "test",
      input_tokens: 1000,
      output_tokens: 500,
      latency_ms: 200,
      estimated_cost_usd: 0.01,
      finish_reason: "stop",
    });

    const metrics = tracker.exportMetrics();
    expect(metrics.total_cost_today_usd).toBeGreaterThan(0);
    expect(metrics.requests_today).toBe(1);
    expect(metrics.tokens_today.input).toBe(1000);
    expect(metrics.tokens_today.output).toBe(500);
    expect(metrics.timestamp).toBeDefined();
  });

  it("should clear records", () => {
    tracker.record({
      content: "test",
      model: "test",
      provider: "test",
      input_tokens: 100,
      output_tokens: 50,
      latency_ms: 100,
      estimated_cost_usd: 0.001,
      finish_reason: "stop",
    });

    expect(tracker.recordCount).toBe(1);
    tracker.clear();
    expect(tracker.recordCount).toBe(0);
  });
});
