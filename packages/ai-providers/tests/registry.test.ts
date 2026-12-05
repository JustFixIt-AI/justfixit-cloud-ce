import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { ProviderRegistry } from "../src/registry.js";
import type { LlmProvider, ModelConfig } from "../src/types.js";

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function createMockProvider(
  overrides: Partial<LlmProvider> & { id: string },
): LlmProvider {
  const defaultModel: ModelConfig = {
    id: `${overrides.id}-default`,
    name: `${overrides.id} Default`,
    capabilities: overrides.capabilities ?? ["chat"],
    pricing: { input_per_mtok: 1, output_per_mtok: 2 },
    context_window: 128_000,
    max_output_tokens: 4096,
    is_default: true,
  };

  return {
    id: overrides.id,
    name: overrides.name ?? overrides.id,
    type: overrides.type ?? "cloud",
    capabilities: overrides.capabilities ?? ["chat"],
    models: overrides.models ?? [defaultModel],
    isAvailable: overrides.isAvailable ?? (async () => true),
    complete: overrides.complete ?? (async () => ({
      content: "test",
      model: defaultModel.id,
      provider: overrides.id,
      input_tokens: 10,
      output_tokens: 20,
      latency_ms: 100,
      estimated_cost_usd: 0.001,
      finish_reason: "stop" as const,
    })),
    streamComplete: overrides.streamComplete ?? (async function* () {
      yield { content: "test", done: true, model: defaultModel.id, provider: overrides.id };
    }),
    estimateCost: overrides.estimateCost ?? (() => ({
      provider: overrides.id,
      model: defaultModel.id,
      estimated_input_tokens: 100,
      estimated_output_tokens: 100,
      estimated_cost_usd: 0.001,
    })),
    getDefaultModel: overrides.getDefaultModel ?? (() => defaultModel),
    getModel: overrides.getModel ?? ((id: string) =>
      id === defaultModel.id ? defaultModel : undefined),
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("ProviderRegistry", () => {
  let registry: ProviderRegistry;

  beforeEach(() => {
    registry = new ProviderRegistry({
      circuit_breaker_threshold: 3,
      circuit_breaker_cooldown_ms: 5_000,
    });
  });

  afterEach(() => {
    registry.shutdown();
  });

  describe("provider management", () => {
    it("should register and retrieve a provider", () => {
      const provider = createMockProvider({ id: "test-provider" });
      registry.register(provider);

      expect(registry.has("test-provider")).toBe(true);
      expect(registry.get("test-provider")).toBe(provider);
      expect(registry.size).toBe(1);
    });

    it("should return undefined for unknown provider", () => {
      expect(registry.get("nonexistent")).toBeUndefined();
      expect(registry.has("nonexistent")).toBe(false);
    });

    it("should unregister a provider", () => {
      const provider = createMockProvider({ id: "test-provider" });
      registry.register(provider);

      expect(registry.unregister("test-provider")).toBe(true);
      expect(registry.has("test-provider")).toBe(false);
      expect(registry.size).toBe(0);
    });

    it("should return false when unregistering unknown provider", () => {
      expect(registry.unregister("nonexistent")).toBe(false);
    });

    it("should replace provider with same ID", () => {
      const provider1 = createMockProvider({ id: "test", name: "Original" });
      const provider2 = createMockProvider({ id: "test", name: "Replacement" });

      registry.register(provider1);
      registry.register(provider2);

      expect(registry.size).toBe(1);
      expect(registry.get("test")?.name).toBe("Replacement");
    });

    it("should list all providers", () => {
      registry.register(createMockProvider({ id: "a" }));
      registry.register(createMockProvider({ id: "b" }));
      registry.register(createMockProvider({ id: "c" }));

      expect(registry.getAll()).toHaveLength(3);
      expect(registry.getIds()).toEqual(["a", "b", "c"]);
    });
  });

  describe("capability-based lookup", () => {
    it("should find providers by capabilities", () => {
      registry.register(
        createMockProvider({
          id: "full",
          capabilities: ["chat", "streaming", "vision", "tool_calling"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "basic",
          capabilities: ["chat", "streaming"],
        }),
      );

      const results = registry.findByCapabilities(["chat", "vision"]);
      expect(results).toHaveLength(1);
      expect(results[0].id).toBe("full");
    });

    it("should return empty array when no match", () => {
      registry.register(
        createMockProvider({
          id: "basic",
          capabilities: ["chat"],
        }),
      );

      const results = registry.findByCapabilities(["embeddings"]);
      expect(results).toHaveLength(0);
    });

    it("should exclude providers with open circuit breakers", () => {
      registry.register(
        createMockProvider({
          id: "healthy",
          capabilities: ["chat"],
        }),
      );
      registry.register(
        createMockProvider({
          id: "broken",
          capabilities: ["chat"],
        }),
      );

      // Trip the circuit breaker for "broken"
      registry.recordFailure("broken");
      registry.recordFailure("broken");
      registry.recordFailure("broken");

      const results = registry.findByCapabilities(["chat"]);
      expect(results).toHaveLength(1);
      expect(results[0].id).toBe("healthy");
    });

    it("should find models by capabilities", () => {
      const reasoningModel: ModelConfig = {
        id: "reasoning-model",
        name: "Reasoning",
        capabilities: ["chat", "reasoning"],
        pricing: { input_per_mtok: 5, output_per_mtok: 15 },
        context_window: 200_000,
        max_output_tokens: 32_000,
        is_default: true,
      };

      const fastModel: ModelConfig = {
        id: "fast-model",
        name: "Fast",
        capabilities: ["chat", "fast_response"],
        pricing: { input_per_mtok: 0.5, output_per_mtok: 1 },
        context_window: 128_000,
        max_output_tokens: 4096,
      };

      registry.register(
        createMockProvider({
          id: "multi",
          capabilities: ["chat", "reasoning", "fast_response"],
          models: [reasoningModel, fastModel],
        }),
      );

      const reasoningResults = registry.findModelsByCapabilities([
        "chat",
        "reasoning",
      ]);
      expect(reasoningResults).toHaveLength(1);
      expect(reasoningResults[0].model.id).toBe("reasoning-model");

      const fastResults = registry.findModelsByCapabilities([
        "chat",
        "fast_response",
      ]);
      expect(fastResults).toHaveLength(1);
      expect(fastResults[0].model.id).toBe("fast-model");
    });
  });

  describe("circuit breaker", () => {
    it("should open after threshold failures", () => {
      registry.register(createMockProvider({ id: "test" }));

      expect(registry.isCircuitOpen("test")).toBe(false);

      registry.recordFailure("test");
      registry.recordFailure("test");
      expect(registry.isCircuitOpen("test")).toBe(false);

      registry.recordFailure("test");
      expect(registry.isCircuitOpen("test")).toBe(true);
    });

    it("should reset on success", () => {
      registry.register(createMockProvider({ id: "test" }));

      registry.recordFailure("test");
      registry.recordFailure("test");
      registry.recordSuccess("test");

      // Failure count reset, so 2 more failures should not trip it
      registry.recordFailure("test");
      registry.recordFailure("test");
      expect(registry.isCircuitOpen("test")).toBe(false);
    });

    it("should close after cooldown expires", () => {
      registry = new ProviderRegistry({
        circuit_breaker_threshold: 2,
        circuit_breaker_cooldown_ms: 100, // Very short for test
      });

      registry.register(createMockProvider({ id: "test" }));

      registry.recordFailure("test");
      registry.recordFailure("test");
      expect(registry.isCircuitOpen("test")).toBe(true);

      // Wait for cooldown
      return new Promise<void>((resolve) => {
        setTimeout(() => {
          expect(registry.isCircuitOpen("test")).toBe(false);
          resolve();
        }, 150);
      });
    });

    it("should allow manual reset", () => {
      registry.register(createMockProvider({ id: "test" }));

      registry.recordFailure("test");
      registry.recordFailure("test");
      registry.recordFailure("test");
      expect(registry.isCircuitOpen("test")).toBe(true);

      registry.resetCircuitBreaker("test");
      expect(registry.isCircuitOpen("test")).toBe(false);

      const cb = registry.getCircuitBreaker("test");
      expect(cb?.failure_count).toBe(0);
    });
  });

  describe("health checks", () => {
    it("should check single provider health", async () => {
      registry.register(
        createMockProvider({
          id: "test",
          isAvailable: async () => true,
        }),
      );

      const health = await registry.checkHealth("test");
      expect(health).toBeDefined();
      expect(health!.available).toBe(true);
      expect(health!.provider_id).toBe("test");
    });

    it("should return undefined for unknown provider", async () => {
      const health = await registry.checkHealth("nonexistent");
      expect(health).toBeUndefined();
    });

    it("should check all providers", async () => {
      registry.register(
        createMockProvider({ id: "a", isAvailable: async () => true }),
      );
      registry.register(
        createMockProvider({ id: "b", isAvailable: async () => false }),
      );

      const results = await registry.checkAllHealth();
      expect(results).toHaveLength(2);

      const healthA = results.find((h) => h.provider_id === "a");
      const healthB = results.find((h) => h.provider_id === "b");
      expect(healthA?.available).toBe(true);
      expect(healthB?.available).toBe(false);
    });

    it("should handle provider health check errors gracefully", async () => {
      registry.register(
        createMockProvider({
          id: "error",
          isAvailable: async () => {
            throw new Error("connection refused");
          },
        }),
      );

      const health = await registry.checkHealth("error");
      expect(health?.available).toBe(false);
    });

    it("should get cached health state", () => {
      registry.register(createMockProvider({ id: "test" }));

      const health = registry.getHealth("test");
      expect(health).toBeDefined();
      expect(health!.provider_id).toBe("test");
    });
  });
});
