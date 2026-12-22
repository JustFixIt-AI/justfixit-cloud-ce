/**
 * Deterministic tests for `CostTracker` durable monthly budget rollups,
 * monthly cap enforcement, singleflight caching, and fail-closed sync behavior.
 */

import { describe, it, expect, vi } from "vitest";
import {
  AiRouter,
  CostTracker,
  ProviderRegistry,
  type CompletionRequest,
  type CompletionResponse,
  type CostEstimate,
  type DurableBudgetRollupStore,
  type LlmProvider,
  type ModelConfig,
  type StreamChunk,
} from "../src/index.js";

const TEST_MODEL: ModelConfig = {
  id: "claude-sonnet-4-6",
  name: "Sonnet",
  capabilities: ["chat"],
  pricing: { input_per_mtok: 3, output_per_mtok: 15 },
  context_window: 200_000,
  max_output_tokens: 8_192,
  is_default: true,
};

function makeProvider(costPerCall: number): LlmProvider {
  return {
    id: "anthropic",
    name: "Mock Anthropic",
    type: "cloud",
    capabilities: ["chat"],
    models: [TEST_MODEL],
    async isAvailable() {
      return true;
    },
    async complete(req: CompletionRequest): Promise<CompletionResponse> {
      const m = TEST_MODEL;
      return {
        content: `ok:${req.model ?? m.id}`,
        model: m.id,
        provider: "anthropic",
        input_tokens: 100,
        output_tokens: 50,
        latency_ms: 5,
        estimated_cost_usd: costPerCall,
        finish_reason: "stop",
      };
    },
    async *streamComplete(): AsyncGenerator<StreamChunk, void, unknown> {
      yield { content: "ok", done: true, model: TEST_MODEL.id, provider: "anthropic" };
    },
    estimateCost(): CostEstimate {
      return {
        provider: "anthropic",
        model: TEST_MODEL.id,
        estimated_input_tokens: 100,
        estimated_output_tokens: 50,
        estimated_cost_usd: costPerCall,
      };
    },
    getDefaultModel() {
      return TEST_MODEL;
    },
    getModel(id: string) {
      return id === TEST_MODEL.id ? TEST_MODEL : undefined;
    },
  };
}

describe("CostTracker durable monthly AI spend rollup", () => {
  it("persists monthly spend across fresh CostTracker instances and enforces monthly_limit_usd", async () => {
    const dailyTotals = new Map<string, number>();
    const monthlyTotals = new Map<string, number>();

    const getDailySpentUsd = vi.fn(async (dateKey: string) => dailyTotals.get(dateKey) ?? 0);
    const incrementDailySpentUsd = vi.fn(async (dateKey: string, delta: number) => {
      const next = (dailyTotals.get(dateKey) ?? 0) + delta;
      dailyTotals.set(dateKey, next);
      return next;
    });
    const getMonthlySpentUsd = vi.fn(async (monthKey: string) => monthlyTotals.get(monthKey) ?? 0);
    const incrementMonthlySpentUsd = vi.fn(async (monthKey: string, delta: number) => {
      const next = (monthlyTotals.get(monthKey) ?? 0) + delta;
      monthlyTotals.set(monthKey, next);
      return next;
    });

    const store: DurableBudgetRollupStore = {
      getDailySpentUsd,
      incrementDailySpentUsd,
      getMonthlySpentUsd,
      incrementMonthlySpentUsd,
    };

    // Simulate prior days in the same UTC month having spent $18.00
    const currentMonthKey = new Date().toISOString().slice(0, 7);
    monthlyTotals.set(currentMonthKey, 18.0);

    // Instance 1 has a $25 daily limit (not reached) and $20 monthly limit
    const registry1 = new ProviderRegistry();
    registry1.register(makeProvider(1.5));
    const tracker1 = new CostTracker({
      budget: { daily_limit_usd: 25, monthly_limit_usd: 20 },
      rate_limit: { max_cost_per_minute_usd: 100 },
    });
    tracker1.setDurableBudgetStore(store, { cacheTtlMs: 15_000 });
    const router1 = new AiRouter(registry1, tracker1, {
      budget: { daily_limit_usd: 25, monthly_limit_usd: 20 },
      rate_limit: { max_cost_per_minute_usd: 100 },
    });

    const first = await router1.complete({ messages: [{ role: "user", content: "first" }] });
    expect(first.estimated_cost_usd).toBe(1.5);
    expect(getDailySpentUsd).toHaveBeenCalledTimes(1);
    expect(getMonthlySpentUsd).toHaveBeenCalledTimes(1);
    expect(incrementMonthlySpentUsd).toHaveBeenCalledTimes(1);
    expect(tracker1.getBudgetStatus().monthly_spent_usd).toBeCloseTo(19.5, 5);

    // Fresh cold-start CostTracker + AiRouter with zero local records sees $19.50 monthly spend
    // and rejects a $1.00 call ($19.50 + $1.00 = $20.50 > $20.00 monthly_limit_usd),
    // even though daily spend is only $1.50 / $25.00.
    const registry2 = new ProviderRegistry();
    registry2.register(makeProvider(1.0));
    const tracker2 = new CostTracker({
      budget: { daily_limit_usd: 25, monthly_limit_usd: 20 },
      rate_limit: { max_cost_per_minute_usd: 100 },
    });
    tracker2.setDurableBudgetStore(store, { cacheTtlMs: 15_000 });
    const router2 = new AiRouter(registry2, tracker2, {
      budget: { daily_limit_usd: 25, monthly_limit_usd: 20 },
      rate_limit: { max_cost_per_minute_usd: 100 },
    });

    await expect(
      router2.complete({ messages: [{ role: "user", content: "over monthly cap" }] }),
    ).rejects.toThrow(/ALL_PROVIDERS_FAILED|failed/i);
    expect(getMonthlySpentUsd).toHaveBeenCalledTimes(2);
    expect(tracker2.getBudgetStatus().monthly_spent_usd).toBeCloseTo(19.5, 5);
    expect(tracker2.wouldExceedBudget(1.0)).toBe(true);
    expect(tracker2.wouldExceedBudget(0.5)).toBe(false);
  });

  it("fails closed when getMonthlySpentUsd rejects while monthly_limit_usd > 0", async () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const store: DurableBudgetRollupStore = {
        getDailySpentUsd: vi.fn().mockResolvedValue(0),
        incrementDailySpentUsd: vi.fn().mockResolvedValue(undefined),
        getMonthlySpentUsd: vi.fn().mockRejectedValue(new Error("monthly rollup unavailable")),
        incrementMonthlySpentUsd: vi.fn().mockResolvedValue(undefined),
      };

      const registry = new ProviderRegistry();
      registry.register(makeProvider(0.25));
      const tracker = new CostTracker({
        budget: { daily_limit_usd: 0, monthly_limit_usd: 100 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });
      tracker.setDurableBudgetStore(store, { cacheTtlMs: 15_000 });
      const router = new AiRouter(registry, tracker, {
        budget: { daily_limit_usd: 0, monthly_limit_usd: 100 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });

      await expect(
        router.complete({ messages: [{ role: "user", content: "fail closed" }] }),
      ).rejects.toThrow(/BUDGET_EXCEEDED|monthly rollup unavailable|budget sync failed/i);
      expect(tracker.wouldExceedBudget(0.01)).toBe(true);
      expect(tracker.reserveCost(0.01)).toBe(false);
    } finally {
      errSpy.mockRestore();
    }
  });

  it("syncDurableSpend() refreshes daily and monthly in parallel, deduplicates singleflight, and preserves in-flight monthly deltas", async () => {
    let resolveMonthlyRead!: (val: number) => void;
    const getDailySpentUsd = vi.fn().mockResolvedValue(1.0);
    const incrementDailySpentUsd = vi.fn().mockResolvedValue(undefined);
    const getMonthlySpentUsd = vi.fn(
      () =>
        new Promise<number>((resolve) => {
          resolveMonthlyRead = resolve;
        }),
    );
    let resolveMonthlyWrite!: () => void;
    const incrementMonthlySpentUsd = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveMonthlyWrite = resolve;
        }),
    );

    const tracker = new CostTracker({
      budget: { daily_limit_usd: 10, monthly_limit_usd: 50 },
    });
    tracker.setDurableBudgetStore(
      {
        getDailySpentUsd,
        incrementDailySpentUsd,
        getMonthlySpentUsd,
        incrementMonthlySpentUsd,
      },
      { cacheTtlMs: 15_000 },
    );

    const s1 = tracker.syncDurableSpend();
    const s2 = tracker.syncDurableSpend();
    expect(getDailySpentUsd).toHaveBeenCalledTimes(1);
    expect(getMonthlySpentUsd).toHaveBeenCalledTimes(1);

    tracker.recordManual("anthropic", TEST_MODEL.id, 100_000, 100_000, {
      input_per_mtok: 3,
      output_per_mtok: 15,
    });
    // Manual cost = 0.3 + 1.5 = $1.80
    resolveMonthlyRead(10.0);
    await Promise.all([s1, s2]);

    // Effective monthly spent = $10.00 remote + $1.80 uncommitted local = $11.80
    expect(tracker.getBudgetStatus().monthly_spent_usd).toBeCloseTo(11.8, 5);

    resolveMonthlyWrite();
    await new Promise((r) => setTimeout(r, 0));
    expect(tracker.getBudgetStatus().monthly_spent_usd).toBeCloseTo(11.8, 5);

    // Subsequent sync within 15s hits cache with zero extra store reads
    await tracker.syncDurableSpend();
    expect(getDailySpentUsd).toHaveBeenCalledTimes(1);
    expect(getMonthlySpentUsd).toHaveBeenCalledTimes(1);
  });
});
