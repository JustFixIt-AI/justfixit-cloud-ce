/**
 * Deterministic Cost-Control & Budget-Guard Tests for `@justfixit/ai-providers`.
 *
 * Covers:
 * 1. Env-driven `loadRouterConfig()` defaults (`cost_optimized`) and budget overrides.
 * 2. `scoreQuality()` tie-breaking so `claude-sonnet-4-6` (`is_default` + lower token price)
 *    beats `claude-opus-4-8` under `quality_first`, and non-default ties prefer lower price.
 * 3. `CostTracker` durable daily budget rollup store: cold-start persistence, 15s read cache,
 *    singleflight sync deduplication, fail-closed sync error handling, concurrent local spend
 *    preservation across async reads, and in-flight cost reservation under parallel bursts.
 * 4. `FirestoreTokenStore` O(1) per-user monthly rollup (`token_usage_monthly`) and TTL stamping.
 */

import { describe, it, expect, vi, afterEach } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Firestore } from "firebase-admin/firestore";
import {
  AiRouter,
  AnthropicProvider,
  CostTracker,
  FirestoreTokenStore,
  ProviderRegistry,
  loadRouterConfig,
  type CompletionRequest,
  type CompletionResponse,
  type CostEstimate,
  type DurableBudgetRollupStore,
  type LlmCapability,
  type LlmProvider,
  type ModelConfig,
  type ProviderType,
  type StreamChunk,
} from "../src/index.js";

function makeMockProvider(
  id: string,
  models: ModelConfig[],
  costPerCall = 1.0,
  delayMs = 0,
): LlmProvider {
  const capSet = new Set<LlmCapability>();
  for (const m of models) {
    for (const c of m.capabilities) capSet.add(c);
  }
  return {
    id,
    name: `Mock ${id}`,
    type: "cloud" as ProviderType,
    capabilities: [...capSet],
    models,
    async isAvailable() {
      return true;
    },
    async complete(req: CompletionRequest): Promise<CompletionResponse> {
      if (delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
      const m = models.find((x) => x.id === req.model) ?? models[0];
      return {
        content: `ok:${m.id}`,
        model: m.id,
        provider: id,
        input_tokens: 100,
        output_tokens: 50,
        latency_ms: 10,
        estimated_cost_usd: costPerCall,
        finish_reason: "stop",
      };
    },
    async *streamComplete(): AsyncGenerator<StreamChunk, void, unknown> {
      yield { content: "ok", done: true, model: models[0].id, provider: id };
    },
    estimateCost(req: CompletionRequest): CostEstimate {
      const m = models.find((x) => x.id === req.model) ?? models[0];
      return {
        provider: id,
        model: m.id,
        estimated_input_tokens: 100,
        estimated_output_tokens: 50,
        estimated_cost_usd: costPerCall,
      };
    },
    getDefaultModel() {
      return models.find((m) => m.is_default) ?? models[0];
    },
  };
}

const SONNET_MODEL: ModelConfig = {
  id: "claude-sonnet-4-6",
  name: "Sonnet",
  capabilities: ["chat"],
  pricing: { input_per_mtok: 3, output_per_mtok: 15 },
  context_window: 200_000,
  max_output_tokens: 8_192,
  is_default: true,
};

describe("AI Provider Cost Controls & Budget Guards", () => {
  const envSnapshot = {
    JUSTFIXIT_AI_DEFAULT_STRATEGY: process.env.JUSTFIXIT_AI_DEFAULT_STRATEGY,
    JUSTFIXIT_AI_DAILY_BUDGET_USD: process.env.JUSTFIXIT_AI_DAILY_BUDGET_USD,
    JUSTFIXIT_AI_MONTHLY_BUDGET_USD: process.env.JUSTFIXIT_AI_MONTHLY_BUDGET_USD,
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(envSnapshot)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  describe("loadRouterConfig env-driven defaults", () => {
    it("defaults default_strategy to cost_optimized when JUSTFIXIT_AI_DEFAULT_STRATEGY is unset", () => {
      delete process.env.JUSTFIXIT_AI_DEFAULT_STRATEGY;
      delete process.env.JUSTFIXIT_AI_DAILY_BUDGET_USD;
      delete process.env.JUSTFIXIT_AI_MONTHLY_BUDGET_USD;

      const cfg = loadRouterConfig();
      expect(cfg.default_strategy).toBe("cost_optimized");
      expect(cfg.budget.daily_limit_usd).toBe(0);
      expect(cfg.budget.monthly_limit_usd).toBe(0);
    });

    it("honors JUSTFIXIT_AI_DEFAULT_STRATEGY and daily/monthly budget env vars", () => {
      process.env.JUSTFIXIT_AI_DEFAULT_STRATEGY = "local_first";
      process.env.JUSTFIXIT_AI_DAILY_BUDGET_USD = "12.5";
      process.env.JUSTFIXIT_AI_MONTHLY_BUDGET_USD = "150";

      const cfg = loadRouterConfig();
      expect(cfg.default_strategy).toBe("local_first");
      expect(cfg.budget.daily_limit_usd).toBe(12.5);
      expect(cfg.budget.monthly_limit_usd).toBe(150);
    });
  });

  describe("scoreQuality() tie-breaking (Opus vs Sonnet)", () => {
    it("prefers claude-sonnet-4-6 over claude-opus-4-8 under quality_first on identical capability ties", () => {
      const registry = new ProviderRegistry();
      registry.register(new AnthropicProvider());
      const router = new AiRouter(registry, new CostTracker());

      const ranked = router.rankCandidates({
        messages: [{ role: "user", content: "diagnose printer spooler crash" }],
        required_capabilities: ["chat", "structured_output"],
        routing: { strategy: "quality_first" },
      });

      expect(ranked.length).toBeGreaterThanOrEqual(2);
      expect(ranked[0].model.id).toBe("claude-sonnet-4-6");
      expect(ranked[1].model.id).toBe("claude-opus-4-8");
      expect(ranked[0].score).toBeGreaterThan(ranked[1].score);
    });

    it("breaks quality_first ties between non-default models in favor of lower combined token price", () => {
      const expensive: ModelConfig = {
        id: "model-expensive",
        name: "Expensive",
        capabilities: ["chat", "reasoning"],
        pricing: { input_per_mtok: 10, output_per_mtok: 40 },
        context_window: 200_000,
        max_output_tokens: 8_192,
      };
      const cheaper: ModelConfig = {
        id: "model-cheaper",
        name: "Cheaper",
        capabilities: ["chat", "reasoning"],
        pricing: { input_per_mtok: 2, output_per_mtok: 8 },
        context_window: 200_000,
        max_output_tokens: 8_192,
      };

      const registry = new ProviderRegistry();
      registry.register(makeMockProvider("anthropic", [expensive, cheaper]));
      const router = new AiRouter(registry, new CostTracker());

      const ranked = router.rankCandidates({
        messages: [{ role: "user", content: "hello" }],
        required_capabilities: ["chat"],
        routing: { strategy: "quality_first" },
      });

      expect(ranked[0].model.id).toBe("model-cheaper");
      expect(ranked[1].model.id).toBe("model-expensive");
    });
  });

  describe("CostTracker durable daily budget rollup & in-flight reservation", () => {
    it("enforces global daily budget across cold starts and caches rollup reads for 15s", async () => {
      const dailyTotals = new Map<string, number>();
      const getDailySpentUsd = vi.fn(async (dateKey: string) => dailyTotals.get(dateKey) ?? 0);
      const incrementDailySpentUsd = vi.fn(async (dateKey: string, delta: number) => {
        const next = (dailyTotals.get(dateKey) ?? 0) + delta;
        dailyTotals.set(dateKey, next);
        return next;
      });
      const durableStore: DurableBudgetRollupStore = {
        getDailySpentUsd,
        incrementDailySpentUsd,
      };

      // Instance 1 spends $4.00 of a $5.00 daily limit
      const registry1 = new ProviderRegistry();
      registry1.register(makeMockProvider("anthropic", [SONNET_MODEL], 4.0));
      const tracker1 = new CostTracker({
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });
      tracker1.setDurableBudgetStore(durableStore, { cacheTtlMs: 15_000 });
      const router1 = new AiRouter(registry1, tracker1, {
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });

      const res1 = await router1.complete({
        messages: [{ role: "user", content: "first call" }],
      });
      expect(res1.content).toBe("ok:claude-sonnet-4-6");
      expect(getDailySpentUsd).toHaveBeenCalledTimes(1);
      expect(incrementDailySpentUsd).toHaveBeenCalledTimes(1);

      // Second call within 15s reuses cached durable spend + local increment (no extra read)
      // and is blocked because $4 + $4 > $5 daily cap.
      await expect(
        router1.complete({ messages: [{ role: "user", content: "second call" }] }),
      ).rejects.toThrow(/ALL_PROVIDERS_FAILED|failed/i);
      expect(getDailySpentUsd).toHaveBeenCalledTimes(1);

      // Simulated cold start: fresh CostTracker + AiRouter with empty in-memory records
      const registry2 = new ProviderRegistry();
      registry2.register(makeMockProvider("anthropic", [SONNET_MODEL], 2.0));
      const tracker2 = new CostTracker({
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });
      tracker2.setDurableBudgetStore(durableStore, { cacheTtlMs: 15_000 });
      const router2 = new AiRouter(registry2, tracker2, {
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });

      // $4.00 persisted + $2.00 estimate = $6.00 > $5.00 -> blocked even after cold start!
      await expect(
        router2.complete({ messages: [{ role: "user", content: "cold start call" }] }),
      ).rejects.toThrow(/failed/i);
      expect(getDailySpentUsd).toHaveBeenCalledTimes(2);
      expect(tracker2.getBudgetStatus().daily_spent_usd).toBeCloseTo(4.0, 5);
    });

    it("fails closed when durable daily budget sync fails while daily_limit_usd > 0", async () => {
      const errLog = vi.spyOn(console, "error").mockImplementation(() => {});
      const failingStore: DurableBudgetRollupStore = {
        getDailySpentUsd: vi.fn().mockRejectedValue(new Error("Firestore unavailable")),
        incrementDailySpentUsd: vi.fn().mockResolvedValue(undefined),
      };

      const registry = new ProviderRegistry();
      registry.register(makeMockProvider("anthropic", [SONNET_MODEL], 0.5));
      const tracker = new CostTracker({
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });
      tracker.setDurableBudgetStore(failingStore, { cacheTtlMs: 15_000 });
      const router = new AiRouter(registry, tracker, {
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100 },
      });

      await expect(
        router.complete({ messages: [{ role: "user", content: "should fail closed" }] }),
      ).rejects.toThrow(/Durable daily budget sync failed/i);
      expect(tracker.wouldExceedBudget(0.01)).toBe(true);
      errLog.mockRestore();
    });

    it("preserves concurrent/uncommitted local spend across async durable reads and deduplicates singleflight syncs", async () => {
      let resolveRead!: (val: number) => void;
      const getDailySpentUsd = vi.fn(
        () =>
          new Promise<number>((resolve) => {
            resolveRead = resolve;
          }),
      );
      let resolveWrite!: () => void;
      const incrementDailySpentUsd = vi.fn(
        () =>
          new Promise<void>((resolve) => {
            resolveWrite = resolve;
          }),
      );

      const tracker = new CostTracker({ budget: { daily_limit_usd: 10.0 } });
      tracker.setDurableBudgetStore(
        { getDailySpentUsd, incrementDailySpentUsd },
        { cacheTtlMs: 15_000 },
      );

      // Fire 3 concurrent syncs -> singleflight deduplicates to 1 store read!
      const sync1 = tracker.syncDurableDailySpend();
      const sync2 = tracker.syncDurableDailySpend();
      const sync3 = tracker.syncDurableDailySpend();
      expect(getDailySpentUsd).toHaveBeenCalledTimes(1);

      // While the read is in flight, a local $3.00 completion finishes and starts writing
      tracker.record({
        content: "done",
        model: "claude-sonnet-4-6",
        provider: "anthropic",
        input_tokens: 100,
        output_tokens: 100,
        latency_ms: 10,
        estimated_cost_usd: 3.0,
        finish_reason: "stop",
      });

      // Remote read returns pre-write snapshot ($2.00)
      resolveRead(2.0);
      await Promise.all([sync1, sync2, sync3]);

      // Uncommitted $3.00 MUST NOT be dropped: effective daily spent = $2.00 + $3.00 = $5.00
      expect(tracker.getBudgetStatus().daily_spent_usd).toBeCloseTo(5.0, 5);

      resolveWrite();
      await new Promise((r) => setTimeout(r, 0));
      expect(tracker.getBudgetStatus().daily_spent_usd).toBeCloseTo(5.0, 5);
    });

    it("reserves estimated cost in-flight so parallel bursts cannot blow past daily_limit_usd", async () => {
      const registry = new ProviderRegistry();
      // Each call costs $2.00 and takes 25ms; daily cap is $5.00 -> at most 2 concurrent calls may run!
      registry.register(makeMockProvider("anthropic", [SONNET_MODEL], 2.0, 25));
      const tracker = new CostTracker({
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100, max_requests_per_minute: 100 },
      });
      const router = new AiRouter(registry, tracker, {
        budget: { daily_limit_usd: 5.0 },
        rate_limit: { max_cost_per_minute_usd: 100, max_requests_per_minute: 100 },
      });

      const results = await Promise.allSettled(
        Array.from({ length: 5 }, (_, i) =>
          router.complete({ messages: [{ role: "user", content: `burst ${i}` }] }),
        ),
      );

      const fulfilled = results.filter((r) => r.status === "fulfilled").length;
      const rejected = results.filter((r) => r.status === "rejected").length;
      expect(fulfilled).toBe(2);
      expect(rejected).toBe(3);
      // In-flight reservations cleanly released back to 0
      expect(tracker.reservedCostUsd).toBe(0);
      expect(tracker.getBudgetStatus().daily_spent_usd).toBeCloseTo(4.0, 5);
    });
  });

  describe("FirestoreTokenStore O(1) monthly rollup", () => {
    it("maintains token_usage_monthly/{userId}_{YYYY-MM} with expires_at TTL and reads 1 doc for monthly summary", async () => {
      const collections = new Map<string, Map<string, Record<string, unknown>>>();
      const getCol = (name: string) => {
        let col = collections.get(name);
        if (!col) {
          col = new Map();
          collections.set(name, col);
        }
        return col;
      };

      const whereSpy = vi.fn();
      const mockDb = {
        collection: (name: string) => ({
          doc: (id: string) => ({
            set: async (data: Record<string, unknown>, opts?: { merge?: boolean }) => {
              const prev = opts?.merge ? (getCol(name).get(id) ?? {}) : {};
              const merged: Record<string, unknown> = { ...prev };
              for (const [k, v] of Object.entries(data)) {
                const inc = (v as { operand?: number } | null)?.operand;
                if (typeof inc === "number") {
                  merged[k] = Number(prev[k] ?? 0) + inc;
                } else {
                  merged[k] = v;
                }
              }
              getCol(name).set(id, merged);
            },
            get: async () => {
              const d = getCol(name).get(id);
              return { exists: d !== undefined, data: () => d };
            },
          }),
          where: (...args: unknown[]) => {
            whereSpy(...args);
            throw new Error("Should not scan token_usage when monthly rollup exists");
          },
        }),
      } as unknown as Firestore;

      const store = new FirestoreTokenStore(mockDb);
      await store.record({
        id: "rec-1",
        timestamp: new Date().toISOString(),
        model: "claude-sonnet-4-6",
        provider: "anthropic",
        input_tokens: 1_200,
        output_tokens: 300,
        estimated_cost_usd: 0.0081,
        latency_ms: 120,
        context: { user_id: "user-rollup-1", task: "diagnose" },
      });
      await store.record({
        id: "rec-2",
        timestamp: new Date().toISOString(),
        model: "claude-sonnet-4-6",
        provider: "anthropic",
        input_tokens: 800,
        output_tokens: 200,
        estimated_cost_usd: 0.0054,
        latency_ms: 100,
        context: { user_id: "user-rollup-1", task: "safety_eval" },
      });

      const summary = await store.getUsageSummary("user-rollup-1", "month");
      expect(summary.total_input_tokens).toBe(2_000);
      expect(summary.total_output_tokens).toBe(500);
      expect(summary.total_cost_usd).toBeCloseTo(0.0135, 6);
      expect(summary.request_count).toBe(2);
      expect(whereSpy).not.toHaveBeenCalled();

      const rollupDocs = Array.from(getCol("token_usage_monthly").values());
      expect(rollupDocs).toHaveLength(1);
      expect(rollupDocs[0].expires_at).toBeInstanceOf(Date);
    }, 20_000);

    it("has zero top-level runtime firebase-admin imports so OSS consumers without firebase-admin load cleanly", () => {
      const here = dirname(fileURLToPath(import.meta.url));
      const src = readFileSync(resolve(here, "../src/firestore-token-store.ts"), "utf8");
      const nonTypeImports = src
        .split(/\r?\n/)
        .filter((line) => /^\s*import\s+/.test(line) && !/^\s*import\s+type\s+/.test(line));
      expect(nonTypeImports.some((line) => line.includes("firebase-admin"))).toBe(false);
    });
  });
});
