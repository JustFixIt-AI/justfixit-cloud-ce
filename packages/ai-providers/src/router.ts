/**
 * @justfixit/ai-providers — Capability-based AI router
 *
 * Routes completion requests to the best available provider based on:
 * - Required capabilities
 * - Routing strategy (quality-first, cost-optimized, speed-first, local-first)
 * - Circuit breaker state
 * - Budget constraints
 * - Automatic failover
 *
 * This is the primary interface for all AI calls in justfixit.AI.
 * Business logic calls router.complete() — never a provider directly.
 */

import { CostTracker } from "./cost-tracker.js";
import { loadRouterConfig, type RouterConfig } from "./config.js";
import { ProviderRegistry } from "./registry.js";
import { recordGenAiAttributes } from "./telemetry.js";
import type {
  BudgetConfig,
  CompletionRequest,
  CompletionResponse,
  CostEstimate,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  RateLimitConfig,
  RoutingStrategy,
  StreamChunk,
} from "./types.js";

/** Options for the AiRouter constructor. Budget fields are all optional. */
export interface AiRouterOptions {
  default_strategy?: RoutingStrategy;
  default_timeout_ms?: number;
  circuit_breaker_threshold?: number;
  circuit_breaker_cooldown_ms?: number;
  max_retries?: number;
  budget?: Partial<BudgetConfig>;
  rate_limit?: Partial<RateLimitConfig>;
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/**
 * AI Router — the single entry point for all LLM calls.
 *
 * Matches requests to providers based on capabilities, cost, speed,
 * and availability. Handles failover and circuit breaking automatically.
 *
 * Usage:
 * ```ts
 * const router = new AiRouter(registry, costTracker);
 * const response = await router.complete({
 *   messages: [{ role: "user", content: "Diagnose this error..." }],
 *   required_capabilities: ["chat", "reasoning"],
 *   routing: { strategy: "quality_first" },
 * });
 * ```
 */
export class AiRouter {
  private readonly registry: ProviderRegistry;
  private readonly costTracker: CostTracker;
  private readonly config: RouterConfig;

  constructor(
    registry: ProviderRegistry,
    costTracker: CostTracker,
    config?: AiRouterOptions,
  ) {
    this.registry = registry;
    this.costTracker = costTracker;

    const defaults = loadRouterConfig();
    this.config = {
      default_strategy: config?.default_strategy ?? defaults.default_strategy,
      default_timeout_ms: config?.default_timeout_ms ?? defaults.default_timeout_ms,
      circuit_breaker_threshold: config?.circuit_breaker_threshold ?? defaults.circuit_breaker_threshold,
      circuit_breaker_cooldown_ms: config?.circuit_breaker_cooldown_ms ?? defaults.circuit_breaker_cooldown_ms,
      max_retries: config?.max_retries ?? defaults.max_retries,
      budget: { ...defaults.budget, ...config?.budget },
      rate_limit: { ...defaults.rate_limit, ...config?.rate_limit },
    };

    // Apply budget to cost tracker
    this.costTracker.setBudget(this.config.budget);

    // Apply rate limits to cost tracker
    this.costTracker.setRateLimit(this.config.rate_limit);
  }

  // ---------------------------------------------------------------------------
  // Core routing
  // ---------------------------------------------------------------------------

  /**
   * Route a completion request to the best available provider.
   * Handles failover automatically — tries the next provider on failure.
   */
  async complete(request: CompletionRequest): Promise<CompletionResponse> {
    // Rate-based circuit breaker — reject before doing any work
    this.costTracker.checkRateLimit();

    // Refresh durable global daily spend rollup (cached 15s, singleflight).
    // Fails closed if a daily budget cap is active and the durable store fails.
    try {
      await this.costTracker.syncDurableDailySpend();
    } catch (err) {
      throw new AiRouterError(
        "BUDGET_EXCEEDED",
        `Durable daily budget sync failed (fail closed): ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const candidates = this.rankCandidates(request);

    if (candidates.length === 0) {
      throw new AiRouterError(
        "NO_PROVIDERS",
        `No providers available for capabilities: ${(request.required_capabilities ?? ["chat"]).join(", ")}`,
      );
    }

    let lastError: Error | null = null;
    const maxAttempts = Math.min(
      candidates.length,
      this.config.max_retries + 1,
    );

    for (let i = 0; i < maxAttempts; i++) {
      const candidate = candidates[i];
      if (!candidate) continue;
      const { provider, model } = candidate;

      // Check budget and reserve estimated cost atomically before sending so
      // concurrent bursts cannot blow past the daily/monthly spend cap.
      const estimate = provider.estimateCost({
        ...request,
        model: model.id,
      });

      if (!this.costTracker.reserveCost(estimate.estimated_cost_usd)) {
        // Skip this provider, try a cheaper one
        continue;
      }

      try {
        const response = await provider.complete({
          ...request,
          model: model.id,
          timeout_ms: request.timeout_ms ?? this.config.default_timeout_ms,
        });

        // Record success
        this.registry.recordSuccess(provider.id);
        this.costTracker.record(response, request.metadata);
        this.costTracker.recordRequestTimestamp(response.estimated_cost_usd);

        // OTel GenAI semantic conventions
        recordGenAiAttributes({
          provider: response.provider,
          request_model: model.id,
          response_model: response.model,
          temperature: request.temperature,
          max_tokens: request.max_tokens,
          usage: {
            input_tokens: response.input_tokens,
            output_tokens: response.output_tokens,
          },
          duration_ms: response.latency_ms,
        });

        return response;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
        this.registry.recordFailure(provider.id);
      } finally {
        this.costTracker.releaseCost(estimate.estimated_cost_usd);
      }
    }

    throw new AiRouterError(
      "ALL_PROVIDERS_FAILED",
      `All ${maxAttempts} provider(s) failed. Last error: ${lastError?.message ?? "unknown"}`,
    );
  }

  /**
   * Stream a completion from the best available provider.
   * Does NOT failover mid-stream — if the chosen provider fails during streaming,
   * the error propagates. Use complete() for automatic failover.
   */
  async *streamComplete(
    request: CompletionRequest,
  ): AsyncGenerator<StreamChunk, void, unknown> {
    // Rate-based circuit breaker — reject before doing any work
    this.costTracker.checkRateLimit();

    // Refresh durable global daily spend rollup (cached 15s, singleflight).
    try {
      await this.costTracker.syncDurableDailySpend();
    } catch (err) {
      throw new AiRouterError(
        "BUDGET_EXCEEDED",
        `Durable daily budget sync failed (fail closed): ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const candidates = this.rankCandidates(request);

    if (candidates.length === 0) {
      throw new AiRouterError(
        "NO_PROVIDERS",
        `No providers available for capabilities: ${(request.required_capabilities ?? ["chat"]).join(", ")}`,
      );
    }

    const first = candidates[0]!;
    const { provider, model } = first;

    // Check budget and reserve in-flight estimate atomically
    const estimate = provider.estimateCost({
      ...request,
      model: model.id,
    });

    if (!this.costTracker.reserveCost(estimate.estimated_cost_usd)) {
      throw new AiRouterError(
        "BUDGET_EXCEEDED",
        `Estimated cost $${estimate.estimated_cost_usd.toFixed(4)} would exceed budget`,
      );
    }

    let totalInputTokens = 0;
    let totalOutputTokens = 0;

    try {
      for await (const chunk of provider.streamComplete({
        ...request,
        model: model.id,
        timeout_ms: request.timeout_ms ?? this.config.default_timeout_ms,
      })) {
        if (chunk.input_tokens) totalInputTokens = chunk.input_tokens;
        if (chunk.output_tokens) totalOutputTokens = chunk.output_tokens;

        yield chunk;
      }

      this.registry.recordSuccess(provider.id);

      // Record cost after stream completes
      if (totalInputTokens > 0 || totalOutputTokens > 0) {
        const record = this.costTracker.recordManual(
          provider.id,
          model.id,
          totalInputTokens,
          totalOutputTokens,
          model.pricing,
          request.metadata,
        );
        this.costTracker.recordRequestTimestamp(record.cost_usd);
      } else {
        this.costTracker.recordRequestTimestamp(0);
      }
    } catch (err) {
      this.registry.recordFailure(provider.id);
      throw err;
    } finally {
      this.costTracker.releaseCost(estimate.estimated_cost_usd);
    }
  }

  /**
   * Get a cost estimate without sending the request.
   * Returns estimates from all eligible providers, sorted by cost.
   */
  estimateCosts(request: CompletionRequest): CostEstimate[] {
    const candidates = this.rankCandidates(request);
    return candidates.map(({ provider, model }) =>
      provider.estimateCost({ ...request, model: model.id }),
    );
  }

  // ---------------------------------------------------------------------------
  // Candidate ranking
  // ---------------------------------------------------------------------------

  /**
   * Rank provider/model candidates for a request.
   * Returns candidates sorted by the chosen routing strategy.
   */
  rankCandidates(
    request: CompletionRequest,
  ): Array<{ provider: LlmProvider; model: ModelConfig; score: number }> {
    const maxCostUsd = request.routing?.max_cost_usd;
    if (maxCostUsd !== undefined && (
      typeof maxCostUsd !== "number" || !Number.isFinite(maxCostUsd) || maxCostUsd < 0
    )) {
      throw new TypeError("routing.max_cost_usd must be a finite nonnegative number");
    }

    const requiredCaps: LlmCapability[] = request.required_capabilities ?? [
      "chat",
    ];
    const strategy: RoutingStrategy =
      request.routing?.strategy ?? this.config.default_strategy;

    // Get all provider/model pairs that match capabilities
    let candidates = this.registry.findModelsByCapabilities(requiredCaps);

    // Apply provider whitelist/blacklist
    if (request.routing?.providers) {
      const allowed = new Set(request.routing.providers);
      candidates = candidates.filter((c) => allowed.has(c.provider.id));
    }
    if (request.routing?.exclude_providers) {
      const excluded = new Set(request.routing.exclude_providers);
      candidates = candidates.filter((c) => !excluded.has(c.provider.id));
    }

    // Apply model whitelist
    if (request.routing?.models) {
      const allowedModels = new Set(request.routing.models);
      candidates = candidates.filter((c) => allowedModels.has(c.model.id));
    }

    if (maxCostUsd !== undefined) {
      candidates = candidates.filter(({ provider, model }) => {
        try {
          const cost = provider.estimateCost({ ...request, model: model.id }).estimated_cost_usd;
          return typeof cost === "number" && Number.isFinite(cost) && cost >= 0 && cost <= maxCostUsd;
        } catch {
          return false;
        }
      });
    }

    // Score and sort based on strategy
    const scored = candidates.map((c) => ({
      ...c,
      score: this.scoreCandidate(c.provider, c.model, strategy, request),
    }));

    // Sort descending by score (highest score = best candidate).
    // Deterministic tie-breaker: prefer `model.is_default`, then lower combined token price.
    scored.sort((a, b) => {
      if (Math.abs(b.score - a.score) > 1e-9) {
        return b.score - a.score;
      }
      const defaultDiff = (b.model.is_default ? 1 : 0) - (a.model.is_default ? 1 : 0);
      if (defaultDiff !== 0) return defaultDiff;
      const priceA = a.model.pricing.input_per_mtok + a.model.pricing.output_per_mtok;
      const priceB = b.model.pricing.input_per_mtok + b.model.pricing.output_per_mtok;
      return priceA - priceB;
    });

    return scored;
  }

  // ---------------------------------------------------------------------------
  // Scoring
  // ---------------------------------------------------------------------------

  /**
   * Score a provider/model candidate.
   * Higher score = better match for the routing strategy.
   */
  private scoreCandidate(
    provider: LlmProvider,
    model: ModelConfig,
    strategy: RoutingStrategy,
    request: CompletionRequest,
  ): number {
    let score = 0;

    // Base score from strategy
    switch (strategy) {
      case "quality_first":
        score = this.scoreQuality(provider, model);
        break;
      case "cost_optimized":
        score = this.scoreCost(model, request);
        break;
      case "speed_first":
        score = this.scoreSpeed(provider, model);
        break;
      case "local_first":
        score = this.scoreLocalFirst(provider, model);
        break;
    }

    // Bonus for provider health
    const health = this.registry.getHealth(provider.id);
    if (health) {
      if (health.available) score += 10;
      score += health.success_rate * 5;
    }

    return score;
  }

  /** Score for quality_first strategy. Prefers flagship models from top providers. */
  private scoreQuality(provider: LlmProvider, model: ModelConfig): number {
    let score = 0;

    // Provider reputation scoring
    const qualityTier: Record<string, number> = {
      anthropic: 100,
      openai: 95,
      google: 90,
      xai: 80,
      deepseek: 75,
      mistral: 70,
      perplexity: 65,
      groq: 60,
      openrouter: 50,
      ollama: 30,
    };
    score += qualityTier[provider.id] ?? 40;

    // Larger context window = more capable
    score += Math.log2(model.context_window / 1000);

    // More capabilities = more versatile
    score += model.capabilities.length * 2;

    // Reasoning capability is a quality signal
    if (model.capabilities.includes("reasoning")) score += 15;

    // Tie-breakers (strictly < 0.6 so they never override provider tier or
    // capability differences): prefer provider default model and lower
    // combined token price so equal-capability tiers (e.g. Sonnet vs Opus)
    // never accidentally pick the most expensive model on a tie.
    if (model.is_default) score += 0.5;
    const combinedPrice = model.pricing.input_per_mtok + model.pricing.output_per_mtok;
    score += 0.1 / (1 + Math.max(0, combinedPrice));

    return score;
  }

  /** Score for cost_optimized strategy. Prefers cheapest models. */
  private scoreCost(model: ModelConfig, request: CompletionRequest): number {
    const estimatedInputTokens = 1000; // Rough estimate for scoring
    const estimatedOutputTokens = request.max_tokens ?? 1024;
    const cost =
      (estimatedInputTokens / 1_000_000) * model.pricing.input_per_mtok +
      (estimatedOutputTokens / 1_000_000) * model.pricing.output_per_mtok;

    // Invert: lower cost = higher score. Scale to make meaningful.
    // Free local models get top score.
    if (cost === 0) return 200;
    return 100 / (cost * 1000 + 1);
  }

  /** Score for speed_first strategy. Prefers fast-response models. */
  private scoreSpeed(provider: LlmProvider, model: ModelConfig): number {
    let score = 0;

    // fast_response capability
    if (model.capabilities.includes("fast_response")) score += 50;

    // Provider speed reputation
    const speedTier: Record<string, number> = {
      groq: 100,
      ollama: 80, // Local = no network latency
      xai: 60,
      anthropic: 50,
      openai: 50,
      google: 50,
      deepseek: 40,
      mistral: 40,
      perplexity: 35,
      openrouter: 30, // Extra routing hop
    };
    score += speedTier[provider.id] ?? 30;

    // Lower cost models tend to be faster (smaller)
    if (model.pricing.input_per_mtok < 1) score += 20;

    // Health-based latency bonus
    const health = this.registry.getHealth(provider.id);
    if (health && health.latency_p50_ms > 0) {
      score += Math.max(0, 50 - health.latency_p50_ms / 100);
    }

    return score;
  }

  /** Score for local_first strategy. Strongly prefers local providers. */
  private scoreLocalFirst(
    provider: LlmProvider,
    model: ModelConfig,
  ): number {
    let score = 0;

    // Massive bonus for local providers
    if (provider.type === "local") {
      score += 200;
    } else if (provider.type === "self_hosted") {
      score += 150;
    } else {
      score += 10; // Cloud providers are last resort
    }

    // Free models get a bonus
    if (
      model.pricing.input_per_mtok === 0 &&
      model.pricing.output_per_mtok === 0
    ) {
      score += 50;
    }

    // Still consider capability breadth
    score += model.capabilities.length;

    return score;
  }

  // ---------------------------------------------------------------------------
  // Diagnostics
  // ---------------------------------------------------------------------------

  /** Get a summary of the router state for debugging. */
  getStatus(): RouterStatus {
    return {
      provider_count: this.registry.size,
      providers: this.registry.getAll().map((p) => ({
        id: p.id,
        name: p.name,
        type: p.type,
        model_count: p.models.length,
        circuit_open: this.registry.isCircuitOpen(p.id),
        health: this.registry.getHealth(p.id),
      })),
      budget: this.costTracker.getBudgetStatus(),
      config: {
        default_strategy: this.config.default_strategy,
        default_timeout_ms: this.config.default_timeout_ms,
        max_retries: this.config.max_retries,
      },
    };
  }
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

export type AiRouterErrorCode =
  | "NO_PROVIDERS"
  | "ALL_PROVIDERS_FAILED"
  | "BUDGET_EXCEEDED"
  | "RATE_LIMITED"
  | "INVALID_REQUEST";

export class AiRouterError extends Error {
  readonly code: AiRouterErrorCode;

  constructor(code: AiRouterErrorCode, message: string) {
    super(message);
    this.code = code;
    this.name = "AiRouterError";
  }
}

// ---------------------------------------------------------------------------
// Status types
// ---------------------------------------------------------------------------

export interface RouterStatus {
  provider_count: number;
  providers: Array<{
    id: string;
    name: string;
    type: string;
    model_count: number;
    circuit_open: boolean;
    health: import("./types.js").ProviderHealth | undefined;
  }>;
  budget: import("./types.js").BudgetStatus;
  config: {
    default_strategy: string;
    default_timeout_ms: number;
    max_retries: number;
  };
}
