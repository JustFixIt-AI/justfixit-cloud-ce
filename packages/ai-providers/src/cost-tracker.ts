/**
 * @justfixit/ai-providers — Cost tracker
 *
 * Tracks per-provider, per-model cost and token usage.
 * Enforces daily/monthly budget limits.
 * Exports metrics compatible with OpenTelemetry.
 */

import type {
  BudgetConfig,
  BudgetStatus,
  CompletionResponse,
  CostRecord,
  ModelPricing,
  RateLimitConfig,
} from "./types.js";
import type { TokenStore } from "./token-store.js";
import { mapMetadataToContext } from "./token-store.js";

/**
 * Lightweight durable daily & monthly AI budget rollup store (e.g., Firestore
 * docs `ai_budget/YYYY-MM-DD` and `ai_budget/month-YYYY-MM` updated with atomic
 * increments and read with a 15s local cache) so global AI spend caps survive
 * cold starts and multi-instance horizontal scaling.
 */
export interface DurableBudgetRollupStore {
  /** Read cumulative USD spent globally for UTC `dateKey` (`YYYY-MM-DD`). */
  getDailySpentUsd(dateKey: string): Promise<number>;
  /** Atomically add `deltaUsd` to UTC `dateKey` (`YYYY-MM-DD`). */
  incrementDailySpentUsd(dateKey: string, deltaUsd: number): Promise<number | void>;
  /** Read cumulative USD spent globally for UTC `monthKey` (`YYYY-MM`). */
  getMonthlySpentUsd?(monthKey: string): Promise<number>;
  /** Atomically add `deltaUsd` to UTC `monthKey` (`YYYY-MM`). */
  incrementMonthlySpentUsd?(monthKey: string, deltaUsd: number): Promise<number | void>;
}

/** Default local cache TTL (ms) for durable daily spend rollups (15 seconds). */
export const DEFAULT_DURABLE_BUDGET_CACHE_TTL_MS = 15_000;

// ---------------------------------------------------------------------------
// Circuit breaker error
// ---------------------------------------------------------------------------

export type CircuitBreakerReason =
  | "requests_per_minute"
  | "requests_per_hour"
  | "cost_per_minute";

/**
 * Thrown when the rate-based circuit breaker trips.
 * Callers should catch this and back off — NOT silently retry.
 */
export class CircuitBreakerError extends Error {
  readonly reason: CircuitBreakerReason;
  readonly limit: number;
  readonly current: number;
  readonly cooldown_ms: number;

  constructor(opts: {
    reason: CircuitBreakerReason;
    limit: number;
    current: number;
    cooldown_ms: number;
  }) {
    super(
      `Circuit breaker tripped: ${opts.reason} — ` +
      `current ${opts.reason === "cost_per_minute" ? `$${opts.current.toFixed(4)}` : opts.current} ` +
      `exceeds limit ${opts.reason === "cost_per_minute" ? `$${opts.limit.toFixed(4)}` : opts.limit} ` +
      `(cooldown ${opts.cooldown_ms}ms)`,
    );
    this.name = "CircuitBreakerError";
    this.reason = opts.reason;
    this.limit = opts.limit;
    this.current = opts.current;
    this.cooldown_ms = opts.cooldown_ms;
  }
}

// ---------------------------------------------------------------------------
// Cost tracker
// ---------------------------------------------------------------------------

/**
 * Tracks LLM API costs across all providers.
 *
 * Records every completion's token usage and estimated cost.
 * Enforces budget limits to prevent runaway spending.
 * Provides summaries for telemetry and dashboards.
 */
export class CostTracker {
  private readonly records: CostRecord[] = [];
  private budget: BudgetConfig;
  private tokenStore?: TokenStore;
  private onUsageRecorded?: (record: CostRecord) => void;
  private durableBudgetStore?: DurableBudgetRollupStore;
  private durableBudgetCacheTtlMs = DEFAULT_DURABLE_BUDGET_CACHE_TTL_MS;
  private durableDateKey = "";
  private durableDailySpentUsd = 0;
  private flushedSinceDurableSync = 0;
  private unflushedLocalDelta = 0;
  private failedWriteDelta = 0;
  private durableLastSyncedAt = 0;
  private durableSyncFailed = false;
  private inFlightDurableSync: Promise<number> | null = null;
  private durableMonthKey = "";
  private durableMonthlySpentUsd = 0;
  private flushedSinceMonthlySync = 0;
  private unflushedMonthlyDelta = 0;
  private failedMonthlyWriteDelta = 0;
  private durableMonthlyLastSyncedAt = 0;
  private durableMonthlySyncFailed = false;
  private inFlightMonthlySync: Promise<number> | null = null;
  private pendingCostUsd = 0;

  /** Maximum number of records to keep in memory. Oldest are evicted. */
  private readonly maxRecords: number;

  /** Rate limit configuration. */
  private rateLimit: RateLimitConfig;

  /**
   * Sliding window of request timestamps (epoch ms) for rate limiting.
   * Kept sorted ascending. Entries older than 1 hour are pruned on access.
   */
  private readonly requestTimestamps: number[] = [];

  /**
   * Sliding window of (timestamp, cost) pairs for cost-per-minute tracking.
   * Entries older than 1 hour are pruned on access.
   */
  private readonly costWindow: Array<{ ts: number; cost: number }> = [];

  /** When the breaker is tripped, requests are rejected until this epoch ms. */
  private cooldownUntil = 0;

  constructor(options?: {
    budget?: Partial<BudgetConfig>;
    max_records?: number;
    rate_limit?: Partial<RateLimitConfig>;
  }) {
    this.budget = {
      daily_limit_usd: options?.budget?.daily_limit_usd ?? 0,
      monthly_limit_usd: options?.budget?.monthly_limit_usd ?? 0,
      per_request_limit_usd: options?.budget?.per_request_limit_usd ?? 0,
    };
    this.maxRecords = options?.max_records ?? 100_000;
    this.rateLimit = {
      max_requests_per_minute: options?.rate_limit?.max_requests_per_minute ?? 60,
      max_requests_per_hour: options?.rate_limit?.max_requests_per_hour ?? 500,
      max_cost_per_minute_usd: options?.rate_limit?.max_cost_per_minute_usd ?? 1.0,
      cooldown_ms: options?.rate_limit?.cooldown_ms ?? 60_000,
    };
  }

  // ---------------------------------------------------------------------------
  // Token store
  // ---------------------------------------------------------------------------

  /** Attach a persistent TokenStore. Records will be fire-and-forget persisted. */
  setTokenStore(store: TokenStore): void {
    this.tokenStore = store;
  }

  /**
   * Register a synchronous callback invoked whenever token/cost usage is
   * recorded (e.g., to update per-user in-memory quota caches immediately).
   */
  setOnUsageRecorded(callback: ((record: CostRecord) => void) | undefined): void {
    this.onUsageRecorded = callback;
  }

  /**
   * Attach an optional durable daily & monthly budget rollup store (e.g.,
   * Firestore documents `ai_budget/YYYY-MM-DD` and `ai_budget/month-YYYY-MM`)
   * so global AI spend caps survive Cloud Run cold starts and multi-instance
   * scaling.
   */
  setDurableBudgetStore(
    store: DurableBudgetRollupStore | undefined,
    options?: { cacheTtlMs?: number },
  ): void {
    this.durableBudgetStore = store;
    const ttl = options?.cacheTtlMs ?? DEFAULT_DURABLE_BUDGET_CACHE_TTL_MS;
    this.durableBudgetCacheTtlMs =
      typeof ttl === "number" && Number.isFinite(ttl) && ttl >= 0
        ? ttl
        : DEFAULT_DURABLE_BUDGET_CACHE_TTL_MS;
    this.resetDurableStateForDate("");
    this.resetDurableStateForMonth("");
  }

  private resetDurableStateForDate(dateKey: string): void {
    this.durableDateKey = dateKey;
    this.durableDailySpentUsd = 0;
    this.flushedSinceDurableSync = 0;
    this.unflushedLocalDelta = 0;
    this.failedWriteDelta = 0;
    this.durableLastSyncedAt = 0;
    this.durableSyncFailed = false;
    this.inFlightDurableSync = null;
  }

  private resetDurableStateForMonth(monthKey: string): void {
    this.durableMonthKey = monthKey;
    this.durableMonthlySpentUsd = 0;
    this.flushedSinceMonthlySync = 0;
    this.unflushedMonthlyDelta = 0;
    this.failedMonthlyWriteDelta = 0;
    this.durableMonthlyLastSyncedAt = 0;
    this.durableMonthlySyncFailed = false;
    this.inFlightMonthlySync = null;
  }

  private getEffectiveDurableDailySpent(now: Date): number {
    if (!this.durableBudgetStore || this.durableDateKey !== utcDateKey(now)) {
      return 0;
    }
    return (
      this.durableDailySpentUsd +
      this.flushedSinceDurableSync +
      this.unflushedLocalDelta +
      this.failedWriteDelta
    );
  }

  private getEffectiveDurableMonthlySpent(now: Date): number {
    if (!this.durableBudgetStore || this.durableMonthKey !== utcMonthKey(now)) {
      return 0;
    }
    return (
      this.durableMonthlySpentUsd +
      this.flushedSinceMonthlySync +
      this.unflushedMonthlyDelta +
      this.failedMonthlyWriteDelta
    );
  }

  /**
   * Refresh the cached durable daily (and, when supported, monthly) spend
   * totals if stale beyond `durableBudgetCacheTtlMs` (default 15s) using
   * singleflight deduplication.
   *
   * Security / fail-closed invariants:
   * - Concurrent cold requests share a single in-flight read promise per window.
   * - Local writes that complete during or fail around an async read are
   *   preserved (never zeroed out).
   * - When `budget.daily_limit_usd > 0` or `budget.monthly_limit_usd > 0` and
   *   the corresponding durable read fails without a valid fresh sync, marks the
   *   sync failed and throws so callers fail closed rather than permitting
   *   unbounded spend.
   */
  async syncDurableDailySpend(now: Date = new Date()): Promise<number> {
    if (!this.durableBudgetStore) {
      return this.getSpentSince(startOfDay(now));
    }
    const tasks: [Promise<number>, Promise<number> | null] = [
      this.syncDurableDailyOnly(now),
      this.durableBudgetStore.getMonthlySpentUsd
        ? this.syncDurableMonthlyOnly(now)
        : null,
    ];
    if (!tasks[1]) {
      return tasks[0];
    }
    const [dailyResult, monthlyResult] = await Promise.allSettled([tasks[0], tasks[1]]);
    if (dailyResult.status === "rejected") {
      throw dailyResult.reason;
    }
    if (monthlyResult.status === "rejected") {
      throw monthlyResult.reason;
    }
    return dailyResult.value;
  }

  /** Alias for `syncDurableDailySpend()` reflecting both daily and monthly rollups. */
  async syncDurableSpend(now: Date = new Date()): Promise<number> {
    return this.syncDurableDailySpend(now);
  }

  private async syncDurableDailyOnly(now: Date): Promise<number> {
    const store = this.durableBudgetStore;
    if (!store) {
      return this.getSpentSince(startOfDay(now));
    }
    const dateKey = utcDateKey(now);
    const nowMs = now.getTime();
    if (dateKey !== this.durableDateKey) {
      this.resetDurableStateForDate(dateKey);
    }
    if (
      !this.durableSyncFailed &&
      this.durableLastSyncedAt > 0 &&
      nowMs - this.durableLastSyncedAt < this.durableBudgetCacheTtlMs
    ) {
      return this.getEffectiveDurableDailySpent(now);
    }
    if (this.inFlightDurableSync) {
      return this.inFlightDurableSync;
    }

    const flushedBeforeRead = this.flushedSinceDurableSync;

    let syncPromise: Promise<number> | null = null;
    syncPromise = (async () => {
      try {
        const remoteSpent = await store.getDailySpentUsd(dateKey);
        if (
          typeof remoteSpent !== "number" ||
          !Number.isFinite(remoteSpent) ||
          remoteSpent < 0
        ) {
          throw new Error(`Invalid durable daily spend value: ${String(remoteSpent)}`);
        }
        if (this.durableDateKey === dateKey) {
          this.durableDailySpentUsd = remoteSpent;
          // Subtract only the local spend that was ALREADY flushed before this
          // read began; any writes flushed concurrently during the read (plus
          // all unflushed/failed writes) remain preserved.
          this.flushedSinceDurableSync = Math.max(
            0,
            this.flushedSinceDurableSync - flushedBeforeRead,
          );
          this.durableLastSyncedAt = Date.now();
          this.durableSyncFailed = false;
        }
        return this.getEffectiveDurableDailySpent(now);
      } catch (err: unknown) {
        if (this.durableDateKey === dateKey) {
          this.durableSyncFailed = true;
        }
        console.error(
          "[cost-tracker] Durable daily budget sync failed:",
          err instanceof Error ? err.message : err,
        );
        if (this.budget.daily_limit_usd > 0) {
          throw err instanceof Error ? err : new Error(String(err));
        }
        return this.getEffectiveDurableDailySpent(now);
      } finally {
        if (this.inFlightDurableSync === syncPromise) {
          this.inFlightDurableSync = null;
        }
      }
    })();

    this.inFlightDurableSync = syncPromise;
    return syncPromise;
  }

  private async syncDurableMonthlyOnly(now: Date): Promise<number> {
    const store = this.durableBudgetStore;
    if (!store?.getMonthlySpentUsd) {
      return this.getSpentSince(startOfMonth(now));
    }
    const monthKey = utcMonthKey(now);
    const nowMs = now.getTime();
    if (monthKey !== this.durableMonthKey) {
      this.resetDurableStateForMonth(monthKey);
    }
    if (
      !this.durableMonthlySyncFailed &&
      this.durableMonthlyLastSyncedAt > 0 &&
      nowMs - this.durableMonthlyLastSyncedAt < this.durableBudgetCacheTtlMs
    ) {
      return this.getEffectiveDurableMonthlySpent(now);
    }
    if (this.inFlightMonthlySync) {
      return this.inFlightMonthlySync;
    }

    const flushedBeforeRead = this.flushedSinceMonthlySync;

    let syncPromise: Promise<number> | null = null;
    syncPromise = (async () => {
      try {
        const remoteSpent = await store.getMonthlySpentUsd!(monthKey);
        if (
          typeof remoteSpent !== "number" ||
          !Number.isFinite(remoteSpent) ||
          remoteSpent < 0
        ) {
          throw new Error(`Invalid durable monthly spend value: ${String(remoteSpent)}`);
        }
        if (this.durableMonthKey === monthKey) {
          this.durableMonthlySpentUsd = remoteSpent;
          this.flushedSinceMonthlySync = Math.max(
            0,
            this.flushedSinceMonthlySync - flushedBeforeRead,
          );
          this.durableMonthlyLastSyncedAt = Date.now();
          this.durableMonthlySyncFailed = false;
        }
        return this.getEffectiveDurableMonthlySpent(now);
      } catch (err: unknown) {
        if (this.durableMonthKey === monthKey) {
          this.durableMonthlySyncFailed = true;
        }
        console.error(
          "[cost-tracker] Durable monthly budget sync failed:",
          err instanceof Error ? err.message : err,
        );
        if (this.budget.monthly_limit_usd > 0) {
          throw err instanceof Error ? err : new Error(String(err));
        }
        return this.getEffectiveDurableMonthlySpent(now);
      } finally {
        if (this.inFlightMonthlySync === syncPromise) {
          this.inFlightMonthlySync = null;
        }
      }
    })();

    this.inFlightMonthlySync = syncPromise;
    return syncPromise;
  }

  /**
   * Atomically check budget (including all in-flight reservations) and reserve
   * `estimatedCostUsd` before firing an LLM request. Always pair with
   * `releaseCost()` in a `finally` block.
   */
  reserveCost(estimatedCostUsd: number): boolean {
    const safeCost =
      typeof estimatedCostUsd === "number" &&
      Number.isFinite(estimatedCostUsd) &&
      estimatedCostUsd > 0
        ? estimatedCostUsd
        : 0;
    if (this.wouldExceedBudget(safeCost)) {
      return false;
    }
    this.pendingCostUsd += safeCost;
    return true;
  }

  /** Release a previously reserved in-flight cost estimate. */
  releaseCost(reservedCostUsd: number): void {
    const safeCost =
      typeof reservedCostUsd === "number" &&
      Number.isFinite(reservedCostUsd) &&
      reservedCostUsd > 0
        ? reservedCostUsd
        : 0;
    this.pendingCostUsd = Math.max(0, round6(this.pendingCostUsd - safeCost));
  }

  /** Current sum of reserved in-flight LLM cost estimates (USD). */
  get reservedCostUsd(): number {
    return round6(this.pendingCostUsd);
  }

  // ---------------------------------------------------------------------------
  // Recording
  // ---------------------------------------------------------------------------

  /** Record a completed request. */
  record(response: CompletionResponse, metadata?: Record<string, string>): CostRecord {
    const record: CostRecord = {
      provider_id: response.provider,
      model_id: response.model,
      input_tokens: response.input_tokens,
      output_tokens: response.output_tokens,
      cost_usd: response.estimated_cost_usd,
      timestamp: new Date(),
      request_metadata: metadata,
    };

    this.records.push(record);

    // Evict oldest records if over limit
    if (this.records.length > this.maxRecords) {
      this.records.splice(0, this.records.length - this.maxRecords);
    }

    this.persistRecord(record);
    this.recordDurableDailySpend(record.cost_usd, record.timestamp);
    this.recordDurableMonthlySpend(record.cost_usd, record.timestamp);
    this.notifyUsageRecorded(record);

    return record;
  }

  /** Record a cost manually (e.g., for streaming where tokens are counted at the end). */
  recordManual(
    providerId: string,
    modelId: string,
    inputTokens: number,
    outputTokens: number,
    pricing: ModelPricing,
    metadata?: Record<string, string>,
  ): CostRecord {
    const inputCost = (inputTokens / 1_000_000) * pricing.input_per_mtok;
    const outputCost = (outputTokens / 1_000_000) * pricing.output_per_mtok;
    const totalCost =
      Math.round((inputCost + outputCost) * 1_000_000) / 1_000_000;

    const record: CostRecord = {
      provider_id: providerId,
      model_id: modelId,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cost_usd: totalCost,
      timestamp: new Date(),
      request_metadata: metadata,
    };

    this.records.push(record);

    if (this.records.length > this.maxRecords) {
      this.records.splice(0, this.records.length - this.maxRecords);
    }

    this.persistRecord(record);
    this.recordDurableDailySpend(record.cost_usd, record.timestamp);
    this.recordDurableMonthlySpend(record.cost_usd, record.timestamp);
    this.notifyUsageRecorded(record);

    return record;
  }

  private notifyUsageRecorded(record: CostRecord): void {
    if (!this.onUsageRecorded) return;
    try {
      this.onUsageRecorded(record);
    } catch (err: unknown) {
      console.error(
        "[cost-tracker] onUsageRecorded callback failed:",
        err instanceof Error ? err.message : err,
      );
    }
  }

  private recordDurableDailySpend(deltaUsd: number, timestamp: Date): void {
    if (!this.durableBudgetStore || !(deltaUsd > 0)) return;
    const dateKey = utcDateKey(timestamp);
    if (dateKey !== this.durableDateKey) {
      this.resetDurableStateForDate(dateKey);
    }
    this.unflushedLocalDelta += deltaUsd;
    const store = this.durableBudgetStore;
    void Promise.resolve()
      .then(() => store.incrementDailySpentUsd(dateKey, deltaUsd))
      .then(
        () => {
          if (this.durableDateKey === dateKey) {
            this.unflushedLocalDelta = Math.max(0, this.unflushedLocalDelta - deltaUsd);
            this.flushedSinceDurableSync += deltaUsd;
          }
        },
        (err: unknown) => {
          if (this.durableDateKey === dateKey) {
            this.unflushedLocalDelta = Math.max(0, this.unflushedLocalDelta - deltaUsd);
            this.failedWriteDelta += deltaUsd;
          }
          console.error(
            "[cost-tracker] Durable daily budget increment failed:",
            err instanceof Error ? err.message : err,
          );
        },
      );
  }

  private recordDurableMonthlySpend(deltaUsd: number, timestamp: Date): void {
    const store = this.durableBudgetStore;
    if (!store?.incrementMonthlySpentUsd || !(deltaUsd > 0)) return;
    const monthKey = utcMonthKey(timestamp);
    if (monthKey !== this.durableMonthKey) {
      this.resetDurableStateForMonth(monthKey);
    }
    this.unflushedMonthlyDelta += deltaUsd;
    void Promise.resolve()
      .then(() => store.incrementMonthlySpentUsd!(monthKey, deltaUsd))
      .then(
        () => {
          if (this.durableMonthKey === monthKey) {
            this.unflushedMonthlyDelta = Math.max(0, this.unflushedMonthlyDelta - deltaUsd);
            this.flushedSinceMonthlySync += deltaUsd;
          }
        },
        (err: unknown) => {
          if (this.durableMonthKey === monthKey) {
            this.unflushedMonthlyDelta = Math.max(0, this.unflushedMonthlyDelta - deltaUsd);
            this.failedMonthlyWriteDelta += deltaUsd;
          }
          console.error(
            "[cost-tracker] Durable monthly budget increment failed:",
            err instanceof Error ? err.message : err,
          );
        },
      );
  }

  private persistRecord(record: CostRecord): void {
    if (!this.tokenStore) return;

    const onError = (err: unknown): void => {
      console.error("[cost-tracker] TokenStore persist failed:", err instanceof Error ? err.message : err);
    };
    try {
      const entry = {
        id: crypto.randomUUID(),
        timestamp: record.timestamp.toISOString(),
        model: record.model_id,
        provider: record.provider_id,
        input_tokens: record.input_tokens,
        output_tokens: record.output_tokens,
        estimated_cost_usd: record.cost_usd,
        latency_ms: 0,
        context: mapMetadataToContext(record.request_metadata),
      };
      void this.tokenStore.record(entry).catch(onError);
    } catch (err: unknown) {
      onError(err);
    }
  }

  // ---------------------------------------------------------------------------
  // Rate-based circuit breaker
  // ---------------------------------------------------------------------------

  /** Update rate limit configuration. */
  setRateLimit(config: Partial<RateLimitConfig>): void {
    if (config.max_requests_per_minute !== undefined) {
      this.rateLimit.max_requests_per_minute = config.max_requests_per_minute;
    }
    if (config.max_requests_per_hour !== undefined) {
      this.rateLimit.max_requests_per_hour = config.max_requests_per_hour;
    }
    if (config.max_cost_per_minute_usd !== undefined) {
      this.rateLimit.max_cost_per_minute_usd = config.max_cost_per_minute_usd;
    }
    if (config.cooldown_ms !== undefined) {
      this.rateLimit.cooldown_ms = config.cooldown_ms;
    }
  }

  /** Get current rate limit configuration. */
  getRateLimitConfig(): Readonly<RateLimitConfig> {
    return { ...this.rateLimit };
  }

  /**
   * Check rate limits before a request. Throws CircuitBreakerError if tripped.
   *
   * Must be called BEFORE sending each request. After the request completes,
   * call `recordRequestTimestamp()` to track it in the sliding window.
   */
  checkRateLimit(now: number = Date.now()): void {
    // If in cooldown, check if it has expired
    if (now < this.cooldownUntil) {
      throw new CircuitBreakerError({
        reason: "requests_per_minute",
        limit: 0,
        current: 0,
        cooldown_ms: this.cooldownUntil - now,
      });
    }

    this.pruneWindows(now);

    const oneMinuteAgo = now - 60_000;

    // Check requests in last 1 minute (sliding window)
    const requestsLastMinute = this.countSince(this.requestTimestamps, oneMinuteAgo);
    if (
      this.rateLimit.max_requests_per_minute > 0 &&
      requestsLastMinute >= this.rateLimit.max_requests_per_minute
    ) {
      this.tripBreaker(now);
      const err = new CircuitBreakerError({
        reason: "requests_per_minute",
        limit: this.rateLimit.max_requests_per_minute,
        current: requestsLastMinute,
        cooldown_ms: this.rateLimit.cooldown_ms,
      });
      this.logTrip(err);
      throw err;
    }

    // Check requests in last 1 hour (sliding window)
    const oneHourAgo = now - 3_600_000;
    const requestsLastHour = this.countSince(this.requestTimestamps, oneHourAgo);
    if (
      this.rateLimit.max_requests_per_hour > 0 &&
      requestsLastHour >= this.rateLimit.max_requests_per_hour
    ) {
      this.tripBreaker(now);
      const err = new CircuitBreakerError({
        reason: "requests_per_hour",
        limit: this.rateLimit.max_requests_per_hour,
        current: requestsLastHour,
        cooldown_ms: this.rateLimit.cooldown_ms,
      });
      this.logTrip(err);
      throw err;
    }

    // Check cost in last 1 minute (sliding window)
    if (this.rateLimit.max_cost_per_minute_usd > 0) {
      let costLastMinute = 0;
      for (const entry of this.costWindow) {
        if (entry.ts >= oneMinuteAgo) costLastMinute += entry.cost;
      }
      if (costLastMinute >= this.rateLimit.max_cost_per_minute_usd) {
        this.tripBreaker(now);
        const err = new CircuitBreakerError({
          reason: "cost_per_minute",
          limit: this.rateLimit.max_cost_per_minute_usd,
          current: round6(costLastMinute),
          cooldown_ms: this.rateLimit.cooldown_ms,
        });
        this.logTrip(err);
        throw err;
      }
    }
  }

  /**
   * Record a request timestamp and cost into the sliding window.
   * Called AFTER a successful request (or after cost is known).
   */
  recordRequestTimestamp(cost: number = 0, now: number = Date.now()): void {
    this.requestTimestamps.push(now);
    if (cost > 0) {
      this.costWindow.push({ ts: now, cost });
    }
  }

  /** Returns true if the circuit breaker is currently in cooldown. */
  isRateLimited(now: number = Date.now()): boolean {
    if (now < this.cooldownUntil) return true;
    try {
      this.checkRateLimit(now);
      return false;
    } catch {
      return true;
    }
  }

  /** Manually reset the circuit breaker cooldown. */
  resetCircuitBreaker(): void {
    this.cooldownUntil = 0;
  }

  /** Prune entries older than 1 hour from sliding windows. */
  private pruneWindows(now: number): void {
    const oneHourAgo = now - 3_600_000;

    // Prune request timestamps
    while (this.requestTimestamps.length > 0 && this.requestTimestamps[0] < oneHourAgo) {
      this.requestTimestamps.shift();
    }

    // Prune cost window
    while (this.costWindow.length > 0 && this.costWindow[0].ts < oneHourAgo) {
      this.costWindow.shift();
    }
  }

  /** Count entries >= since in a sorted array. */
  private countSince(arr: number[], since: number): number {
    let count = 0;
    for (let i = arr.length - 1; i >= 0; i--) {
      if (arr[i] >= since) count++;
      else break;
    }
    return count;
  }

  /** Set cooldown. */
  private tripBreaker(now: number): void {
    this.cooldownUntil = now + this.rateLimit.cooldown_ms;
  }

  /** Log a circuit breaker trip. */
  private logTrip(err: CircuitBreakerError): void {
    console.error(
      `[cost-tracker] circuit_breaker.triggered: ${err.reason} — ` +
      `current=${err.current}, limit=${err.limit}, cooldown=${err.cooldown_ms}ms`,
    );
  }

  // ---------------------------------------------------------------------------
  // Budget enforcement
  // ---------------------------------------------------------------------------

  /** Update budget configuration. */
  setBudget(budget: Partial<BudgetConfig>): void {
    if (budget.daily_limit_usd !== undefined) {
      this.budget.daily_limit_usd = budget.daily_limit_usd;
    }
    if (budget.monthly_limit_usd !== undefined) {
      this.budget.monthly_limit_usd = budget.monthly_limit_usd;
    }
    if (budget.per_request_limit_usd !== undefined) {
      this.budget.per_request_limit_usd = budget.per_request_limit_usd;
    }
  }

  /** Get current budget status (UTC day and UTC month boundaries). */
  getBudgetStatus(): BudgetStatus {
    const now = new Date();
    const localDailySpent = this.getSpentSince(startOfDay(now));
    const durableDailySpent = this.getEffectiveDurableDailySpent(now);
    const dailySpent = Math.max(localDailySpent, durableDailySpent);
    const localMonthlySpent = this.getSpentSince(startOfMonth(now));
    const durableMonthlySpent = this.getEffectiveDurableMonthlySpent(now);
    const monthlySpent = Math.max(localMonthlySpent, dailySpent, durableMonthlySpent);

    const dailyRemaining =
      this.budget.daily_limit_usd > 0
        ? Math.max(0, this.budget.daily_limit_usd - dailySpent)
        : Infinity;
    const monthlyRemaining =
      this.budget.monthly_limit_usd > 0
        ? Math.max(0, this.budget.monthly_limit_usd - monthlySpent)
        : Infinity;

    const isOverBudget =
      (this.budget.daily_limit_usd > 0 && dailySpent >= this.budget.daily_limit_usd) ||
      (this.budget.monthly_limit_usd > 0 && monthlySpent >= this.budget.monthly_limit_usd);

    return {
      daily_spent_usd: round6(dailySpent),
      daily_limit_usd: this.budget.daily_limit_usd,
      daily_remaining_usd:
        dailyRemaining === Infinity ? -1 : round6(dailyRemaining),
      monthly_spent_usd: round6(monthlySpent),
      monthly_limit_usd: this.budget.monthly_limit_usd,
      monthly_remaining_usd:
        monthlyRemaining === Infinity ? -1 : round6(monthlyRemaining),
      is_over_budget: isOverBudget,
    };
  }

  /**
   * Check if a request with estimated cost would exceed budget (accounting for
   * all currently reserved in-flight estimates and failing closed if durable
   * daily or monthly budget sync has failed).
   */
  wouldExceedBudget(estimatedCostUsd: number): boolean {
    // Fail closed when a daily or monthly budget cap is active and durable sync failed.
    if (
      this.durableBudgetStore &&
      ((this.budget.daily_limit_usd > 0 && this.durableSyncFailed) ||
        (this.budget.monthly_limit_usd > 0 && this.durableMonthlySyncFailed))
    ) {
      return true;
    }

    // Check per-request limit
    if (
      this.budget.per_request_limit_usd > 0 &&
      estimatedCostUsd > this.budget.per_request_limit_usd
    ) {
      return true;
    }

    const status = this.getBudgetStatus();

    // Check daily limit (including in-flight reserved estimates)
    if (
      this.budget.daily_limit_usd > 0 &&
      status.daily_spent_usd + this.pendingCostUsd + estimatedCostUsd >
        this.budget.daily_limit_usd
    ) {
      return true;
    }

    // Check monthly limit (including in-flight reserved estimates)
    if (
      this.budget.monthly_limit_usd > 0 &&
      status.monthly_spent_usd + this.pendingCostUsd + estimatedCostUsd >
        this.budget.monthly_limit_usd
    ) {
      return true;
    }

    return false;
  }

  // ---------------------------------------------------------------------------
  // Queries
  // ---------------------------------------------------------------------------

  /** Get total cost since a given date. */
  getSpentSince(since: Date): number {
    let total = 0;
    for (const r of this.records) {
      if (r.timestamp >= since) {
        total += r.cost_usd;
      }
    }
    return total;
  }

  /** Get total tokens since a given date. */
  getTokensSince(since: Date): { input: number; output: number } {
    let input = 0;
    let output = 0;
    for (const r of this.records) {
      if (r.timestamp >= since) {
        input += r.input_tokens;
        output += r.output_tokens;
      }
    }
    return { input, output };
  }

  /** Get cost breakdown by provider for a given time window. */
  getCostByProvider(since: Date): Record<string, number> {
    const result: Record<string, number> = {};
    for (const r of this.records) {
      if (r.timestamp >= since) {
        result[r.provider_id] = (result[r.provider_id] ?? 0) + r.cost_usd;
      }
    }
    // Round all values
    for (const key of Object.keys(result)) {
      result[key] = round6(result[key]);
    }
    return result;
  }

  /** Get cost breakdown by model for a given time window. */
  getCostByModel(since: Date): Record<string, number> {
    const result: Record<string, number> = {};
    for (const r of this.records) {
      if (r.timestamp >= since) {
        const key = `${r.provider_id}/${r.model_id}`;
        result[key] = (result[key] ?? 0) + r.cost_usd;
      }
    }
    for (const key of Object.keys(result)) {
      result[key] = round6(result[key]);
    }
    return result;
  }

  /** Get the last N cost records. */
  getRecentRecords(count: number): CostRecord[] {
    return this.records.slice(-count);
  }

  /** Get total request count since a date. */
  getRequestCount(since: Date): number {
    let count = 0;
    for (const r of this.records) {
      if (r.timestamp >= since) count++;
    }
    return count;
  }

  /** Get cost for a specific provider in the last hour. */
  getProviderCostLastHour(providerId: string): number {
    const oneHourAgo = new Date(Date.now() - 3_600_000);
    let total = 0;
    for (const r of this.records) {
      if (r.provider_id === providerId && r.timestamp >= oneHourAgo) {
        total += r.cost_usd;
      }
    }
    return round6(total);
  }

  // ---------------------------------------------------------------------------
  // OpenTelemetry-compatible metrics export
  // ---------------------------------------------------------------------------

  /**
   * Export current metrics in a format suitable for OpenTelemetry.
   * Call this periodically to push to your telemetry backend.
   */
  exportMetrics(): AiCostMetrics {
    const now = new Date();
    const oneHourAgo = new Date(Date.now() - 3_600_000);

    return {
      total_cost_today_usd: round6(this.getSpentSince(startOfDay(now))),
      total_cost_this_month_usd: round6(this.getSpentSince(startOfMonth(now))),
      total_cost_last_hour_usd: round6(this.getSpentSince(oneHourAgo)),
      requests_today: this.getRequestCount(startOfDay(now)),
      requests_last_hour: this.getRequestCount(oneHourAgo),
      tokens_today: this.getTokensSince(startOfDay(now)),
      cost_by_provider_last_hour: this.getCostByProvider(oneHourAgo),
      budget_status: this.getBudgetStatus(),
      timestamp: now.toISOString(),
    };
  }

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  /** Clear all records. */
  clear(): void {
    this.records.length = 0;
  }

  /** Get total number of tracked records. */
  get recordCount(): number {
    return this.records.length;
  }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/** Metrics export format for OpenTelemetry integration. */
export interface AiCostMetrics {
  total_cost_today_usd: number;
  total_cost_this_month_usd: number;
  total_cost_last_hour_usd: number;
  requests_today: number;
  requests_last_hour: number;
  tokens_today: { input: number; output: number };
  cost_by_provider_last_hour: Record<string, number>;
  budget_status: BudgetStatus;
  timestamp: string;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function utcDateKey(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function utcMonthKey(date: Date): string {
  return date.toISOString().slice(0, 7);
}

function startOfDay(date: Date): Date {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
}

function startOfMonth(date: Date): Date {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1));
}

function round6(n: number): number {
  return Math.round(n * 1_000_000) / 1_000_000;
}
