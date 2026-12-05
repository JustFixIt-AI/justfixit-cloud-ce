/**
 * @justfixit/ai-providers — Provider registry
 *
 * Manages provider lifecycle: registration, lookup, health checks,
 * and status tracking. Providers are registered at startup and can
 * be added/removed at runtime.
 */

import type {
  CircuitBreakerState,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  ProviderHealth,
} from "./types.js";

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/**
 * Central registry for all LLM providers.
 *
 * Tracks provider instances, their health status, and circuit breaker state.
 * The router queries this registry to find eligible providers for a request.
 */
export class ProviderRegistry {
  private readonly providers = new Map<string, LlmProvider>();
  private readonly healthState = new Map<string, ProviderHealth>();
  private readonly circuitBreakers = new Map<string, CircuitBreakerState>();

  private healthCheckIntervalMs: number;
  private circuitBreakerThreshold: number;
  private circuitBreakerCooldownMs: number;
  private healthCheckTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options?: {
    health_check_interval_ms?: number;
    circuit_breaker_threshold?: number;
    circuit_breaker_cooldown_ms?: number;
  }) {
    this.healthCheckIntervalMs = options?.health_check_interval_ms ?? 60_000;
    this.circuitBreakerThreshold = options?.circuit_breaker_threshold ?? 3;
    this.circuitBreakerCooldownMs =
      options?.circuit_breaker_cooldown_ms ?? 300_000;
  }

  // ---------------------------------------------------------------------------
  // Provider management
  // ---------------------------------------------------------------------------

  /** Register a provider. Replaces any existing provider with the same ID. */
  register(provider: LlmProvider): void {
    this.providers.set(provider.id, provider);
    this.circuitBreakers.set(provider.id, {
      provider_id: provider.id,
      failure_count: 0,
      last_failure: null,
      circuit_open: false,
      cooldown_until: null,
    });
    this.healthState.set(provider.id, {
      provider_id: provider.id,
      available: false,
      latency_p50_ms: 0,
      success_rate: 1.0,
      cost_last_hour_usd: 0,
      last_check: new Date(0),
      circuit_open: false,
    });
  }

  /** Unregister a provider. */
  unregister(providerId: string): boolean {
    this.circuitBreakers.delete(providerId);
    this.healthState.delete(providerId);
    return this.providers.delete(providerId);
  }

  /** Get a provider by ID. */
  get(providerId: string): LlmProvider | undefined {
    return this.providers.get(providerId);
  }

  /** Get all registered providers. */
  getAll(): LlmProvider[] {
    return [...this.providers.values()];
  }

  /** Get all registered provider IDs. */
  getIds(): string[] {
    return [...this.providers.keys()];
  }

  /** Check if a provider is registered. */
  has(providerId: string): boolean {
    return this.providers.has(providerId);
  }

  /** Get the number of registered providers. */
  get size(): number {
    return this.providers.size;
  }

  // ---------------------------------------------------------------------------
  // Capability-based lookup
  // ---------------------------------------------------------------------------

  /**
   * Find all providers that support a given set of capabilities.
   * Returns only providers whose circuit breaker is closed.
   */
  findByCapabilities(required: LlmCapability[]): LlmProvider[] {
    const results: LlmProvider[] = [];

    for (const provider of this.providers.values()) {
      // Check circuit breaker
      if (this.isCircuitOpen(provider.id)) continue;

      // Check all required capabilities are present
      const hasAll = required.every((cap) =>
        provider.capabilities.includes(cap),
      );
      if (hasAll) results.push(provider);
    }

    return results;
  }

  /**
   * Find all providers that have a model supporting the given capabilities.
   * More granular than findByCapabilities (checks per-model, not per-provider).
   */
  findModelsByCapabilities(
    required: LlmCapability[],
  ): Array<{ provider: LlmProvider; model: ModelConfig }> {
    const results: Array<{ provider: LlmProvider; model: ModelConfig }> = [];

    for (const provider of this.providers.values()) {
      if (this.isCircuitOpen(provider.id)) continue;

      for (const model of provider.models) {
        const hasAll = required.every((cap) =>
          model.capabilities.includes(cap),
        );
        if (hasAll) {
          results.push({ provider, model });
        }
      }
    }

    return results;
  }

  // ---------------------------------------------------------------------------
  // Health checks
  // ---------------------------------------------------------------------------

  /** Run health check for a single provider. */
  async checkHealth(providerId: string): Promise<ProviderHealth | undefined> {
    const provider = this.providers.get(providerId);
    if (!provider) return undefined;

    const startMs = Date.now();
    let available = false;

    try {
      available = await provider.isAvailable();
    } catch {
      available = false;
    }

    const latencyMs = Date.now() - startMs;
    const cb = this.circuitBreakers.get(providerId);

    const health: ProviderHealth = {
      provider_id: providerId,
      available,
      latency_p50_ms: latencyMs,
      success_rate: cb ? 1.0 - cb.failure_count / Math.max(cb.failure_count + 1, 1) : 1.0,
      cost_last_hour_usd: 0, // Updated by cost tracker
      last_check: new Date(),
      circuit_open: cb?.circuit_open ?? false,
    };

    this.healthState.set(providerId, health);
    return health;
  }

  /** Run health checks for all providers. */
  async checkAllHealth(): Promise<ProviderHealth[]> {
    const checks = [...this.providers.keys()].map((id) =>
      this.checkHealth(id),
    );
    const results = await Promise.all(checks);
    return results.filter((h): h is ProviderHealth => h !== undefined);
  }

  /** Get cached health state for a provider. */
  getHealth(providerId: string): ProviderHealth | undefined {
    return this.healthState.get(providerId);
  }

  /** Get cached health state for all providers. */
  getAllHealth(): ProviderHealth[] {
    return [...this.healthState.values()];
  }

  /** Start periodic health checks. */
  startHealthChecks(): void {
    if (this.healthCheckTimer) return;
    this.healthCheckTimer = setInterval(() => {
      void this.checkAllHealth();
    }, this.healthCheckIntervalMs);

    // Run an initial check immediately
    void this.checkAllHealth();
  }

  /** Stop periodic health checks. */
  stopHealthChecks(): void {
    if (this.healthCheckTimer) {
      clearInterval(this.healthCheckTimer);
      this.healthCheckTimer = null;
    }
  }

  // ---------------------------------------------------------------------------
  // Circuit breaker
  // ---------------------------------------------------------------------------

  /** Record a successful request to a provider. */
  recordSuccess(providerId: string): void {
    const cb = this.circuitBreakers.get(providerId);
    if (!cb) return;

    // Reset failure count on success
    cb.failure_count = 0;
    cb.circuit_open = false;
    cb.cooldown_until = null;
  }

  /** Record a failed request to a provider. */
  recordFailure(providerId: string): void {
    const cb = this.circuitBreakers.get(providerId);
    if (!cb) return;

    cb.failure_count++;
    cb.last_failure = new Date();

    if (cb.failure_count >= this.circuitBreakerThreshold) {
      cb.circuit_open = true;
      cb.cooldown_until = new Date(
        Date.now() + this.circuitBreakerCooldownMs,
      );

      // Update health state
      const health = this.healthState.get(providerId);
      if (health) {
        health.circuit_open = true;
      }
    }
  }

  /** Check if a provider's circuit breaker is open. */
  isCircuitOpen(providerId: string): boolean {
    const cb = this.circuitBreakers.get(providerId);
    if (!cb) return false;

    if (!cb.circuit_open) return false;

    // Check if cooldown has expired
    if (cb.cooldown_until && cb.cooldown_until <= new Date()) {
      // Allow one test request (half-open state)
      cb.circuit_open = false;
      cb.failure_count = this.circuitBreakerThreshold - 1; // One more failure trips it again

      const health = this.healthState.get(providerId);
      if (health) {
        health.circuit_open = false;
      }

      return false;
    }

    return true;
  }

  /** Get circuit breaker state for a provider. */
  getCircuitBreaker(providerId: string): CircuitBreakerState | undefined {
    return this.circuitBreakers.get(providerId);
  }

  /** Manually reset a circuit breaker. */
  resetCircuitBreaker(providerId: string): void {
    const cb = this.circuitBreakers.get(providerId);
    if (!cb) return;

    cb.failure_count = 0;
    cb.circuit_open = false;
    cb.cooldown_until = null;
    cb.last_failure = null;

    const health = this.healthState.get(providerId);
    if (health) {
      health.circuit_open = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Lifecycle
  // ---------------------------------------------------------------------------

  /** Shutdown the registry and cleanup timers. */
  shutdown(): void {
    this.stopHealthChecks();
    this.providers.clear();
    this.healthState.clear();
    this.circuitBreakers.clear();
  }
}
