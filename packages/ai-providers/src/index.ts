/**
 * @justfixit/ai-providers — Model-agnostic LLM provider abstraction layer
 *
 * This package is the ONLY way to call LLM APIs in justfixit.AI.
 * Business logic NEVER imports a provider SDK directly.
 *
 * Usage:
 * ```ts
 * import {
 *   AiRouter, ProviderRegistry, CostTracker,
 *   AnthropicProvider, OpenAIProvider, GroqProvider, OllamaProvider,
 * } from "@justfixit/ai-providers";
 *
 * // Set up
 * const registry = new ProviderRegistry();
 * registry.register(new AnthropicProvider());
 * registry.register(new OpenAIProvider());
 * registry.register(new GroqProvider());
 * registry.register(new OllamaProvider());
 *
 * const costTracker = new CostTracker({ budget: { daily_limit_usd: 50 } });
 * const router = new AiRouter(registry, costTracker);
 *
 * // Use
 * const response = await router.complete({
 *   messages: [{ role: "user", content: "Diagnose this error log..." }],
 *   required_capabilities: ["chat", "reasoning"],
 *   routing: { strategy: "quality_first" },
 * });
 *
 * console.log(response.content);
 * console.log(`Cost: $${response.estimated_cost_usd}`);
 * ```
 */

// Explicit community inference foundation
export { createCommunityRouter } from "./community-router.js";
export type { CommunityInferenceClient, CommunityRouterOptions } from "./community-router.js";

// Multi-model OSS fallback router (ADR-021 / FEAT-029)
export {
  DEFAULT_OSS_MODEL_POOL,
  OSS_ROUTER_LIMITS,
  OssFallbackRouter,
  OssRouterError,
  SlidingWindowCircuitBreaker,
  assertSafeJfxOutput,
  createOssFallbackRouter,
  detectUnsafeShellPatterns,
  isPrivateOrReservedIPv4,
  isPrivateOrReservedIPv6,
  readBoundedResponseText,
  resolveAndValidateOssEndpointHost,
  validateOssEndpointUrl,
} from "./oss-router.js";
export type {
  CircuitStatus,
  InferencePrivacyMode,
  OssCompletionRequest,
  OssCompletionResponse,
  OssDnsLookupFn,
  OssFallbackRouterOptions,
  OssFetchFn,
  OssModelEndpoint,
  OssModelFamily,
  OssModelLicense,
  OssRouterErrorCode,
  OssTaskKind,
  SelectModelChainOptions,
  SlidingCircuitBreakerConfig,
  SlidingCircuitState,
  TaskComplexity,
} from "./oss-router.js";

// Types
export type {
  LlmCapability,
  ProviderType,
  FinishReason,
  RoutingStrategy,
  ChatMessage,
  ContentPart,
  ToolDefinition,
  ToolCall,
  JsonSchema,
  ResponseFormat,
  CompletionRequest,
  CompletionResponse,
  StreamChunk,
  ModelPricing,
  CostEstimate,
  ProviderConfig,
  ModelConfig,
  RoutingConstraints,
  ProviderHealth,
  LlmProvider,
  ComputerUseProvider,
  CircuitBreakerState,
  CostRecord,
  BudgetConfig,
  BudgetStatus,
  RateLimitConfig,
} from "./types.js";

// Router
import { AiRouter as _AiRouter, AiRouterError as _AiRouterError } from "./router.js";
export { _AiRouter as AiRouter, _AiRouterError as AiRouterError };
export type { AiRouterErrorCode, RouterStatus } from "./router.js";

// Registry
import { ProviderRegistry as _ProviderRegistry } from "./registry.js";
export { _ProviderRegistry as ProviderRegistry };

// Cost tracking
import { CostTracker as _CostTracker } from "./cost-tracker.js";
export { _CostTracker as CostTracker };
export { DEFAULT_DURABLE_BUDGET_CACHE_TTL_MS } from "./cost-tracker.js";
export type { AiCostMetrics, DurableBudgetRollupStore } from "./cost-tracker.js";
export { CircuitBreakerError } from "./cost-tracker.js";
export type { CircuitBreakerReason } from "./cost-tracker.js";

// Configuration
import { getConfiguredProviders as _getConfiguredProviders } from "./config.js";
export {
  loadRouterConfig,
  resolveApiKey,
  getConfiguredProviders,
} from "./config.js";
export type { RouterConfig } from "./config.js";

// Providers
import { AnthropicProvider as _AnthropicProvider } from "./providers/anthropic.js";
import { OpenAIProvider as _OpenAIProvider } from "./providers/openai.js";
import { GoogleProvider as _GoogleProvider } from "./providers/google.js";
import { DeepSeekProvider as _DeepSeekProvider } from "./providers/deepseek.js";
import { GroqProvider as _GroqProvider } from "./providers/groq.js";
import { XAIProvider as _XAIProvider } from "./providers/xai.js";
import { PerplexityProvider as _PerplexityProvider } from "./providers/perplexity.js";
import { MistralProvider as _MistralProvider } from "./providers/mistral.js";
import { OpenRouterProvider as _OpenRouterProvider } from "./providers/openrouter.js";
import { OllamaProvider as _OllamaProvider } from "./providers/ollama.js";

export {
  _AnthropicProvider as AnthropicProvider,
  _OpenAIProvider as OpenAIProvider,
  _GoogleProvider as GoogleProvider,
  _DeepSeekProvider as DeepSeekProvider,
  _GroqProvider as GroqProvider,
  _XAIProvider as XAIProvider,
  _PerplexityProvider as PerplexityProvider,
  _MistralProvider as MistralProvider,
  _OpenRouterProvider as OpenRouterProvider,
  _OllamaProvider as OllamaProvider,
};
export { ANTHROPIC_MODELS } from "./providers/anthropic.js";
export { OPENAI_MODELS } from "./providers/openai.js";
export { GOOGLE_MODELS } from "./providers/google.js";
export { DEEPSEEK_MODELS } from "./providers/deepseek.js";
export { GROQ_MODELS } from "./providers/groq.js";
export { XAI_MODELS } from "./providers/xai.js";
export { PERPLEXITY_MODELS } from "./providers/perplexity.js";
export { MISTRAL_MODELS } from "./providers/mistral.js";
export { OPENROUTER_MODELS } from "./providers/openrouter.js";
export { OLLAMA_FALLBACK_MODELS } from "./providers/ollama.js";

// Base class (for custom providers)
export {
  OpenAICompatibleProvider,
  calculateCost,
  estimateTokenCount,
  mapFinishReason,
} from "./providers/openai-compatible.js";
export type { OpenAICompatibleOptions } from "./providers/openai-compatible.js";

// Token metering
export type { TokenStore, TokenRecord, TokenContext, UsageSummary } from "./token-store.js";
export { mapMetadataToContext } from "./token-store.js";
export { InMemoryTokenStore } from "./memory-token-store.js";
export { FirestoreTokenStore } from "./firestore-token-store.js";
export type { FirestoreTokenStoreOptions } from "./firestore-token-store.js";

// Telemetry — OTel GenAI semantic conventions
export { recordGenAiAttributes, applyGenAiAttributes } from "./telemetry.js";
export type { GenAiUsage, GenAiSpanOptions } from "./telemetry.js";

// ---------------------------------------------------------------------------
// Convenience factory
// ---------------------------------------------------------------------------

/**
 * Create a fully-configured router with all available providers.
 *
 * Registers every provider whose API key is found in the environment.
 * Ollama is always registered (local, no key needed).
 *
 * @param options - Optional router and budget configuration overrides.
 * @returns An object with the router, registry, and cost tracker.
 */
export function createRouter(options?: {
  budget?: Partial<import("./types.js").BudgetConfig>;
  default_strategy?: RoutingStrategy;
  default_timeout_ms?: number;
  max_retries?: number;
  skip_providers?: string[];
}): {
  router: _AiRouter;
  registry: _ProviderRegistry;
  costTracker: _CostTracker;
} {
  const registry = new _ProviderRegistry();
  const skip = new Set(options?.skip_providers ?? []);

  // Register only providers that have API keys configured.
  // Providers without keys would fail at call time, wasting retry budget.
  const configured = _getConfiguredProviders();
  if (!skip.has("anthropic") && configured.anthropic) registry.register(new _AnthropicProvider());
  if (!skip.has("openai") && configured.openai) registry.register(new _OpenAIProvider());
  if (!skip.has("google") && configured.google) registry.register(new _GoogleProvider());
  if (!skip.has("deepseek") && configured.deepseek) registry.register(new _DeepSeekProvider());
  if (!skip.has("groq") && configured.groq) registry.register(new _GroqProvider());
  if (!skip.has("xai") && configured.xai) registry.register(new _XAIProvider());
  if (!skip.has("perplexity") && configured.perplexity) registry.register(new _PerplexityProvider());
  if (!skip.has("mistral") && configured.mistral) registry.register(new _MistralProvider());
  if (!skip.has("openrouter") && configured.openrouter) registry.register(new _OpenRouterProvider());
  // Ollama is local — always register if not skipped (no API key needed)
  if (!skip.has("ollama")) registry.register(new _OllamaProvider());

  const costTracker = new _CostTracker({
    budget: options?.budget,
  });

  const router = new _AiRouter(registry, costTracker, {
    default_strategy: options?.default_strategy,
    default_timeout_ms: options?.default_timeout_ms,
    max_retries: options?.max_retries,
    budget: options?.budget,
  });

  return { router, registry, costTracker };
}

import type { RoutingStrategy } from "./types.js";
