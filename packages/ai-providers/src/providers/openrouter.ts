/**
 * @justfixit/ai-providers — OpenRouter provider
 *
 * Meta-provider that routes to 290+ models across all providers.
 * OpenAI-compatible API at openrouter.ai/api.
 *
 * OpenRouter is useful as:
 * - A single API key to access multiple providers
 * - A fallback when a specific provider is down
 * - Access to models not available directly
 */

import type { CompletionRequest, ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — commonly used models via OpenRouter
// OpenRouter uses provider-prefixed model IDs.
// ---------------------------------------------------------------------------

export const OPENROUTER_MODELS: ModelConfig[] = [
  {
    id: "anthropic/claude-sonnet-4-6",
    name: "Claude Sonnet 4.6 (via OpenRouter)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "ultra_long_context",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 3, output_per_mtok: 15 },
    context_window: 1_000_000,
    max_output_tokens: 64_000,
    is_default: true,
  },
  {
    id: "openai/gpt-4.1",
    name: "GPT-4.1 (via OpenRouter)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 2, output_per_mtok: 8 },
    context_window: 1_000_000,
    max_output_tokens: 32_768,
  },
  {
    id: "google/gemini-2.5-flash",
    name: "Gemini 2.5 Flash (via OpenRouter)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "ultra_long_context",
      "fast_response",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 0.15, output_per_mtok: 0.60 },
    context_window: 1_000_000,
    max_output_tokens: 65_536,
  },
  {
    id: "deepseek/deepseek-r2",
    name: "DeepSeek R2 (via OpenRouter)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "long_context",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 0.50, output_per_mtok: 2.18 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * OpenRouter meta-provider.
 *
 * Routes to any of 290+ models through a single API. Useful as a
 * universal fallback and for accessing models without individual provider keys.
 */
export class OpenRouterProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "openrouter",
      name: "OpenRouter",
      type: "cloud",
      base_url: "https://openrouter.ai/api",
      api_key_env: "OPENROUTER_API_KEY",
      models: OPENROUTER_MODELS,
      default_timeout_ms: 60_000,
      ...options,
    });
  }

  /**
   * Override to add OpenRouter-specific headers and parameters.
   */
  protected override buildHeaders(): Record<string, string> {
    const headers = super.buildHeaders();
    // OpenRouter recommends these for routing and analytics
    headers["HTTP-Referer"] = "https://justfixit.ai";
    headers["X-Title"] = "justfixit.AI";
    return headers;
  }

  /**
   * Override to support OpenRouter-specific routing parameters.
   */
  protected override buildRequestBody(
    request: CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    const body = super.buildRequestBody(request, model);

    // OpenRouter supports provider routing preferences
    if (request.routing?.strategy === "cost_optimized") {
      body.route = "fallback";
    }

    return body;
  }
}
