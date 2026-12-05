/**
 * @justfixit/ai-providers — Perplexity provider
 *
 * Search-grounded AI models via Perplexity's OpenAI-compatible API.
 * Endpoint: api.perplexity.ai
 *
 * Models: sonar-pro, sonar-reasoning
 */

import type { CompletionRequest, ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const PERPLEXITY_MODELS: ModelConfig[] = [
  {
    id: "sonar-pro",
    name: "Sonar Pro",
    capabilities: [
      "chat",
      "structured_output",
      "streaming",
      "search_grounded",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 3, output_per_mtok: 15 },
    context_window: 200_000,
    max_output_tokens: 8_192,
    is_default: true,
  },
  {
    id: "sonar-reasoning-pro",
    name: "Sonar Reasoning Pro",
    capabilities: [
      "chat",
      "structured_output",
      "streaming",
      "search_grounded",
      "reasoning",
    ],
    pricing: { input_per_mtok: 2, output_per_mtok: 8 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
  {
    id: "sonar",
    name: "Sonar",
    capabilities: [
      "chat",
      "streaming",
      "search_grounded",
      "fast_response",
    ],
    pricing: { input_per_mtok: 1, output_per_mtok: 1 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Perplexity provider.
 *
 * All Perplexity models are search-grounded by default — responses include
 * citations from web sources. This makes it ideal for:
 * - Looking up current error codes and solutions
 * - Checking vendor documentation for recent changes
 * - Verifying fix procedures against current best practices
 */
export class PerplexityProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "perplexity",
      name: "Perplexity",
      type: "cloud",
      base_url: "https://api.perplexity.ai",
      api_key_env: "PERPLEXITY_API_KEY",
      models: PERPLEXITY_MODELS,
      default_timeout_ms: 30_000,
      chat_completions_path: "/chat/completions",
      ...options,
    });
  }

  /**
   * Override to add Perplexity-specific parameters like search_domain_filter.
   */
  protected override buildRequestBody(
    request: CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    const body = super.buildRequestBody(request, model);

    // Perplexity-specific: return citations in response
    body.return_citations = true;

    return body;
  }
}
