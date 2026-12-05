/**
 * @justfixit/ai-providers — OpenAI provider
 *
 * GPT and o-series models via the OpenAI API.
 * Uses the OpenAI-compatible base class since OpenAI *is* the reference implementation.
 *
 * Models: gpt-5.4, gpt-4.1, o3, o4-mini
 */

import type { ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const OPENAI_MODELS: ModelConfig[] = [
  {
    id: "gpt-5.4",
    name: "GPT-5.4",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 5, output_per_mtok: 15 },
    context_window: 128_000,
    max_output_tokens: 16_384,
  },
  {
    id: "gpt-4.1",
    name: "GPT-4.1",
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
    is_default: true,
  },
  {
    id: "o3",
    name: "o3",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 2, output_per_mtok: 8 },
    context_window: 200_000,
    max_output_tokens: 100_000,
  },
  {
    id: "o4-mini",
    name: "o4-mini",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "fast_response",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 1.10, output_per_mtok: 4.40 },
    context_window: 200_000,
    max_output_tokens: 100_000,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * OpenAI provider.
 * Extends the OpenAI-compatible base class with OpenAI-specific model catalog.
 */
export class OpenAIProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "openai",
      name: "OpenAI",
      type: "cloud",
      base_url: "https://api.openai.com",
      api_key_env: "OPENAI_API_KEY",
      models: OPENAI_MODELS,
      default_timeout_ms: 60_000,
      ...options,
    });
  }

  /**
   * Override to handle OpenAI's reasoning_effort parameter for o-series models.
   */
  protected override buildRequestBody(
    request: import("../types.js").CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    const body = super.buildRequestBody(request, model);

    // o-series models support reasoning_effort
    if (request.reasoning_effort && model.id.startsWith("o")) {
      body.reasoning_effort = request.reasoning_effort;
    }

    return body;
  }
}
