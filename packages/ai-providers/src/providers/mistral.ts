/**
 * @justfixit/ai-providers — Mistral provider
 *
 * Mistral models via OpenAI-compatible API.
 * Endpoint: api.mistral.ai
 *
 * Models: mistral-large-3, mistral-medium-3, mistral-small-creative
 */

import type { ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const MISTRAL_MODELS: ModelConfig[] = [
  {
    id: "mistral-large-latest",
    name: "Mistral Large 3",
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
    pricing: { input_per_mtok: 2, output_per_mtok: 6 },
    context_window: 128_000,
    max_output_tokens: 8_192,
    is_default: true,
  },
  {
    id: "mistral-medium-latest",
    name: "Mistral Medium 3",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "long_context",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.40, output_per_mtok: 2 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
  {
    id: "mistral-small-latest",
    name: "Mistral Small Creative",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "fast_response",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.10, output_per_mtok: 0.30 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Mistral AI provider.
 * OpenAI-compatible API at api.mistral.ai.
 */
export class MistralProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "mistral",
      name: "Mistral AI",
      type: "cloud",
      base_url: "https://api.mistral.ai",
      api_key_env: "MISTRAL_API_KEY",
      models: MISTRAL_MODELS,
      default_timeout_ms: 30_000,
      ...options,
    });
  }
}
