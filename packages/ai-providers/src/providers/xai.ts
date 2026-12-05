/**
 * @justfixit/ai-providers — xAI provider
 *
 * Grok models via xAI's OpenAI-compatible API.
 * Endpoint: api.x.ai
 *
 * Models: grok-4, grok-4.1-fast
 */

import type { ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const XAI_MODELS: ModelConfig[] = [
  {
    id: "grok-4",
    name: "Grok 4",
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
    pricing: { input_per_mtok: 3, output_per_mtok: 15 },
    context_window: 256_000,
    max_output_tokens: 16_384,
    is_default: true,
  },
  {
    id: "grok-4.1-fast",
    name: "Grok 4.1 Fast",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "long_context",
      "fast_response",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.20, output_per_mtok: 0.50 },
    context_window: 256_000,
    max_output_tokens: 16_384,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * xAI (Grok) provider.
 * OpenAI-compatible API at api.x.ai.
 */
export class XAIProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "xai",
      name: "xAI (Grok)",
      type: "cloud",
      base_url: "https://api.x.ai",
      api_key_env: "XAI_API_KEY",
      models: XAI_MODELS,
      default_timeout_ms: 30_000,
      ...options,
    });
  }
}
