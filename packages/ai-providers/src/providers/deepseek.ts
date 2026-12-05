/**
 * @justfixit/ai-providers — DeepSeek provider
 *
 * DeepSeek V3.2 and R2 via OpenAI-compatible API.
 * Endpoint: api.deepseek.com
 */

import type { ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const DEEPSEEK_MODELS: ModelConfig[] = [
  {
    id: "deepseek-v3.2",
    name: "DeepSeek V3.2",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "long_context",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.28, output_per_mtok: 0.42 },
    context_window: 128_000,
    max_output_tokens: 8_192,
    is_default: true,
  },
  {
    id: "deepseek-r2",
    name: "DeepSeek R2",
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
 * DeepSeek provider.
 * OpenAI-compatible API at api.deepseek.com.
 */
export class DeepSeekProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "deepseek",
      name: "DeepSeek",
      type: "cloud",
      base_url: "https://api.deepseek.com",
      api_key_env: "DEEPSEEK_API_KEY",
      models: DEEPSEEK_MODELS,
      default_timeout_ms: 60_000,
      ...options,
    });
  }
}
