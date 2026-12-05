/**
 * @justfixit/ai-providers — Groq provider
 *
 * Fast inference for open-weight models via Groq's LPU hardware.
 * OpenAI-compatible API at api.groq.com.
 *
 * Models: llama-3.3-70b, llama-4-scout, qwen3-32b
 */

import type { ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const GROQ_MODELS: ModelConfig[] = [
  {
    id: "llama-3.3-70b-versatile",
    name: "Llama 3.3 70B (Groq)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "fast_response",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.59, output_per_mtok: 0.79 },
    context_window: 128_000,
    max_output_tokens: 32_768,
  },
  {
    id: "meta-llama/llama-4-scout-17b-16e-instruct",
    name: "Llama 4 Scout (Groq)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "vision",
      "fast_response",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0.11, output_per_mtok: 0.34 },
    context_window: 512_000,
    max_output_tokens: 8_192,
    is_default: true,
  },
  {
    id: "qwen/qwen3-32b",
    name: "Qwen3 32B (Groq)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "fast_response",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 0.34, output_per_mtok: 0.34 },
    context_window: 128_000,
    max_output_tokens: 16_384,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Groq provider.
 * Ultra-fast inference on Groq LPU hardware. OpenAI-compatible API.
 */
export class GroqProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    super({
      id: "groq",
      name: "Groq",
      type: "cloud",
      base_url: "https://api.groq.com/openai",
      api_key_env: "GROQ_API_KEY",
      models: GROQ_MODELS,
      default_timeout_ms: 15_000,
      ...options,
    });
  }
}
