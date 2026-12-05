/**
 * @justfixit/ai-providers — Ollama provider
 *
 * Local Ollama server (OpenAI-compatible API).
 * Default endpoint: localhost:11434
 * No API key needed.
 *
 * Models are discovered dynamically from the running Ollama instance.
 * Fallback catalog includes common models for cost estimation.
 */

import type { CompletionRequest, ModelConfig } from "../types.js";
import {
  OpenAICompatibleProvider,
  type OpenAICompatibleOptions,
} from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Fallback model catalog — for cost estimation (local models are free)
// These are common models users might run via Ollama.
// ---------------------------------------------------------------------------

export const OLLAMA_FALLBACK_MODELS: ModelConfig[] = [
  {
    id: "qwen3:8b",
    name: "Qwen 3 8B (Local)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "fast_response",
      "tool_calling",
    ],
    pricing: { input_per_mtok: 0, output_per_mtok: 0 },
    context_window: 128_000,
    max_output_tokens: 8_192,
    is_default: true,
  },
  {
    id: "phi4:14b",
    name: "Phi-4 14B (Local)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "reasoning",
    ],
    pricing: { input_per_mtok: 0, output_per_mtok: 0 },
    context_window: 16_384,
    max_output_tokens: 4_096,
  },
  {
    id: "qwen2.5-coder:7b",
    name: "Qwen 2.5 Coder 7B (Local)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "fast_response",
    ],
    pricing: { input_per_mtok: 0, output_per_mtok: 0 },
    context_window: 32_768,
    max_output_tokens: 8_192,
  },
  {
    id: "llama3.3:70b",
    name: "Llama 3.3 70B (Local)",
    capabilities: [
      "chat",
      "structured_output",
      "code_generation",
      "streaming",
      "tool_calling",
      "reasoning",
    ],
    pricing: { input_per_mtok: 0, output_per_mtok: 0 },
    context_window: 128_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Ollama local provider.
 *
 * Connects to a running Ollama server (default: localhost:11434).
 * All inference is local and free. No API key required.
 *
 * This is the primary provider for LOCAL-FIRST diagnostics per CLAUDE.md.
 */
export class OllamaProvider extends OpenAICompatibleProvider {
  constructor(options?: Partial<OpenAICompatibleOptions>) {
    const baseUrl =
      options?.base_url ??
      process.env.OLLAMA_BASE_URL ??
      "http://localhost:11434";

    super({
      id: "ollama",
      name: "Ollama (Local)",
      type: "local",
      base_url: baseUrl,
      api_key_env: "OLLAMA_API_KEY", // Not actually needed but satisfies the interface
      models: OLLAMA_FALLBACK_MODELS,
      default_timeout_ms: 120_000, // Local models can be slow on first load
      ...options,
    });
  }

  /**
   * Override isAvailable to check if the Ollama server is running.
   */
  override async isAvailable(): Promise<boolean> {
    try {
      const resp = await fetch(`${this.baseUrl}/api/tags`, {
        method: "GET",
        redirect: this.redirectPolicy,
        signal: AbortSignal.timeout(5_000),
      });
      return resp.ok;
    } catch {
      return false;
    }
  }

  /**
   * Discover models currently available on the Ollama server.
   * Returns model IDs from the Ollama API.
   */
  async discoverModels(): Promise<string[]> {
    try {
      const resp = await fetch(`${this.baseUrl}/api/tags`, {
        method: "GET",
        redirect: this.redirectPolicy,
        signal: AbortSignal.timeout(5_000),
      });

      if (!resp.ok) return [];

      const data = (await resp.json()) as {
        models?: Array<{ name: string }>;
      };
      return data.models?.map((m) => m.name) ?? [];
    } catch {
      return [];
    }
  }

  /**
   * Override buildRequestBody to use Ollama-specific options.
   */
  protected override buildRequestBody(
    request: CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    const body = super.buildRequestBody(request, model);

    // Ollama supports additional options for local inference
    if (request.response_format?.type === "json_object") {
      body.format = "json";
    }

    return body;
  }
}
