/**
 * @justfixit/ai-providers — Google (Gemini) provider
 *
 * Gemini models via the Google AI Studio REST API.
 * Uses fetch directly — no SDK dependency.
 *
 * Models: gemini-2.5-pro, gemini-2.5-flash, gemini-2.0-flash
 *
 * NOTE: gemini-2.5-flash-lite was removed — shutting down March 31, 2026.
 * Budget routing now uses Groq Llama 4 Scout ($0.11/$0.34) as cheapest option.
 * gemini-2.0-flash retained as Google's cheapest non-EOL model.
 */

import { resolveApiKey } from "../config.js";
import type {
  CompletionRequest,
  CompletionResponse,
  CostEstimate,
  FinishReason,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  ProviderType,
  StreamChunk,
  ToolCall,
} from "../types.js";
import { calculateCost, estimateTokenCount } from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — March 2026 pricing
// ---------------------------------------------------------------------------

export const GOOGLE_MODELS: ModelConfig[] = [
  {
    id: "gemini-2.5-pro",
    name: "Gemini 2.5 Pro",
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
    pricing: { input_per_mtok: 1.25, output_per_mtok: 10 },
    context_window: 1_000_000,
    max_output_tokens: 65_536,
    is_default: true,
  },
  {
    id: "gemini-2.5-flash",
    name: "Gemini 2.5 Flash",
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
    id: "gemini-2.0-flash",
    name: "Gemini 2.0 Flash",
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
    pricing: { input_per_mtok: 0.10, output_per_mtok: 0.40 },
    context_window: 1_000_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Google Gemini provider.
 *
 * Uses the Gemini REST API (generativelanguage.googleapis.com).
 * API key passed as query parameter per Google's convention.
 */
export class GoogleProvider implements LlmProvider {
  readonly id = "google";
  readonly name = "Google (Gemini)";
  readonly type: ProviderType = "cloud";
  readonly capabilities: LlmCapability[];
  readonly models: ModelConfig[];

  private readonly apiKeyEnv = "GOOGLE_AI_API_KEY";
  private readonly baseUrl: string;
  private readonly defaultTimeoutMs: number;

  constructor(options?: { base_url?: string; default_timeout_ms?: number }) {
    this.models = GOOGLE_MODELS;
    this.baseUrl = (
      options?.base_url ?? "https://generativelanguage.googleapis.com"
    ).replace(/\/$/, "");
    this.defaultTimeoutMs = options?.default_timeout_ms ?? 60_000;

    const capSet = new Set<LlmCapability>();
    for (const m of this.models) {
      for (const c of m.capabilities) capSet.add(c);
    }
    this.capabilities = [...capSet];
  }

  async isAvailable(): Promise<boolean> {
    return resolveApiKey(this.apiKeyEnv) !== undefined;
  }

  async complete(request: CompletionRequest): Promise<CompletionResponse> {
    const model = this.resolveModel(request);
    const body = this.buildRequestBody(request, model);
    const startMs = Date.now();

    const key = resolveApiKey(this.apiKeyEnv);
    if (!key) throw new Error("GOOGLE_AI_API_KEY not configured");

    const url = `${this.baseUrl}/v1beta/models/${model.id}:generateContent?key=${key}`;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(request.timeout_ms ?? this.defaultTimeoutMs),
    });

    if (!resp.ok) {
      const errorText = await resp.text();
      throw new Error(`google API error ${resp.status}: ${errorText}`);
    }

    const data = (await resp.json()) as Record<string, unknown>;
    const latencyMs = Date.now() - startMs;
    return this.parseResponse(data, model, latencyMs);
  }

  async *streamComplete(
    request: CompletionRequest,
  ): AsyncGenerator<StreamChunk, void, unknown> {
    const model = this.resolveModel(request);
    const body = this.buildRequestBody(request, model);

    const key = resolveApiKey(this.apiKeyEnv);
    if (!key) throw new Error("GOOGLE_AI_API_KEY not configured");

    const url = `${this.baseUrl}/v1beta/models/${model.id}:streamGenerateContent?alt=sse&key=${key}`;
    const timeoutMs = request.timeout_ms ?? this.defaultTimeoutMs;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (!resp.ok) {
        const errorText = await resp.text();
        throw new Error(
          `google streaming error ${resp.status}: ${errorText}`,
        );
      }

      if (!resp.body) {
        throw new Error("google returned no response body for stream");
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || !trimmed.startsWith("data: ")) continue;
          const data = trimmed.slice(6);

          try {
            const parsed = JSON.parse(data);
            const candidates = parsed.candidates as
              | Array<Record<string, unknown>>
              | undefined;
            const candidate = candidates?.[0];
            const content = candidate?.content as
              | Record<string, unknown>
              | undefined;
            const parts = content?.parts as
              | Array<Record<string, unknown>>
              | undefined;

            if (parts?.[0]?.text) {
              yield {
                content: parts[0].text as string,
                done: false,
                model: model.id,
                provider: this.id,
              };
            }

            if (candidate?.finishReason) {
              const usage = parsed.usageMetadata as
                | Record<string, number>
                | undefined;
              yield {
                content: "",
                done: true,
                model: model.id,
                provider: this.id,
                finish_reason: mapGeminiFinishReason(
                  candidate.finishReason as string,
                ),
                input_tokens: usage?.promptTokenCount,
                output_tokens: usage?.candidatesTokenCount,
              };
              return;
            }
          } catch {
            // Skip malformed chunks
          }
        }
      }

      yield { content: "", done: true, model: model.id, provider: this.id };
    } finally {
      clearTimeout(timeout);
    }
  }

  estimateCost(request: CompletionRequest): CostEstimate {
    const model = this.resolveModel(request);
    const estimatedInputTokens = estimateTokenCount(request.messages);
    const estimatedOutputTokens = request.max_tokens ?? 1024;
    const cost = calculateCost(
      model.pricing,
      estimatedInputTokens,
      estimatedOutputTokens,
    );

    return {
      provider: this.id,
      model: model.id,
      estimated_input_tokens: estimatedInputTokens,
      estimated_output_tokens: estimatedOutputTokens,
      estimated_cost_usd: cost,
    };
  }

  getDefaultModel(): ModelConfig {
    return this.models.find((m) => m.is_default) ?? this.models[0];
  }

  getModel(modelId: string): ModelConfig | undefined {
    return this.models.find((m) => m.id === modelId);
  }

  // ---------------------------------------------------------------------------
  // Private helpers
  // ---------------------------------------------------------------------------

  private resolveModel(request: CompletionRequest): ModelConfig {
    if (request.model) {
      const found = this.getModel(request.model);
      if (found) return found;
    }
    return this.getDefaultModel();
  }

  private buildRequestBody(
    request: CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    // Gemini uses a different message format: contents[] with parts[]
    const contents: Array<Record<string, unknown>> = [];
    let systemInstruction: string | undefined;

    for (const msg of request.messages) {
      if (msg.role === "system") {
        const text =
          typeof msg.content === "string"
            ? msg.content
            : msg.content
                .filter((p) => p.type === "text")
                .map((p) => p.text)
                .join("\n");
        systemInstruction = systemInstruction
          ? `${systemInstruction}\n\n${text}`
          : text;
        continue;
      }

      const parts: Array<Record<string, unknown>> = [];

      if (typeof msg.content === "string") {
        parts.push({ text: msg.content });
      } else {
        for (const part of msg.content) {
          if (part.type === "text" && part.text) {
            parts.push({ text: part.text });
          }
          if (part.type === "image_base64" && part.image_base64) {
            parts.push({
              inline_data: {
                mime_type: part.image_base64.media_type,
                data: part.image_base64.data,
              },
            });
          }
          if (part.type === "image_url" && part.image_url) {
            parts.push({
              file_data: { file_uri: part.image_url.url },
            });
          }
        }
      }

      contents.push({
        role: msg.role === "assistant" ? "model" : "user",
        parts,
      });
    }

    const body: Record<string, unknown> = { contents };

    if (systemInstruction) {
      body.systemInstruction = {
        parts: [{ text: systemInstruction }],
      };
    }

    const generationConfig: Record<string, unknown> = {};
    if (request.temperature !== undefined) {
      generationConfig.temperature = request.temperature;
    }
    if (request.max_tokens !== undefined) {
      generationConfig.maxOutputTokens = request.max_tokens;
    } else {
      generationConfig.maxOutputTokens = model.max_output_tokens;
    }
    if (request.stop) {
      generationConfig.stopSequences = request.stop;
    }
    if (request.response_format?.type === "json_object") {
      generationConfig.responseMimeType = "application/json";
    }
    if (request.response_format?.type === "json_schema") {
      generationConfig.responseMimeType = "application/json";
      generationConfig.responseSchema =
        request.response_format.json_schema?.schema;
    }

    if (Object.keys(generationConfig).length > 0) {
      body.generationConfig = generationConfig;
    }

    // Tool declarations
    if (request.tools && request.tools.length > 0) {
      body.tools = [
        {
          functionDeclarations: request.tools.map((t) => ({
            name: t.function.name,
            description: t.function.description,
            parameters: t.function.parameters,
          })),
        },
      ];
    }

    return body;
  }

  private parseResponse(
    data: Record<string, unknown>,
    model: ModelConfig,
    latencyMs: number,
  ): CompletionResponse {
    const candidates = data.candidates as
      | Array<Record<string, unknown>>
      | undefined;
    const candidate = candidates?.[0];
    const content = candidate?.content as
      | Record<string, unknown>
      | undefined;
    const parts = content?.parts as
      | Array<Record<string, unknown>>
      | undefined;
    const usage = data.usageMetadata as
      | Record<string, number>
      | undefined;

    let textContent = "";
    const toolCalls: ToolCall[] = [];

    for (const part of parts ?? []) {
      if (part.text) {
        textContent += part.text as string;
      }
      if (part.functionCall) {
        const fc = part.functionCall as Record<string, unknown>;
        toolCalls.push({
          id: `gemini_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
          type: "function",
          function: {
            name: fc.name as string,
            arguments: JSON.stringify(fc.args),
          },
        });
      }
    }

    const inputTokens = usage?.promptTokenCount ?? 0;
    const outputTokens = usage?.candidatesTokenCount ?? 0;

    return {
      content: textContent,
      model: model.id,
      provider: this.id,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      latency_ms: latencyMs,
      estimated_cost_usd: calculateCost(
        model.pricing,
        inputTokens,
        outputTokens,
      ),
      finish_reason: mapGeminiFinishReason(
        candidate?.finishReason as string,
      ),
      tool_calls: toolCalls.length > 0 ? toolCalls : undefined,
    };
  }
}

/** Map Gemini finishReason to our FinishReason. */
function mapGeminiFinishReason(
  reason: string | undefined | null,
): FinishReason {
  switch (reason) {
    case "STOP":
      return "stop";
    case "MAX_TOKENS":
      return "length";
    case "SAFETY":
      return "content_filter";
    case "RECITATION":
      return "content_filter";
    default:
      return "stop";
  }
}
