/**
 * @justfixit/ai-providers — Anthropic provider
 *
 * Claude models via the Anthropic Messages API.
 * Uses @anthropic-ai/sdk directly since Anthropic has a unique API format
 * (not OpenAI-compatible).
 *
 * Models: claude-opus-4-8, claude-sonnet-4-6, claude-haiku-4-5-20251001
 */

import { resolveApiKey } from "../config.js";
import type {
  ChatMessage,
  CompletionRequest,
  CompletionResponse,
  ComputerUseProvider,
  CostEstimate,
  FinishReason,
  LlmCapability,
  ModelConfig,
  ProviderType,
  StreamChunk,
  ToolCall,
} from "../types.js";
import { calculateCost, estimateTokenCount } from "./openai-compatible.js";

// ---------------------------------------------------------------------------
// Model catalog — May 2025 pricing (1M context GA)
// ---------------------------------------------------------------------------

export const ANTHROPIC_MODELS: ModelConfig[] = [
  {
    id: "claude-opus-4-8",
    name: "Claude Opus 4.8",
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
      "computer_use",
    ],
    pricing: { input_per_mtok: 5, output_per_mtok: 25 },
    context_window: 1_000_000,
    max_output_tokens: 32_000,
  },
  {
    id: "claude-sonnet-4-6",
    name: "Claude Sonnet 4.6",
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
      "computer_use",
    ],
    pricing: { input_per_mtok: 3, output_per_mtok: 15 },
    context_window: 1_000_000,
    max_output_tokens: 64_000,
    is_default: true,
  },
  {
    id: "claude-haiku-4-5-20251001",
    name: "Claude Haiku 4.5",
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
    pricing: { input_per_mtok: 1, output_per_mtok: 5 },
    context_window: 200_000,
    max_output_tokens: 8_192,
  },
];

// ---------------------------------------------------------------------------
// Provider implementation
// ---------------------------------------------------------------------------

/**
 * Anthropic Claude provider.
 *
 * Uses the native Anthropic Messages API (not OpenAI-compatible).
 * Supports computer use via the computerUseStep() method.
 */
export class AnthropicProvider implements ComputerUseProvider {
  readonly id = "anthropic";
  readonly name = "Anthropic (Claude)";
  readonly type: ProviderType = "cloud";
  readonly capabilities: LlmCapability[];
  readonly models: ModelConfig[];

  private readonly apiKeyEnv = "ANTHROPIC_API_KEY";
  private readonly baseUrl: string;
  private readonly defaultTimeoutMs: number;

  constructor(options?: { base_url?: string; default_timeout_ms?: number }) {
    this.models = ANTHROPIC_MODELS;
    this.baseUrl = (
      options?.base_url ?? "https://api.anthropic.com"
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

    const response = await this.fetchApi(body, request.timeout_ms);
    const latencyMs = Date.now() - startMs;

    return this.parseResponse(response, model, latencyMs);
  }

  async *streamComplete(
    request: CompletionRequest,
  ): AsyncGenerator<StreamChunk, void, unknown> {
    const model = this.resolveModel(request);
    const body = this.buildRequestBody(request, model);
    body.stream = true;

    const timeoutMs = request.timeout_ms ?? this.defaultTimeoutMs;
    const headers = this.buildHeaders();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const resp = await fetch(`${this.baseUrl}/v1/messages`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });

      if (!resp.ok) {
        const errorText = await resp.text();
        throw new Error(`anthropic streaming error ${resp.status}: ${errorText}`);
      }

      if (!resp.body) {
        throw new Error("anthropic returned no response body for stream");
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
            const event = JSON.parse(data);

            if (event.type === "content_block_delta") {
              const delta = event.delta;
              if (delta?.type === "text_delta" && delta.text) {
                yield {
                  content: delta.text,
                  done: false,
                  model: model.id,
                  provider: this.id,
                };
              }
            }

            if (event.type === "message_delta") {
              yield {
                content: "",
                done: true,
                model: model.id,
                provider: this.id,
                finish_reason: mapAnthropicStopReason(event.delta?.stop_reason),
                input_tokens: event.usage?.input_tokens,
                output_tokens: event.usage?.output_tokens,
              };
              return;
            }

            if (event.type === "message_stop") {
              yield { content: "", done: true, model: model.id, provider: this.id };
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

  async computerUseStep(
    request: CompletionRequest,
  ): Promise<CompletionResponse> {
    // Computer use passes through the same messages API with
    // tool_use blocks for computer actions
    return this.complete(request);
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
    // Anthropic separates system message from the messages array
    const systemMessages: string[] = [];
    const conversationMessages: Array<Record<string, unknown>> = [];

    for (const msg of request.messages) {
      if (msg.role === "system") {
        const text =
          typeof msg.content === "string"
            ? msg.content
            : msg.content
                .filter((p) => p.type === "text")
                .map((p) => p.text)
                .join("\n");
        systemMessages.push(text);
      } else {
        conversationMessages.push(this.formatAnthropicMessage(msg));
      }
    }

    const body: Record<string, unknown> = {
      model: model.id,
      messages: conversationMessages,
      max_tokens: request.max_tokens ?? model.max_output_tokens,
    };

    if (systemMessages.length > 0) {
      // Use array-of-blocks format for system messages to enable prompt caching.
      // cache_control is placed on the last system block so the entire system
      // prompt prefix is cached across requests (up to 5 min TTL by default).
      const systemBlocks = systemMessages.map((text, idx) => {
        const block: Record<string, unknown> = { type: "text", text };
        if (idx === systemMessages.length - 1) {
          block.cache_control = { type: "ephemeral" };
        }
        return block;
      });
      body.system = systemBlocks;
    }
    if (request.temperature !== undefined) {
      body.temperature = request.temperature;
    }
    if (request.stop) {
      body.stop_sequences = request.stop;
    }
    if (request.tools && request.tools.length > 0) {
      // Add cache_control to the last tool definition so the full tool
      // schema prefix is cached across requests (Anthropic prompt caching).
      body.tools = request.tools.map((t, idx) => {
        const tool: Record<string, unknown> = {
          name: t.function.name,
          description: t.function.description,
          input_schema: t.function.parameters,
        };
        if (idx === request.tools!.length - 1) {
          tool.cache_control = { type: "ephemeral" };
        }
        return tool;
      });
    }

    return body;
  }

  private formatAnthropicMessage(
    msg: ChatMessage,
  ): Record<string, unknown> {
    const formatted: Record<string, unknown> = { role: msg.role };

    if (typeof msg.content === "string") {
      formatted.content = msg.content;
    } else {
      // Convert content parts to Anthropic format
      formatted.content = msg.content.map((part) => {
        if (part.type === "text") {
          return { type: "text", text: part.text };
        }
        if (part.type === "image_url") {
          return {
            type: "image",
            source: {
              type: "url",
              url: part.image_url!.url,
            },
          };
        }
        if (part.type === "image_base64") {
          return {
            type: "image",
            source: {
              type: "base64",
              media_type: part.image_base64!.media_type,
              data: part.image_base64!.data,
            },
          };
        }
        return { type: "text", text: "" };
      });
    }

    // Map tool role to Anthropic's format
    if (msg.role === "tool" && msg.tool_call_id) {
      formatted.role = "user";
      formatted.content = [
        {
          type: "tool_result",
          tool_use_id: msg.tool_call_id,
          content: typeof msg.content === "string" ? msg.content : "",
        },
      ];
    }

    return formatted;
  }

  private buildHeaders(): Record<string, string> {
    const key = resolveApiKey(this.apiKeyEnv);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "anthropic-version": "2023-06-01",
    };
    if (key) {
      headers["x-api-key"] = key;
    }
    return headers;
  }

  private async fetchApi(
    body: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<Record<string, unknown>> {
    const timeout = timeoutMs ?? this.defaultTimeoutMs;
    const headers = this.buildHeaders();

    const resp = await fetch(`${this.baseUrl}/v1/messages`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeout),
    });

    if (!resp.ok) {
      const errorText = await resp.text();
      throw new Error(`anthropic API error ${resp.status}: ${errorText}`);
    }

    return (await resp.json()) as Record<string, unknown>;
  }

  private parseResponse(
    response: Record<string, unknown>,
    model: ModelConfig,
    latencyMs: number,
  ): CompletionResponse {
    const content = response.content as Array<Record<string, unknown>>;
    const usage = response.usage as Record<string, number> | undefined;

    let textContent = "";
    const toolCalls: ToolCall[] = [];

    for (const block of content ?? []) {
      if (block.type === "text") {
        textContent += block.text as string;
      }
      if (block.type === "tool_use") {
        toolCalls.push({
          id: block.id as string,
          type: "function",
          function: {
            name: block.name as string,
            arguments: JSON.stringify(block.input),
          },
        });
      }
    }

    const inputTokens = usage?.input_tokens ?? 0;
    const outputTokens = usage?.output_tokens ?? 0;

    // Prompt caching returns additional token counts in the usage object.
    // Cache read tokens cost 10% of base input price; cache write tokens
    // cost 125% of base input price (5m TTL). We compute the real cost
    // using these fields when present, falling back to the standard
    // calculation for non-cached requests.
    const cacheCreationTokens = usage?.cache_creation_input_tokens ?? 0;
    const cacheReadTokens = usage?.cache_read_input_tokens ?? 0;

    let estimatedCostUsd: number;
    if (cacheCreationTokens > 0 || cacheReadTokens > 0) {
      // With caching: non-cached input at base price, cache write at 1.25x,
      // cache read at 0.1x, output at base price.
      const basePricePerToken = model.pricing.input_per_mtok / 1_000_000;
      const outputPricePerToken = model.pricing.output_per_mtok / 1_000_000;
      estimatedCostUsd =
        inputTokens * basePricePerToken +
        cacheCreationTokens * basePricePerToken * 1.25 +
        cacheReadTokens * basePricePerToken * 0.1 +
        outputTokens * outputPricePerToken;
      estimatedCostUsd = Math.round(estimatedCostUsd * 1_000_000) / 1_000_000;
    } else {
      estimatedCostUsd = calculateCost(model.pricing, inputTokens, outputTokens);
    }

    // Total input tokens includes cache tokens for telemetry/tracking
    const totalInputTokens = inputTokens + cacheCreationTokens + cacheReadTokens;

    return {
      content: textContent,
      model: (response.model as string) ?? model.id,
      provider: this.id,
      input_tokens: totalInputTokens,
      output_tokens: outputTokens,
      latency_ms: latencyMs,
      estimated_cost_usd: estimatedCostUsd,
      finish_reason: mapAnthropicStopReason(response.stop_reason as string),
      tool_calls: toolCalls.length > 0 ? toolCalls : undefined,
    };
  }
}

/** Map Anthropic stop_reason to our FinishReason. */
function mapAnthropicStopReason(
  reason: string | undefined | null,
): FinishReason {
  switch (reason) {
    case "end_turn":
      return "stop";
    case "max_tokens":
      return "length";
    case "tool_use":
      return "tool_use";
    default:
      return "stop";
  }
}
