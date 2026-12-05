/**
 * @justfixit/ai-providers — OpenAI-compatible base provider
 *
 * Base class for all providers that implement the OpenAI chat completions API.
 * DeepSeek, Groq, xAI, Perplexity, Mistral, OpenRouter, and Ollama all extend
 * this. No SDK dependency — uses fetch directly for maximum compatibility.
 */

import { resolveApiKey } from "../config.js";
import type {
  ChatMessage,
  CompletionRequest,
  CompletionResponse,
  CostEstimate,
  FinishReason,
  LlmCapability,
  LlmProvider,
  ModelConfig,
  ModelPricing,
  ProviderType,
  StreamChunk,
  ToolCall,
  ToolDefinition,
} from "../types.js";

/**
 * Constructor options for OpenAI-compatible providers.
 */
export interface OpenAICompatibleOptions {
  id: string;
  name: string;
  type: ProviderType;
  base_url: string;
  api_key_env: string;
  /** Whether to resolve an ambient API key when building requests (default true). */
  use_api_key?: boolean;
  /** Fetch redirect policy (default follow). */
  redirect?: RequestRedirect;
  models: ModelConfig[];
  default_timeout_ms?: number;
  extra_headers?: Record<string, string>;
  /** Some providers use a different path for chat completions. */
  chat_completions_path?: string;
}

/**
 * Base class for OpenAI-compatible LLM providers.
 *
 * Handles the standard /v1/chat/completions API, SSE streaming,
 * tool call translation, and cost estimation. Subclasses only need
 * to provide configuration — no method overrides required for basic use.
 */
export class OpenAICompatibleProvider implements LlmProvider {
  readonly id: string;
  readonly name: string;
  readonly type: ProviderType;
  readonly capabilities: LlmCapability[];
  readonly models: ModelConfig[];

  protected readonly baseUrl: string;
  protected readonly apiKeyEnv: string;
  protected readonly useApiKey: boolean;
  protected readonly redirectPolicy: RequestRedirect;
  protected readonly defaultTimeoutMs: number;
  protected readonly extraHeaders: Record<string, string>;
  protected readonly chatCompletionsPath: string;

  constructor(options: OpenAICompatibleOptions) {
    this.id = options.id;
    this.name = options.name;
    this.type = options.type;
    this.baseUrl = options.base_url.replace(/\/$/, "");
    this.apiKeyEnv = options.api_key_env;
    this.useApiKey = options.use_api_key ?? true;
    this.redirectPolicy = options.redirect ?? "follow";
    this.models = options.models;
    this.defaultTimeoutMs = options.default_timeout_ms ?? 30_000;
    this.extraHeaders = options.extra_headers ?? {};
    this.chatCompletionsPath =
      options.chat_completions_path ?? "/v1/chat/completions";

    // Aggregate capabilities from all models
    const capSet = new Set<LlmCapability>();
    for (const m of this.models) {
      for (const c of m.capabilities) capSet.add(c);
    }
    this.capabilities = [...capSet];
  }

  async isAvailable(): Promise<boolean> {
    // Local providers don't need an API key
    if (this.type === "local") {
      try {
        const resp = await fetch(`${this.baseUrl}/v1/models`, {
          method: "GET",
          redirect: this.redirectPolicy,
          signal: AbortSignal.timeout(5_000),
        });
        return resp.ok;
      } catch {
        return false;
      }
    }

    const key = this.useApiKey ? resolveApiKey(this.apiKeyEnv) : undefined;
    return key !== undefined;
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
      const resp = await fetch(
        `${this.baseUrl}${this.chatCompletionsPath}`,
        {
          method: "POST",
          redirect: this.redirectPolicy,
          headers,
          body: JSON.stringify(body),
          signal: controller.signal,
        },
      );

      if (!resp.ok) {
        const errorText = await resp.text();
        throw new Error(
          `${this.id} streaming error ${resp.status}: ${errorText}`,
        );
      }

      if (!resp.body) {
        throw new Error(`${this.id} returned no response body for stream`);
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
          if (data === "[DONE]") {
            yield { content: "", done: true, model: model.id, provider: this.id };
            return;
          }

          try {
            const parsed = JSON.parse(data);
            const delta = parsed.choices?.[0]?.delta;
            const finishReason = parsed.choices?.[0]?.finish_reason;

            if (delta?.content) {
              yield {
                content: delta.content,
                done: false,
                model: model.id,
                provider: this.id,
              };
            }

            if (finishReason) {
              yield {
                content: "",
                done: true,
                model: model.id,
                provider: this.id,
                finish_reason: mapFinishReason(finishReason),
                input_tokens: parsed.usage?.prompt_tokens,
                output_tokens: parsed.usage?.completion_tokens,
              };
              return;
            }
          } catch {
            // Skip malformed SSE chunks
          }
        }
      }

      // Stream ended without explicit [DONE]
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
    const defaultModel = this.models.find((m) => m.is_default);
    if (defaultModel) return defaultModel;
    return this.models[0];
  }

  getModel(modelId: string): ModelConfig | undefined {
    return this.models.find((m) => m.id === modelId);
  }

  // ---------------------------------------------------------------------------
  // Protected helpers — subclasses can override
  // ---------------------------------------------------------------------------

  /** Resolve which model to use for a request. */
  protected resolveModel(request: CompletionRequest): ModelConfig {
    if (request.model) {
      const found = this.getModel(request.model);
      if (found) return found;
    }
    return this.getDefaultModel();
  }

  /** Build the JSON body for the API call. */
  protected buildRequestBody(
    request: CompletionRequest,
    model: ModelConfig,
  ): Record<string, unknown> {
    const body: Record<string, unknown> = {
      model: model.id,
      messages: formatMessages(request.messages),
    };

    if (request.temperature !== undefined) {
      body.temperature = request.temperature;
    }
    if (request.max_tokens !== undefined) {
      body.max_tokens = request.max_tokens;
    }
    if (request.stop) {
      body.stop = request.stop;
    }
    if (request.response_format) {
      body.response_format = request.response_format;
    }
    if (request.tools && request.tools.length > 0) {
      body.tools = formatTools(request.tools);
    }

    return body;
  }

  /** Build request headers. */
  protected buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.extraHeaders,
    };

    const key = this.useApiKey ? resolveApiKey(this.apiKeyEnv) : undefined;
    if (key) {
      headers["Authorization"] = `Bearer ${key}`;
    }

    return headers;
  }

  /** Execute the API call. */
  protected async fetchApi(
    body: Record<string, unknown>,
    timeoutMs?: number,
  ): Promise<Record<string, unknown>> {
    const timeout = timeoutMs ?? this.defaultTimeoutMs;
    const headers = this.buildHeaders();

    const resp = await fetch(`${this.baseUrl}${this.chatCompletionsPath}`, {
      method: "POST",
      redirect: this.redirectPolicy,
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeout),
    });

    if (!resp.ok) {
      const errorText = await resp.text();
      throw new Error(`${this.id} API error ${resp.status}: ${errorText}`);
    }

    return (await resp.json()) as Record<string, unknown>;
  }

  /** Parse the standard OpenAI response format. */
  protected parseResponse(
    response: Record<string, unknown>,
    model: ModelConfig,
    latencyMs: number,
  ): CompletionResponse {
    const choices = response.choices as Array<Record<string, unknown>>;
    const usage = response.usage as Record<string, number> | undefined;
    const choice = choices?.[0];
    const message = choice?.message as Record<string, unknown> | undefined;

    const inputTokens = usage?.prompt_tokens ?? 0;
    const outputTokens = usage?.completion_tokens ?? 0;

    // Extract tool calls if present
    let toolCalls: ToolCall[] | undefined;
    if (message?.tool_calls) {
      const rawCalls = message.tool_calls as Array<Record<string, unknown>>;
      toolCalls = rawCalls.map((tc) => ({
        id: tc.id as string,
        type: "function" as const,
        function: {
          name: (tc.function as Record<string, string>).name,
          arguments: (tc.function as Record<string, string>).arguments,
        },
      }));
    }

    return {
      content: (message?.content as string) ?? "",
      model: (response.model as string) ?? model.id,
      provider: this.id,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      latency_ms: latencyMs,
      estimated_cost_usd: calculateCost(
        model.pricing,
        inputTokens,
        outputTokens,
      ),
      finish_reason: mapFinishReason(choice?.finish_reason as string),
      tool_calls: toolCalls,
    };
  }
}

// ---------------------------------------------------------------------------
// Shared utilities
// ---------------------------------------------------------------------------

/** Map provider finish reason to our enum. */
export function mapFinishReason(raw: string | undefined | null): FinishReason {
  switch (raw) {
    case "stop":
      return "stop";
    case "length":
      return "length";
    case "tool_calls":
    case "function_call":
      return "tool_use";
    case "content_filter":
      return "content_filter";
    default:
      return "stop";
  }
}

/**
 * Rough token count estimate. Uses ~4 chars per token heuristic.
 * Good enough for cost estimation; not used for anything precise.
 */
export function estimateTokenCount(messages: ChatMessage[]): number {
  let chars = 0;
  for (const msg of messages) {
    if (typeof msg.content === "string") {
      chars += msg.content.length;
    } else if (Array.isArray(msg.content)) {
      for (const part of msg.content) {
        if (part.text) chars += part.text.length;
        // Images are ~85 tokens for low detail, ~765 for high
        if (part.image_url || part.image_base64) chars += 340;
      }
    }
    // Role and overhead per message
    chars += 10;
  }
  return Math.ceil(chars / 4);
}

/** Calculate USD cost from pricing and token counts. */
export function calculateCost(
  pricing: ModelPricing,
  inputTokens: number,
  outputTokens: number,
): number {
  const inputCost = (inputTokens / 1_000_000) * pricing.input_per_mtok;
  const outputCost = (outputTokens / 1_000_000) * pricing.output_per_mtok;
  return Math.round((inputCost + outputCost) * 1_000_000) / 1_000_000;
}

/** Format messages for the OpenAI API. */
function formatMessages(
  messages: ChatMessage[],
): Array<Record<string, unknown>> {
  return messages.map((msg) => {
    const formatted: Record<string, unknown> = {
      role: msg.role,
      content: msg.content,
    };
    if (msg.tool_call_id) formatted.tool_call_id = msg.tool_call_id;
    if (msg.tool_calls) formatted.tool_calls = msg.tool_calls;
    if (msg.name) formatted.name = msg.name;
    return formatted;
  });
}

/** Format tool definitions for the OpenAI API. */
function formatTools(
  tools: ToolDefinition[],
): Array<Record<string, unknown>> {
  return tools.map((t) => ({
    type: t.type,
    function: {
      name: t.function.name,
      description: t.function.description,
      parameters: t.function.parameters,
    },
  }));
}
