/**
 * @justfixit/ai-providers — Type definitions
 *
 * All interfaces and types for the model-agnostic LLM provider layer.
 * This is the contract that every provider must implement.
 */

// ---------------------------------------------------------------------------
// Capability taxonomy
// ---------------------------------------------------------------------------

/** Capabilities a provider/model may advertise. */
export type LlmCapability =
  | "chat"
  | "structured_output"
  | "code_generation"
  | "streaming"
  | "vision"
  | "long_context"
  | "ultra_long_context"
  | "fast_response"
  | "embeddings"
  | "computer_use"
  | "tool_calling"
  | "reasoning"
  | "search_grounded";

/** Where the provider runs. */
export type ProviderType = "cloud" | "local" | "self_hosted";

/** Why a completion ended. */
export type FinishReason =
  | "stop"
  | "length"
  | "tool_use"
  | "content_filter"
  | "error";

/** Routing strategy presets. */
export type RoutingStrategy =
  | "quality_first"
  | "cost_optimized"
  | "speed_first"
  | "local_first";

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/** A single message in a conversation. */
export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | ContentPart[];
  /** Tool call ID when role is "tool" */
  tool_call_id?: string;
  /** Tool calls made by assistant */
  tool_calls?: ToolCall[];
  /** Name of the tool or function */
  name?: string;
}

/** Multi-modal content part (text, image, etc.) */
export interface ContentPart {
  type: "text" | "image_url" | "image_base64";
  text?: string;
  image_url?: { url: string; detail?: "auto" | "low" | "high" };
  image_base64?: { data: string; media_type: string };
}

// ---------------------------------------------------------------------------
// Tool calling
// ---------------------------------------------------------------------------

/** A tool definition passed to the model. */
export interface ToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

/** A tool call emitted by the model. */
export interface ToolCall {
  id: string;
  type: "function";
  function: {
    name: string;
    arguments: string;
  };
}

// ---------------------------------------------------------------------------
// Request / Response
// ---------------------------------------------------------------------------

/** JSON schema for structured output. */
export interface JsonSchema {
  name: string;
  schema: Record<string, unknown>;
  strict?: boolean;
}

/** Format the model should respond in. */
export interface ResponseFormat {
  type: "text" | "json_object" | "json_schema";
  json_schema?: JsonSchema;
}

/** A completion request sent through the router. */
export interface CompletionRequest {
  messages: ChatMessage[];
  /** Preferred model ID (provider-specific). Router may override. */
  model?: string;
  temperature?: number;
  max_tokens?: number;
  response_format?: ResponseFormat;
  tools?: ToolDefinition[];
  /** Controls reasoning depth (for reasoning models). */
  reasoning_effort?: "low" | "medium" | "high";
  /** Abort if no response within this many ms. */
  timeout_ms?: number;
  /** Stop sequences. */
  stop?: string[];
  /** Required capabilities for routing. */
  required_capabilities?: LlmCapability[];
  /** Optional routing constraints. */
  routing?: RoutingConstraints;
  /** Request-level metadata (passed through to telemetry). */
  metadata?: Record<string, string>;
}

/** A completion response returned by a provider. */
export interface CompletionResponse {
  content: string;
  model: string;
  provider: string;
  input_tokens: number;
  output_tokens: number;
  latency_ms: number;
  estimated_cost_usd: number;
  finish_reason: FinishReason;
  tool_calls?: ToolCall[];
  /** Raw provider response for debugging. Not serialized in telemetry. */
  raw?: unknown;
}

/** A streaming chunk emitted during streamComplete(). */
export interface StreamChunk {
  content: string;
  /** True on the final chunk. */
  done: boolean;
  model?: string;
  provider?: string;
  input_tokens?: number;
  output_tokens?: number;
  finish_reason?: FinishReason;
}

// ---------------------------------------------------------------------------
// Cost
// ---------------------------------------------------------------------------

/** Per-million-token pricing for a model. */
export interface ModelPricing {
  input_per_mtok: number;
  output_per_mtok: number;
  /** Optional per-image cost for vision models. */
  per_image?: number;
}

/** A cost estimate returned before execution. */
export interface CostEstimate {
  provider: string;
  model: string;
  estimated_input_tokens: number;
  estimated_output_tokens: number;
  estimated_cost_usd: number;
}

// ---------------------------------------------------------------------------
// Provider configuration
// ---------------------------------------------------------------------------

/** Configuration for a single provider. */
export interface ProviderConfig {
  /** Unique provider ID (e.g. "anthropic", "openai", "groq"). */
  id: string;
  /** Human-readable name. */
  name: string;
  /** Where this provider runs. */
  type: ProviderType;
  /** Base URL for the API. */
  base_url: string;
  /** Environment variable name that holds the API key. */
  api_key_env: string;
  /** Models offered by this provider. */
  models: ModelConfig[];
  /** Default timeout in ms. */
  default_timeout_ms?: number;
  /** Extra headers to send with every request. */
  extra_headers?: Record<string, string>;
}

/** Configuration for a single model within a provider. */
export interface ModelConfig {
  id: string;
  /** Human-readable name. */
  name: string;
  capabilities: LlmCapability[];
  pricing: ModelPricing;
  /** Max context window in tokens. */
  context_window: number;
  /** Max output tokens. */
  max_output_tokens: number;
  /** Whether this model is the provider default. */
  is_default?: boolean;
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

/** Per-request routing constraints. */
export interface RoutingConstraints {
  /** Routing strategy preset. */
  strategy?: RoutingStrategy;
  /** Specific provider IDs to consider (whitelist). */
  providers?: string[];
  /** Provider IDs to exclude. */
  exclude_providers?: string[];
  /** Specific model IDs to consider. */
  models?: string[];
  /** Max cost in USD for this request. */
  max_cost_usd?: number;
  /** Max latency in ms. */
  max_latency_ms?: number;
  /** Prefer local providers. */
  prefer_local?: boolean;
}

// ---------------------------------------------------------------------------
// Provider interface
// ---------------------------------------------------------------------------

/** Provider health snapshot. */
export interface ProviderHealth {
  provider_id: string;
  available: boolean;
  latency_p50_ms: number;
  success_rate: number;
  cost_last_hour_usd: number;
  last_check: Date;
  circuit_open: boolean;
}

/**
 * The core LLM provider interface.
 *
 * Every provider (cloud, local, self-hosted) implements this.
 * Business logic NEVER calls a provider SDK directly — always
 * goes through this interface.
 */
export interface LlmProvider {
  /** Unique provider identifier (e.g. "anthropic", "groq"). */
  readonly id: string;
  /** Human-readable name. */
  readonly name: string;
  /** Where this provider runs. */
  readonly type: ProviderType;
  /** Capabilities this provider supports (union of all its models). */
  readonly capabilities: LlmCapability[];
  /** All models this provider offers. */
  readonly models: ModelConfig[];

  /** Check if the provider is currently reachable. */
  isAvailable(): Promise<boolean>;

  /** Send a completion request and get a full response. */
  complete(request: CompletionRequest): Promise<CompletionResponse>;

  /** Stream a completion, yielding chunks. */
  streamComplete(
    request: CompletionRequest,
  ): AsyncGenerator<StreamChunk, void, unknown>;

  /** Estimate cost before sending a request. */
  estimateCost(request: CompletionRequest): CostEstimate;

  /** Get the default model for this provider. */
  getDefaultModel(): ModelConfig;

  /** Resolve a model ID to its config, or undefined if not found. */
  getModel(modelId: string): ModelConfig | undefined;
}

/**
 * Extended provider interface for Computer Use (CUA) providers.
 * Only Anthropic supports this currently.
 */
export interface ComputerUseProvider extends LlmProvider {
  /** Execute a single computer use step. */
  computerUseStep(request: CompletionRequest): Promise<CompletionResponse>;
}

// ---------------------------------------------------------------------------
// Circuit breaker
// ---------------------------------------------------------------------------

/** Internal circuit breaker state. */
export interface CircuitBreakerState {
  provider_id: string;
  failure_count: number;
  last_failure: Date | null;
  circuit_open: boolean;
  cooldown_until: Date | null;
}

// ---------------------------------------------------------------------------
// Cost tracking
// ---------------------------------------------------------------------------

/** A cost record for a single request. */
export interface CostRecord {
  provider_id: string;
  model_id: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  timestamp: Date;
  request_metadata?: Record<string, string>;
}

/** Budget configuration. */
export interface BudgetConfig {
  /** Daily budget in USD. 0 = unlimited. */
  daily_limit_usd: number;
  /** Monthly budget in USD. 0 = unlimited. */
  monthly_limit_usd: number;
  /** Per-request max in USD. 0 = unlimited. */
  per_request_limit_usd: number;
}

/** Rate-based circuit breaker configuration to prevent inference loops. */
export interface RateLimitConfig {
  /** Max requests allowed in a sliding 1-minute window. Default: 60. */
  max_requests_per_minute: number;
  /** Max requests allowed in a sliding 1-hour window. Default: 500. */
  max_requests_per_hour: number;
  /** Max cost in USD allowed in a sliding 1-minute window. Default: 1.00. */
  max_cost_per_minute_usd: number;
  /** Cooldown period in ms after the breaker trips. Default: 60_000. */
  cooldown_ms: number;
}

/** Budget status snapshot. */
export interface BudgetStatus {
  daily_spent_usd: number;
  daily_limit_usd: number;
  daily_remaining_usd: number;
  monthly_spent_usd: number;
  monthly_limit_usd: number;
  monthly_remaining_usd: number;
  is_over_budget: boolean;
}
