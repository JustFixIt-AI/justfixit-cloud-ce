# @justfixit/ai-providers

Provider-agnostic LLM abstraction layer for justfixit.AI. Defines the `LlmProvider` interface, a capability-based router with automatic failover, circuit breakers, cost tracking, and budget enforcement. All AI calls in the platform go through this package -- never a provider SDK directly.

## Community inference foundation

`createCommunityRouter()` is an explicit inference-only client. It starts with
inference disabled, ignores ambient cloud keys, `OLLAMA_API_KEY` and
`OLLAMA_BASE_URL`, and exposes no provider registry or provider handles.

```typescript
import { createCommunityRouter } from "@justfixit/ai-providers";

const disabled = createCommunityRouter(); // complete/stream reject; no provider fetches
const local = createCommunityRouter({
  inference: "ollama",
  model: "qwen3:8b", // must already be installed on the local Ollama server
  base_url: "http://127.0.0.1:11434", // optional; this is the default
});
try {
  console.log(local.getStatus()); // effective policy, model and endpoint; no credentials
  const result = await local.complete({ messages: [{ role: "user", content: "Diagnose this error" }] });
  console.log(result.content);
} finally {
  local.shutdown();
  disabled.shutdown();
}
```

Only a model listed in `OLLAMA_FALLBACK_MODELS` is accepted by this initial client.
A different request model is rejected rather than substituted. Unavailable
provider/model constraints fail without a provider fetch. Unknown options and
Ollama fields supplied with disabled inference are rejected. Models are never
downloaded automatically.

Endpoints must be root HTTP(S) origins at `127.0.0.1` or `[::1]`; literal
`localhost` is normalized to `127.0.0.1`. Remote hosts, `0.0.0.0`, port zero,
credentials, paths, queries and fragments are rejected. Inference sends no ambient
authorization and never follows redirects. Completion/streaming have no cloud
fallback. `isAvailable()` makes an explicit local readiness request only when
Ollama is enabled; disabled clients perform no provider fetches. `shutdown()`
stops new dispatch and readiness requests; it does not cancel already-running work.

The existing `createRouter()` factory retains its ambient hosted-provider discovery
behavior. Existing applications have not been migrated to this new client. This is
not a whole-application community profile: API embeddings/startup fallback,
observability, native/website inference, identity/storage, catalog/update/bootstrap
traffic and independent lab packaging still need policy integration. Embedding
applications can configure telemetry exporters; this factory does not disable them.
An operator-controlled Ollama service can itself forward requests; that server's
behavior is outside this client's transport guarantee. Local compute/model storage
and electricity also have costs.

Normal router timeout/rate/budget environment settings still apply at construction;
this client does not claim independence from every ambient setting. Local model
failure returns an error rather than selecting a cloud service. Broad integration
remains tracked in OSS-BYOK-01 (maintainers' tracker)
and the community release plan.

## Supported Providers

| Provider   | Type  | Key Models |
|------------|-------|------------|
| Anthropic  | cloud | Claude Sonnet 4.6, Haiku 4.5 |
| Google     | cloud | Gemini 2.0 Flash |
| OpenAI     | cloud | GPT-4o, o3-mini |
| Groq       | cloud | Llama 3.3 70B (fast inference) |
| DeepSeek   | cloud | DeepSeek V3, R1 |
| xAI        | cloud | Grok |
| Mistral    | cloud | Mistral Small 24B |
| Perplexity | cloud | Sonar (search-grounded) |
| OpenRouter | cloud | Multi-model gateway |
| Ollama     | local | Any GGUF model (Qwen, Phi, Llama) |

All providers implement the same `LlmProvider` interface. Cloud providers extend an `OpenAICompatibleProvider` base class where applicable.

## LlmProvider Interface

```typescript
interface LlmProvider {
  readonly id: string;
  readonly name: string;
  readonly type: "cloud" | "local" | "self_hosted";
  readonly capabilities: LlmCapability[];
  readonly models: ModelConfig[];

  isAvailable(): Promise<boolean>;
  complete(request: CompletionRequest): Promise<CompletionResponse>;
  streamComplete(request: CompletionRequest): AsyncGenerator<StreamChunk>;
  estimateCost(request: CompletionRequest): CostEstimate;
  getDefaultModel(): ModelConfig;
  getModel(modelId: string): ModelConfig | undefined;
}
```

Capabilities: `chat`, `structured_output`, `code_generation`, `streaming`, `vision`, `long_context`, `ultra_long_context`, `fast_response`, `embeddings`, `computer_use`, `tool_calling`, `reasoning`, `search_grounded`.

## Routing Strategies

The `AiRouter` scores and ranks provider/model pairs per request:

| Strategy       | Behavior |
|----------------|----------|
| quality_first  | Prefers flagship models from top-tier providers (Anthropic > OpenAI > Google) |
| cost_optimized | Prefers cheapest models; free local models score highest |
| speed_first    | Prefers fast-response models (Groq, Ollama, small models) |
| local_first    | Strongly prefers local/self-hosted providers; cloud is last resort |

`routing.max_cost_usd` is a hard admission limit on each candidate's estimated
request cost, applied before ranking for completion, streaming, and failover.
The supplied ceiling must be a finite nonnegative number; `null`, numeric strings,
booleans, negative values, NaN and infinities throw a sanitized `TypeError` before
estimation or dispatch. A value of `0` admits only zero-estimated-cost candidates;
equality is allowed. With a ceiling, a candidate whose estimator throws or returns
an invalid (non-number, non-finite or negative) estimate is excluded, allowing other
affordable candidates to proceed.
If no candidates qualify, the router throws `NO_PROVIDERS` without dispatching.
Omitting the field leaves candidates unrestricted by this request-level limit.
`estimateCosts()` also returns only eligible candidates. Estimates depend on
provider pricing and token predictions: this limit does not cap actual billed
usage or cumulative spending across retries or concurrent requests. With failover,
up to `max_retries + 1` eligible candidates may each incur the ceiling's estimated
cost; their summed admission estimates can reach that many times `max_cost_usd`.
Actual charges may exceed estimates. Streaming does not fail over after a stream
error; the error propagates, including after partial output.

## Usage

```typescript
import { ProviderRegistry, AiRouter, CostTracker } from "@justfixit/ai-providers";
import { AnthropicProvider } from "@justfixit/ai-providers/providers/anthropic";

const registry = new ProviderRegistry();
registry.register(new AnthropicProvider());

const router = new AiRouter(registry, new CostTracker());

const response = await router.complete({
  messages: [{ role: "user", content: "Diagnose this error log..." }],
  required_capabilities: ["chat", "reasoning"],
  routing: { strategy: "quality_first" }, // overrides default_strategy ("cost_optimized")
});
```

By default, `AiRouter`'s `default_strategy` is `"cost_optimized"` (configurable via `JUSTFIXIT_AI_DEFAULT_STRATEGY` or `AiRouterOptions.default_strategy`); the snippet above explicitly requests `"quality_first"` per-request.

## Key Features

- **Automatic failover:** If the top-ranked provider fails, the router tries the next candidate.
- **Circuit breakers:** After consecutive failures (default 3), the provider is temporarily excluded. Cooldown resets after 5 minutes.
- **Cost tracking:** Every request records token usage and estimated cost. Daily/monthly/per-request budgets are enforced.
- **OpenTelemetry:** GenAI semantic conventions are recorded for every completion.
- **Streaming:** `router.streamComplete()` for token-by-token output from the best provider.

## Usage persistence and current budget limits

Attach a `TokenStore` with `costTracker.setTokenStore(store)` to request usage
persistence. Both `record()` and `recordManual()` submit one record per call,
including allowed task, diagnosis, fix-package and user attribution metadata.
`AiRouter.streamComplete()` uses the manual path after a successful stream has
been fully consumed and reports input or output token counts. Manual costs use
the selected model's pricing, rounded to six decimal places.

Persistence is fire-and-forget: the synchronous recording methods return the
in-process cost record without waiting for storage. Rejected writes and
synchronous store errors are logged without retrying storage or causing another
provider call. This is best-effort accounting, not a durable delivery guarantee.
Evicting old in-process history does not remove submitted token-store records.

By default (when no durable budget store is attached), budget admission uses each
`CostTracker` instance's in-memory history and in-flight cost reservations
(`reserveCost()` / `releaseCost()`). Attaching a `TokenStore` alone does not
restore budget totals after restart or coordinate them across replicas.

To coordinate global daily and monthly AI spend caps across restarts and
replicas, attach a `DurableBudgetRollupStore` via
`costTracker.setDurableBudgetStore(store)` (implementing
`getDailySpentUsd`/`incrementDailySpentUsd` and optional
`getMonthlySpentUsd`/`incrementMonthlySpentUsd`, refreshed with a 15-second
singleflight cache via `syncDurableDailySpend()` / `syncDurableSpend()` and
failing closed when an active daily or monthly budget cap cannot sync).
Interrupted/cancelled streams and streams without reported usage remain outside
the completed-stream recording path; configure and enforce independent
provider/operator spending controls before exposing paid inference.

## Dependencies

- `@opentelemetry/api` -- telemetry instrumentation
- `zod` -- runtime schema validation
- `@anthropic-ai/sdk` -- optional peer dependency for Anthropic provider

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 JustFixIt.AI LLC. The JustFixIt name and logo are not licensed; see the repository's TRADEMARKS.md.
