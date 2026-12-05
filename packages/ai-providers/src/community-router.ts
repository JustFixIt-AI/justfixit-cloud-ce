/** Explicit inference-only foundation; application-wide community policy is separate. */
import { z } from "zod";
import { AiRouter, AiRouterError } from "./router.js";
import { ProviderRegistry } from "./registry.js";
import { CostTracker } from "./cost-tracker.js";
import { OllamaProvider, OLLAMA_FALLBACK_MODELS } from "./providers/ollama.js";
import type { CompletionRequest, CompletionResponse, CostEstimate, StreamChunk } from "./types.js";

const optionsSchema = z.union([
  z.object({ inference: z.literal("disabled").default("disabled") }).strict(),
  z.object({ inference: z.literal("ollama"), model: z.string().min(1), base_url: z.string().optional() }).strict(),
]);
export type CommunityRouterOptions = z.input<typeof optionsSchema>;
export interface CommunityInferenceClient {
  complete(request: CompletionRequest): Promise<CompletionResponse>;
  streamComplete(request: CompletionRequest): AsyncGenerator<StreamChunk, void, unknown>;
  estimateCosts(request: CompletionRequest): CostEstimate[];
  isAvailable(): Promise<boolean>;
  getStatus(): { profile: "community-local"; inference: "disabled" | "ollama"; model: string | null; endpoint: string | null };
  shutdown(): void;
}

function localEndpoint(raw: string): string {
  let parsed: URL;
  try { parsed = new URL(raw); }
  catch { throw new Error("Invalid community Ollama endpoint: expected a loopback HTTP(S) origin"); }
  if (parsed.hostname === "localhost") parsed.hostname = "127.0.0.1";
  if (!["127.0.0.1", "[::1]"].includes(parsed.hostname) ||
      !["http:", "https:"].includes(parsed.protocol) || parsed.port === "0" ||
      parsed.username || parsed.password || parsed.href !== `${parsed.origin}/`) {
    throw new Error("Invalid community Ollama endpoint: use a loopback HTTP(S) origin without credentials, path, query or fragment");
  }
  return parsed.origin;
}

/** No inference by default. Local Ollama requires an explicit supported model. */
export function createCommunityRouter(options: CommunityRouterOptions = {}): CommunityInferenceClient {
  const parsed = optionsSchema.safeParse(options);
  if (!parsed.success) throw new Error("Invalid community inference options: choose disabled or an explicit Ollama model and optional loopback endpoint");
  const config = parsed.data;
  let provider: OllamaProvider | undefined;
  let modelId: string | null = null;
  let endpoint: string | null = null;
  if (config.inference === "ollama") {
    const selected = OLLAMA_FALLBACK_MODELS.find((model) => model.id === config.model);
    if (!selected) throw new Error("Unsupported community Ollama model: choose a model from OLLAMA_FALLBACK_MODELS");
    modelId = selected.id;
    endpoint = localEndpoint(config.base_url ?? "http://127.0.0.1:11434");
    const model = { ...selected, capabilities: [...selected.capabilities], pricing: { ...selected.pricing }, is_default: true };
    provider = new OllamaProvider({ base_url: endpoint, models: [model], use_api_key: false, redirect: "error", extra_headers: {} });
  }
  const registry = new ProviderRegistry();
  if (provider) registry.register(provider);
  const router = new AiRouter(registry, new CostTracker(), { default_strategy: "local_first", max_retries: 0 });
  const validate = (request: CompletionRequest): CompletionRequest => {
    if (modelId && request.model && request.model !== modelId) {
      throw new AiRouterError("INVALID_REQUEST", "Community inference requires the explicitly selected model");
    }
    return request;
  };
  return {
    complete: async (request) => router.complete(validate(request)),
    async *streamComplete(request) { yield* router.streamComplete(validate(request)); },
    estimateCosts: (request) => router.estimateCosts(validate(request)),
    isAvailable: () => provider?.isAvailable() ?? Promise.resolve(false),
    getStatus: () => ({ profile: "community-local", inference: config.inference, model: modelId, endpoint }),
    shutdown: () => { registry.shutdown(); provider = undefined; },
  };
}
