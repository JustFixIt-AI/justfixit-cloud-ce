/**
 * @justfixit/ai-providers — Configuration loading and validation
 *
 * All provider configuration is loaded from environment variables.
 * API keys are NEVER stored in code — only env var names are referenced.
 */

import { z } from "zod";
import type { RoutingStrategy } from "./types.js";

// ---------------------------------------------------------------------------
// Zod schemas for config validation
// ---------------------------------------------------------------------------

const budgetConfigSchema = z.object({
  daily_limit_usd: z.number().min(0).default(0),
  monthly_limit_usd: z.number().min(0).default(0),
  per_request_limit_usd: z.number().min(0).default(0),
});

const rateLimitConfigSchema = z.object({
  max_requests_per_minute: z.number().min(0).default(60),
  max_requests_per_hour: z.number().min(0).default(500),
  max_cost_per_minute_usd: z.number().min(0).default(1.0),
  cooldown_ms: z.number().min(0).default(60_000),
});

const routerConfigSchema = z.object({
  default_strategy: z
    .enum(["quality_first", "cost_optimized", "speed_first", "local_first"])
    .default("cost_optimized"),
  default_timeout_ms: z.number().min(1000).default(30_000),
  circuit_breaker_threshold: z.number().min(1).default(3),
  circuit_breaker_cooldown_ms: z.number().min(1000).default(300_000),
  max_retries: z.number().min(0).default(2),
  budget: budgetConfigSchema.default({
    daily_limit_usd: 0,
    monthly_limit_usd: 0,
    per_request_limit_usd: 0,
  }),
  rate_limit: rateLimitConfigSchema.default({
    max_requests_per_minute: 60,
    max_requests_per_hour: 500,
    max_cost_per_minute_usd: 1.0,
    cooldown_ms: 60_000,
  }),
});

export type RouterConfig = z.infer<typeof routerConfigSchema>;

// ---------------------------------------------------------------------------
// Environment-based configuration
// ---------------------------------------------------------------------------

/**
 * Load router configuration from environment variables.
 * Falls back to sensible defaults when vars are absent.
 */
export function loadRouterConfig(): RouterConfig {
  const raw = {
    default_strategy:
      (process.env.JUSTFIXIT_AI_DEFAULT_STRATEGY as RoutingStrategy) ??
      "cost_optimized",
    default_timeout_ms: parseIntEnv("JUSTFIXIT_AI_TIMEOUT_MS", 30_000),
    circuit_breaker_threshold: parseIntEnv("JUSTFIXIT_AI_CB_THRESHOLD", 3),
    circuit_breaker_cooldown_ms: parseIntEnv(
      "JUSTFIXIT_AI_CB_COOLDOWN_MS",
      300_000,
    ),
    max_retries: parseIntEnv("JUSTFIXIT_AI_MAX_RETRIES", 2),
    budget: {
      daily_limit_usd: parseFloatEnv("JUSTFIXIT_AI_DAILY_BUDGET_USD", 0),
      monthly_limit_usd: parseFloatEnv("JUSTFIXIT_AI_MONTHLY_BUDGET_USD", 0),
      per_request_limit_usd: parseFloatEnv(
        "JUSTFIXIT_AI_PER_REQUEST_BUDGET_USD",
        0,
      ),
    },
    rate_limit: {
      max_requests_per_minute: parseIntEnv("JUSTFIXIT_AI_MAX_RPM", 60),
      max_requests_per_hour: parseIntEnv("JUSTFIXIT_AI_MAX_RPH", 500),
      max_cost_per_minute_usd: parseFloatEnv("JUSTFIXIT_AI_MAX_COST_PER_MIN", 1.0),
      cooldown_ms: parseIntEnv("JUSTFIXIT_AI_CB_RATE_COOLDOWN_MS", 60_000),
    },
  };

  return routerConfigSchema.parse(raw);
}

/**
 * Resolve an API key from the environment.
 * Returns undefined if the env var is not set or empty.
 */
export function resolveApiKey(envVarName: string): string | undefined {
  const value = process.env[envVarName];
  if (!value || value.trim() === "") return undefined;
  return value.trim();
}

/**
 * Check which providers have API keys configured.
 * Useful for startup diagnostics.
 */
export function getConfiguredProviders(): Record<string, boolean> {
  const envMap: Record<string, string> = {
    anthropic: "ANTHROPIC_API_KEY",
    openai: "OPENAI_API_KEY",
    google: "GOOGLE_AI_API_KEY",
    deepseek: "DEEPSEEK_API_KEY",
    groq: "GROQ_API_KEY",
    xai: "XAI_API_KEY",
    perplexity: "PERPLEXITY_API_KEY",
    mistral: "MISTRAL_API_KEY",
    openrouter: "OPENROUTER_API_KEY",
    ollama: "OLLAMA_BASE_URL",
  };

  const result: Record<string, boolean> = {};
  for (const [id, envVar] of Object.entries(envMap)) {
    if (id === "ollama") {
      // Ollama is available if the env var is set OR by default (localhost)
      result[id] = true;
    } else {
      result[id] = resolveApiKey(envVar) !== undefined;
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function parseIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = parseInt(raw, 10);
  return isNaN(parsed) ? fallback : parsed;
}

function parseFloatEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = parseFloat(raw);
  return isNaN(parsed) ? fallback : parsed;
}
