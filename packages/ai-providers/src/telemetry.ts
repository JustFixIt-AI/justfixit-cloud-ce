/**
 * @justfixit/ai-providers — OTel GenAI Semantic Conventions
 *
 * Adds standardized GenAI attributes to the active OTel span per
 * OpenTelemetry Semantic Conventions for Generative AI:
 * https://opentelemetry.io/docs/specs/semconv/gen-ai/
 *
 * These attributes enable GenAI-aware dashboards in Grafana, Datadog,
 * and GCP Cloud Trace without custom parsing.
 */

import { trace, type Span } from "@opentelemetry/api";

export interface GenAiUsage {
  input_tokens?: number;
  output_tokens?: number;
}

export interface GenAiSpanOptions {
  provider: string;
  request_model: string;
  response_model?: string;
  temperature?: number;
  max_tokens?: number;
  usage?: GenAiUsage;
  duration_ms?: number;
}

/**
 * Record GenAI semantic convention attributes on the active span.
 * No-ops gracefully if no active span exists (tests, OTel disabled).
 */
export function recordGenAiAttributes(options: GenAiSpanOptions): void {
  const span = trace.getActiveSpan();
  if (!span) return;
  applyGenAiAttributes(span, options);
}

/**
 * Apply GenAI attributes to a specific span (for callers that hold a ref).
 */
export function applyGenAiAttributes(
  span: Span,
  options: GenAiSpanOptions,
): void {
  span.setAttribute("gen_ai.system", options.provider);
  span.setAttribute("gen_ai.request.model", options.request_model);

  if (options.response_model) {
    span.setAttribute("gen_ai.response.model", options.response_model);
  }
  if (options.temperature !== undefined) {
    span.setAttribute("gen_ai.request.temperature", options.temperature);
  }
  if (options.max_tokens !== undefined) {
    span.setAttribute("gen_ai.request.max_tokens", options.max_tokens);
  }
  if (options.usage?.input_tokens !== undefined) {
    span.setAttribute("gen_ai.usage.input_tokens", options.usage.input_tokens);
  }
  if (options.usage?.output_tokens !== undefined) {
    span.setAttribute("gen_ai.usage.output_tokens", options.usage.output_tokens);
  }
  if (options.duration_ms !== undefined) {
    span.setAttribute("gen_ai.response.duration_ms", options.duration_ms);
  }
}
