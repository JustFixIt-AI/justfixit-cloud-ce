/**
 * AI Diagnosis — Provider-agnostic LLM integration for problem diagnosis.
 *
 * Routes through @justfixit/ai-providers instead of calling Anthropic directly.
 * That package is optional (a dev dependency here, not a runtime dependency):
 * it is loaded only when AI diagnosis is used, so parsing, validation, dry-run
 * and signature checks work without it. Callers can also inject their own
 * completion function.
 */

import type { FixtureSummary } from "./fixture-catalog.js";

/** Minimal completion contract used by AI diagnosis. */
export interface DiagnoseCompletionRequest {
  messages: Array<{ role: "system" | "user"; content: string }>;
  max_tokens: number;
}
export type DiagnoseComplete = (req: DiagnoseCompletionRequest) => Promise<{ content: string }>;

const AI_PROVIDERS_PACKAGE = "@justfixit/ai-providers";

/** Load the default completion function from the optional ai-providers package. */
export async function loadDefaultComplete(
  importer: (specifier: string) => Promise<unknown> = (s) => import(s),
): Promise<DiagnoseComplete> {
  let mod: { createRouter?: (cfg: unknown) => { router: { complete: (req: unknown) => Promise<{ content: string }> } } };
  try {
    mod = (await importer(AI_PROVIDERS_PACKAGE)) as typeof mod;
  } catch {
    throw new Error(
      `AI diagnosis needs the optional package ${AI_PROVIDERS_PACKAGE}. Install it, or pass your own completion function.`,
    );
  }
  if (typeof mod.createRouter !== "function") {
    throw new Error(`${AI_PROVIDERS_PACKAGE} does not export createRouter`);
  }
  const { router } = mod.createRouter({ default_strategy: "quality_first" });
  return (req) =>
    router.complete({
      ...req,
      required_capabilities: ["chat"],
      routing: { strategy: "quality_first" },
    });
}

export interface Diagnosis {
  problem: string;
  category: string;
  confidence: number;
  reasoning: string;
  suggested_fixture_id: string | null;
}

const SYSTEM_PROMPT = `You are a computer repair diagnostic engine for justfixit.AI.

Given a user's problem description, their platform, and a catalog of available certified fixes:

1. Diagnose the most likely problem
2. Select the best matching fix from the catalog (if one exists)
3. Return a structured JSON response

Be precise and practical. Match based on symptoms described, not just keywords.
If no fixture matches the problem well, set suggested_fixture_id to null.

Respond with ONLY valid JSON matching this schema:
{
  "problem": "concise diagnosis of the problem",
  "category": "network|printer|disk|performance|security|browser|system|package",
  "confidence": 0.0-1.0,
  "reasoning": "why this diagnosis and fixture match",
  "suggested_fixture_id": "package_id or null"
}`;

/**
 * Diagnose a problem using AI (provider-agnostic) and match it to a fixture.
 */
export async function diagnoseWithAI(
  problemDescription: string,
  platform: string,
  catalog: FixtureSummary[],
  complete?: DiagnoseComplete,
): Promise<Diagnosis> {
  const run = complete ?? (await loadDefaultComplete());

  const catalogText = catalog.length > 0
    ? catalog.map((f) =>
      `- ${f.package_id}: "${f.name}" — ${f.description} [${f.category}] [risk: ${f.risk_level}] [tags: ${f.tags.join(", ")}]`
    ).join("\n")
    : "(no fixtures available for this platform)";

  const userPrompt = `Platform: ${platform}
Problem: "${problemDescription}"

Available fixes for ${platform}:
${catalogText}

Diagnose this problem and select the best matching fix.`;

  const response = await run({
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: userPrompt },
    ],
    max_tokens: 1024,
  });

  // Parse the JSON response, stripping markdown fences if present
  let jsonStr = response.content.trim();
  if (jsonStr.startsWith("```")) {
    jsonStr = jsonStr.replace(/^```(?:json)?\n?/, "").replace(/\n?```$/, "");
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(jsonStr);
  } catch {
    throw new Error(`Failed to parse AI response as JSON: ${jsonStr.slice(0, 200)}`);
  }

  return {
    problem: String(parsed.problem ?? "Unknown problem"),
    category: String(parsed.category ?? "system"),
    confidence: Number(parsed.confidence ?? 0),
    reasoning: String(parsed.reasoning ?? ""),
    suggested_fixture_id: parsed.suggested_fixture_id
      ? String(parsed.suggested_fixture_id)
      : null,
  };
}
