import { describe, it, expect } from "vitest";
import { ANTHROPIC_MODELS, OPENROUTER_MODELS } from "../src/index.js";

// Guard against stale Anthropic model ids. Current model ids (no date suffix):
//   Opus 4.8  = claude-opus-4-8   (flagship)
//   Sonnet 4.6 = claude-sonnet-4-6
//   Haiku 4.5 = claude-haiku-4-5-20251001

describe("Anthropic model ids", () => {
  it("uses the current flagship Opus id", () => {
    const opus = ANTHROPIC_MODELS.find((m) => m.name.startsWith("Claude Opus"));
    expect(opus?.id).toBe("claude-opus-4-8");
  });

  it("uses the current Sonnet id", () => {
    const sonnet = ANTHROPIC_MODELS.find((m) =>
      m.name.startsWith("Claude Sonnet"),
    );
    expect(sonnet?.id).toBe("claude-sonnet-4-6");
  });

  it("does not carry bogus dated snapshot suffixes on Opus/Sonnet ids", () => {
    for (const m of ANTHROPIC_MODELS) {
      expect(m.id).not.toMatch(/-20250514$/);
    }
  });
});

describe("OpenRouter model ids", () => {
  it("does not carry bogus dated snapshot suffixes", () => {
    for (const m of OPENROUTER_MODELS) {
      expect(m.id).not.toMatch(/-20250514$/);
    }
  });

  it("references the current Sonnet id via OpenRouter", () => {
    const sonnet = OPENROUTER_MODELS.find((m) =>
      m.id.includes("claude-sonnet"),
    );
    expect(sonnet?.id).toBe("anthropic/claude-sonnet-4-6");
  });
});
