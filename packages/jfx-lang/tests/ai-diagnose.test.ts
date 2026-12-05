import { describe, expect, it } from "vitest";
import { diagnoseWithAI, loadDefaultComplete } from "../src/ai-diagnose.js";

describe("diagnoseWithAI", () => {
  it("uses an injected completion function and parses fenced JSON", async () => {
    let seen = "";
    const d = await diagnoseWithAI("printer offline", "macos", [], async (req) => {
      seen = req.messages[1].content;
      return {
        content: '```json\n{"problem":"p","category":"printer","confidence":0.7,"reasoning":"r","suggested_fixture_id":null}\n```',
      };
    });
    expect(seen).toContain("printer offline");
    expect(d).toEqual({ problem: "p", category: "printer", confidence: 0.7, reasoning: "r", suggested_fixture_id: null });
  });

  it("explains the optional package when it is missing", async () => {
    await expect(
      loadDefaultComplete(async () => {
        throw new Error("Cannot find package");
      }),
    ).rejects.toThrow(/optional package @justfixit\/ai-providers/);
  });

  it("routes the default loader through createRouter", async () => {
    const complete = await loadDefaultComplete(async () => ({
      createRouter: () => ({ router: { complete: async (req: { required_capabilities: string[] }) => ({ content: req.required_capabilities.join(",") }) } }),
    }));
    await expect(complete({ messages: [], max_tokens: 1 })).resolves.toEqual({ content: "chat" });
  });
});
