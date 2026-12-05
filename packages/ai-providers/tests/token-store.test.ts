import { describe, it, expect } from "vitest";
import type { TokenStore, TokenRecord } from "../src/token-store.js";
import { InMemoryTokenStore } from "../src/memory-token-store.js";

function makeRecord(overrides?: Partial<TokenRecord>): TokenRecord {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    model: "test-model",
    provider: "test-provider",
    input_tokens: 100,
    output_tokens: 50,
    estimated_cost_usd: 0.001,
    latency_ms: 200,
    context: { task: "diagnose" },
    ...overrides,
  };
}

describe("InMemoryTokenStore", () => {
  it("records and retrieves by diagnosis", async () => {
    const store: TokenStore = new InMemoryTokenStore();
    const r1 = makeRecord({ context: { task: "diagnose", diagnosis_id: "diag-1" } });
    const r2 = makeRecord({ context: { task: "safety_eval", diagnosis_id: "diag-1" } });
    const r3 = makeRecord({ context: { task: "diagnose", diagnosis_id: "diag-2" } });
    await store.record(r1);
    await store.record(r2);
    await store.record(r3);
    const results = await store.getByDiagnosis("diag-1");
    expect(results).toHaveLength(2);
  });

  it("computes usage summary by task and model", async () => {
    const store: TokenStore = new InMemoryTokenStore();
    await store.record(makeRecord({
      input_tokens: 100, output_tokens: 50, estimated_cost_usd: 0.01,
      context: { task: "diagnose", user_id: "user-1" },
    }));
    await store.record(makeRecord({
      input_tokens: 200, output_tokens: 100, estimated_cost_usd: 0.02,
      context: { task: "safety_eval", user_id: "user-1" },
    }));
    const summary = await store.getUsageSummary("user-1", "day");
    expect(summary.total_input_tokens).toBe(300);
    expect(summary.total_output_tokens).toBe(150);
    expect(summary.total_cost_usd).toBeCloseTo(0.03);
    expect(summary.request_count).toBe(2);
    expect(summary.by_task["diagnose"].count).toBe(1);
    expect(summary.by_task["safety_eval"].count).toBe(1);
  });

  it("handles missing context gracefully", async () => {
    const store: TokenStore = new InMemoryTokenStore();
    await store.record(makeRecord({ context: { task: "unknown" } }));
    const results = await store.getByDiagnosis("nonexistent");
    expect(results).toHaveLength(0);
  });

  it("prevents duplicate records by id", async () => {
    const store: TokenStore = new InMemoryTokenStore();
    const record = makeRecord({ context: { task: "diagnose", diagnosis_id: "dup-test" } });
    await store.record(record);
    await store.record(record); // same id — Map deduplicates by key
    const results = await store.getByDiagnosis("dup-test");
    expect(results).toHaveLength(1);
  });
});
