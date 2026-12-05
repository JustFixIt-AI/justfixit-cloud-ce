import { afterEach, describe, it, expect, vi } from "vitest";
import { CostTracker } from "../src/cost-tracker.js";
import { InMemoryTokenStore } from "../src/memory-token-store.js";
import { AiRouter } from "../src/router.js";
import { ProviderRegistry } from "../src/registry.js";
import type { CompletionResponse, LlmProvider, ModelConfig, StreamChunk } from "../src/types.js";

const mockResponse: CompletionResponse = {
  content: "test",
  model: "test-model",
  provider: "test-provider",
  input_tokens: 100,
  output_tokens: 50,
  estimated_cost_usd: 0.001,
  latency_ms: 200,
  finish_reason: "stop",
};

describe("CostTracker persistence", () => {
  afterEach(() => vi.restoreAllMocks());

  it("persists manual costs with rounded pricing and allowed attribution metadata", async () => {
    const tracker = new CostTracker();
    const store = new InMemoryTokenStore();
    const persist = vi.spyOn(store, "record");
    tracker.setTokenStore(store);
    const metadata = { task: "diagnose", diagnosis_id: "manual-diag", user_id: "user-1", fix_package_id: "fix-1", prompt: "not stored" };
    const record = tracker.recordManual("provider", "model", 123, 45,
      { input_per_mtok: 1.1, output_per_mtok: 2.2 }, metadata);

    const records = await store.getByDiagnosis("manual-diag");
    expect(persist).toHaveBeenCalledTimes(1);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      provider: "provider", model: "model", input_tokens: 123, output_tokens: 45,
      estimated_cost_usd: 0.000234, timestamp: record.timestamp.toISOString(), latency_ms: 0,
      context: { task: "diagnose", diagnosis_id: "manual-diag", user_id: "user-1", fix_package_id: "fix-1" },
    });
    expect(records[0].context).not.toHaveProperty("prompt");
    expect(record.cost_usd).toBe(0.000234);
    expect(record.request_metadata).toBe(metadata);
  });

  it("persists each manual record even when the in-process history is evicted", async () => {
    const tracker = new CostTracker({ max_records: 1 });
    const store = new InMemoryTokenStore();
    tracker.setTokenStore(store);
    for (let i = 0; i < 2; i++) {
      tracker.recordManual("provider", "model", 100, 50,
        { input_per_mtok: 1, output_per_mtok: 2 }, { diagnosis_id: "evicted-diag" });
    }
    const records = await store.getByDiagnosis("evicted-diag");
    expect(tracker.recordCount).toBe(1);
    expect(records).toHaveLength(2);
    expect(new Set(records.map((record) => record.id)).size).toBe(2);
    expect(records.every((record) => record.context.task === "unknown")).toBe(true);
  });

  it.each(["completion", "manual"] as const)("isolates rejected %s persistence without retrying writes", async (mode) => {
    const tracker = new CostTracker();
    const store = new InMemoryTokenStore();
    const persist = vi.spyOn(store, "record").mockRejectedValue(new Error("store unavailable"));
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    tracker.setTokenStore(store);
    const record = mode === "completion" ? tracker.record(mockResponse) :
      tracker.recordManual("provider", "model", 100, 50, { input_per_mtok: 1, output_per_mtok: 2 });
    await Promise.resolve();
    expect(record.input_tokens).toBe(100);
    expect(tracker.recordCount).toBe(1);
    expect(persist).toHaveBeenCalledTimes(1);
    expect(log).toHaveBeenCalledWith("[cost-tracker] TokenStore persist failed:", "store unavailable");
  });

  it.each(["completion", "manual"] as const)("isolates synchronous %s store errors from the successful provider result", (mode) => {
    const tracker = new CostTracker();
    const store = new InMemoryTokenStore();
    vi.spyOn(store, "record").mockImplementation(() => { throw new Error("sync store error"); });
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    tracker.setTokenStore(store);
    expect(() => mode === "completion" ? tracker.record(mockResponse) :
      tracker.recordManual("provider", "model", 100, 50, { input_per_mtok: 1, output_per_mtok: 2 }))
      .not.toThrow();
    expect(tracker.recordCount).toBe(1);
    expect(log).toHaveBeenCalledWith("[cost-tracker] TokenStore persist failed:", "sync store error");
  });

  it("persists usage when a successful router stream is fully consumed", async () => {
    const tracker = new CostTracker();
    const store = new InMemoryTokenStore();
    const persist = vi.spyOn(store, "record");
    tracker.setTokenStore(store);
    const model: ModelConfig = {
      id: "test-model", name: "Test", capabilities: ["chat", "streaming"],
      pricing: { input_per_mtok: 1, output_per_mtok: 2 },
      context_window: 4096, max_output_tokens: 1024,
    };
    const provider: LlmProvider = {
      id: "test-provider", name: "Test", type: "local", capabilities: model.capabilities, models: [model],
      isAvailable: async () => true, complete: async () => mockResponse,
      streamComplete: async function* () {
        yield { content: "first", done: false, model: model.id, provider: "test-provider", input_tokens: 100 };
        yield { content: "last", done: true, model: model.id, provider: "test-provider", output_tokens: 50 };
      },
      estimateCost: () => ({ provider: "test-provider", model: model.id,
        estimated_input_tokens: 100, estimated_output_tokens: 50, estimated_cost_usd: 0.0002 }),
      getDefaultModel: () => model, getModel: (id) => id === model.id ? model : undefined,
    };
    const registry = new ProviderRegistry();
    registry.register(provider);
    try {
      const router = new AiRouter(registry, tracker);
      const chunks: StreamChunk[] = [];
      for await (const chunk of router.streamComplete({
        messages: [{ role: "user", content: "Diagnose" }], metadata: { task: "diagnose", diagnosis_id: "stream-diag", user_id: "stream-user" },
      })) chunks.push(chunk);
      const records = await store.getByDiagnosis("stream-diag");
      expect(chunks).toHaveLength(2);
      expect(persist).toHaveBeenCalledTimes(1);
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({ provider: "test-provider", model: "test-model", input_tokens: 100,
        output_tokens: 50, estimated_cost_usd: 0.0002, context: { task: "diagnose", user_id: "stream-user" } });
      const usage = await store.getUsageSummary("stream-user", "day");
      expect(usage.request_count).toBe(1);
      expect(usage.total_cost_usd).toBe(0.0002);
    } finally {
      registry.shutdown();
    }
  });

  it("records manual cost without an attached store", () => {
    const tracker = new CostTracker();
    expect(tracker.recordManual("provider", "model", 100, 50,
      { input_per_mtok: 1, output_per_mtok: 2 }).cost_usd).toBe(0.0002);
    expect(tracker.recordCount).toBe(1);
  });

  it("persists to TokenStore when set", async () => {
    const tracker = new CostTracker();
    const store = new InMemoryTokenStore();
    tracker.setTokenStore(store);
    tracker.record(mockResponse, { task: "diagnose", diagnosis_id: "diag-1" });
    // Fire-and-forget — wait a tick
    await new Promise((r) => setTimeout(r, 10));
    const records = await store.getByDiagnosis("diag-1");
    expect(records).toHaveLength(1);
    expect(records[0].model).toBe("test-model");
    expect(records[0].context.task).toBe("diagnose");
  });

  it("does not throw when TokenStore is not set", () => {
    const tracker = new CostTracker();
    expect(() => tracker.record(mockResponse)).not.toThrow();
  });
});
