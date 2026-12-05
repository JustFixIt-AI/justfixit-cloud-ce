import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createCommunityRouter, createRouter, type CommunityInferenceClient, type CommunityRouterOptions } from "../src/index.js";
import { OllamaProvider } from "../src/providers/ollama.js";

const MODEL = "qwen3:8b";
const request = { messages: [{ role: "user" as const, content: "Diagnose this error" }] };
const cloudKeys = ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GOOGLE_AI_API_KEY", "DEEPSEEK_API_KEY", "GROQ_API_KEY", "XAI_API_KEY", "PERPLEXITY_API_KEY", "MISTRAL_API_KEY", "OPENROUTER_API_KEY"];
let clients: CommunityInferenceClient[] = [];
let fetchMock: ReturnType<typeof vi.fn<typeof globalThis.fetch>>;
function reply(): Response {
  return new Response(JSON.stringify({ model: MODEL, choices: [{ message: { content: "local reply" }, finish_reason: "stop" }], usage: { prompt_tokens: 5, completion_tokens: 2 } }), { status: 200 });
}
function community(options?: CommunityRouterOptions): CommunityInferenceClient {
  const client = createCommunityRouter(options);
  clients.push(client);
  return client;
}
async function consume(client: CommunityInferenceClient): Promise<string> {
  let content = "";
  for await (const chunk of client.streamComplete(request)) content += chunk.content;
  return content;
}
async function listen(server: Server): Promise<string> {
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
async function close(server: Server): Promise<void> {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

beforeEach(() => {
  for (const key of [...cloudKeys, "OLLAMA_API_KEY"]) vi.stubEnv(key, "ambient-value-do-not-send");
  vi.stubEnv("OLLAMA_BASE_URL", "https://ambient.example");
  fetchMock = vi.fn<typeof globalThis.fetch>().mockImplementation(async () => reply());
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  for (const client of clients) client.shutdown();
  clients = [];
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("restricted transport", () => {
  it("can disable ambient Ollama authorization", async () => {
    const provider = new OllamaProvider({ base_url: "http://127.0.0.1:11434", use_api_key: false });
    await provider.complete(request);
    const init = fetchMock.mock.calls[0][1]!;
    expect(new Headers(init.headers).has("authorization")).toBe(false);
  });
  it("applies redirect policy to completion, streaming, health and discovery", async () => {
    const provider = new OllamaProvider({ base_url: "http://127.0.0.1:11434", redirect: "error", use_api_key: false });
    await provider.complete(request);
    fetchMock.mockImplementationOnce(async () => new Response('data: [DONE]\n\n'));
    for await (const _chunk of provider.streamComplete(request)) { /* consume fully */ }
    await provider.isAvailable();
    await provider.discoverModels();
    expect(fetchMock).toHaveBeenCalledTimes(4);
    for (const [, init] of fetchMock.mock.calls) expect(init?.redirect).toBe("error");
  });
});

describe("community inference", () => {
  it("defaults to no providers and makes zero fetches despite all ambient keys", async () => {
    const client = community();
    expect(client.getStatus()).toMatchObject({ profile: "community-local", inference: "disabled", model: null, endpoint: null });
    await expect(client.complete(request)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
    await expect(consume(client)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
    expect(client.estimateCosts(request)).toEqual([]);
    expect(await client.isAvailable()).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
    for (const property of ["registry", "router", "rankCandidates", "costTracker"]) expect(client).not.toHaveProperty(property);
  });

  it("disables new dispatch and readiness requests after shutdown", async () => {
    const client = community({ inference: "ollama", model: MODEL });
    client.shutdown();
    expect(await client.isAvailable()).toBe(false);
    await expect(client.complete(request)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
    await expect(consume(client)).rejects.toMatchObject({ code: "NO_PROVIDERS" });
    expect(client.estimateCosts(request)).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("uses only the explicit local model/endpoint without ambient authorization", async () => {
    const client = community({ inference: "ollama", model: MODEL });
    expect((await client.complete(request)).content).toBe("local reply");
    expect(client.getStatus()).toMatchObject({ model: MODEL, endpoint: "http://127.0.0.1:11434" });
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("http://127.0.0.1:11434/v1/chat/completions");
    expect(init?.redirect).toBe("error");
    expect(new Headers(init?.headers).has("authorization")).toBe(false);
    expect(JSON.parse(init?.body as string).model).toBe(MODEL);
    expect(client.estimateCosts(request).map((estimate) => estimate.provider)).toEqual(["ollama"]);
  });

  it.each(["http://localhost:11434", "http://[::1]:11434"])("accepts local endpoint %s", (base_url) => {
    const client = community({ inference: "ollama", model: MODEL, base_url });
    expect(client.getStatus().endpoint).toBe(base_url.replace("localhost", "127.0.0.1"));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    { inference: "cloud" }, { inference: "disabled", model: MODEL }, { inference: "ollama" },
    { inference: "ollama", model: "unlisted-model" }, { inference: "ollama", model: MODEL, extra_headers: { Authorization: "forbidden" } },
  ])("rejects unsupported policy/model/options before fetch", (options) => {
    expect(() => community(options as CommunityRouterOptions)).toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(["https://company.example", "http://0.0.0.0:11434", "http://user:password@127.0.0.1:11434", "http://127.0.0.1:11434/v1", "http://127.0.0.1:11434?key=value", "http://127.0.0.1:11434#fragment", "http://127.0.0.1:11434?", "http://127.0.0.1:11434#", "ftp://127.0.0.1:11434", "http://127.0.0.1:0"])(
    "rejects unsafe local configuration before fetch: %s", (base_url) => {
      expect(() => community({ inference: "ollama", model: MODEL, base_url })).toThrow(/community/i);
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it("rejects requested model substitution for completion, stream and estimate", async () => {
    const client = community({ inference: "ollama", model: MODEL });
    const other = { ...request, model: "different-model" };
    await expect(client.complete(other)).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    await expect(client.streamComplete(other).next()).rejects.toMatchObject({ code: "INVALID_REQUEST" });
    expect(() => client.estimateCosts(other)).toThrow(/model/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([{ providers: ["openai"] }, { models: ["cloud-model"] }])("does not rewrite unavailable routing constraints", async (routing) => {
    const client = community({ inference: "ollama", model: MODEL });
    await expect(client.complete({ ...request, routing })).rejects.toMatchObject({ code: "NO_PROVIDERS" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("streams only from the selected local endpoint", async () => {
    fetchMock.mockImplementationOnce(async () => new Response('data: {"choices":[{"delta":{"content":"local stream"}}]}\n\ndata: [DONE]\n\n'));
    const client = community({ inference: "ollama", model: MODEL });
    expect(await consume(client)).toBe("local stream");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe("http://127.0.0.1:11434/v1/chat/completions");
    expect(new Headers(fetchMock.mock.calls[0][1]?.headers).has("authorization")).toBe(false);
  });

  it("does not attempt cloud fallback on a local failure", async () => {
    fetchMock.mockRejectedValue(new Error("local model unavailable"));
    const client = community({ inference: "ollama", model: MODEL });
    await expect(client.complete(request)).rejects.toMatchObject({ code: "ALL_PROVIDERS_FAILED" });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe("http://127.0.0.1:11434/v1/chat/completions");
  });

  it("keeps legacy hosted provider discovery separate and unchanged", () => {
    const hosted = createRouter({ skip_providers: ["ollama"] });
    try { expect(hosted.registry.has("openai")).toBe(true); expect(fetchMock).not.toHaveBeenCalled(); }
    finally { hosted.registry.shutdown(); }
  });

  it("never follows a real local HTTP redirect for completion, streaming, health or discovery", async () => {
    vi.unstubAllGlobals();
    let targetHits = 0;
    let sourceHits = 0;
    const target = createServer((_req, res) => { targetHits++; res.end("unexpected redirect target"); });
    const targetUrl = await listen(target);
    const source = createServer((_req, res) => { sourceHits++; res.writeHead(302, { Location: targetUrl }); res.end(); });
    try {
      const base_url = await listen(source);
      const client = community({ inference: "ollama", model: MODEL, base_url });
      await expect(client.complete(request)).rejects.toMatchObject({ code: "ALL_PROVIDERS_FAILED" });
      await expect(consume(client)).rejects.toThrow();
      expect(await client.isAvailable()).toBe(false);
      const provider = new OllamaProvider({ base_url, redirect: "error", use_api_key: false });
      expect(await provider.discoverModels()).toEqual([]);
      expect(sourceHits).toBe(4);
      expect(targetHits).toBe(0);
    } finally { await close(source); await close(target); }
  });
});
