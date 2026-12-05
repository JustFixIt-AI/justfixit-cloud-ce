/**
 * @justfixit/ai-providers — In-memory TokenStore implementation
 *
 * Used for testing and local development. Production uses FirestoreTokenStore.
 */

import type { TokenStore, TokenRecord, UsageSummary } from "./token-store.js";

export class InMemoryTokenStore implements TokenStore {
  private readonly records = new Map<string, TokenRecord>();

  async record(entry: TokenRecord): Promise<void> {
    this.records.set(entry.id, entry);
  }

  async getByDiagnosis(diagnosisId: string): Promise<TokenRecord[]> {
    const results: TokenRecord[] = [];
    for (const r of this.records.values()) {
      if (r.context.diagnosis_id === diagnosisId) {
        results.push(r);
      }
    }
    return results;
  }

  async getUsageSummary(userId: string, period: "day" | "month"): Promise<UsageSummary> {
    const now = new Date();
    const start = new Date(now);
    if (period === "day") {
      start.setHours(0, 0, 0, 0);
    } else {
      start.setDate(1);
      start.setHours(0, 0, 0, 0);
    }

    const startIso = start.toISOString();
    const by_task: UsageSummary["by_task"] = {};
    const by_model: UsageSummary["by_model"] = {};
    let total_input = 0;
    let total_output = 0;
    let total_cost = 0;
    let count = 0;

    for (const r of this.records.values()) {
      if (r.context.user_id !== userId) continue;
      if (r.timestamp < startIso) continue;

      total_input += r.input_tokens;
      total_output += r.output_tokens;
      total_cost += r.estimated_cost_usd;
      count++;

      const task = r.context.task || "unknown";
      if (!by_task[task]) by_task[task] = { tokens: 0, cost: 0, count: 0 };
      by_task[task].tokens += r.input_tokens + r.output_tokens;
      by_task[task].cost += r.estimated_cost_usd;
      by_task[task].count++;

      if (!by_model[r.model]) by_model[r.model] = { tokens: 0, cost: 0, count: 0 };
      by_model[r.model].tokens += r.input_tokens + r.output_tokens;
      by_model[r.model].cost += r.estimated_cost_usd;
      by_model[r.model].count++;
    }

    return {
      total_input_tokens: total_input,
      total_output_tokens: total_output,
      total_cost_usd: total_cost,
      request_count: count,
      period_start: startIso,
      period_end: now.toISOString(),
      by_task,
      by_model,
    };
  }
}
