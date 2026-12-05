/**
 * @justfixit/ai-providers — Firestore-backed TokenStore implementation
 *
 * Production persistence for LLM token usage records.
 * All writes are fire-and-forget — callers never await Firestore latency.
 */

import type { Firestore } from "firebase-admin/firestore";
import type { TokenStore, TokenRecord, UsageSummary } from "./token-store.js";

export class FirestoreTokenStore implements TokenStore {
  private collection;

  constructor(db: Firestore) {
    this.collection = db.collection("token_usage");
  }

  async record(entry: TokenRecord): Promise<void> {
    await this.collection.doc(entry.id).set({
      ...entry,
      _created: new Date().toISOString(),
    });
  }

  async getByDiagnosis(diagnosisId: string): Promise<TokenRecord[]> {
    const snap = await this.collection
      .where("context.diagnosis_id", "==", diagnosisId)
      .orderBy("timestamp", "asc")
      .get();
    return snap.docs.map((d) => d.data() as TokenRecord);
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

    const snap = await this.collection
      .where("context.user_id", "==", userId)
      .where("timestamp", ">=", start.toISOString())
      .orderBy("timestamp", "asc")
      .get();

    const records = snap.docs.map((d) => d.data() as TokenRecord);
    const by_task: UsageSummary["by_task"] = {};
    const by_model: UsageSummary["by_model"] = {};
    let total_input = 0;
    let total_output = 0;
    let total_cost = 0;

    for (const r of records) {
      total_input += r.input_tokens;
      total_output += r.output_tokens;
      total_cost += r.estimated_cost_usd;
      const t = r.context.task || "unknown";
      if (!by_task[t]) by_task[t] = { tokens: 0, cost: 0, count: 0 };
      by_task[t].tokens += r.input_tokens + r.output_tokens;
      by_task[t].cost += r.estimated_cost_usd;
      by_task[t].count++;
      if (!by_model[r.model]) by_model[r.model] = { tokens: 0, cost: 0, count: 0 };
      by_model[r.model].tokens += r.input_tokens + r.output_tokens;
      by_model[r.model].cost += r.estimated_cost_usd;
      by_model[r.model].count++;
    }

    return {
      total_input_tokens: total_input,
      total_output_tokens: total_output,
      total_cost_usd: total_cost,
      request_count: records.length,
      period_start: start.toISOString(),
      period_end: now.toISOString(),
      by_task,
      by_model,
    };
  }
}
