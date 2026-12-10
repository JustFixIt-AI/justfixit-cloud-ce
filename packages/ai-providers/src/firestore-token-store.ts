/**
 * @justfixit/ai-providers — Firestore-backed TokenStore implementation
 *
 * Production persistence for LLM token usage records and O(1) per-user
 * monthly rollup counters (`token_usage_monthly/{userId}_{YYYY-MM}` in UTC)
 * so monthly quota enforcement reads 1 document instead of scanning O(N)
 * `token_usage` records.
 *
 * Note: `firebase-admin` is an optional peerDependency of `@justfixit/ai-providers`.
 * Never import `firebase-admin/firestore` at runtime at module top level so
 * non-Firebase / OSS consumers can import `@justfixit/ai-providers` cleanly.
 */

import { createHash } from "node:crypto";
import type { Firestore } from "firebase-admin/firestore";
import type { TokenStore, TokenRecord, UsageSummary } from "./token-store.js";

const MS_PER_DAY = 86_400_000;
const TOKEN_USAGE_TTL_DAYS = 90;
const MONTHLY_ROLLUP_TTL_DAYS = 65;

type IncrementFn = (n: number) => unknown;

let cachedIncrementFn: IncrementFn | undefined;

async function resolveFirestoreIncrement(): Promise<IncrementFn> {
  if (cachedIncrementFn) return cachedIncrementFn;
  const { FieldValue } = await import("firebase-admin/firestore");
  cachedIncrementFn = (n: number) => FieldValue.increment(n);
  return cachedIncrementFn;
}

function utcMonthKey(date: Date): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  return `${year}-${month}`;
}

function safeMonthlyRollupDocId(userId: string, monthKey: string): string {
  // Use raw `{userId}_{YYYY-MM}` when safe for Firestore doc IDs; hash otherwise.
  if (
    /^[A-Za-z0-9._-]{1,120}$/.test(userId) &&
    !/^__.*__$/.test(userId) &&
    userId !== "." &&
    userId !== ".."
  ) {
    return `${userId}_${monthKey}`;
  }
  const hash = createHash("sha256").update(userId, "utf8").digest("hex").slice(0, 32);
  return `u_${hash}_${monthKey}`;
}

export interface FirestoreTokenStoreOptions {
  /** Optional custom numeric increment sentinel factory (primarily for tests). */
  increment?: (n: number) => unknown;
}

export class FirestoreTokenStore implements TokenStore {
  private readonly collection;
  private readonly monthlyRollupCollection;
  private readonly customIncrement?: IncrementFn;

  constructor(db: Firestore, options?: FirestoreTokenStoreOptions) {
    this.collection = db.collection("token_usage");
    this.monthlyRollupCollection = db.collection("token_usage_monthly");
    this.customIncrement = options?.increment;
  }

  async record(entry: TokenRecord): Promise<void> {
    const now = new Date();
    const recordDate = Number.isNaN(Date.parse(entry.timestamp)) ? now : new Date(entry.timestamp);
    const writes: Array<Promise<unknown>> = [
      this.collection.doc(entry.id).set({
        ...entry,
        _created: now.toISOString(),
        expires_at: new Date(now.getTime() + TOKEN_USAGE_TTL_DAYS * MS_PER_DAY),
      }),
    ];

    const userId = entry.context?.user_id;
    if (typeof userId === "string" && userId.trim().length > 0) {
      const increment = this.customIncrement ?? (await resolveFirestoreIncrement());
      const monthKey = utcMonthKey(recordDate);
      const rollupId = safeMonthlyRollupDocId(userId.trim(), monthKey);
      writes.push(
        this.monthlyRollupCollection.doc(rollupId).set(
          {
            user_id: userId.trim(),
            month_key: monthKey,
            total_input_tokens: increment(entry.input_tokens),
            total_output_tokens: increment(entry.output_tokens),
            total_cost_usd: increment(entry.estimated_cost_usd),
            request_count: increment(1),
            updated_at: now.toISOString(),
            expires_at: new Date(now.getTime() + MONTHLY_ROLLUP_TTL_DAYS * MS_PER_DAY),
          },
          { merge: true },
        ),
      );
    }

    await Promise.all(writes);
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
    const start =
      period === "day"
        ? new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
        : new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));

    // O(1) single-document read for monthly summaries via `token_usage_monthly`.
    if (period === "month") {
      const monthKey = utcMonthKey(now);
      const rollupId = safeMonthlyRollupDocId(userId.trim(), monthKey);
      const rollupSnap = await this.monthlyRollupCollection.doc(rollupId).get();
      if (rollupSnap.exists) {
        const data = rollupSnap.data() as Record<string, unknown> | undefined;
        return {
          total_input_tokens: Number(data?.total_input_tokens ?? 0),
          total_output_tokens: Number(data?.total_output_tokens ?? 0),
          total_cost_usd: Number(data?.total_cost_usd ?? 0),
          request_count: Number(data?.request_count ?? 0),
          period_start: start.toISOString(),
          period_end: now.toISOString(),
          by_task: {},
          by_model: {},
        };
      }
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
