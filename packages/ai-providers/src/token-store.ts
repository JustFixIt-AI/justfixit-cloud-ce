/**
 * @justfixit/ai-providers — Token metering interfaces
 *
 * Defines the contract for persisting LLM token usage records.
 * InMemoryTokenStore is the default; FirestoreTokenStore is used in production.
 */

export interface TokenContext {
  task: string;
  diagnosis_id?: string;
  fix_package_id?: string;
  user_id?: string;
}

export interface TokenRecord {
  id: string;
  timestamp: string;
  model: string;
  provider: string;
  input_tokens: number;
  output_tokens: number;
  estimated_cost_usd: number;
  latency_ms: number;
  context: TokenContext;
}

export interface UsageSummary {
  total_input_tokens: number;
  total_output_tokens: number;
  total_cost_usd: number;
  request_count: number;
  period_start: string;
  period_end: string;
  by_task: Record<string, { tokens: number; cost: number; count: number }>;
  by_model: Record<string, { tokens: number; cost: number; count: number }>;
}

export interface TokenStore {
  record(entry: TokenRecord): Promise<void>;
  getByDiagnosis(diagnosisId: string): Promise<TokenRecord[]>;
  getUsageSummary(userId: string, period: "day" | "month"): Promise<UsageSummary>;
}

export function mapMetadataToContext(metadata?: Record<string, string>): TokenContext {
  if (!metadata) return { task: "unknown" };
  return {
    task: metadata.task || "unknown",
    diagnosis_id: metadata.diagnosis_id,
    fix_package_id: metadata.fix_package_id,
    user_id: metadata.user_id,
  };
}
