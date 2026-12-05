/**
 * Outcome module — client.reportOutcome(fixId, outcome, healthDelta)
 */
import type {
  ExecutionOutcome,
  OutcomeReport,
  OutcomeReportOptions,
} from "./types.js";

export interface OutcomeMixin {
  reportOutcome(
    fixId: string,
    outcome: ExecutionOutcome,
    healthDelta: number,
    options?: OutcomeReportOptions,
  ): Promise<OutcomeReport>;
}

export function createReportOutcomeMethod(
  request: (method: string, path: string, body?: unknown) => Promise<unknown>,
): OutcomeMixin["reportOutcome"] {
  return async function reportOutcome(
    fixId: string,
    outcome: ExecutionOutcome,
    healthDelta: number,
    options?: OutcomeReportOptions,
  ): Promise<OutcomeReport> {
    const body: Record<string, unknown> = {
      execution_id: options?.execution_id ?? fixId,
      fix_id: fixId,
      problem_id: options?.problem_id ?? fixId,
      outcome,
      health_delta: healthDelta,
      execution_time_seconds: options?.execution_time_seconds ?? 0,
    };
    const result = await request("POST", "/api/v1/outcome", body);
    return result as OutcomeReport;
  };
}
