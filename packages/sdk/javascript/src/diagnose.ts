/**
 * Diagnose module — client.diagnose(systemState)
 */
import type { SystemState, DiagnosisResult } from "./types.js";

export interface DiagnoseMixin {
  diagnose(systemState: SystemState): Promise<DiagnosisResult>;
}

export function createDiagnoseMethod(
  request: (method: string, path: string, body?: unknown) => Promise<unknown>,
): DiagnoseMixin["diagnose"] {
  return async function diagnose(
    systemState: SystemState,
  ): Promise<DiagnosisResult> {
    const result = await request("POST", "/api/v1/diagnose", {
      system_state: systemState,
    });
    return result as DiagnosisResult;
  };
}
