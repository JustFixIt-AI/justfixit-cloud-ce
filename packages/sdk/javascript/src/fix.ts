/**
 * Fix module — client.getFix(problemId, options), client.executeFix(packageId, version, confirmed)
 */
import type {
  FixRecommendation,
  ExecutionResult,
  GetFixOptions,
  ExecuteFixOptions,
} from "./types.js";

export interface FixMixin {
  getFix(
    problemId: string,
    options?: GetFixOptions,
  ): Promise<FixRecommendation>;
  executeFix(
    packageId: string,
    version: string,
    userConfirmed: boolean,
    options?: ExecuteFixOptions,
  ): Promise<ExecutionResult>;
}

export function createGetFixMethod(
  request: (method: string, path: string, body?: unknown) => Promise<unknown>,
): FixMixin["getFix"] {
  return async function getFix(
    problemId: string,
    options?: GetFixOptions,
  ): Promise<FixRecommendation> {
    const params = new URLSearchParams();
    if (options?.tier) params.set("tier", options.tier);
    if (options?.platform) params.set("platform", options.platform);
    if (options?.agent_id) params.set("agent_id", options.agent_id);
    const qs = params.toString();
    const path = `/api/v1/fix/${encodeURIComponent(problemId)}${qs ? `?${qs}` : ""}`;
    const result = await request("GET", path);
    return result as FixRecommendation;
  };
}

export function createExecuteFixMethod(
  request: (method: string, path: string, body?: unknown) => Promise<unknown>,
): FixMixin["executeFix"] {
  return async function executeFix(
    packageId: string,
    version: string,
    userConfirmed: boolean,
    options?: ExecuteFixOptions,
  ): Promise<ExecutionResult> {
    const body: Record<string, unknown> = {
      package_id: packageId,
      version,
      user_confirmed: userConfirmed,
      // Matches server default when getFix omits agent_id so single-use confirmation tokens bind cleanly.
      agent_id: options?.agent_id ?? "unknown",
    };
    if (options?.confirmation_token) {
      body.confirmation_token = options.confirmation_token;
    }
    const result = await request("POST", "/api/v1/fix/execute", body);
    return result as ExecutionResult;
  };
}
