/**
 * @justfixit/sdk — JavaScript/TypeScript SDK for justfixit.AI
 *
 * Usage:
 *   import { JustFixItClient } from "@justfixit/sdk";
 *   const client = new JustFixItClient({ api_key: "jfx_..." });
 *   const diagnosis = await client.diagnose(systemState);
 */

export { JustFixItClient } from "./client.js";

// Error types
export {
  JustFixItError,
  AuthError,
  ValidationError,
  NetworkError,
  RateLimitError,
  TimeoutError,
} from "./errors.js";

// All type exports
export type {
  ClientConfig,
  SystemState,
  OsInfo,
  HardwareInfo,
  InstalledSoftware,
  ServiceInfo,
  ProcessInfo,
  ErrorEntry,
  NetworkAdapter,
  NetworkInfo,
  DiskInfo,
  DiagnosisResult,
  Problem,
  ProblemCategory,
  JfxPackage,
  JfxMetadata,
  JfxSignatures,
  JfxSignature,
  JfxDiagnostics,
  JfxExecution,
  JfxStep,
  JfxRollback,
  JfxVerification,
  FixRecommendation,
  PackageTier,
  TrustLevel,
  ExecutionResult,
  ExecutionOutcome,
  OutcomeReport,
  SearchQuery,
  SearchResult,
  PackageSummary,
  GetFixOptions,
  ExecuteFixOptions,
  OutcomeReportOptions,
  SearchOptions,
  OutcomeReportRequest,
} from "./types.js";
