/**
 * @justfixit/sdk TypeScript types
 *
 * Mirrors the shared-types interfaces for use within the SDK.
 */

// ─── System State ───────────────────────────────────────────────

export interface OsInfo {
  platform: "windows" | "macos" | "linux";
  version: string;
  build?: string;
  arch: "x64" | "arm64";
}

export interface HardwareInfo {
  cpu: string;
  ram_gb: number;
  gpu?: string;
  manufacturer?: string;
  model?: string;
}

export interface InstalledSoftware {
  name: string;
  version: string;
  publisher?: string;
}

export interface ServiceInfo {
  name: string;
  status: "running" | "stopped" | "disabled" | "unknown";
  start_type?: "automatic" | "manual" | "disabled";
}

export interface ProcessInfo {
  name: string;
  pid: number;
  cpu_percent?: number;
  memory_mb?: number;
}

export interface ErrorEntry {
  source: string;
  code?: string;
  message: string;
  timestamp: string;
  severity: "info" | "warning" | "error" | "critical";
}

export interface NetworkAdapter {
  name: string;
  type: "ethernet" | "wifi" | "vpn" | "other";
  status: "connected" | "disconnected";
  ip_address?: string;
}

export interface NetworkInfo {
  connected: boolean;
  adapters: NetworkAdapter[];
  dns_servers?: string[];
}

export interface DiskInfo {
  drive: string;
  total_gb: number;
  free_gb: number;
  filesystem: string;
  health?: "healthy" | "warning" | "critical";
}

export interface SystemState {
  os: OsInfo;
  hardware: HardwareInfo;
  software: InstalledSoftware[];
  services: ServiceInfo[];
  processes: ProcessInfo[];
  errors: ErrorEntry[];
  network: NetworkInfo;
  disk: DiskInfo[];
  symptoms: string[];
}

// ─── Diagnosis ──────────────────────────────────────────────────

export type ProblemCategory =
  | "software-repair"
  | "system-update"
  | "network"
  | "disk"
  | "performance"
  | "driver"
  | "security"
  | "printer"
  | "browser"
  | "other";

export interface Problem {
  id: string;
  category: ProblemCategory;
  title: string;
  description: string;
  confidence: number;
  severity: "low" | "medium" | "high" | "critical";
  related_errors: string[];
}

export interface DiagnosisResult {
  problems: Problem[];
  diagnostic_id?: string;
  diagnosis?: string;
  confidence?: number;
  fix_package_id?: string | null;
  candidate_jfx_plan?: Record<string, unknown> | null;
  health_score?: number;
  timestamp?: string;
}

// ─── JFX Package ────────────────────────────────────────────────

export interface JfxSignature {
  signer: string;
  signature: string;
  certificate?: string;
}

export interface JfxSignatures {
  vendor?: JfxSignature;
  platform?: JfxSignature;
  content_hash: string;
  signature_format?: "ed25519" | "rsa-sha256" | "sigstore";
}

export interface JfxMetadata {
  name: string;
  description: string;
  author: string;
  platform: string[];
  category: ProblemCategory;
  risk_level: "low" | "medium" | "high" | "critical";
  estimated_time_minutes: number;
  requires_reboot: boolean;
  tags: string[];
  tier?: PackageTier;
}

export interface JfxDiagnostics {
  detection_rules: string[];
  applies_when: "ALL" | "ANY";
}

export interface JfxStep {
  step: number;
  op: string;
  args?: Record<string, string>;
  capture?: string;
  on_fail: "CONTINUE" | "ABORT" | "ROLLBACK" | "LOG_WARNING" | "RETRY";
  timeout_seconds?: number;
}

export interface JfxExecution {
  pre_flight?: JfxStep[];
  steps: JfxStep[];
  post_flight?: JfxStep[];
}

export interface JfxRollback {
  steps: JfxStep[];
}

export interface JfxVerification {
  success_criteria: string[];
  verification_steps?: JfxStep[];
  timeout_minutes?: number;
}

export interface JfxPackage {
  jfx_version: string;
  package_id: string;
  version: string;
  metadata: JfxMetadata;
  signatures: JfxSignatures;
  diagnostics: JfxDiagnostics;
  prerequisites: string[];
  execution: JfxExecution;
  rollback: JfxRollback;
  verification: JfxVerification;
}

// ─── Fix Selection ──────────────────────────────────────────────

export type PackageTier = "vendor" | "verified" | "community" | "experimental";

export type TrustLevel =
  | "quarantine"
  | "bronze"
  | "silver"
  | "gold"
  | "platinum";

export interface FixRecommendation {
  recommended: JfxPackage;
  alternatives: JfxPackage[];
  risk_score: number;
  confirmation_token: string;
}

// ─── Execution ──────────────────────────────────────────────────

export type ExecutionOutcome = "success" | "failure" | "partial" | "rollback";

export interface ExecutionResult {
  execution_id: string;
  approved: boolean;
  risk_score: number;
  consensus?: Record<string, unknown>;
}

// ─── Outcome Reporting ──────────────────────────────────────────

export interface OutcomeReport {
  acknowledged: boolean;
}

// ─── Search ─────────────────────────────────────────────────────

export interface SearchQuery {
  query: string;
  platform?: string;
  tier?: PackageTier;
  category?: ProblemCategory;
  min_score?: number;
  limit?: number;
  offset?: number;
}

export interface PackageSummary {
  package_id: string;
  version: string;
  name: string;
  description: string;
  tier: PackageTier;
  trust_level: TrustLevel;
  score: number;
  success_rate: number;
  execution_count: number;
  platform: string[];
  category: ProblemCategory;
  risk_level: "low" | "medium" | "high" | "critical";
}

export interface SearchResult {
  results: PackageSummary[];
  total: number;
  page: number;
}

// ─── SDK Client Config ──────────────────────────────────────────

export interface ClientConfig {
  api_key: string;
  /**
   * Explicit API base URL (e.g. `"http://127.0.0.1:8080"` or your self-hosted
   * Cloud CE URL). Required unless `baseUrl`, `JUSTFIXIT_API_URL`, or
   * `allowHostedDefault`/`allow_hosted_default: true` is provided (`BUG-054`).
   */
  base_url?: string;
  /** CamelCase alias for `base_url`. */
  baseUrl?: string;
  /**
   * Explicit opt-in to target the hosted JustFixIt Cloud endpoint
   * (`https://api.justfixit.ai`) when neither `base_url`/`baseUrl` nor
   * `JUSTFIXIT_API_URL` is configured. Defaults to `false` (fail-closed).
   */
  allow_hosted_default?: boolean;
  /** CamelCase alias for `allow_hosted_default`. */
  allowHostedDefault?: boolean;
  timeout_ms?: number;
  max_retries?: number;
  log_requests?: boolean;
}

export interface GetFixOptions {
  tier?: PackageTier;
  platform?: string;
  agent_id?: string;
}

export interface ExecuteFixOptions {
  agent_id?: string;
  confirmation_token?: string;
}

export interface OutcomeReportOptions {
  execution_id?: string;
  problem_id?: string;
  execution_time_seconds?: number;
}

export interface SearchOptions {
  platform?: string;
  tier?: PackageTier;
  category?: ProblemCategory;
  min_score?: number;
  limit?: number;
  offset?: number;
}

export interface OutcomeReportRequest {
  fix_id: string;
  outcome: ExecutionOutcome;
  health_delta: number;
}
