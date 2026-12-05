/**
 * @justfixit/shared-types
 *
 * Interface contracts shared across all justfixit.AI packages.
 * This is the single source of truth for all cross-module type definitions.
 */

// ─── System State ───────────────────────────────────────────────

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

export interface NetworkInfo {
  connected: boolean;
  adapters: NetworkAdapter[];
  dns_servers?: string[];
}

export interface NetworkAdapter {
  name: string;
  type: "ethernet" | "wifi" | "vpn" | "other";
  status: "connected" | "disconnected";
  ip_address?: string;
}

export interface DiskInfo {
  drive: string;
  total_gb: number;
  free_gb: number;
  filesystem: string;
  health?: "healthy" | "warning" | "critical";
}

// ─── Diagnosis ──────────────────────────────────────────────────

export interface DiagnosisResult {
  problems: Problem[];
  health_score: number;
  timestamp: string;
}

export interface Problem {
  id: string;
  category: ProblemCategory;
  title: string;
  description: string;
  confidence: number;
  severity: "low" | "medium" | "high" | "critical";
  related_errors: string[];
}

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

// ─── JFX Package ────────────────────────────────────────────────

/**
 * Provenance metadata for a JFX package.
 *
 * OPTIONAL and additive — hand-authored packages may omit this entirely.
 * A pipeline-generated package MUST carry generated_by: "worker-farm".
 *
 * This block is a top-level field (sibling of metadata/signatures) and is
 * therefore INSIDE computeContentHash (which strips only `signatures`).
 * Provenance is thus tamper-evident under the Ed25519 platform signature.
 *
 * See docs/architecture/PROVENANCE_CONTRACT.md.
 */
export interface JfxProvenance {
  /** Who generated this package. */
  generated_by: "worker-farm" | "human";
  /** The model that generated this package (e.g. "claude-opus-4"). */
  model?: string;
  /** Hostname of the worker that generated this package. */
  worker_host?: string;
  /** Worker-farm task ID for this generation job. */
  task_id?: string;
  /** ISO-8601 UTC timestamp of generation (e.g. "2026-06-13T12:00:00Z"). */
  generated_at?: string;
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
  /** Optional provenance block. Absent = hand-authored; present = pipeline-generated. */
  provenance?: JfxProvenance;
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

export interface JfxSignatures {
  vendor?: JfxSignature;
  platform?: JfxSignature;
  content_hash: string;
  /**
   * Signature algorithm. For the v1 contract this is always `"ed25519"`
   * (the verifier never dispatches on this field — Ed25519 is fixed by policy).
   * See docs/architecture/SIGNATURE_CONTRACT.md.
   */
  signature_format?: "ed25519" | "rsa-sha256" | "sigstore";
}

export interface JfxSignature {
  signer: string;
  /** lowercase hex (128 chars), see docs/architecture/SIGNATURE_CONTRACT.md */
  signature: string;
  /** Optional and reserved per SIGNATURE_CONTRACT.md §1.7 (may be absent or empty). */
  certificate?: string;
}

export interface JfxDiagnostics {
  detection_rules: string[];
  applies_when: "ALL" | "ANY";
}

export interface JfxExecution {
  pre_flight?: JfxStep[];
  steps: JfxStep[];
  post_flight?: JfxStep[];
}

export interface JfxStep {
  step: number;
  op: string;
  args?: Record<string, string>;
  capture?: string;
  on_fail: "CONTINUE" | "ABORT" | "ROLLBACK" | "LOG_WARNING" | "RETRY";
  timeout_seconds?: number;
}

export interface JfxRollback {
  steps: JfxStep[];
}

export interface JfxVerification {
  success_criteria: string[];
  verification_steps?: JfxStep[];
  timeout_minutes?: number;
}

// ─── Fix Selection ──────────────────────────────────────────────

export interface FixRecommendation {
  package: JfxPackage;
  match_confidence: number;
  success_rate: number;
  risk_score: number;
  tier: PackageTier;
}

export type PackageTier = "vendor" | "community" | "experimental";

export type TrustLevel =
  | "quarantine"
  | "bronze"
  | "silver"
  | "gold"
  | "platinum";

// ─── Execution ──────────────────────────────────────────────────

export interface ExecutionResult {
  fix_id: string;
  package_id: string;
  outcome: ExecutionOutcome;
  steps_completed: number;
  steps_total: number;
  execution_time_seconds: number;
  health_score_before: number;
  health_score_after: number;
  rollback_performed: boolean;
  error?: string;
}

export type ExecutionOutcome = "success" | "failure" | "partial" | "rollback";

// ─── Outcome Reporting ──────────────────────────────────────────

export interface OutcomeReport {
  fix_id: string;
  outcome: ExecutionOutcome;
  health_delta: number;
  execution_time_seconds: number;
  system_profile_hash: string;
  problem_signature_hash: string;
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

export interface SearchResult {
  packages: PackageSummary[];
  total: number;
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

// ─── Risk Level ─────────────────────────────────────────────────

export type RiskLevel = "low" | "medium" | "high" | "critical";

export type WorkerCapability = 'code' | 'text' | 'test' | 'build' | 'research';

// ─── Risk Assessment ────────────────────────────────────────────

export interface RiskAssessment {
  score: number;
  execution_path: "auto" | "notify" | "confirm" | "warn";
  factors: RiskFactor[];
}

export interface RiskFactor {
  name: string;
  weight: number;
  value: number;
  description: string;
}

// ─── Community Scoring ──────────────────────────────────────────

export interface PackageScore {
  effectiveness: number;
  safety: number;
  efficiency: number;
  community_trust: number;
  composite: number;
  execution_count: number;
  trust_level: TrustLevel;
}

// ─── API Authentication ─────────────────────────────────────────

export interface ApiUser {
  uid: string;
  email: string;
  role: "user" | "vendor" | "contributor" | "admin";
  tier: "free" | "pro" | "enterprise";
}

// ─── Collection Manifest (re-export) ─────────────────────────────

export {
  DEFAULT_COLLECTION_MANIFEST,
  loadCollectionManifest,
  resetCollectionManifest,
  getCollectionManifest,
  getLocalOnlyFields,
  validatePayloadPrivacy,
} from "./collection-manifest.js";
export type { DataClassification, FieldRule } from "./collection-manifest.js";
