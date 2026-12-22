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

/** Allowed package provenance origin values (aligned across TS and Rust validators). */
export type ProvenanceOrigin = "pipeline" | "human" | "converted";

/**
 * Provenance metadata for a JFX package.
 *
 * OPTIONAL and additive — hand-authored packages may omit this entirely.
 * A pipeline-generated package MUST carry `generated_by: "pipeline"`, and a
 * deterministically converted script package carries `generated_by: "converted"`.
 * Internal host metadata (such as `worker_host`) is forbidden and rejected
 * fail-closed by both TypeScript and Rust validators.
 *
 * This block is a top-level field (sibling of metadata/signatures) and is
 * therefore INSIDE `computeContentHash` (which strips only `signatures`).
 * Provenance is thus tamper-evident under the Ed25519 platform signature.
 *
 * See `docs/architecture/PROVENANCE_CONTRACT.md`.
 */
export interface JfxProvenance {
  /** Origin of the package (`"pipeline"`, `"human"`, or `"converted"`). */
  generated_by: ProvenanceOrigin;
  /** The model that generated this package (e.g. "claude-opus-4"). */
  model?: string;
  /** Pipeline task ID for this generation job. */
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
  /** Optional SPDX license identifier (e.g. "CC-BY-SA-4.0"). */
  license?: string;
}

/**
 * Hybrid post-quantum + CNSA 2.0 classical dual-signature envelope (`ADR-019`).
 *
 * Both `p384_sig` (ECDSA P-384 / SHA-384 ASN.1 DER) and `ml_dsa_87_sig`
 * (NIST FIPS 204 ML-DSA-87, 4,627 bytes) sign the exact same domain-separated
 * input `DOMAIN_PREFIX || payload_bytes`. Verifiers enforce mandatory
 * conjunction: BOTH signatures must verify.
 */
export interface SignatureEnvelopeV2 {
  sig_version: 2;
  hybrid_alg: "ml-dsa-87+ecdsa-p384-sha384";
  key_id: string;
  digest_alg: "sha384";
  /** Standard base64-encoded ASN.1 DER ECDSA P-384 / SHA-384 signature. */
  p384_sig: string;
  /** Standard base64-encoded 4,627-byte NIST FIPS 204 ML-DSA-87 signature. */
  ml_dsa_87_sig: string;
}

/**
 * Trusted public key material for verifying a {@link SignatureEnvelopeV2}.
 *
 * - `p384_spki_b64`: standard base64-encoded 120-byte DER SubjectPublicKeyInfo
 *   for ECDSA P-384 (`secp384r1`), consisting of the fixed 23-byte SPKI header
 *   (`3076301006072a8648ce3d020106052b81040022036200`) followed by the 97-byte
 *   uncompressed SEC1 point (`0x04 || X(48) || Y(48)`).
 * - `ml_dsa_87_pub_b64`: standard base64-encoded raw 2,592-byte NIST FIPS 204
 *   ML-DSA-87 public key.
 */
export interface HybridPublicKeyV2 {
  key_id: string;
  p384_spki_b64: string;
  ml_dsa_87_pub_b64: string;
}

export interface JfxSignatures {
  vendor?: JfxSignature;
  platform?: JfxSignature;
  content_hash: string;
  /**
   * Optional SHA-384 canonical content hash (`sha384:<96-hex>`) over RFC 8785
   * JCS canonical package content minus `signatures` (`ADR-019` Phase 2).
   */
  content_hash_sha384?: string;
  /**
   * Signature algorithm. For the v1 contract this is always `"ed25519"`
   * (the verifier never dispatches on this field — Ed25519 is fixed by policy).
   * See docs/architecture/SIGNATURE_CONTRACT.md.
   */
  signature_format?: "ed25519" | "rsa-sha256" | "sigstore";
  /**
   * Optional hybrid post-quantum (`ML-DSA-87 + ECDSA P-384 / SHA-384`) v2
   * dual-signature envelope (`ADR-019` Phase 2) for the platform slot.
   * Additive alongside v1 Ed25519 during transition so v1-only agents continue
   * working without breakage.
   */
  v2?: SignatureEnvelopeV2;
  /**
   * Optional independent vendor hybrid v2 dual-signature envelope
   * (`fix-packages-vendor`). Must carry a distinct `key_id` and distinct
   * signature bytes from `v2` (`fix-packages-platform`).
   */
  v2_vendor?: SignatureEnvelopeV2;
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
  /** Optional execution duration in seconds; omit when unmeasured rather than fabricating `0`. */
  execution_time_seconds?: number;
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

// ─── API Authentication & RBAC ──────────────────────────────────

import type { Role } from "./rbac.js";

/** Canonical subscription tiers recognized across Firebase custom claims and API auth. */
export const ALL_TIERS = ["free", "pro", "family", "msp", "enterprise"] as const;

export type SubscriptionTier = (typeof ALL_TIERS)[number];

const TIER_SET: ReadonlySet<string> = new Set<string>(ALL_TIERS);

/** Type guard: true iff `value` is a recognized canonical subscription tier. */
export function isValidTier(value: unknown): value is SubscriptionTier {
  return typeof value === "string" && TIER_SET.has(value);
}

export interface ApiUser {
  uid: string;
  email: string;
  role: Role;
  tier: SubscriptionTier;
  /** Verified organization scope claim (required for `msp_admin`). */
  org_id?: string;
  /** Verified family scope claim (required for `family_admin`). */
  family_id?: string;
  /** Verified Firebase OAuth sign-in provider (e.g. `google.com`, `github.com`, `microsoft.com`, `password`). */
  auth_provider?: string;
  /** True only when Firebase Auth JWT explicitly verified the user's email address. */
  email_verified?: boolean;
}

export {
  ALL_ROLES,
  ALL_PERMISSIONS,
  ROLE_PERMISSIONS,
  ROLE_DEFINITIONS,
  isValidRole,
  getPermissionsForRole,
  hasPermission,
  hasAllPermissions,
  hasAnyPermission,
  requiresOrgScope,
  requiresFamilyScope,
  canAssignRole,
  canAccessAdminConsole,
} from "./rbac.js";
export type {
  Role,
  Permission,
  RoleDefinition,
  MemberStatus,
  RbacMember,
  JfxSubmissionStatus,
  JfxSubmission,
  AuditActionType,
  RbacAuditEntry,
  OpsRuntimeConfig,
} from "./rbac.js";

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

// ─── Pluggable ExecutionAgent Contract ────────────────

export {
  DEVICE_CLASSES,
  AGENT_TRANSPORTS,
  AGENT_PLATFORMS,
  IOT_DEVICE_JFX_OPS,
  DISALLOWED_UNCONSTRAINED_OPS,
  isValidDeviceClass,
  isValidAgentTransport,
  isValidAgentPlatform,
  isKnownDeviceJfxOp,
  isDisallowedArbitraryShellOp,
} from "./execution-agent.js";
export type {
  DeviceClass,
  AgentTransport,
  AgentPlatform,
  DeviceJfxOperationDefinition,
  AgentCapabilityDeclaration,
  ExecutionAgentDescriptor,
  AgentCapabilityCard,
  AgentDiagnosisRequest,
  AgentFixProposal,
  AgentExecutionRequest,
  AgentRollbackRequest,
  AgentRollbackResult,
  ExecutionAgent,
} from "./execution-agent.js";
