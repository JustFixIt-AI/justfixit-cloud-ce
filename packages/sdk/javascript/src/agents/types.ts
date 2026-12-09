/**
 * Pluggable IoT / Device `ExecutionAgent` Contract Types & Constrained Vocabulary (`FEAT-031` / `ADR-023`).
 *
 * Structurally mirrors `@justfixit/shared-types/src/execution-agent.ts` so the
 * standalone `@justfixit/sdk` package stays zero-workspace-dependency while
 * every reference plugin directly satisfies `@justfixit/shared-types`'s
 * `ExecutionAgent`, `ExecutionAgentDescriptor`, and `IOT_DEVICE_JFX_OPS` contract.
 *
 * Security invariants:
 * - `requires_user_consent` is locked to literal `true`.
 * - Unconstrained shell operations (`RUN_COMMAND`, `EXEC_SHELL`, etc.) are
 *   explicitly disallowed across all plugins.
 */

import type {
  DiagnosisResult,
  ExecutionOutcome,
  JfxPackage,
  SystemState,
} from "../types.js";
import type { ConsentVerificationContext } from "./consent.js";
import type { LanHostResolver } from "./lan-dns.js";
import type { SnapshotStore } from "./snapshot-store.js";

/** Supported hardware/device classes for pluggable execution agents. */
export const DEVICE_CLASSES = [
  "desktop",
  "server",
  "router",
  "printer",
  "smart_home",
  "mobile",
] as const;

export type DeviceClass = (typeof DEVICE_CLASSES)[number];

/** Supported transport protocols between orchestrators and execution agents. */
export const AGENT_TRANSPORTS = [
  "local_ipc",
  "mcp_http",
  "mcp_stdio",
  "ssh_jfx",
] as const;

export type AgentTransport = (typeof AGENT_TRANSPORTS)[number];

/** Supported OS / firmware platforms for execution agents. */
export const AGENT_PLATFORMS = [
  "windows",
  "macos",
  "linux",
  "ios",
  "android",
  "openwrt",
  "embedded",
  "network_os",
] as const;

export type AgentPlatform = (typeof AGENT_PLATFORMS)[number];

/** Risk level matching `@justfixit/shared-types`. */
export type RiskLevel = "low" | "medium" | "high" | "critical";

/** Metadata describing a constrained IoT / non-desktop JFX vocabulary extension operation. */
export interface DeviceJfxOperationDefinition {
  name: string;
  device_classes: readonly DeviceClass[];
  risk_level: RiskLevel;
  description: string;
}

/**
 * Constrained IoT / device JFX vocabulary extensions aligned with
 * `@justfixit/shared-types` `IOT_DEVICE_JFX_OPS` (`FEAT-026` + `FEAT-031` / `ADR-023`).
 */
export const IOT_DEVICE_JFX_OPS: Readonly<Record<string, DeviceJfxOperationDefinition>> =
  Object.freeze({
    ROUTER_CHECK_FIRMWARE: {
      name: "ROUTER_CHECK_FIRMWARE",
      device_classes: ["router"],
      risk_level: "low",
      description: "Query router firmware version and verify signature metadata",
    },
    ROUTER_UPDATE_FIRMWARE: {
      name: "ROUTER_UPDATE_FIRMWARE",
      device_classes: ["router"],
      risk_level: "high",
      description: "Apply a vendor-signed firmware update to a supported router",
    },
    ROUTER_CONFIGURE_DNS: {
      name: "ROUTER_CONFIGURE_DNS",
      device_classes: ["router"],
      risk_level: "medium",
      description: "Set validated upstream DNS resolvers on a router WAN interface",
    },
    ROUTER_RESTART_INTERFACE: {
      name: "ROUTER_RESTART_INTERFACE",
      device_classes: ["router"],
      risk_level: "medium",
      description: "Bounce a named router WAN/LAN network interface cleanly",
    },
    PRINTER_DISCOVER_NETWORK: {
      name: "PRINTER_DISCOVER_NETWORK",
      device_classes: ["printer", "desktop"],
      risk_level: "low",
      description: "Discover network printers via mDNS/IPP and check status",
    },
    PRINTER_RESET_SPOOLER: {
      name: "PRINTER_RESET_SPOOLER",
      device_classes: ["printer", "desktop", "server"],
      risk_level: "medium",
      description: "Clear stalled print jobs and reset the print spooler cleanly",
    },
    PRINTER_UPDATE_DRIVER: {
      name: "PRINTER_UPDATE_DRIVER",
      device_classes: ["printer", "desktop"],
      risk_level: "medium",
      description: "Install or update a signed printer driver package",
    },
    SMART_HOME_CHECK_PAIRING: {
      name: "SMART_HOME_CHECK_PAIRING",
      device_classes: ["smart_home"],
      risk_level: "low",
      description: "Verify local hub/camera pairing state and signal quality",
    },
    SMART_HOME_RECONFIGURE_WIFI: {
      name: "SMART_HOME_RECONFIGURE_WIFI",
      device_classes: ["smart_home"],
      risk_level: "medium",
      description: "Update Wi-Fi provisioning profile on a paired smart-home device",
    },
    SMART_HOME_RESTART_DEVICE: {
      name: "SMART_HOME_RESTART_DEVICE",
      device_classes: ["smart_home"],
      risk_level: "low",
      description: "Issue a graceful reboot to a paired smart-home device",
    },
    MOBILE_CHECK_NETWORK_PROFILE: {
      name: "MOBILE_CHECK_NETWORK_PROFILE",
      device_classes: ["mobile"],
      risk_level: "low",
      description: "Inspect mobile Wi-Fi/DNS/VPN configuration profile health",
    },
    MOBILE_RESET_DNS_SETTINGS: {
      name: "MOBILE_RESET_DNS_SETTINGS",
      device_classes: ["mobile"],
      risk_level: "medium",
      description: "Restore safe DNS settings on a consented mobile device profile",
    },
    CHECK_DEVICE_HEALTH: {
      name: "CHECK_DEVICE_HEALTH",
      device_classes: ["router", "printer", "smart_home", "mobile"],
      risk_level: "low",
      description: "Collect anonymized connectivity, firmware, and health diagnostics from a target device",
    },
    RESTART_NETWORK_INTERFACE: {
      name: "RESTART_NETWORK_INTERFACE",
      device_classes: ["router"],
      risk_level: "medium",
      description: "Restart a named router/switch network interface with anti-lockout rollback support",
    },
    RENEW_DHCP_LEASE: {
      name: "RENEW_DHCP_LEASE",
      device_classes: ["router", "mobile"],
      risk_level: "low",
      description: "Request a fresh DHCP lease on a validated network interface",
    },
    ROTATE_WIFI_CONFIG: {
      name: "ROTATE_WIFI_CONFIG",
      device_classes: ["router"],
      risk_level: "high",
      description: "Apply a validated WPA2/WPA3 Wi-Fi radio configuration update with pre-change snapshot",
    },
    ROUTER_BACKUP_CONFIG: {
      name: "ROUTER_BACKUP_CONFIG",
      device_classes: ["router"],
      risk_level: "low",
      description: "Export running router configuration to a local encrypted snapshot vault",
    },
    ROUTER_RESTORE_CONFIG: {
      name: "ROUTER_RESTORE_CONFIG",
      device_classes: ["router"],
      risk_level: "high",
      description: "Atomically restore a previously captured router configuration snapshot",
    },
    ROUTER_CHECK_PORT_FORWARDS: {
      name: "ROUTER_CHECK_PORT_FORWARDS",
      device_classes: ["router"],
      risk_level: "low",
      description: "Audit UPnP and WAN port-forwarding rules for unintended exposure",
    },
    CLEAR_PRINT_QUEUE: {
      name: "CLEAR_PRINT_QUEUE",
      device_classes: ["printer", "desktop"],
      risk_level: "low",
      description: "Cancel stalled print jobs on a LAN printer without reading spool document contents",
    },
    RESET_PRINTER_SPOOLER: {
      name: "RESET_PRINTER_SPOOLER",
      device_classes: ["printer", "desktop", "server"],
      risk_level: "medium",
      description: "Cleanly reset the printer spooler service after capturing queue metadata snapshot",
    },
    REPAIR_IPP_BINDING: {
      name: "REPAIR_IPP_BINDING",
      device_classes: ["printer", "desktop"],
      risk_level: "medium",
      description: "Rebind a LAN printer queue to its verified IPPS/IPP endpoint URI",
    },
    PRINTER_CLEAR_STALLED_QUEUE: {
      name: "PRINTER_CLEAR_STALLED_QUEUE",
      device_classes: ["printer", "desktop"],
      risk_level: "low",
      description: "Cancel errored print jobs older than a user-confirmed threshold",
    },
    SCANNER_VERIFY_ESCL: {
      name: "SCANNER_VERIFY_ESCL",
      device_classes: ["printer", "desktop"],
      risk_level: "low",
      description: "Verify eSCL/AirScan reachability and TLS certificate validity on LAN multifunction devices",
    },
    REPAIR_DEVICE_PAIRING: {
      name: "REPAIR_DEVICE_PAIRING",
      device_classes: ["smart_home"],
      risk_level: "medium",
      description: "Re-establish local Matter/BLE/LAN pairing state without cloud credential scraping",
    },
    RECONNECT_WIFI_PROFILE: {
      name: "RECONNECT_WIFI_PROFILE",
      device_classes: ["smart_home", "mobile"],
      risk_level: "medium",
      description: "Reconnect a paired device to a saved Wi-Fi provisioning profile",
    },
    CHECK_FIRMWARE_STATUS: {
      name: "CHECK_FIRMWARE_STATUS",
      device_classes: ["router", "printer", "smart_home"],
      risk_level: "low",
      description: "Inspect reported firmware version and vendor signature advisory metadata",
    },
    SMART_HOME_CHECK_SIGNAL_STRENGTH: {
      name: "SMART_HOME_CHECK_SIGNAL_STRENGTH",
      device_classes: ["smart_home"],
      risk_level: "low",
      description: "Query Wi-Fi RSSI or Thread link quality metrics on a paired smart-home device",
    },
    SMART_HOME_VERIFY_FIRMWARE_SIG: {
      name: "SMART_HOME_VERIFY_FIRMWARE_SIG",
      device_classes: ["smart_home"],
      risk_level: "low",
      description: "Verify smart-home device firmware version against signed vendor advisory metadata",
    },
    RESET_NETWORK_PROFILE: {
      name: "RESET_NETWORK_PROFILE",
      device_classes: ["mobile"],
      risk_level: "medium",
      description: "Re-apply a consented mobile Wi-Fi/DNS/VPN configuration profile with prior-profile snapshot",
    },
    CLEAR_APP_CACHE: {
      name: "CLEAR_APP_CACHE",
      device_classes: ["mobile"],
      risk_level: "low",
      description: "Clear non-sensitive temporary cache for a user-consented mobile application bundle",
    },
    MOBILE_VERIFY_VPN_PROFILE: {
      name: "MOBILE_VERIFY_VPN_PROFILE",
      device_classes: ["mobile"],
      risk_level: "low",
      description: "Inspect installed mobile VPN/proxy profiles for stale or misconfigured tunnels",
    },
    MOBILE_EXPORT_DIAGNOSTIC_SUMMARY: {
      name: "MOBILE_EXPORT_DIAGNOSTIC_SUMMARY",
      device_classes: ["mobile"],
      risk_level: "low",
      description: "Export anonymized mobile connectivity diagnostics without IMEI, contacts, or location",
    },
  });

/** Unconstrained shell/eval operation names that MUST NEVER be executed by any plugin. */
export const DISALLOWED_UNCONSTRAINED_OPS = Object.freeze([
  "RUN_COMMAND",
  "EXEC_SHELL",
  "EVAL",
  "SHELL",
  "SPAWN_SHELL",
  "SYSTEM_EXEC",
] as const);

const DISALLOWED_OP_SET: ReadonlySet<string> = new Set<string>(
  DISALLOWED_UNCONSTRAINED_OPS,
);

/** True iff `opName` is a registered IoT/device JFX extension operation. */
export function isKnownDeviceJfxOp(opName: string): boolean {
  return Object.prototype.hasOwnProperty.call(IOT_DEVICE_JFX_OPS, opName);
}

/** True iff `opName` is an explicitly disallowed unconstrained shell operation. */
export function isDisallowedArbitraryShellOp(opName: string): boolean {
  return DISALLOWED_OP_SET.has(opName.trim().toUpperCase());
}

/** Capability declaration for a pluggable execution agent. */
export interface AgentCapabilityDeclaration {
  agent_id: string;
  name: string;
  version: string;
  owner_uid: string;
  transport: AgentTransport;
  device_classes: DeviceClass[];
  platforms: AgentPlatform[];
  supported_jfx_ops: string[];
  /** Fail-closed security invariant: agents MUST require explicit user consent. */
  requires_user_consent: true;
  supports_snapshot_rollback: boolean;
  mcp_endpoint?: string;
  attestation_key_id?: string;
  registered_at: string;
  last_heartbeat_at: string;
}

/** Alias matching `ADR-023` naming for an execution agent's capability descriptor. */
export type ExecutionAgentDescriptor = AgentCapabilityDeclaration;

/** Input passed to `ExecutionAgent.diagnose`. */
export interface AgentDiagnosisRequest {
  device_class: DeviceClass;
  platform: AgentPlatform;
  symptoms: string[];
  system_state?: Partial<SystemState>;
}

/** Guaranteed diagnosis result returned by execution agents (required `health_score` & `timestamp`). */
export interface AgentDiagnosisResult extends DiagnosisResult {
  health_score: number;
  timestamp: string;
}

/** Fix proposal returned by `ExecutionAgent.proposeFix`. */
export interface AgentFixProposal {
  package: JfxPackage;
  estimated_risk: RiskLevel;
  requires_user_consent: true;
  requires_snapshot: boolean;
  summary: string;
}

/** Verified execution request requiring explicit user consent token & confirmation. */
export interface AgentExecutionRequest {
  package: JfxPackage;
  /** Cryptographic confirmation token proving explicit user consent (required when `dry_run` is not `true`). */
  consent_token: string;
  /** Must be strictly `true` when executing mutations (`dry_run` not `true`); fail closed otherwise. */
  user_confirmed: true;
  /** Optional pre-captured snapshot ID; if omitted for mutating ops, agent captures one before mutating. */
  snapshot_id?: string;
  /** When `true`, validates package vocabulary & invariants without executing mutating transport actions. */
  dry_run?: boolean;
}

/**
 * Execution outcome returned by `ExecutionAgent.executeVerifiedFix`.
 * Structurally matches `@justfixit/shared-types`'s `ExecutionResult`.
 */
export interface AgentExecutionResult {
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
  snapshot_id?: string;
  dry_run?: boolean;
  step_outputs?: Record<string, unknown>;
}

/** Request to roll back a previously executed fix. */
export interface AgentRollbackRequest {
  execution_id: string;
  snapshot_id: string;
  reason: string;
}

/** Result of a rollback operation. */
export interface AgentRollbackResult {
  execution_id: string;
  snapshot_id: string;
  restored: boolean;
  error?: string;
}

/** Formal runtime contract matching `@justfixit/shared-types`'s `ExecutionAgent`. */
export interface ExecutionAgent {
  getCapabilities(): Promise<AgentCapabilityDeclaration> | AgentCapabilityDeclaration;
  diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult>;
  proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal>;
  executeVerifiedFix(request: AgentExecutionRequest): Promise<AgentExecutionResult>;
  rollback(request: AgentRollbackRequest | string): Promise<AgentRollbackResult>;
}

/** Stored pre-execution snapshot metadata for deterministic rollback. */
export interface AgentSnapshotRecord<TState = unknown> {
  snapshot_id: string;
  device_class: DeviceClass;
  target_id: string;
  captured_at: string;
  state: TState;
}

export type IoTAgentErrorCode =
  | "CONSENT_REQUIRED"
  | "DISALLOWED_OPERATION"
  | "UNSUPPORTED_OPERATION"
  | "INVALID_ARGUMENT"
  | "INVALID_TARGET_HOST"
  | "UNTRUSTED_HOST_KEY"
  | "SNAPSHOT_REQUIRED"
  | "SNAPSHOT_NOT_FOUND"
  | "SNAPSHOT_TARGET_MISMATCH"
  | "SIGNATURE_INVALID"
  | "SENSITIVE_DATA_REJECTED"
  | "DEVICE_CLASS_MISMATCH"
  | "TRANSPORT_ERROR";

/**
 * Typed fail-closed error thrown by IoT/device `ExecutionAgent` plugins when a
 * security invariant, vocabulary boundary, consent gate, or snapshot precondition
 * is violated.
 */
export class IoTAgentError extends Error {
  public readonly code: IoTAgentErrorCode;

  constructor(code: IoTAgentErrorCode, message: string) {
    super(message);
    this.name = "IoTAgentError";
    this.code = code;
  }
}

/** Shared constructor configuration for concrete IoT execution agent plugins. */
export interface BaseIoTAgentOptions {
  agentId?: string;
  name?: string;
  version?: string;
  ownerUid?: string;
  attestationKeyId?: string;
  /** Maximum snapshots retained in memory (default: 100, bounds: 1..1000). */
  maxSnapshots?: number;
  /**
   * Persistent snapshot store (`FileSnapshotStore` or custom `SnapshotStore`).
   * Mutating executions fail closed unless either `snapshotStore` is provided
   * OR `allowEphemeralSnapshots: true` is explicitly opted in for dev/tests (`BUG-054`).
   */
  snapshotStore?: SnapshotStore<unknown>;
  /**
   * Explicit opt-in for non-persistent in-memory snapshots (default: `false`,
   * fail-closed). Intended strictly for ephemeral unit tests and local dev.
   */
  allowEphemeralSnapshots?: boolean;
  /**
   * Shared HMAC secret (`>= 32` bytes) for verifying cryptographic single-use
   * `HMAC-SHA384` consent tokens bound to `(package_id, target_id)` (`BUG-054`).
   * Required for live (`dry_run !== true`) execution unless `verifyConsentToken`
   * is supplied.
   */
  consentSecret?: string | Uint8Array;
  /**
   * Optional custom cryptographic consent token verifier callback. When omitted,
   * the agent requires `consentSecret` and enforces built-in `HMAC-SHA384`
   * single-use verification fail-closed.
   */
  verifyConsentToken?: (
    context: ConsentVerificationContext,
  ) => Promise<boolean> | boolean;
  /**
   * Pluggable DNS/mDNS hostname resolver for `.local` LAN targets (`BUG-054`).
   * Defaults to Node's `dns.lookup(..., { all: true })` with strict RFC1918/ULA
   * validation and single-lookup IP pinning.
   */
  resolveHost?: LanHostResolver;
  /**
   * When `true`, callers MUST pre-capture and supply `request.snapshot_id` for
   * any mutating package (fail closed if omitted). Defaults to `false` (agent
   * automatically captures a pre-execution snapshot before the first mutating op).
   */
  requireExplicitSnapshot?: boolean;
  /**
   * Optional cryptographic package signature verifier invoked fail-closed
   * before executing any step when configured.
   */
  verifyPackageSignature?: (pkg: JfxPackage) => Promise<boolean> | boolean;
  /** Optional clock provider for deterministic tests. */
  now?: () => Date;
}
