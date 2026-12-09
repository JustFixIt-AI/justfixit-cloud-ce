/**
 * Pluggable `ExecutionAgent` Runtime Contract & IoT/Device Extension Vocabulary (`FEAT-026`).
 *
 * Defines the formal capability declaration, MCP-discoverable agent card,
 * constrained IoT/device JFX extension operations, and `ExecutionAgent` runtime
 * contract shared across the Repair Intelligence API, MCP clients, and third-party
 * or community-contributed execution agents (desktop, server, router, printer,
 * smart_home, mobile).
 *
 * Security invariants:
 * - Fail-closed consent: every `AgentCapabilityDeclaration` MUST declare
 *   `requires_user_consent: true`; agents cannot opt out of explicit user consent.
 * - Zero arbitrary shell execution: unconstrained shell opcodes (`RUN_COMMAND`,
 *   `EXEC_SHELL`, etc.) are explicitly disallowed; IoT/device capabilities use
 *   typed, constrained JFX extension operations only.
 */

import type {
  DiagnosisResult,
  ExecutionResult,
  JfxPackage,
  RiskLevel,
  SystemState,
} from "./index.js";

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

const DEVICE_CLASS_SET: ReadonlySet<string> = new Set<string>(DEVICE_CLASSES);

/** Supported transport protocols between orchestrators and execution agents. */
export const AGENT_TRANSPORTS = [
  "local_ipc",
  "mcp_http",
  "mcp_stdio",
  "ssh_jfx",
] as const;

export type AgentTransport = (typeof AGENT_TRANSPORTS)[number];

const AGENT_TRANSPORT_SET: ReadonlySet<string> = new Set<string>(AGENT_TRANSPORTS);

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

const AGENT_PLATFORM_SET: ReadonlySet<string> = new Set<string>(AGENT_PLATFORMS);

/** Metadata describing a constrained IoT / non-desktop JFX vocabulary extension operation. */
export interface DeviceJfxOperationDefinition {
  name: string;
  device_classes: readonly DeviceClass[];
  risk_level: RiskLevel;
  description: string;
}

/**
 * Constrained JFX vocabulary extensions for IoT, network, printer, smart-home,
 * and mobile agents. Every operation is strictly typed and scoped to a single
 * safe repair action — never an arbitrary shell escape.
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

/**
 * Unconstrained shell/eval operation names that MUST NEVER be registered or
 * executed through the pluggable `ExecutionAgent` contract.
 */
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

/** Type guard: true iff `value` is a recognized `DeviceClass`. */
export function isValidDeviceClass(value: unknown): value is DeviceClass {
  return typeof value === "string" && DEVICE_CLASS_SET.has(value);
}

/** Type guard: true iff `value` is a recognized `AgentTransport`. */
export function isValidAgentTransport(value: unknown): value is AgentTransport {
  return typeof value === "string" && AGENT_TRANSPORT_SET.has(value);
}

/** Type guard: true iff `value` is a recognized `AgentPlatform`. */
export function isValidAgentPlatform(value: unknown): value is AgentPlatform {
  return typeof value === "string" && AGENT_PLATFORM_SET.has(value);
}

/** True iff `opName` is a registered IoT/device JFX extension operation. */
export function isKnownDeviceJfxOp(opName: string): boolean {
  return Object.prototype.hasOwnProperty.call(IOT_DEVICE_JFX_OPS, opName);
}

/** True iff `opName` is an explicitly disallowed unconstrained shell operation. */
export function isDisallowedArbitraryShellOp(opName: string): boolean {
  return DISALLOWED_OP_SET.has(opName.trim().toUpperCase());
}

/**
 * Internal stored capability declaration for a registered execution agent.
 */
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

/**
 * MCP-discoverable public capability card returned by discovery queries.
 * Intentionally omits raw `owner_uid` and internal secrets, exposing only an
 * anonymized `owner_hash`.
 */
export interface AgentCapabilityCard {
  agent_id: string;
  name: string;
  version: string;
  owner_hash: string;
  transport: AgentTransport;
  device_classes: DeviceClass[];
  platforms: AgentPlatform[];
  supported_jfx_ops: string[];
  requires_user_consent: true;
  supports_snapshot_rollback: boolean;
  mcp_endpoint?: string;
  attestation_key_id?: string;
  registered_at: string;
  last_heartbeat_at: string;
}

/** Input passed to `ExecutionAgent.diagnose`. */
export interface AgentDiagnosisRequest {
  device_class: DeviceClass;
  platform: AgentPlatform;
  symptoms: string[];
  system_state?: Partial<SystemState>;
}

/** Fix proposal returned by `ExecutionAgent.proposeFix`. */
export interface AgentFixProposal {
  package: JfxPackage;
  estimated_risk: RiskLevel;
  requires_user_consent: true;
  requires_snapshot: boolean;
  summary: string;
}

/** Verified execution request requiring explicit user consent token & signature. */
export interface AgentExecutionRequest {
  package: JfxPackage;
  /** Cryptographic confirmation token proving explicit user consent. */
  consent_token: string;
  /** Must be strictly `true`; fail closed if false/absent. */
  user_confirmed: true;
  /** Snapshot identifier created before fix execution (required if rollback supported). */
  snapshot_id?: string;
  /** When `true`, validates package vocabulary & consent invariants without mutating device state. */
  dry_run?: boolean;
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

/**
 * Formal runtime contract for every pluggable `ExecutionAgent` (reference Rust
 * local agent, MCP HTTP/stdio CUA agents, SSH-JFX router/server agents, and
 * community IoT/device agents).
 */
export interface ExecutionAgent {
  getCapabilities(): Promise<AgentCapabilityDeclaration> | AgentCapabilityDeclaration;
  diagnose(request: AgentDiagnosisRequest): Promise<DiagnosisResult>;
  proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal>;
  executeVerifiedFix(request: AgentExecutionRequest): Promise<ExecutionResult>;
  rollback(request: AgentRollbackRequest): Promise<AgentRollbackResult>;
}
