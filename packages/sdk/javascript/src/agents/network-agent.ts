/**
 * SSH / SNMP Network Device `ExecutionAgent` Plugin (`FEAT-031` / `ADR-023` §2.1).
 *
 * Manages LAN routers, switches, and wireless access points over an injected,
 * strictly constrained SSH/NETCONF/UCI + SNMPv3 transport adapter.
 *
 * Security invariants:
 * - `requires_user_consent` is unconditionally locked to `true`.
 * - LAN-only target allowlist: target host MUST be RFC1918 IPv4, IPv6 ULA
 *   (`fc00::/7`), or an mDNS `.local` hostname (public internet and link-local targets fail closed).
 * - SSH host-key pinning: transport `verifyHostKey()` MUST pass before any read
 *   or mutating operation executes.
 * - Zero raw shell escape: only typed constrained JFX operations
 *   (`CHECK_DEVICE_HEALTH`, `RESTART_NETWORK_INTERFACE`, `RENEW_DHCP_LEASE`,
 *   `ROTATE_WIFI_CONFIG`, plus ADR-023 `ROUTER_*` ops) are accepted.
 * - Mandatory pre-change configuration snapshot and deterministic rollback
 *   (with 120-second `commit_confirmed` anti-lockout default).
 */

import type {
  DiagnosisResult,
  JfxPackage,
  Problem,
} from "../types.js";
import {
  BaseIoTExecutionAgent,
  assertSafeIdentifier,
  isLocalLanTargetHost,
  isValidIpv4Address,
  isValidIpv6Address,
} from "./base-agent.js";
import { resolveAndPinLanHost } from "./lan-dns.js";
import {
  IoTAgentError,
  type AgentDiagnosisRequest,
  type AgentDiagnosisResult,
  type AgentFixProposal,
  type AgentSnapshotRecord,
  type BaseIoTAgentOptions,
} from "./types.js";

/** Default dead-man commit-confirmed rollback timer in seconds (`ADR-023` §2.1). */
export const DEFAULT_COMMIT_CONFIRMED_SECONDS = 120;

/** Supported constrained JFX operations for `NetworkSshSnmpAgent`. */
export const NETWORK_AGENT_SUPPORTED_OPS = Object.freeze([
  "CHECK_DEVICE_HEALTH",
  "RESTART_NETWORK_INTERFACE",
  "RENEW_DHCP_LEASE",
  "ROTATE_WIFI_CONFIG",
  "ROUTER_CHECK_FIRMWARE",
  "ROUTER_CONFIGURE_DNS",
  "ROUTER_RESTART_INTERFACE",
  "ROUTER_BACKUP_CONFIG",
  "ROUTER_RESTORE_CONFIG",
  "ROUTER_CHECK_PORT_FORWARDS",
] as const);

const NETWORK_READ_ONLY_OPS = Object.freeze([
  "CHECK_DEVICE_HEALTH",
  "ROUTER_CHECK_FIRMWARE",
  "ROUTER_BACKUP_CONFIG",
  "ROUTER_CHECK_PORT_FORWARDS",
] as const);

/** Health metrics returned by the constrained network device transport. */
export interface NetworkDeviceHealth {
  reachable: boolean;
  cpu_percent: number;
  memory_percent: number;
  uptime_seconds: number;
  snmp_version: "v3_authPriv" | "v2c_readonly";
  interfaces: Array<{
    name: string;
    status: "up" | "down";
    dhcp_lease_valid?: boolean;
  }>;
}

/** Pre-change router configuration snapshot stored locally for rollback. */
export interface NetworkConfigSnapshot {
  host: string;
  config_blob: string;
  host_key_fingerprint: string;
  commit_confirmed_seconds: number;
}

/**
 * Constrained SSH/NETCONF/SNMP transport interface injected into
 * `NetworkSshSnmpAgent`. Deliberately exposes ONLY structured RPC methods —
 * never a generic `exec(command: string)` shell method.
 */
export interface NetworkSshSnmpTransport {
  verifyHostKey(host: string): Promise<{ verified: boolean; fingerprint?: string }>;
  getDeviceHealth(host: string): Promise<NetworkDeviceHealth>;
  backupConfig(host: string): Promise<{ config_blob: string; commit_confirmed_seconds?: number }>;
  restoreConfig(host: string, configBlob: string): Promise<{ restored: boolean }>;
  restartInterface(
    host: string,
    iface: string,
    commitConfirmedSeconds: number,
  ): Promise<{ restarted: boolean }>;
  renewDhcpLease(host: string, iface: string): Promise<{ leased_ip: string }>;
  rotateWifiConfig(
    host: string,
    params: {
      radio: string;
      security_mode: "wpa3" | "wpa2_wpa3";
      channel?: number;
      rotation_id: string;
    },
  ): Promise<{ applied: boolean }>;
  checkFirmware?(host: string): Promise<{ version: string; signed: boolean; up_to_date: boolean }>;
  configureDns?(
    host: string,
    servers: readonly string[],
    commitConfirmedSeconds: number,
  ): Promise<{ applied: boolean }>;
  checkPortForwards?(host: string): Promise<{ open_wan_ports: number[]; upnp_enabled: boolean }>;
}

/** Configuration options for `NetworkSshSnmpAgent`. */
export interface NetworkSshSnmpAgentOptions extends BaseIoTAgentOptions {
  /** Authorized RFC1918 / IPv6 ULA / `.local` LAN management host. */
  targetHost: string;
  /** Constrained SSH/SNMP transport implementation (mockable in tests). */
  transport: NetworkSshSnmpTransport;
  /** Anti-lockout commit-confirmed timer in seconds (default: 120, range: 30..600). */
  commitConfirmedSeconds?: number;
}

const FORBIDDEN_NETWORK_CREDENTIAL_KEYS = new Set([
  "passphrase",
  "password",
  "psk",
  "wifi_password",
  "ssh_password",
  "private_key",
  "secret",
]);

/**
 * Reference SSH/SNMP `ExecutionAgent` plugin for routers, switches, and APs.
 */
export class NetworkSshSnmpAgent extends BaseIoTExecutionAgent<NetworkConfigSnapshot> {
  private readonly targetHost: string;
  private readonly transport: NetworkSshSnmpTransport;
  private readonly commitConfirmedSeconds: number;
  private pinnedRunIp: string | null = null;

  constructor(options: NetworkSshSnmpAgentOptions) {
    if (!options?.targetHost || !isLocalLanTargetHost(options.targetHost)) {
      throw new IoTAgentError(
        "INVALID_TARGET_HOST",
        "NetworkSshSnmpAgent targetHost must be a valid RFC1918 IPv4, IPv6 ULA, or .local LAN host",
      );
    }
    if (!options.transport) {
      throw new IoTAgentError("INVALID_ARGUMENT", "NetworkSshSnmpAgent requires a transport adapter");
    }
    const commitTimer = options.commitConfirmedSeconds ?? DEFAULT_COMMIT_CONFIRMED_SECONDS;
    if (!Number.isSafeInteger(commitTimer) || commitTimer < 30 || commitTimer > 600) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        "commitConfirmedSeconds must be an integer between 30 and 600",
      );
    }

    super(
      {
        agentId: options.agentId ?? "justfixit-network-ssh-snmp",
        name: options.name ?? "JustFixIt SSH/SNMP Network Agent",
        version: options.version ?? "1.0.0",
        ownerUid: options.ownerUid ?? "local-network-agent",
        transport: "ssh_jfx",
        deviceClass: "router",
        platforms: ["openwrt", "network_os"],
        supportedOps: NETWORK_AGENT_SUPPORTED_OPS,
        readOnlyOps: NETWORK_READ_ONLY_OPS,
        supportsSnapshotRollback: true,
        attestationKeyId: options.attestationKeyId,
      },
      options,
    );

    this.targetHost = options.targetHost.trim();
    this.transport = options.transport;
    this.commitConfirmedSeconds = commitTimer;
  }

  /**
   * Diagnose router/switch/AP health using pinned host-key verification and
   * read-only SNMP/SSH telemetry.
   */
  async diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult> {
    if (request.device_class !== "router") {
      throw new IoTAgentError(
        "DEVICE_CLASS_MISMATCH",
        `NetworkSshSnmpAgent only supports device_class "router" (received "${request.device_class}")`,
      );
    }

    const pinnedIp = await this.resolvePinnedTargetIp();
    await this.assertHostKeyPinned(pinnedIp);
    const health = await this.transport.getDeviceHealth(pinnedIp);
    const problems: Problem[] = [];
    let score = 100;

    if (!health.reachable) {
      score -= 60;
      problems.push({
        id: "router-unreachable",
        category: "network",
        title: "Network device unreachable on LAN management interface",
        description: `Target LAN host ${this.targetHost} did not respond to health probe`,
        confidence: 0.95,
        severity: "critical",
        related_errors: ["LAN_UNREACHABLE"],
      });
    }

    for (const iface of health.interfaces) {
      if (iface.status === "down") {
        score -= 30;
        problems.push({
          id: `router-iface-down-${iface.name}`,
          category: "network",
          title: `Router interface ${iface.name} is down`,
          description: `Interface ${iface.name} reported link status down`,
          confidence: 0.92,
          severity: "high",
          related_errors: [`IFACE_DOWN:${iface.name}`],
        });
      } else if (iface.dhcp_lease_valid === false) {
        score -= 20;
        problems.push({
          id: `router-dhcp-expired-${iface.name}`,
          category: "network",
          title: `DHCP lease expired on ${iface.name}`,
          description: `Interface ${iface.name} requires a DHCP lease renewal`,
          confidence: 0.9,
          severity: "medium",
          related_errors: [`DHCP_LEASE_EXPIRED:${iface.name}`],
        });
      }
    }

    if (health.snmp_version === "v2c_readonly") {
      score -= 5;
      problems.push({
        id: "router-snmp-weak-protocol",
        category: "security",
        title: "SNMPv2c read-only fallback active (upgrade to SNMPv3 authPriv recommended)",
        description: "Device responded over SNMPv2c; writes remain blocked unless SNMPv3 authPriv is configured",
        confidence: 0.85,
        severity: "low",
        related_errors: ["SNMP_V2C_FALLBACK"],
      });
    }

    if (problems.length === 0 && request.symptoms.some((s) => /wifi|wireless|slow|drop/i.test(s))) {
      score -= 15;
      problems.push({
        id: "router-wifi-congestion",
        category: "network",
        title: "Wireless radio channel/config refresh recommended",
        description: "Reported Wi-Fi instability matches radio configuration rotation criteria",
        confidence: 0.78,
        severity: "medium",
        related_errors: request.symptoms.slice(0, 3),
      });
    }

    return {
      problems,
      health_score: Math.max(0, Math.min(100, score)),
      timestamp: this.now().toISOString(),
    };
  }

  /**
   * Build a constrained JFX fix proposal requiring explicit user consent and
   * a pre-change configuration snapshot.
   */
  async proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal> {
    const primary = diagnosis.problems[0];
    let stepOp = "CHECK_DEVICE_HEALTH";
    let stepArgs: Record<string, string> = {};
    let risk: "low" | "medium" | "high" = "low";
    let summary = "Run read-only router health diagnostics";

    if (primary?.id.startsWith("router-iface-down-")) {
      const iface = assertSafeIdentifier(primary.id.replace("router-iface-down-", ""), "interface");
      stepOp = "RESTART_NETWORK_INTERFACE";
      stepArgs = { interface: iface };
      risk = "medium";
      summary = `Restart router interface ${iface} with ${this.commitConfirmedSeconds}s anti-lockout rollback`;
    } else if (primary?.id.startsWith("router-dhcp-expired-")) {
      const iface = assertSafeIdentifier(primary.id.replace("router-dhcp-expired-", ""), "interface");
      stepOp = "RENEW_DHCP_LEASE";
      stepArgs = { interface: iface };
      risk = "low";
      summary = `Renew DHCP lease on interface ${iface}`;
    } else if (primary?.id === "router-wifi-congestion") {
      stepOp = "ROTATE_WIFI_CONFIG";
      stepArgs = { radio: "radio0", security_mode: "wpa2_wpa3", channel: "6" };
      risk = "high";
      summary = "Rotate Wi-Fi radio configuration with pre-change config snapshot";
    }

    const pkg: JfxPackage = {
      jfx_version: "1.0",
      package_id: `com.justfixit.iot.router.${stepOp.toLowerCase()}`,
      version: "1.0.0",
      metadata: {
        name: `Router Fix: ${stepOp}`,
        description: summary,
        author: "JustFixIt Network Agent",
        platform: ["openwrt", "network_os"],
        category: "network",
        risk_level: risk,
        estimated_time_minutes: 2,
        requires_reboot: false,
        tags: ["iot", "router", "ssh_jfx"],
      },
      signatures: {
        content_hash: "unsigned-proposal-draft",
      },
      diagnostics: {
        detection_rules: primary ? [primary.id] : ["router-health-check"],
        applies_when: "ANY",
      },
      prerequisites: ["lan_host_key_pinned", "user_consent_confirmed"],
      execution: {
        steps: [
          {
            step: 1,
            op: stepOp,
            args: stepArgs,
            on_fail: risk === "low" ? "ABORT" : "ROLLBACK",
            timeout_seconds: this.commitConfirmedSeconds,
          },
        ],
      },
      rollback: {
        steps: [
          {
            step: 1,
            op: "ROUTER_RESTORE_CONFIG",
            on_fail: "ABORT",
          },
        ],
      },
      verification: {
        success_criteria: ["router_reachable_after_change"],
      },
    };

    return {
      package: pkg,
      estimated_risk: risk,
      requires_user_consent: true,
      requires_snapshot: !this.readOnlyOpSet.has(stepOp),
      summary,
    };
  }

  protected override async beforeExecutionRun(): Promise<void> {
    this.pinnedRunIp = await resolveAndPinLanHost(this.targetHost, this.resolveHost);
  }

  protected override afterExecutionRun(): void {
    this.pinnedRunIp = null;
  }

  protected defaultTargetId(): string {
    return this.targetHost;
  }

  protected async captureSnapshotState(_targetId: string): Promise<NetworkConfigSnapshot> {
    const pinnedIp = await this.resolvePinnedTargetIp();
    const fingerprint = await this.assertHostKeyPinned(pinnedIp);
    const backup = await this.transport.backupConfig(pinnedIp);
    if (!backup?.config_blob || typeof backup.config_blob !== "string") {
      throw new IoTAgentError(
        "SNAPSHOT_REQUIRED",
        "Router transport returned empty configuration backup",
      );
    }
    return {
      host: pinnedIp,
      config_blob: backup.config_blob,
      host_key_fingerprint: fingerprint,
      commit_confirmed_seconds: backup.commit_confirmed_seconds ?? this.commitConfirmedSeconds,
    };
  }

  protected async restoreSnapshotState(
    snapshot: AgentSnapshotRecord<NetworkConfigSnapshot>,
  ): Promise<boolean> {
    const pinnedIp =
      this.pinnedRunIp ?? (await resolveAndPinLanHost(snapshot.state.host, this.resolveHost));
    await this.assertHostKeyPinned(pinnedIp);
    const result = await this.transport.restoreConfig(
      pinnedIp,
      snapshot.state.config_blob,
    );
    return result.restored === true;
  }

  protected async executeConstrainedStep(
    op: string,
    args: Record<string, string>,
  ): Promise<unknown> {
    for (const key of Object.keys(args)) {
      if (FORBIDDEN_NETWORK_CREDENTIAL_KEYS.has(key.trim().toLowerCase())) {
        throw new IoTAgentError(
          "SENSITIVE_DATA_REJECTED",
          `Credential argument "${key}" must never be passed in plaintext JFX step arguments`,
        );
      }
    }

    const pinnedIp = await this.resolvePinnedTargetIp();
    await this.assertHostKeyPinned(pinnedIp);

    switch (op) {
      case "CHECK_DEVICE_HEALTH":
        return this.transport.getDeviceHealth(pinnedIp);

      case "RESTART_NETWORK_INTERFACE":
      case "ROUTER_RESTART_INTERFACE": {
        const iface = assertSafeIdentifier(args.interface ?? "wan", "interface");
        return this.transport.restartInterface(
          pinnedIp,
          iface,
          this.commitConfirmedSeconds,
        );
      }

      case "RENEW_DHCP_LEASE": {
        const iface = assertSafeIdentifier(args.interface ?? "wan", "interface");
        return this.transport.renewDhcpLease(pinnedIp, iface);
      }

      case "ROTATE_WIFI_CONFIG": {
        const radio = assertSafeIdentifier(args.radio ?? "radio0", "radio");
        const mode = args.security_mode === "wpa3" ? "wpa3" : "wpa2_wpa3";
        const rotationId = assertSafeIdentifier(args.rotation_id ?? "rot_default", "rotation_id");
        let channel: number | undefined;
        if (args.channel !== undefined) {
          const parsedChannel = Number(args.channel);
          if (!Number.isSafeInteger(parsedChannel) || parsedChannel < 1 || parsedChannel > 177) {
            throw new IoTAgentError("INVALID_ARGUMENT", "Wi-Fi channel must be an integer 1..177");
          }
          channel = parsedChannel;
        }
        return this.transport.rotateWifiConfig(pinnedIp, {
          radio,
          security_mode: mode,
          ...(channel !== undefined ? { channel } : {}),
          rotation_id: rotationId,
        });
      }

      case "ROUTER_BACKUP_CONFIG":
        return this.createSnapshot(this.targetHost);

      case "ROUTER_RESTORE_CONFIG": {
        const snapId = assertSafeIdentifier(args.snapshot_id, "snapshot_id");
        const rb = await this.rollback(snapId);
        if (!rb.restored) {
          throw new IoTAgentError("TRANSPORT_ERROR", rb.error ?? "Failed to restore router config");
        }
        return rb;
      }

      case "ROUTER_CHECK_FIRMWARE":
        if (!this.transport.checkFirmware) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement checkFirmware");
        }
        return this.transport.checkFirmware(pinnedIp);

      case "ROUTER_CONFIGURE_DNS": {
        if (!this.transport.configureDns) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement configureDns");
        }
        const rawServers = (args.servers ?? "").split(",").map((s) => s.trim()).filter(Boolean);
        if (
          rawServers.length === 0 ||
          rawServers.length > 4 ||
          !rawServers.every((ip) => isValidIpv4Address(ip) || isValidIpv6Address(ip))
        ) {
          throw new IoTAgentError(
            "INVALID_ARGUMENT",
            "servers must contain 1..4 valid IPv4 or IPv6 addresses",
          );
        }
        return this.transport.configureDns(
          pinnedIp,
          rawServers,
          this.commitConfirmedSeconds,
        );
      }

      case "ROUTER_CHECK_PORT_FORWARDS":
        if (!this.transport.checkPortForwards) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement checkPortForwards");
        }
        return this.transport.checkPortForwards(pinnedIp);

      default:
        throw new IoTAgentError("UNSUPPORTED_OPERATION", `Unsupported router op: ${op}`);
    }
  }

  private async resolvePinnedTargetIp(): Promise<string> {
    if (this.pinnedRunIp) {
      return this.pinnedRunIp;
    }
    return resolveAndPinLanHost(this.targetHost, this.resolveHost);
  }

  private async assertHostKeyPinned(pinnedIp: string): Promise<string> {
    const check = await this.transport.verifyHostKey(pinnedIp);
    if (!check?.verified) {
      throw new IoTAgentError(
        "UNTRUSTED_HOST_KEY",
        `SSH host key verification failed for ${this.targetHost} (${pinnedIp}) (StrictHostKeyChecking=no is forbidden)`,
      );
    }
    return check.fingerprint ?? "pinned";
  }
}
