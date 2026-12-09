/**
 * Smart-Home & Camera Pairing `ExecutionAgent` Plugin (`FEAT-031` / `ADR-023` §2.3).
 *
 * Manages local Matter/BLE/LAN smart-home hubs, sensors, and cameras over an
 * injected constrained local provisioning transport.
 *
 * Security invariants:
 * - `requires_user_consent` is unconditionally locked to `true`.
 * - Zero cloud credential harvesting and zero plaintext Wi-Fi passphrases in
 *   step arguments, snapshots, or telemetry.
 * - Zero camera audio/video stream access: diagnostics rely exclusively on
 *   pairing status, RSSI signal metrics, and signed firmware metadata.
 * - Pre-change Wi-Fi profile snapshot & deterministic profile rollback.
 */

import type {
  DiagnosisResult,
  JfxPackage,
  JfxStep,
  Problem,
} from "../types.js";
import {
  BaseIoTExecutionAgent,
  assertSafeIdentifier,
} from "./base-agent.js";
import {
  IoTAgentError,
  type AgentDiagnosisRequest,
  type AgentDiagnosisResult,
  type AgentFixProposal,
  type AgentSnapshotRecord,
  type BaseIoTAgentOptions,
} from "./types.js";

/** Supported constrained JFX operations for `SmartHomePairingAgent`. */
export const SMART_HOME_AGENT_SUPPORTED_OPS = Object.freeze([
  "REPAIR_DEVICE_PAIRING",
  "RECONNECT_WIFI_PROFILE",
  "CHECK_FIRMWARE_STATUS",
  "SMART_HOME_CHECK_PAIRING",
  "SMART_HOME_RECONFIGURE_WIFI",
  "SMART_HOME_RESTART_DEVICE",
  "SMART_HOME_CHECK_SIGNAL_STRENGTH",
  "SMART_HOME_VERIFY_FIRMWARE_SIG",
  "CHECK_DEVICE_HEALTH",
] as const);

const SMART_HOME_READ_ONLY_OPS = Object.freeze([
  "CHECK_FIRMWARE_STATUS",
  "SMART_HOME_CHECK_PAIRING",
  "SMART_HOME_CHECK_SIGNAL_STRENGTH",
  "SMART_HOME_VERIFY_FIRMWARE_SIG",
  "CHECK_DEVICE_HEALTH",
] as const);

export type SmartHomeLocalProtocol = "matter" | "ble_local" | "lan_vendor";

const ALLOWED_PROTOCOLS = new Set<SmartHomeLocalProtocol>(["matter", "ble_local", "lan_vendor"]);

/** Anonymized pairing & link-quality telemetry (zero media frames or secrets). */
export interface SmartHomePairingStatus {
  device_id: string;
  paired: boolean;
  protocol: SmartHomeLocalProtocol;
  rssi_dbm: number;
  wifi_connected: boolean;
  firmware_version: string;
  firmware_signature_valid: boolean;
}

/** Anonymized Wi-Fi profile metadata snapshot (strictly excludes plaintext passphrase). */
export interface SmartHomeWifiProfileSnapshot {
  device_id: string;
  profile_id: string;
  ssid_hash: string;
  band: "2.4ghz" | "5ghz" | "thread";
}

/**
 * Constrained local smart-home provisioning transport injected into
 * `SmartHomePairingAgent`.
 */
export interface SmartHomeTransport {
  getPairingStatus(deviceId: string): Promise<SmartHomePairingStatus>;
  snapshotWifiProfile(deviceId: string): Promise<SmartHomeWifiProfileSnapshot>;
  restoreWifiProfile(snapshot: SmartHomeWifiProfileSnapshot): Promise<{ restored: boolean }>;
  repairPairing(
    deviceId: string,
    protocol: SmartHomeLocalProtocol,
  ): Promise<{ paired: boolean; protocol: SmartHomeLocalProtocol }>;
  reconnectWifiProfile(
    deviceId: string,
    profileId: string,
  ): Promise<{ connected: boolean; rssi_dbm: number }>;
  checkFirmwareStatus(
    deviceId: string,
  ): Promise<{ version: string; up_to_date: boolean; signature_valid: boolean }>;
  restartDevice?(deviceId: string): Promise<{ restarted: boolean }>;
}

/** Configuration options for `SmartHomePairingAgent`. */
export interface SmartHomePairingAgentOptions extends BaseIoTAgentOptions {
  /** Authorized local smart-home device identifier. */
  defaultDeviceId: string;
  /** Constrained local Matter/BLE/LAN transport adapter. */
  transport: SmartHomeTransport;
  /**
   * Honest per-hardware rollback capability (`ADR-023` §2.3).
   * Defaults to `true` (dual-profile fallback); set `false` for hardware that
   * only supports guided physical reset recovery.
   */
  supportsSnapshotRollback?: boolean;
}

const FORBIDDEN_CREDENTIAL_ARG_KEYS = new Set([
  "wifi_password",
  "passphrase",
  "password",
  "psk",
  "secret",
  "cloud_password",
  "account_password",
  "account_token",
  "rtsp_url",
  "camera_stream_url",
  "stream_url",
  "hls_url",
]);

/**
 * Reference smart-home / camera pairing `ExecutionAgent` plugin.
 */
export class SmartHomePairingAgent extends BaseIoTExecutionAgent<SmartHomeWifiProfileSnapshot> {
  private readonly defaultDeviceId: string;
  private readonly transport: SmartHomeTransport;

  constructor(options: SmartHomePairingAgentOptions) {
    if (!options?.transport) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        "SmartHomePairingAgent requires a transport adapter",
      );
    }
    const deviceId = assertSafeIdentifier(options.defaultDeviceId, "defaultDeviceId");

    super(
      {
        agentId: options.agentId ?? "justfixit-smart-home-pairing",
        name: options.name ?? "JustFixIt Smart-Home Pairing Agent",
        version: options.version ?? "1.0.0",
        ownerUid: options.ownerUid ?? "local-smart-home-agent",
        transport: "local_ipc",
        deviceClass: "smart_home",
        platforms: ["embedded", "ios", "android"],
        supportedOps: SMART_HOME_AGENT_SUPPORTED_OPS,
        readOnlyOps: SMART_HOME_READ_ONLY_OPS,
        supportsSnapshotRollback: options.supportsSnapshotRollback ?? true,
        attestationKeyId: options.attestationKeyId,
      },
      options,
    );

    this.defaultDeviceId = deviceId;
    this.transport = options.transport;
  }

  /** Diagnose local smart-home pairing, Wi-Fi RSSI, and firmware signature state. */
  async diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult> {
    if (request.device_class !== "smart_home") {
      throw new IoTAgentError(
        "DEVICE_CLASS_MISMATCH",
        `SmartHomePairingAgent only supports device_class "smart_home" (received "${request.device_class}")`,
      );
    }

    const status = await this.transport.getPairingStatus(this.defaultDeviceId);
    const problems: Problem[] = [];
    let score = 100;

    if (!status.paired) {
      score -= 45;
      problems.push({
        id: `smart-home-unpaired-${status.device_id}`,
        category: "network",
        title: `Smart-home device ${status.device_id} lost local pairing`,
        description: `Device is unpaired on ${status.protocol}; local pairing repair required`,
        confidence: 0.94,
        severity: "high",
        related_errors: ["PAIRING_LOST"],
      });
    }

    if (!status.wifi_connected || status.rssi_dbm < -80) {
      score -= 30;
      problems.push({
        id: `smart-home-wifi-${status.device_id}`,
        category: "network",
        title: `Smart-home Wi-Fi link degraded (${status.rssi_dbm} dBm)`,
        description: "Device Wi-Fi profile needs reconnection on local saved profile",
        confidence: 0.9,
        severity: "medium",
        related_errors: [`RSSI:${status.rssi_dbm}`],
      });
    }

    if (!status.firmware_signature_valid) {
      score -= 25;
      problems.push({
        id: `smart-home-firmware-sig-${status.device_id}`,
        category: "security",
        title: "Smart-home firmware signature verification warning",
        description: `Firmware ${status.firmware_version} failed vendor advisory signature verification`,
        confidence: 0.96,
        severity: "high",
        related_errors: ["FIRMWARE_SIG_INVALID"],
      });
    }

    return {
      problems,
      health_score: Math.max(0, Math.min(100, score)),
      timestamp: this.now().toISOString(),
    };
  }

  /** Build a constrained smart-home fix proposal requiring user consent and profile snapshot. */
  async proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal> {
    const primary = diagnosis.problems[0];
    let stepOp = "CHECK_FIRMWARE_STATUS";
    let stepArgs: Record<string, string> = { device_id: this.defaultDeviceId };
    let risk: "low" | "medium" = "low";
    let summary = "Verify smart-home device firmware status and signature metadata";

    if (primary?.id.startsWith("smart-home-unpaired-")) {
      stepOp = "REPAIR_DEVICE_PAIRING";
      stepArgs = { device_id: this.defaultDeviceId, protocol: "matter" };
      risk = "medium";
      summary = `Repair local Matter pairing for smart-home device ${this.defaultDeviceId}`;
    } else if (primary?.id.startsWith("smart-home-wifi-")) {
      stepOp = "RECONNECT_WIFI_PROFILE";
      stepArgs = { device_id: this.defaultDeviceId, profile_id: "home-lan-primary" };
      risk = "medium";
      summary = `Reconnect ${this.defaultDeviceId} to saved local Wi-Fi profile`;
    }

    const pkg: JfxPackage = {
      jfx_version: "1.0",
      package_id: `com.justfixit.iot.smarthome.${stepOp.toLowerCase()}`,
      version: "1.0.0",
      metadata: {
        name: `Smart-Home Fix: ${stepOp}`,
        description: summary,
        author: "JustFixIt Smart-Home Agent",
        platform: ["embedded", "ios", "android"],
        category: "network",
        risk_level: risk,
        estimated_time_minutes: 2,
        requires_reboot: false,
        tags: ["iot", "smart_home", "matter"],
      },
      signatures: {
        content_hash: "unsigned-proposal-draft",
      },
      diagnostics: {
        detection_rules: primary ? [primary.id] : ["smart-home-health"],
        applies_when: "ANY",
      },
      prerequisites: ["local_provisioning_only", "user_consent_confirmed"],
      execution: {
        steps: [
          {
            step: 1,
            op: stepOp,
            args: stepArgs,
            on_fail: risk === "low" ? "ABORT" : "ROLLBACK",
            timeout_seconds: 45,
          },
        ],
      },
      rollback: {
        steps: [
          {
            step: 1,
            op: "RECONNECT_WIFI_PROFILE",
            args: { device_id: this.defaultDeviceId, profile_id: "snapshot-prior" },
            on_fail: "ABORT",
          },
        ],
      },
      verification: {
        success_criteria: ["device_paired_and_online"],
      },
    };

    return {
      package: pkg,
      estimated_risk: risk,
      requires_user_consent: true,
      requires_snapshot:
        this.descriptorConfig.supportsSnapshotRollback && !this.readOnlyOpSet.has(stepOp),
      summary,
    };
  }

  protected defaultTargetId(): string {
    return this.defaultDeviceId;
  }

  protected override resolveStepTargetId(step: JfxStep): string {
    return assertSafeIdentifier(step.args?.device_id ?? this.defaultDeviceId, "device_id");
  }

  protected override extractTargetId(pkg: JfxPackage): string | undefined {
    for (const step of pkg.execution.steps) {
      if (step.args?.device_id) {
        return step.args.device_id;
      }
    }
    return this.defaultDeviceId;
  }

  protected async captureSnapshotState(targetId: string): Promise<SmartHomeWifiProfileSnapshot> {
    const snap = await this.transport.snapshotWifiProfile(targetId);
    if (!snap?.device_id || !snap.profile_id) {
      throw new IoTAgentError(
        "SNAPSHOT_REQUIRED",
        `Smart-home transport failed to snapshot Wi-Fi profile for "${targetId}"`,
      );
    }
    return { ...snap };
  }

  protected async restoreSnapshotState(
    snapshot: AgentSnapshotRecord<SmartHomeWifiProfileSnapshot>,
  ): Promise<boolean> {
    const res = await this.transport.restoreWifiProfile(snapshot.state);
    return res.restored === true;
  }

  protected async executeConstrainedStep(
    op: string,
    args: Record<string, string>,
  ): Promise<unknown> {
    for (const key of Object.keys(args)) {
      if (FORBIDDEN_CREDENTIAL_ARG_KEYS.has(key.trim().toLowerCase())) {
        throw new IoTAgentError(
          "SENSITIVE_DATA_REJECTED",
          `Argument "${key}" is forbidden: Wi-Fi passphrases, cloud credentials, and camera media URLs must never enter JFX steps`,
        );
      }
    }

    const deviceId = assertSafeIdentifier(args.device_id ?? this.defaultDeviceId, "device_id");

    switch (op) {
      case "CHECK_FIRMWARE_STATUS":
      case "SMART_HOME_VERIFY_FIRMWARE_SIG":
        return this.transport.checkFirmwareStatus(deviceId);

      case "SMART_HOME_CHECK_PAIRING":
      case "SMART_HOME_CHECK_SIGNAL_STRENGTH":
      case "CHECK_DEVICE_HEALTH":
        return this.transport.getPairingStatus(deviceId);

      case "REPAIR_DEVICE_PAIRING": {
        const protocol = (args.protocol ?? "matter") as SmartHomeLocalProtocol;
        if (!ALLOWED_PROTOCOLS.has(protocol)) {
          throw new IoTAgentError(
            "INVALID_ARGUMENT",
            `Unsupported local pairing protocol "${String(protocol)}" (expected matter, ble_local, or lan_vendor)`,
          );
        }
        return this.transport.repairPairing(deviceId, protocol);
      }

      case "RECONNECT_WIFI_PROFILE":
      case "SMART_HOME_RECONFIGURE_WIFI": {
        const profileId = assertSafeIdentifier(
          args.profile_id ?? "home-lan-primary",
          "profile_id",
        );
        return this.transport.reconnectWifiProfile(deviceId, profileId);
      }

      case "SMART_HOME_RESTART_DEVICE":
        if (!this.transport.restartDevice) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement restartDevice");
        }
        return this.transport.restartDevice(deviceId);

      default:
        throw new IoTAgentError("UNSUPPORTED_OPERATION", `Unsupported smart-home op: ${op}`);
    }
  }
}
