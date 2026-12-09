/**
 * Mobile Companion `ExecutionAgent` Plugin — iOS & Android (`FEAT-031` / `ADR-023` §2.4).
 *
 * Performs OS-sanctioned mobile diagnostics and permission-guided profile
 * remediation (iOS `.mobileconfig`/MDM profiles; Android `DevicePolicyManager`
 * or scoped Settings-only `AccessibilityService`) over an injected companion
 * transport adapter.
 *
 * Security invariants:
 * - `requires_user_consent` is unconditionally locked to `true`.
 * - Zero private APIs, zero jailbreak/root assumptions, zero IMEI/contacts/location
 *   collection.
 * - `CLEAR_APP_CACHE` enforces a fail-closed sensitive-bundle blocklist (blocks
 *   banking, password-manager, authenticator, keychain, wallet, and IME/keyboard
 *   packages).
 * - Mandatory pre-change mobile network profile snapshot & deterministic rollback.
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
  hasControlCharacters,
} from "./base-agent.js";
import {
  IoTAgentError,
  type AgentDiagnosisRequest,
  type AgentDiagnosisResult,
  type AgentFixProposal,
  type AgentSnapshotRecord,
  type BaseIoTAgentOptions,
} from "./types.js";

/** Supported constrained JFX operations for `MobileCompanionAgent`. */
export const MOBILE_AGENT_SUPPORTED_OPS = Object.freeze([
  "CHECK_DEVICE_HEALTH",
  "RESET_NETWORK_PROFILE",
  "CLEAR_APP_CACHE",
  "MOBILE_CHECK_NETWORK_PROFILE",
  "MOBILE_RESET_DNS_SETTINGS",
  "MOBILE_VERIFY_VPN_PROFILE",
  "MOBILE_EXPORT_DIAGNOSTIC_SUMMARY",
  "RENEW_DHCP_LEASE",
  "RECONNECT_WIFI_PROFILE",
] as const);

const MOBILE_READ_ONLY_OPS = Object.freeze([
  "CHECK_DEVICE_HEALTH",
  "MOBILE_CHECK_NETWORK_PROFILE",
  "MOBILE_VERIFY_VPN_PROFILE",
  "MOBILE_EXPORT_DIAGNOSTIC_SUMMARY",
] as const);

const APP_BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$/;

/** Sensitive mobile bundle keywords that MUST NEVER be touched by `CLEAR_APP_CACHE`. */
const SENSITIVE_BUNDLE_SUBSTRINGS = Object.freeze([
  "keychain",
  "keystore",
  "password",
  "1password",
  "bitwarden",
  "keepass",
  "authenticator",
  "authy",
  "bank",
  "wallet",
  "phantom",
  "solflare",
  "metamask",
  "keyboard",
  "inputmethod",
  "sms",
  "messaging",
  "signal",
]);

/** Token-boundary matcher for IME packages (blocks `com.vendor.ime`, avoids false positives like `timer`/`prime`). */
const SENSITIVE_IME_TOKEN_RE = /(?:^|[._-])ime(?:$|[._-])/;

/** Anonymized mobile device health summary (zero IMEI, phone number, contacts, or location). */
export interface MobileDeviceHealth {
  device_id: string;
  platform: "ios" | "android";
  os_version: string;
  network_profile_id: string;
  dns_reachable: boolean;
  vpn_active: boolean;
  storage_free_mb: number;
}

/** Pre-change mobile network/DNS/VPN profile snapshot for rollback. */
export interface MobileNetworkProfileSnapshot {
  device_id: string;
  profile_id: string;
  dns_servers: string[];
  vpn_profile_id?: string;
}

/**
 * Constrained iOS/Android companion transport adapter injected into
 * `MobileCompanionAgent`.
 */
export interface MobileCompanionTransport {
  getDeviceHealth(deviceId: string): Promise<MobileDeviceHealth>;
  snapshotNetworkProfile(deviceId: string): Promise<MobileNetworkProfileSnapshot>;
  restoreNetworkProfile(snapshot: MobileNetworkProfileSnapshot): Promise<{ restored: boolean }>;
  resetNetworkProfile(
    deviceId: string,
    targetProfileId: string,
  ): Promise<{ applied: boolean; profile_id: string }>;
  clearAppCache(deviceId: string, appBundleId: string): Promise<{ cleared_bytes: number }>;
  verifyVpnProfile?(deviceId: string): Promise<{ valid: boolean; profile_id?: string }>;
}

/** Configuration options for `MobileCompanionAgent`. */
export interface MobileCompanionAgentOptions extends BaseIoTAgentOptions {
  /** Paired companion device identifier (anonymized local UUID, never IMEI). */
  defaultDeviceId: string;
  /** Constrained mobile companion transport adapter. */
  transport: MobileCompanionTransport;
  /** Optional HTTPS MCP endpoint when registered over `mcp_http`. */
  mcpEndpoint?: string;
}

/**
 * Validate a mobile application bundle ID fail-closed against grammar and
 * sensitive security/banking/authenticator/IME blocklist (`ADR-023` §2.4).
 */
export function assertSafeMobileAppBundleId(rawBundleId: unknown): string {
  if (typeof rawBundleId !== "string" || hasControlCharacters(rawBundleId)) {
    throw new IoTAgentError("INVALID_ARGUMENT", "app_bundle_id must be a valid bundle identifier");
  }
  const trimmed = rawBundleId.trim();
  if (!APP_BUNDLE_ID_RE.test(trimmed)) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `app_bundle_id "${trimmed}" does not match required bundle identifier format`,
    );
  }
  const lower = trimmed.toLowerCase();
  if (SENSITIVE_IME_TOKEN_RE.test(lower)) {
    throw new IoTAgentError(
      "SENSITIVE_DATA_REJECTED",
      `Mobile companion refuses to interact with sensitive IME app bundle "${trimmed}"`,
    );
  }
  for (const blocked of SENSITIVE_BUNDLE_SUBSTRINGS) {
    if (lower.includes(blocked)) {
      throw new IoTAgentError(
        "SENSITIVE_DATA_REJECTED",
        `Mobile companion refuses to interact with sensitive app bundle "${trimmed}"`,
      );
    }
  }
  return trimmed;
}

/**
 * Reference mobile companion `ExecutionAgent` plugin for iOS & Android.
 */
export class MobileCompanionAgent extends BaseIoTExecutionAgent<MobileNetworkProfileSnapshot> {
  private readonly defaultDeviceId: string;
  private readonly transport: MobileCompanionTransport;

  constructor(options: MobileCompanionAgentOptions) {
    if (!options?.transport) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        "MobileCompanionAgent requires a transport adapter",
      );
    }
    const deviceId = assertSafeIdentifier(options.defaultDeviceId, "defaultDeviceId");

    super(
      {
        agentId: options.agentId ?? "justfixit-mobile-companion",
        name: options.name ?? "JustFixIt Mobile Companion Agent",
        version: options.version ?? "1.0.0",
        ownerUid: options.ownerUid ?? "local-mobile-companion",
        transport: "mcp_http",
        deviceClass: "mobile",
        platforms: ["ios", "android"],
        supportedOps: MOBILE_AGENT_SUPPORTED_OPS,
        readOnlyOps: MOBILE_READ_ONLY_OPS,
        supportsSnapshotRollback: true,
        mcpEndpoint: options.mcpEndpoint,
        attestationKeyId: options.attestationKeyId,
      },
      options,
    );

    this.defaultDeviceId = deviceId;
    this.transport = options.transport;
  }

  /** Collect anonymized mobile connectivity and storage diagnostics. */
  async diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult> {
    if (request.device_class !== "mobile") {
      throw new IoTAgentError(
        "DEVICE_CLASS_MISMATCH",
        `MobileCompanionAgent only supports device_class "mobile" (received "${request.device_class}")`,
      );
    }

    const health = await this.transport.getDeviceHealth(this.defaultDeviceId);
    const problems: Problem[] = [];
    let score = 100;

    if (!health.dns_reachable) {
      score -= 40;
      problems.push({
        id: `mobile-dns-unreachable-${health.device_id}`,
        category: "network",
        title: "Mobile DNS resolver unreachable",
        description: `Network profile ${health.network_profile_id} cannot resolve DNS on ${health.platform}`,
        confidence: 0.93,
        severity: "high",
        related_errors: ["MOBILE_DNS_UNREACHABLE"],
      });
    }

    if (health.storage_free_mb < 512) {
      score -= 25;
      problems.push({
        id: `mobile-low-storage-${health.device_id}`,
        category: "disk",
        title: `Low mobile free storage (${health.storage_free_mb} MB remaining)`,
        description: "Clearing non-sensitive app caches can restore storage headroom",
        confidence: 0.88,
        severity: "medium",
        related_errors: [`FREE_MB:${health.storage_free_mb}`],
      });
    }

    return {
      problems,
      health_score: Math.max(0, Math.min(100, score)),
      timestamp: this.now().toISOString(),
    };
  }

  /** Build a constrained mobile fix proposal requiring explicit user consent and profile snapshot. */
  async proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal> {
    const primary = diagnosis.problems[0];
    let stepOp = "CHECK_DEVICE_HEALTH";
    let stepArgs: Record<string, string> = { device_id: this.defaultDeviceId };
    let risk: "low" | "medium" = "low";
    let summary = "Run anonymized mobile companion connectivity diagnostics";

    if (primary?.id.startsWith("mobile-dns-unreachable-")) {
      stepOp = "RESET_NETWORK_PROFILE";
      stepArgs = { device_id: this.defaultDeviceId, profile_id: "default-safe-dns" };
      risk = "medium";
      summary = "Reset mobile network/DNS profile with prior-profile snapshot for rollback";
    } else if (primary?.id.startsWith("mobile-low-storage-")) {
      stepOp = "CLEAR_APP_CACHE";
      stepArgs = { device_id: this.defaultDeviceId, app_bundle_id: "com.example.media" };
      risk = "low";
      summary = "Clear temporary cache for consented non-sensitive mobile app";
    }

    const pkg: JfxPackage = {
      jfx_version: "1.0",
      package_id: `com.justfixit.iot.mobile.${stepOp.toLowerCase()}`,
      version: "1.0.0",
      metadata: {
        name: `Mobile Fix: ${stepOp}`,
        description: summary,
        author: "JustFixIt Mobile Companion",
        platform: ["ios", "android"],
        category: stepOp === "CLEAR_APP_CACHE" ? "disk" : "network",
        risk_level: risk,
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: ["iot", "mobile", "companion"],
      },
      signatures: {
        content_hash: "unsigned-proposal-draft",
      },
      diagnostics: {
        detection_rules: primary ? [primary.id] : ["mobile-health-check"],
        applies_when: "ANY",
      },
      prerequisites: ["os_sanctioned_profile_only", "user_consent_confirmed"],
      execution: {
        steps: [
          {
            step: 1,
            op: stepOp,
            args: stepArgs,
            on_fail: risk === "low" ? "ABORT" : "ROLLBACK",
            timeout_seconds: 30,
          },
        ],
      },
      rollback: {
        steps: [
          {
            step: 1,
            op: "RESET_NETWORK_PROFILE",
            args: { device_id: this.defaultDeviceId, profile_id: "snapshot-prior" },
            on_fail: "ABORT",
          },
        ],
      },
      verification: {
        success_criteria: ["mobile_dns_reachable"],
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

  protected async captureSnapshotState(targetId: string): Promise<MobileNetworkProfileSnapshot> {
    const snap = await this.transport.snapshotNetworkProfile(targetId);
    if (!snap?.device_id || !snap.profile_id) {
      throw new IoTAgentError(
        "SNAPSHOT_REQUIRED",
        `Mobile transport failed to snapshot network profile for "${targetId}"`,
      );
    }
    return {
      ...snap,
      dns_servers: [...snap.dns_servers],
    };
  }

  protected async restoreSnapshotState(
    snapshot: AgentSnapshotRecord<MobileNetworkProfileSnapshot>,
  ): Promise<boolean> {
    const res = await this.transport.restoreNetworkProfile(snapshot.state);
    return res.restored === true;
  }

  protected async executeConstrainedStep(
    op: string,
    args: Record<string, string>,
  ): Promise<unknown> {
    const deviceId = assertSafeIdentifier(args.device_id ?? this.defaultDeviceId, "device_id");

    switch (op) {
      case "CHECK_DEVICE_HEALTH":
      case "MOBILE_CHECK_NETWORK_PROFILE":
      case "MOBILE_EXPORT_DIAGNOSTIC_SUMMARY":
        return this.transport.getDeviceHealth(deviceId);

      case "RESET_NETWORK_PROFILE":
      case "MOBILE_RESET_DNS_SETTINGS":
      case "RENEW_DHCP_LEASE":
      case "RECONNECT_WIFI_PROFILE": {
        const profileId = assertSafeIdentifier(
          args.profile_id ?? "default-safe-dns",
          "profile_id",
        );
        return this.transport.resetNetworkProfile(deviceId, profileId);
      }

      case "CLEAR_APP_CACHE": {
        const bundleId = assertSafeMobileAppBundleId(args.app_bundle_id);
        return this.transport.clearAppCache(deviceId, bundleId);
      }

      case "MOBILE_VERIFY_VPN_PROFILE":
        if (!this.transport.verifyVpnProfile) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement verifyVpnProfile");
        }
        return this.transport.verifyVpnProfile(deviceId);

      default:
        throw new IoTAgentError("UNSUPPORTED_OPERATION", `Unsupported mobile op: ${op}`);
    }
  }
}
