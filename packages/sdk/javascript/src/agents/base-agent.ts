/**
 * Shared Fail-Closed Base Class & Security Validators for IoT `ExecutionAgent` Plugins (`FEAT-031` / `ADR-023` / `BUG-054`).
 *
 * Centralizes the non-negotiable security invariants enforced by every concrete
 * IoT/device plugin (`NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`,
 * `SmartHomePairingAgent`, `MobileCompanionAgent`):
 *
 * 1. `requires_user_consent` is locked to `true` (cannot be overridden).
 * 2. Fail-closed cryptographic consent gate: when `dry_run !== true`,
 *    `user_confirmed === true` and a cryptographically verified single-use
 *    `HMAC-SHA384` `consent_token` bound to `(package_id, target_id, nonce, exp)`
 *    (via `consentSecret` or custom `verifyConsentToken`) are mandatory.
 * 3. Strict constrained vocabulary: every step across `pre_flight`, `steps`, and
 *    `post_flight` is validated BEFORE execution; unconstrained shell ops
 *    (`RUN_COMMAND`, `EXEC_SHELL`, `EVAL`, etc.) and any op outside the plugin's
 *    declared allowlist are rejected fail-closed even in `dry_run: true`.
 * 4. Mandatory persistent pre-execution snapshot before any mutating op
 *    (fail-closed unless `snapshotStore` is configured OR
 *    `allowEphemeralSnapshots: true` is explicitly opted in for dev/tests) and
 *    deterministic `rollback(snapshotId | AgentRollbackRequest)`.
 * 5. RFC1918 / IPv6 ULA / `.local` LAN-only host validation, DNS/mDNS rebinding
 *    protection, and identifier hygiene.
 */

import type {
  DiagnosisResult,
  JfxPackage,
  JfxStep,
} from "../types.js";
import {
  createConsentTokenIssuer,
  type ConsentTokenIssuer,
  type ConsentVerificationContext,
} from "./consent.js";
import type { LanHostResolver } from "./lan-dns.js";
import {
  InMemorySnapshotStore,
  type SnapshotStore,
} from "./snapshot-store.js";
import {
  IoTAgentError,
  isDisallowedArbitraryShellOp,
  type AgentCapabilityDeclaration,
  type AgentDiagnosisRequest,
  type AgentDiagnosisResult,
  type AgentExecutionRequest,
  type AgentExecutionResult,
  type AgentFixProposal,
  type AgentPlatform,
  type AgentRollbackRequest,
  type AgentRollbackResult,
  type AgentSnapshotRecord,
  type AgentTransport,
  type BaseIoTAgentOptions,
  type DeviceClass,
  type ExecutionAgent,
} from "./types.js";

/** Control-character detector (C0 + DEL). */
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

/** Shell metacharacters forbidden in device identifiers, hostnames, and profile IDs. */
const SHELL_META_RE = /[;&|`$(){}[\]<>\\'"\n\r]/;

/** Strict identifier pattern for interfaces, printers, devices, and profiles. */
const SAFE_DEVICE_IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

/** Minimum length for non-empty consent token strings (structural pre-check before HMAC verification). */
export const MIN_CONSENT_TOKEN_LENGTH = 8;

const DEFAULT_MAX_SNAPSHOTS = 100;
const MAX_ALLOWED_SNAPSHOTS = 1_000;

/**
 * Validate that a raw string contains no ASCII control characters.
 */
export function hasControlCharacters(value: string): boolean {
  return CONTROL_CHAR_RE.test(value);
}

/**
 * Validate a constrained device/interface/printer/profile identifier.
 * Rejects control characters, shell metacharacters, and out-of-bounds strings.
 */
export function assertSafeIdentifier(value: unknown, fieldName: string): string {
  if (typeof value !== "string") {
    throw new IoTAgentError("INVALID_ARGUMENT", `${fieldName} must be a non-empty string`);
  }
  if (hasControlCharacters(value) || SHELL_META_RE.test(value)) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `${fieldName} contains disallowed control or shell characters`,
    );
  }
  const trimmed = value.trim();
  if (!SAFE_DEVICE_IDENTIFIER_RE.test(trimmed)) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `${fieldName} must match ${SAFE_DEVICE_IDENTIFIER_RE.source}`,
    );
  }
  return trimmed;
}

/**
 * Strict dotted-quad IPv4 validator (4 decimal octets `0..255`, rejecting
 * leading zeros, hex/octal ambiguity, or trailing characters).
 */
export function isValidIpv4Address(raw: string): boolean {
  if (typeof raw !== "string" || hasControlCharacters(raw)) {
    return false;
  }
  const match = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(
    raw.trim(),
  );
  if (!match) {
    return false;
  }
  return match.slice(1).every((part) => Number(part) <= 255);
}

/**
 * Strict RFC 4291 IPv6 address validator (pure hex-group syntax):
 * - At least 2 colons
 * - At most one `::` zero-compression marker (never `:::`)
 * - Rejects stray leading/trailing single colons (`:fd00::1`, `fd00::1:`)
 * - Every non-empty group is 1..4 hex digits
 * - Total groups `=== 8` without `::`, or `<= 7` with `::`
 */
export function isValidIpv6Address(raw: string): boolean {
  if (typeof raw !== "string" || hasControlCharacters(raw)) {
    return false;
  }
  const host = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.length > 45 || !/^[0-9a-f:]+$/.test(host)) {
    return false;
  }
  const colonCount = (host.match(/:/g) ?? []).length;
  if (colonCount < 2 || host.includes(":::")) {
    return false;
  }

  const doubleColonParts = host.split("::");
  if (doubleColonParts.length > 2) {
    return false;
  }

  if (doubleColonParts.length === 1) {
    const groups = host.split(":");
    return groups.length === 8 && groups.every((g) => /^[0-9a-f]{1,4}$/.test(g));
  }

  const [leftRaw, rightRaw] = doubleColonParts;
  if (leftRaw.startsWith(":") || leftRaw.endsWith(":") || rightRaw.startsWith(":") || rightRaw.endsWith(":")) {
    return false;
  }
  const leftGroups = leftRaw === "" ? [] : leftRaw.split(":");
  const rightGroups = rightRaw === "" ? [] : rightRaw.split(":");
  const allGroups = [...leftGroups, ...rightGroups];
  if (allGroups.length >= 8) {
    return false;
  }
  return allGroups.every((g) => /^[0-9a-f]{1,4}$/.test(g));
}

/**
 * Returns `true` iff `host` is a strict local RFC1918 IPv4 address, IPv6 ULA
 * (`fc00::/7`), or mDNS `.local` hostname.
 *
 * Security invariant (`ADR-023` §2.1 & §2.2, `BUG-054`):
 * Aligned with `isStrictPrivateLanIp`: rejects public internet IPs, DNS
 * hostnames outside `.local`, malformed IPv6 literals (`fd00:80`, `fd00::::1`),
 * link-local (`169.254.0.0/16`, `fe80::/10`), and loopback/metadata endpoints
 * so router/printer agents can never be pivoted to external or link-local targets.
 */
export function isLocalLanTargetHost(rawHost: string): boolean {
  if (typeof rawHost !== "string" || hasControlCharacters(rawHost) || SHELL_META_RE.test(rawHost)) {
    return false;
  }
  const host = rawHost.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host.length > 253) {
    return false;
  }

  if (isValidIpv4Address(host)) {
    const [a, b] = host.split(".").map(Number);
    // RFC1918 private ranges ONLY: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if (a === 10) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }

  // Strict RFC 4291 IPv6 ULA (fc00::/7) only — link-local fe80::/10 is rejected consistently
  if (host.includes(":")) {
    if (!isValidIpv6Address(host)) {
      return false;
    }
    const firstHextet = host.split(":")[0] || "";
    if (/^f[cd][0-9a-f]{2}$/.test(firstHextet)) {
      return true;
    }
    return false;
  }

  // mDNS local hostname (e.g. `router.local`, `office-printer.local`)
  if (/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.local$/.test(host)) {
    return true;
  }

  return false;
}

/** Generate a deterministic-format unique identifier using standard Web Crypto. */
export function generateAgentId(prefix: string): string {
  const raw = globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 16);
  return `${prefix}_${raw}`;
}

export interface AgentDescriptorConfig {
  agentId: string;
  name: string;
  version: string;
  ownerUid: string;
  transport: AgentTransport;
  deviceClass: DeviceClass;
  platforms: readonly AgentPlatform[];
  supportedOps: readonly string[];
  readOnlyOps: readonly string[];
  supportsSnapshotRollback: boolean;
  mcpEndpoint?: string;
  attestationKeyId?: string;
}

/**
 * Abstract fail-closed base implementation for all concrete IoT/device
 * `ExecutionAgent` plugins.
 */
export abstract class BaseIoTExecutionAgent<TSnapshotState> implements ExecutionAgent {
  protected readonly descriptorConfig: AgentDescriptorConfig;
  protected readonly supportedOpSet: ReadonlySet<string>;
  protected readonly readOnlyOpSet: ReadonlySet<string>;
  protected readonly snapshots = new Map<string, AgentSnapshotRecord<TSnapshotState>>();
  protected readonly snapshotStore?: SnapshotStore<TSnapshotState>;
  protected readonly hasPersistentSnapshotStore: boolean;
  protected readonly allowEphemeralSnapshots: boolean;
  protected readonly maxSnapshots: number;
  protected readonly requireExplicitSnapshot: boolean;
  protected readonly verifyPackageSignature?: (pkg: JfxPackage) => Promise<boolean> | boolean;
  protected readonly resolveHost?: LanHostResolver;
  protected readonly now: () => Date;
  private readonly consentVerifier?: ConsentTokenIssuer;
  private readonly verifyConsentToken?: (
    context: ConsentVerificationContext,
  ) => Promise<boolean> | boolean;
  private readonly registeredAt: string;

  protected constructor(
    descriptor: AgentDescriptorConfig,
    options: BaseIoTAgentOptions = {},
  ) {
    // Defense-in-depth: refuse to instantiate any plugin whose own op list
    // accidentally includes an unconstrained shell op.
    for (const op of descriptor.supportedOps) {
      if (isDisallowedArbitraryShellOp(op)) {
        throw new IoTAgentError(
          "DISALLOWED_OPERATION",
          `Plugin "${descriptor.agentId}" cannot declare disallowed shell operation "${op}"`,
        );
      }
    }

    const maxSnaps = options.maxSnapshots ?? DEFAULT_MAX_SNAPSHOTS;
    if (!Number.isSafeInteger(maxSnaps) || maxSnaps < 1 || maxSnaps > MAX_ALLOWED_SNAPSHOTS) {
      throw new IoTAgentError(
        "INVALID_ARGUMENT",
        `maxSnapshots must be an integer between 1 and ${MAX_ALLOWED_SNAPSHOTS}`,
      );
    }

    this.descriptorConfig = descriptor;
    this.supportedOpSet = new Set(descriptor.supportedOps.map((op) => op.toUpperCase()));
    this.readOnlyOpSet = new Set(descriptor.readOnlyOps.map((op) => op.toUpperCase()));
    this.maxSnapshots = maxSnaps;
    this.requireExplicitSnapshot = options.requireExplicitSnapshot === true;
    this.verifyPackageSignature = options.verifyPackageSignature;
    this.resolveHost = options.resolveHost;
    this.now = options.now ?? (() => new Date());
    this.registeredAt = this.now().toISOString();

    if (options.snapshotStore) {
      this.snapshotStore = options.snapshotStore as SnapshotStore<TSnapshotState>;
      this.hasPersistentSnapshotStore = true;
      this.allowEphemeralSnapshots = options.allowEphemeralSnapshots === true;
    } else if (options.allowEphemeralSnapshots === true) {
      this.snapshotStore = new InMemorySnapshotStore<TSnapshotState>(maxSnaps);
      this.hasPersistentSnapshotStore = false;
      this.allowEphemeralSnapshots = true;
    } else {
      this.snapshotStore = undefined;
      this.hasPersistentSnapshotStore = false;
      this.allowEphemeralSnapshots = false;
    }

    if (options.consentSecret !== undefined) {
      this.consentVerifier = createConsentTokenIssuer({
        secret: options.consentSecret,
        now: this.now,
      });
    }
    this.verifyConsentToken = options.verifyConsentToken;
  }

  /**
   * Return the agent's capability descriptor (`ExecutionAgentDescriptor`).
   * `requires_user_consent` is unconditionally locked to `true`.
   */
  getCapabilities(): AgentCapabilityDeclaration {
    return {
      agent_id: this.descriptorConfig.agentId,
      name: this.descriptorConfig.name,
      version: this.descriptorConfig.version,
      owner_uid: this.descriptorConfig.ownerUid,
      transport: this.descriptorConfig.transport,
      device_classes: [this.descriptorConfig.deviceClass],
      platforms: [...this.descriptorConfig.platforms],
      supported_jfx_ops: [...this.descriptorConfig.supportedOps],
      requires_user_consent: true,
      supports_snapshot_rollback: this.descriptorConfig.supportsSnapshotRollback,
      ...(this.descriptorConfig.mcpEndpoint
        ? { mcp_endpoint: this.descriptorConfig.mcpEndpoint }
        : {}),
      ...(this.descriptorConfig.attestationKeyId
        ? { attestation_key_id: this.descriptorConfig.attestationKeyId }
        : {}),
      registered_at: this.registeredAt,
      last_heartbeat_at: this.now().toISOString(),
    };
  }

  /**
   * Capture a pre-execution device configuration/profile snapshot and persist
   * it in the configured `SnapshotStore` (or bounded ephemeral store when
   * `allowEphemeralSnapshots: true`) for deterministic rollback.
   */
  async createSnapshot(targetId?: string): Promise<AgentSnapshotRecord<TSnapshotState>> {
    if (!this.snapshotStore) {
      throw new IoTAgentError(
        "SNAPSHOT_REQUIRED",
        "Refusing to capture ephemeral snapshot: configure a persistent snapshotStore or explicitly set allowEphemeralSnapshots: true for dev/tests",
      );
    }

    const resolvedTarget = targetId
      ? assertSafeIdentifier(targetId, "targetId")
      : this.defaultTargetId();
    const state = await this.captureSnapshotState(resolvedTarget);
    const snapshot: AgentSnapshotRecord<TSnapshotState> = {
      snapshot_id: generateAgentId(`snap_${this.descriptorConfig.deviceClass}`),
      device_class: this.descriptorConfig.deviceClass,
      target_id: resolvedTarget,
      captured_at: this.now().toISOString(),
      state,
    };

    await this.snapshotStore.save(snapshot);

    while (this.snapshots.size >= this.maxSnapshots) {
      const oldest = this.snapshots.keys().next().value;
      if (oldest === undefined) break;
      this.snapshots.delete(oldest);
    }
    this.snapshots.set(snapshot.snapshot_id, snapshot);
    return snapshot;
  }

  /** Retrieve a previously captured snapshot record from in-memory cache by ID (if present). */
  getSnapshot(snapshotId: string): AgentSnapshotRecord<TSnapshotState> | undefined {
    return this.snapshots.get(snapshotId);
  }

  /** Load a snapshot record from the configured persistent `SnapshotStore` (or in-memory cache). */
  async loadSnapshot(
    snapshotId: string,
  ): Promise<AgentSnapshotRecord<TSnapshotState> | undefined> {
    if (this.snapshotStore) {
      const persisted = await this.snapshotStore.get(snapshotId);
      if (persisted) {
        return persisted;
      }
    }
    return this.snapshots.get(snapshotId);
  }

  /**
   * Validate and execute a verified JFX package against the constrained device
   * transport.
   *
   * Security invariants enforced before ANY step executes:
   * - Rejects unconstrained shell ops (`RUN_COMMAND`, etc.) and any op outside
   *   this plugin's declared `supported_jfx_ops`.
   * - When `dry_run !== true`, fails closed unless `user_confirmed === true`
   *   and `consent_token` passes cryptographic single-use `HMAC-SHA384` (or
   *   configured `verifyConsentToken`) verification bound to `(package_id, target_id)`.
   * - Requires a persistent `snapshotStore` (or explicit `allowEphemeralSnapshots: true`)
   *   and a valid pre-execution snapshot before running any mutating op.
   */
  async executeVerifiedFix(request: AgentExecutionRequest): Promise<AgentExecutionResult> {
    const startedMs = this.now().getTime();
    const dryRun = request.dry_run === true;

    if (!request?.package || !request.package.execution || !Array.isArray(request.package.execution.steps)) {
      throw new IoTAgentError("INVALID_ARGUMENT", "Execution request must include a valid JfxPackage");
    }

    const allSteps = this.collectAllSteps(request.package);
    if (allSteps.length === 0) {
      throw new IoTAgentError("INVALID_ARGUMENT", "JfxPackage must contain at least one execution step");
    }

    // 1. Validate EVERY step against the constrained vocabulary BEFORE touching transport.
    let hasMutatingStep = false;
    for (const step of allSteps) {
      const normalizedOp = typeof step.op === "string" ? step.op.trim().toUpperCase() : "";
      if (!normalizedOp) {
        throw new IoTAgentError("INVALID_ARGUMENT", `Step ${step.step} has an empty operation name`);
      }
      if (isDisallowedArbitraryShellOp(normalizedOp)) {
        throw new IoTAgentError(
          "DISALLOWED_OPERATION",
          `Unconstrained shell operation "${normalizedOp}" is strictly forbidden on ${this.descriptorConfig.agentId}`,
        );
      }
      if (!this.supportedOpSet.has(normalizedOp)) {
        throw new IoTAgentError(
          "UNSUPPORTED_OPERATION",
          `Operation "${normalizedOp}" is outside ${this.descriptorConfig.agentId}'s constrained vocabulary`,
        );
      }
      if (!this.readOnlyOpSet.has(normalizedOp)) {
        hasMutatingStep = true;
      }
    }

    // 2. Optional cryptographic package signature verification (fail closed when configured).
    if (this.verifyPackageSignature) {
      let verified = false;
      try {
        verified = Boolean(await this.verifyPackageSignature(request.package));
      } catch {
        verified = false;
      }
      if (!verified) {
        throw new IoTAgentError(
          "SIGNATURE_INVALID",
          `Package "${request.package.package_id}" failed cryptographic signature verification`,
        );
      }
    }

    // Resolve target ID for consent binding and snapshot verification.
    const mutatingSteps = allSteps.filter(
      (step) => !this.readOnlyOpSet.has(step.op.trim().toUpperCase()),
    );
    const consentTargetId =
      mutatingSteps.length > 0
        ? this.resolveStepTargetId(mutatingSteps[0])
        : this.resolveStepTargetId(allSteps[0]);

    // 3. Enforce fail-closed cryptographic user consent gate whenever dry_run is not explicitly true.
    if (!dryRun) {
      await this.assertValidConsent(request, consentTargetId);
    }

    const fixId = generateAgentId("fix");

    // 4. Dry-run returns validated plan outcome without mutating device state.
    if (dryRun) {
      return {
        fix_id: fixId,
        package_id: request.package.package_id,
        outcome: "success",
        steps_completed: 0,
        steps_total: allSteps.length,
        execution_time_seconds: 0,
        health_score_before: 70,
        health_score_after: 70,
        rollback_performed: false,
        dry_run: true,
      };
    }

    // 5. Enforce persistent snapshot store & pre-execution snapshot target binding before any mutating op.
    await this.beforeExecutionRun();
    try {
      let activeSnapshotId = request.snapshot_id?.trim() || undefined;
      if (hasMutatingStep) {
        if (
          this.descriptorConfig.supportsSnapshotRollback &&
          !this.hasPersistentSnapshotStore &&
          !this.allowEphemeralSnapshots
        ) {
          throw new IoTAgentError(
            "SNAPSHOT_REQUIRED",
            "Refusing mutating execution without a persistent snapshotStore (configure snapshotStore or explicitly set allowEphemeralSnapshots: true for dev/tests)",
          );
        }

        const targetSet = new Set<string>();
        for (const step of mutatingSteps) {
          targetSet.add(this.resolveStepTargetId(step));
        }
        if (targetSet.size > 1) {
          throw new IoTAgentError(
            "SNAPSHOT_TARGET_MISMATCH",
            `Mutating steps target multiple distinct devices (${Array.from(targetSet).join(", ")}); split into per-target packages`,
          );
        }
        const expectedTargetId = Array.from(targetSet)[0] ?? this.defaultTargetId();

        if (activeSnapshotId) {
          const existingSnap = await this.loadSnapshot(activeSnapshotId);
          if (!existingSnap) {
            throw new IoTAgentError(
              "SNAPSHOT_NOT_FOUND",
              `Pre-execution snapshot "${activeSnapshotId}" does not exist on ${this.descriptorConfig.agentId}`,
            );
          }
          if (existingSnap.target_id !== expectedTargetId) {
            throw new IoTAgentError(
              "SNAPSHOT_TARGET_MISMATCH",
              `Pre-execution snapshot "${activeSnapshotId}" was captured for target "${existingSnap.target_id}", not "${expectedTargetId}"`,
            );
          }
        } else if (this.descriptorConfig.supportsSnapshotRollback) {
          if (this.requireExplicitSnapshot) {
            throw new IoTAgentError(
              "SNAPSHOT_REQUIRED",
              "A pre-execution snapshot_id is required before running mutating operations",
            );
          }
          try {
            const created = await this.createSnapshot(expectedTargetId);
            activeSnapshotId = created.snapshot_id;
          } catch (err) {
            if (err instanceof IoTAgentError && err.code === "INVALID_TARGET_HOST") {
              throw err;
            }
            throw new IoTAgentError(
              "SNAPSHOT_REQUIRED",
              `Failed to capture mandatory pre-execution snapshot: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
      }

      // 6. Execute validated steps sequentially over the constrained transport.
      const outputs: Record<string, unknown> = {};
      let stepsCompleted = 0;
      let mutatedAnyStep = false;

      for (const step of allSteps) {
        const normalizedOp = step.op.trim().toUpperCase();
        const isMutatingStep = !this.readOnlyOpSet.has(normalizedOp);
        let stepSucceeded = false;
        let lastError: Error | undefined;
        const maxAttempts = step.on_fail === "RETRY" ? 2 : 1;

        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          try {
            const output = await this.executeConstrainedStep(normalizedOp, step.args ?? {}, step);
            if (step.capture) {
              outputs[step.capture] = output;
            } else {
              outputs[`step_${step.step}_${normalizedOp}`] = output;
            }
            stepsCompleted++;
            if (isMutatingStep) {
              mutatedAnyStep = true;
            }
            stepSucceeded = true;
            break;
          } catch (err) {
            lastError = err instanceof Error ? err : new Error(String(err));
            // Security invariant violations always abort immediately (never retried or ignored).
            // If an earlier step already mutated device state, roll back the active snapshot first.
            if (err instanceof IoTAgentError && err.code !== "TRANSPORT_ERROR") {
              if (mutatedAnyStep && activeSnapshotId) {
                await this.rollback({
                  execution_id: fixId,
                  snapshot_id: activeSnapshotId,
                  reason: err.message,
                });
              }
              throw err;
            }
          }
        }

        if (!stepSucceeded) {
          const errMsg = lastError?.message ?? `Step ${step.step} (${normalizedOp}) failed`;
          if (step.on_fail === "CONTINUE" || step.on_fail === "LOG_WARNING") {
            outputs[`step_${step.step}_warning`] = errMsg;
            continue;
          }

          if (step.on_fail === "ROLLBACK" && activeSnapshotId) {
            const rb = await this.rollback({
              execution_id: fixId,
              snapshot_id: activeSnapshotId,
              reason: errMsg,
            });
            return {
              fix_id: fixId,
              package_id: request.package.package_id,
              outcome: rb.restored ? "rollback" : "failure",
              steps_completed: stepsCompleted,
              steps_total: allSteps.length,
              execution_time_seconds: Math.max(0, (this.now().getTime() - startedMs) / 1000),
              health_score_before: 60,
              health_score_after: rb.restored ? 60 : 40,
              rollback_performed: rb.restored,
              error: errMsg,
              snapshot_id: activeSnapshotId,
              step_outputs: outputs,
            };
          }

          return {
            fix_id: fixId,
            package_id: request.package.package_id,
            outcome: "failure",
            steps_completed: stepsCompleted,
            steps_total: allSteps.length,
            execution_time_seconds: Math.max(0, (this.now().getTime() - startedMs) / 1000),
            health_score_before: 60,
            health_score_after: 50,
            rollback_performed: false,
            error: errMsg,
            ...(activeSnapshotId ? { snapshot_id: activeSnapshotId } : {}),
            step_outputs: outputs,
          };
        }
      }

      return {
        fix_id: fixId,
        package_id: request.package.package_id,
        outcome: "success",
        steps_completed: stepsCompleted,
        steps_total: allSteps.length,
        execution_time_seconds: Math.max(0, (this.now().getTime() - startedMs) / 1000),
        health_score_before: 65,
        health_score_after: 95,
        rollback_performed: false,
        ...(activeSnapshotId ? { snapshot_id: activeSnapshotId } : {}),
        step_outputs: outputs,
      };
    } finally {
      this.afterExecutionRun();
    }
  }

  /**
   * Deterministically restore a previously captured device snapshot (loaded from
   * persistent `SnapshotStore` if available). Accepts either an
   * `AgentRollbackRequest` or a raw `snapshotId` string. Fails closed when unknown.
   */
  async rollback(requestOrSnapshotId: AgentRollbackRequest | string): Promise<AgentRollbackResult> {
    const req: AgentRollbackRequest =
      typeof requestOrSnapshotId === "string"
        ? {
            execution_id: generateAgentId("rb"),
            snapshot_id: requestOrSnapshotId,
            reason: "explicit_rollback",
          }
        : requestOrSnapshotId;

    const snapshotId = typeof req?.snapshot_id === "string" ? req.snapshot_id.trim() : "";
    if (!snapshotId) {
      return {
        execution_id: req?.execution_id || "unknown",
        snapshot_id: "",
        restored: false,
        error: "snapshot_id is required for rollback",
      };
    }

    const record = await this.loadSnapshot(snapshotId);
    if (!record) {
      return {
        execution_id: req.execution_id,
        snapshot_id: snapshotId,
        restored: false,
        error: `Snapshot not found: ${snapshotId}`,
      };
    }

    try {
      const restored = await this.restoreSnapshotState(record);
      return {
        execution_id: req.execution_id,
        snapshot_id: snapshotId,
        restored,
        ...(restored ? {} : { error: "Transport declined snapshot restoration" }),
      };
    } catch (err) {
      return {
        execution_id: req.execution_id,
        snapshot_id: snapshotId,
        restored: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async assertValidConsent(
    request: AgentExecutionRequest,
    targetId: string,
  ): Promise<void> {
    const confirmed = (request as { user_confirmed?: unknown }).user_confirmed;
    if (confirmed !== true) {
      throw new IoTAgentError(
        "CONSENT_REQUIRED",
        "Execution failed closed: user_confirmed must be strictly true",
      );
    }
    const rawToken = (request as { consent_token?: unknown }).consent_token;
    if (typeof rawToken !== "string" || hasControlCharacters(rawToken)) {
      throw new IoTAgentError(
        "CONSENT_REQUIRED",
        "Execution failed closed: consent_token must be a valid non-empty string without control characters",
      );
    }
    const trimmed = rawToken.trim();
    if (trimmed.length < MIN_CONSENT_TOKEN_LENGTH) {
      throw new IoTAgentError(
        "CONSENT_REQUIRED",
        `Execution failed closed: consent_token must be at least ${MIN_CONSENT_TOKEN_LENGTH} non-whitespace characters`,
      );
    }

    const ctx: ConsentVerificationContext = {
      consent_token: trimmed,
      package_id: request.package.package_id,
      target_id: targetId,
      agent_id: this.descriptorConfig.agentId,
    };

    if (this.verifyConsentToken) {
      let ok = false;
      try {
        ok = Boolean(await this.verifyConsentToken(ctx));
      } catch {
        ok = false;
      }
      if (!ok) {
        throw new IoTAgentError(
          "CONSENT_REQUIRED",
          "Execution failed closed: consent_token rejected by configured verifier",
        );
      }
      return;
    }

    if (!this.consentVerifier) {
      throw new IoTAgentError(
        "CONSENT_REQUIRED",
        "Execution failed closed: agent requires consentSecret (>= 32 bytes) or verifyConsentToken to validate cryptographic consent tokens",
      );
    }

    if (
      !this.consentVerifier.verifyAndConsume(trimmed, {
        package_id: request.package.package_id,
        target_id: targetId,
      })
    ) {
      throw new IoTAgentError(
        "CONSENT_REQUIRED",
        "Execution failed closed: invalid, forged, replayed, expired, or mismatched HMAC-SHA384 consent_token",
      );
    }
  }

  private collectAllSteps(pkg: JfxPackage): JfxStep[] {
    return [
      ...(pkg.execution.pre_flight ?? []),
      ...(pkg.execution.steps ?? []),
      ...(pkg.execution.post_flight ?? []),
    ];
  }

  /** Optional lifecycle hook invoked once before a live execution run begins. */
  protected async beforeExecutionRun(): Promise<void> {
    // Subclasses (e.g. NetworkSshSnmpAgent) may pin resolved LAN IPs here.
  }

  /** Optional lifecycle hook invoked once after a live execution run ends. */
  protected afterExecutionRun(): void {
    // Subclasses may clear per-run pinned state here.
  }

  /** Subclasses implement device-specific diagnosis. */
  abstract diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult>;

  /** Subclasses construct constrained JFX fix proposals. */
  abstract proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal>;

  /** Default device/target identifier used when snapshot target is not explicitly specified. */
  protected abstract defaultTargetId(): string;

  /**
   * Resolve the concrete device/printer target identifier for an individual step
   * so pre-execution snapshot target-ID binding is strictly enforced.
   */
  protected resolveStepTargetId(_step: JfxStep): string {
    return this.defaultTargetId();
  }

  /** Extract target identifier from a JFX package if present in step args. */
  protected extractTargetId(_pkg: JfxPackage): string | undefined {
    return undefined;
  }

  /** Capture pre-change device state via the plugin's constrained transport. */
  protected abstract captureSnapshotState(targetId: string): Promise<TSnapshotState>;

  /** Restore a captured snapshot state via the plugin's constrained transport. */
  protected abstract restoreSnapshotState(
    snapshot: AgentSnapshotRecord<TSnapshotState>,
  ): Promise<boolean>;

  /** Execute a single validated constrained JFX op on the injected transport. */
  protected abstract executeConstrainedStep(
    op: string,
    args: Record<string, string>,
    step: JfxStep,
  ): Promise<unknown>;
}
