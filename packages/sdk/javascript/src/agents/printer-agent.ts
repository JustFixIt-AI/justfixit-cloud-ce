/**
 * IPP / mDNS Network Printer & Scanner `ExecutionAgent` Plugin (`FEAT-031` / `ADR-023` §2.2).
 *
 * Manages LAN network printers and multifunction scanners over an injected
 * IPP/IPPS + mDNS transport adapter.
 *
 * Security invariants:
 * - `requires_user_consent` is unconditionally locked to `true`.
 * - LAN-only IPP/IPPS URI validation: `REPAIR_IPP_BINDING` accepts ONLY `ipps://`
 *   or `ipp://` URIs targeting RFC1918 / IPv6 ULA / `.local` LAN hosts.
 * - Zero job-document inspection: queue clearing enumerates/cancels stalled job
 *   IDs only and never reads or returns spool document payloads.
 * - Mandatory pre-change spooler/binding metadata snapshot & deterministic rollback.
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
  isLocalLanTargetHost,
} from "./base-agent.js";
import { formatIpForUrl, resolveAndPinLanHost } from "./lan-dns.js";
import {
  IoTAgentError,
  type AgentDiagnosisRequest,
  type AgentDiagnosisResult,
  type AgentFixProposal,
  type AgentSnapshotRecord,
  type BaseIoTAgentOptions,
} from "./types.js";

/** Supported constrained JFX operations for `PrinterIppMdnsAgent`. */
export const PRINTER_AGENT_SUPPORTED_OPS = Object.freeze([
  "CLEAR_PRINT_QUEUE",
  "RESET_PRINTER_SPOOLER",
  "REPAIR_IPP_BINDING",
  "PRINTER_DISCOVER_NETWORK",
  "PRINTER_RESET_SPOOLER",
  "PRINTER_CLEAR_STALLED_QUEUE",
  "SCANNER_VERIFY_ESCL",
  "CHECK_DEVICE_HEALTH",
] as const);

const PRINTER_READ_ONLY_OPS = Object.freeze([
  "PRINTER_DISCOVER_NETWORK",
  "SCANNER_VERIFY_ESCL",
  "CHECK_DEVICE_HEALTH",
] as const);

/** Anonymized LAN printer discovery summary (zero serial numbers or document titles). */
export interface DiscoveredPrinterSummary {
  printer_id: string;
  ipp_uri: string;
  state: "idle" | "printing" | "stopped" | "error";
  stalled_jobs: number;
  tls_enabled: boolean;
}

/** Pre-change printer queue & IPP binding metadata snapshot. */
export interface PrinterSpoolerSnapshot {
  printer_id: string;
  ipp_uri: string;
  driver_name: string;
  queue_paused: boolean;
}

/**
 * Constrained IPP/mDNS adapter injected into `PrinterIppMdnsAgent`.
 * Exposes typed printer/scanner repair actions only — zero spool content reads
 * and zero arbitrary shell execution.
 */
export interface PrinterIppMdnsTransport {
  discoverPrinters(): Promise<DiscoveredPrinterSummary[]>;
  snapshotSpoolerState(printerId: string): Promise<PrinterSpoolerSnapshot>;
  restoreSpoolerState(snapshot: PrinterSpoolerSnapshot): Promise<{ restored: boolean }>;
  clearPrintQueue(printerId: string): Promise<{ cleared_jobs: number }>;
  resetSpooler(printerId: string): Promise<{ restarted: boolean }>;
  repairIppBinding(
    printerId: string,
    ippUri: string,
  ): Promise<{ bound: boolean; tls_enabled: boolean }>;
  verifyEscl?(printerId: string): Promise<{ reachable: boolean; tls_valid: boolean }>;
}

/** Configuration options for `PrinterIppMdnsAgent`. */
export interface PrinterIppMdnsAgentOptions extends BaseIoTAgentOptions {
  /** Default printer queue identifier (e.g. `"office-laser-1"`). */
  defaultPrinterId: string;
  /** Constrained IPP/mDNS transport implementation. */
  transport: PrinterIppMdnsTransport;
  /** Require `ipps://` TLS scheme (defaults to `false`, allowing LAN `ipp://` or `ipps://`). */
  requireTlsIpps?: boolean;
}

/**
 * Validate a LAN-scoped `ipps://` or `ipp://` printer URI fail-closed.
 */
export function validateLanIppUri(rawUri: string, requireTlsIpps = false): string {
  if (typeof rawUri !== "string" || hasControlCharacters(rawUri)) {
    throw new IoTAgentError("INVALID_ARGUMENT", "ipp_uri must be a valid control-char-free URI");
  }
  const trimmed = rawUri.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new IoTAgentError("INVALID_ARGUMENT", `Invalid IPP URI: "${trimmed}"`);
  }

  const allowedProtocols = requireTlsIpps ? ["ipps:"] : ["ipps:", "ipp:"];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new IoTAgentError(
      "INVALID_ARGUMENT",
      `IPP URI protocol "${parsed.protocol}" is disallowed (expected ${allowedProtocols.join(" or ")})`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new IoTAgentError(
      "SENSITIVE_DATA_REJECTED",
      "IPP URI must not embed credentials in userinfo",
    );
  }
  if (!isLocalLanTargetHost(parsed.hostname)) {
    throw new IoTAgentError(
      "INVALID_TARGET_HOST",
      `IPP URI host "${parsed.hostname}" is not an authorized LAN RFC1918/ULA/.local target`,
    );
  }
  return parsed.toString();
}

/**
 * Reference IPP/mDNS `ExecutionAgent` plugin for network printers and scanners.
 */
export class PrinterIppMdnsAgent extends BaseIoTExecutionAgent<PrinterSpoolerSnapshot> {
  private readonly defaultPrinterId: string;
  private readonly transport: PrinterIppMdnsTransport;
  private readonly requireTlsIpps: boolean;

  constructor(options: PrinterIppMdnsAgentOptions) {
    if (!options?.transport) {
      throw new IoTAgentError("INVALID_ARGUMENT", "PrinterIppMdnsAgent requires a transport adapter");
    }
    const printerId = assertSafeIdentifier(options.defaultPrinterId, "defaultPrinterId");

    super(
      {
        agentId: options.agentId ?? "justfixit-printer-ipp-mdns",
        name: options.name ?? "JustFixIt IPP/mDNS Printer Agent",
        version: options.version ?? "1.0.0",
        ownerUid: options.ownerUid ?? "local-printer-agent",
        transport: "local_ipc",
        deviceClass: "printer",
        platforms: ["windows", "macos", "linux", "embedded"],
        supportedOps: PRINTER_AGENT_SUPPORTED_OPS,
        readOnlyOps: PRINTER_READ_ONLY_OPS,
        supportsSnapshotRollback: true,
        attestationKeyId: options.attestationKeyId,
      },
      options,
    );

    this.defaultPrinterId = printerId;
    this.transport = options.transport;
    this.requireTlsIpps = options.requireTlsIpps === true;
  }

  /** Discover LAN printers via mDNS/IPP and diagnose stalled queues or broken bindings. */
  async diagnose(request: AgentDiagnosisRequest): Promise<AgentDiagnosisResult> {
    if (request.device_class !== "printer") {
      throw new IoTAgentError(
        "DEVICE_CLASS_MISMATCH",
        `PrinterIppMdnsAgent only supports device_class "printer" (received "${request.device_class}")`,
      );
    }

    const printers = await this.transport.discoverPrinters();
    const problems: Problem[] = [];
    let score = 100;

    if (printers.length === 0) {
      score -= 50;
      problems.push({
        id: "printer-not-discovered",
        category: "printer",
        title: "No LAN printers discovered over mDNS/IPP",
        description: "mDNS/IPP discovery returned zero reachable LAN printer endpoints",
        confidence: 0.9,
        severity: "high",
        related_errors: ["MDNS_NO_PRINTERS"],
      });
    }

    for (const printer of printers) {
      if (printer.stalled_jobs > 0) {
        score -= 25;
        problems.push({
          id: `printer-stalled-queue-${printer.printer_id}`,
          category: "printer",
          title: `Printer ${printer.printer_id} has ${printer.stalled_jobs} stalled job(s)`,
          description: "Stalled print jobs are blocking the LAN print queue",
          confidence: 0.94,
          severity: "medium",
          related_errors: [`STALLED_JOBS:${printer.stalled_jobs}`],
        });
      }
      if (printer.state === "stopped" || printer.state === "error") {
        score -= 30;
        problems.push({
          id: `printer-spooler-error-${printer.printer_id}`,
          category: "printer",
          title: `Printer ${printer.printer_id} spooler is in "${printer.state}" state`,
          description: "Print spooler reset or IPP binding repair is required",
          confidence: 0.92,
          severity: "high",
          related_errors: [`PRINTER_STATE:${printer.state}`],
        });
      }
    }

    return {
      problems,
      health_score: Math.max(0, Math.min(100, score)),
      timestamp: this.now().toISOString(),
    };
  }

  /** Build a constrained printer fix proposal requiring user consent and pre-change snapshot. */
  async proposeFix(diagnosis: DiagnosisResult): Promise<AgentFixProposal> {
    const primary = diagnosis.problems[0];
    let stepOp = "PRINTER_DISCOVER_NETWORK";
    let stepArgs: Record<string, string> = { printer_id: this.defaultPrinterId };
    let risk: "low" | "medium" = "low";
    let summary = "Inspect LAN printer mDNS/IPP discovery state";

    if (primary?.id.startsWith("printer-stalled-queue-")) {
      const printerId = assertSafeIdentifier(
        primary.id.replace("printer-stalled-queue-", ""),
        "printer_id",
      );
      stepOp = "CLEAR_PRINT_QUEUE";
      stepArgs = { printer_id: printerId };
      risk = "low";
      summary = `Clear stalled jobs on printer ${printerId}`;
    } else if (primary?.id.startsWith("printer-spooler-error-")) {
      const printerId = assertSafeIdentifier(
        primary.id.replace("printer-spooler-error-", ""),
        "printer_id",
      );
      stepOp = "RESET_PRINTER_SPOOLER";
      stepArgs = { printer_id: printerId };
      risk = "medium";
      summary = `Reset print spooler for printer ${printerId} after capturing queue snapshot`;
    }

    const pkg: JfxPackage = {
      jfx_version: "1.0",
      package_id: `com.justfixit.iot.printer.${stepOp.toLowerCase()}`,
      version: "1.0.0",
      metadata: {
        name: `Printer Fix: ${stepOp}`,
        description: summary,
        author: "JustFixIt Printer Agent",
        platform: ["windows", "macos", "linux", "embedded"],
        category: "printer",
        risk_level: risk,
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: ["iot", "printer", "ipp", "mdns"],
      },
      signatures: {
        content_hash: "unsigned-proposal-draft",
      },
      diagnostics: {
        detection_rules: primary ? [primary.id] : ["printer-discover"],
        applies_when: "ANY",
      },
      prerequisites: ["lan_printer_authorized", "user_consent_confirmed"],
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
            op: "REPAIR_IPP_BINDING",
            args: { printer_id: stepArgs.printer_id },
            on_fail: "ABORT",
          },
        ],
      },
      verification: {
        success_criteria: ["printer_queue_idle"],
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
    return this.defaultPrinterId;
  }

  protected override resolveStepTargetId(step: JfxStep): string {
    return assertSafeIdentifier(step.args?.printer_id ?? this.defaultPrinterId, "printer_id");
  }

  protected override extractTargetId(pkg: JfxPackage): string | undefined {
    for (const step of pkg.execution.steps) {
      if (step.args?.printer_id) {
        return step.args.printer_id;
      }
    }
    return this.defaultPrinterId;
  }

  protected async captureSnapshotState(targetId: string): Promise<PrinterSpoolerSnapshot> {
    const snapshot = await this.transport.snapshotSpoolerState(targetId);
    if (!snapshot?.printer_id || !snapshot.ipp_uri) {
      throw new IoTAgentError(
        "SNAPSHOT_REQUIRED",
        `Printer transport failed to capture spooler snapshot for "${targetId}"`,
      );
    }
    return { ...snapshot };
  }

  protected async restoreSnapshotState(
    snapshot: AgentSnapshotRecord<PrinterSpoolerSnapshot>,
  ): Promise<boolean> {
    const res = await this.transport.restoreSpoolerState(snapshot.state);
    return res.restored === true;
  }

  protected async executeConstrainedStep(
    op: string,
    args: Record<string, string>,
  ): Promise<unknown> {
    const printerId = assertSafeIdentifier(args.printer_id ?? this.defaultPrinterId, "printer_id");

    switch (op) {
      case "PRINTER_DISCOVER_NETWORK":
      case "CHECK_DEVICE_HEALTH":
        return this.transport.discoverPrinters();

      case "CLEAR_PRINT_QUEUE":
      case "PRINTER_CLEAR_STALLED_QUEUE":
        return this.transport.clearPrintQueue(printerId);

      case "RESET_PRINTER_SPOOLER":
      case "PRINTER_RESET_SPOOLER":
        return this.transport.resetSpooler(printerId);

      case "REPAIR_IPP_BINDING": {
        const validatedUri = validateLanIppUri(args.ipp_uri ?? "", this.requireTlsIpps);
        const parsed = new URL(validatedUri);
        const pinnedIp = await resolveAndPinLanHost(parsed.hostname, this.resolveHost);
        parsed.hostname = formatIpForUrl(pinnedIp);
        return this.transport.repairIppBinding(printerId, parsed.toString());
      }

      case "SCANNER_VERIFY_ESCL":
        if (!this.transport.verifyEscl) {
          throw new IoTAgentError("TRANSPORT_ERROR", "Transport does not implement verifyEscl");
        }
        return this.transport.verifyEscl(printerId);

      default:
        throw new IoTAgentError("UNSUPPORTED_OPERATION", `Unsupported printer op: ${op}`);
    }
  }
}
