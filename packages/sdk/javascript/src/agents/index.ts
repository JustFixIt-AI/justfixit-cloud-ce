/**
 * Reference IoT & Device `ExecutionAgent` Plugins (`FEAT-031` / `ADR-023`).
 */

export {
  DEVICE_CLASSES,
  AGENT_TRANSPORTS,
  AGENT_PLATFORMS,
  IOT_DEVICE_JFX_OPS,
  DISALLOWED_UNCONSTRAINED_OPS,
  isKnownDeviceJfxOp,
  isDisallowedArbitraryShellOp,
  IoTAgentError,
} from "./types.js";
export type {
  DeviceClass,
  AgentTransport,
  AgentPlatform,
  RiskLevel,
  DeviceJfxOperationDefinition,
  AgentCapabilityDeclaration,
  ExecutionAgentDescriptor,
  AgentDiagnosisRequest,
  AgentDiagnosisResult,
  AgentFixProposal,
  AgentExecutionRequest,
  AgentExecutionResult,
  AgentRollbackRequest,
  AgentRollbackResult,
  ExecutionAgent,
  AgentSnapshotRecord,
  IoTAgentErrorCode,
  BaseIoTAgentOptions,
} from "./types.js";

export {
  BaseIoTExecutionAgent,
  MIN_CONSENT_TOKEN_LENGTH,
  hasControlCharacters,
  assertSafeIdentifier,
  isValidIpv4Address,
  isValidIpv6Address,
  isLocalLanTargetHost,
  generateAgentId,
} from "./base-agent.js";
export type { AgentDescriptorConfig } from "./base-agent.js";

export {
  CONSENT_SECRET_MIN_BYTES,
  DEFAULT_CONSENT_TTL_MS,
  createConsentTokenIssuer,
} from "./consent.js";
export type {
  ConsentTokenIssueParams,
  ConsentTokenIssuer,
  ConsentTokenIssuerOptions,
  ConsentVerificationContext,
} from "./consent.js";

export {
  FileSnapshotStore,
  InMemorySnapshotStore,
} from "./snapshot-store.js";
export type {
  FileSnapshotStoreOptions,
  SnapshotStore,
} from "./snapshot-store.js";

export {
  isStrictPrivateLanIp,
  defaultLanHostResolver,
  formatIpForUrl,
  resolveAndPinLanHost,
} from "./lan-dns.js";
export type { LanHostResolver } from "./lan-dns.js";

export {
  NetworkSshSnmpAgent,
  NETWORK_AGENT_SUPPORTED_OPS,
  DEFAULT_COMMIT_CONFIRMED_SECONDS,
} from "./network-agent.js";
export type {
  NetworkDeviceHealth,
  NetworkConfigSnapshot,
  NetworkSshSnmpTransport,
  NetworkSshSnmpAgentOptions,
} from "./network-agent.js";

export {
  PrinterIppMdnsAgent,
  PRINTER_AGENT_SUPPORTED_OPS,
  validateLanIppUri,
} from "./printer-agent.js";
export type {
  DiscoveredPrinterSummary,
  PrinterSpoolerSnapshot,
  PrinterIppMdnsTransport,
  PrinterIppMdnsAgentOptions,
} from "./printer-agent.js";

export {
  SmartHomePairingAgent,
  SMART_HOME_AGENT_SUPPORTED_OPS,
} from "./smart-home-agent.js";
export type {
  SmartHomeLocalProtocol,
  SmartHomePairingStatus,
  SmartHomeWifiProfileSnapshot,
  SmartHomeTransport,
  SmartHomePairingAgentOptions,
} from "./smart-home-agent.js";

export {
  MobileCompanionAgent,
  MOBILE_AGENT_SUPPORTED_OPS,
  assertSafeMobileAppBundleId,
} from "./mobile-agent.js";
export type {
  MobileDeviceHealth,
  MobileNetworkProfileSnapshot,
  MobileCompanionTransport,
  MobileCompanionAgentOptions,
} from "./mobile-agent.js";
