/**
 * Shared fail-closed argument validators for the TypeScript JFX platform
 * translators (`macos.ts`, `linux.ts`, `windows.ts`) and executor (`executor.ts`).
 *
 * Enforces:
 *   - Lexical path normalization (`normalizePathForDeniedCheck`) and exact denied
 *     roots matching Rust `justfixit-jfx/src/platform/mod.rs`.
 *   - Platform-scoped `RUN_SYSTEM_TOOL` tool allowlists and per-tool safety
 *     restrictions (forbidding security-weakening or destructive flags).
 *   - Option-injection, traversal, control-char, and metacharacter rejection.
 */

import {
  expandHomePrefix,
  isDeniedPath,
  isSensitivePath,
  isSensitiveStatPath,
} from "../config/denied-paths.js";
import {
  SECURITY_POLICY_V1,
  analyzePath,
  isCriticalProcessPolicy,
  isCriticalServicePolicy,
  isForbiddenSystemdTargetPolicy,
  isSensitiveRegistryPathPolicy,
  isTransientStopExemptServicePolicy,
  isUnconditionallyCriticalServicePolicy,
  normalizeRegistryPathPolicy,
  normalizeServiceNamePolicy,
  validateMutatingRegistryTargetPolicy,
  validatePackageOperandPolicy,
  validatePackageVersionOperandPolicy,
  validateProcessNamePolicy,
  validateServiceOperandPolicy,
  validateSocketfilterfwArgsPolicy,
  validateUnixOctalModePolicy,
} from "../config/security-policy.js";

const IPV4_RE =
  /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;

/**
 * Strict RFC 4291 IPv4/IPv6 literal validator (browser-safe parity with Node `net.isIP()`).
 * Rejects multiple `::`, leading/trailing single `:`, invalid hextets, and wrong group counts.
 */
export function isIpLiteral(val: string | undefined): boolean {
  if (typeof val !== "string" || val.length === 0 || val.length > 45) {
    return false;
  }
  if (IPV4_RE.test(val)) {
    return true;
  }
  if (!val.includes(":") || val.includes(":::")) {
    return false;
  }
  if (
    (val.startsWith(":") && !val.startsWith("::")) ||
    (val.endsWith(":") && !val.endsWith("::"))
  ) {
    return false;
  }

  const doubleColonParts = val.split("::");
  if (doubleColonParts.length > 2) {
    return false;
  }

  const parseSide = (side: string, allowIpv4Tail: boolean): number | null => {
    if (side === "") {
      return 0;
    }
    const tokens = side.split(":");
    let count = 0;
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes(".")) {
        if (!IPV4_RE.test(tok)) {
          return null;
        }
        count += 2;
      } else {
        if (!IPV6_HEXTET_RE.test(tok)) {
          return null;
        }
        count += 1;
      }
    }
    return count;
  };

  if (doubleColonParts.length === 1) {
    return parseSide(doubleColonParts[0], true) === 8;
  }

  const leftCount = parseSide(doubleColonParts[0], false);
  const rightCount = parseSide(doubleColonParts[1], true);
  if (leftCount === null || rightCount === null) {
    return false;
  }
  return leftCount + rightCount < 8;
}

/** Shared translated platform command contract. */
export interface PlatformCommand {
  executable: string;
  args: string[];
  /** Optional: requires root / administrator elevation. */
  elevated?: boolean;
}

/** Supported translation target platforms. */
export type TargetPlatform = "windows" | "macos" | "linux";

/** Canonical SIP-protected path for Apple's Application Firewall CLI. */
export const CANONICAL_MACOS_SOCKETFILTERFW =
  "/usr/libexec/ApplicationFirewall/socketfilterfw";

/** Maximum length for service, process, package, or config identifiers. */
const MAX_IDENTIFIER_LEN = 128;

/** Maximum length for browser cache directory names. */
const MAX_BROWSER_NAME_LEN = 64;

/** Maximum length for config values in `MODIFY_CONFIG`. */
const MAX_CONFIG_VALUE_LEN = 1024;

/** Maximum RFC 1035 hostname length. */
const MAX_HOSTNAME_LEN = 253;

/** Minimum valid TCP/UDP port number. */
const MIN_PORT = 1;

/** Maximum valid TCP/UDP port number. */
const MAX_PORT = 65535;

/** Maximum wait duration in seconds for `WAIT` / `WAIT_FOR_PROCESS`. */
const MAX_WAIT_SECONDS = 3600;

/** Maximum allowed filesystem or registry path length (matches Linux PATH_MAX and Rust validator). */
export const MAX_PATH_LENGTH = 4096;

/** Minimum forensic retention floor for `journalctl --vacuum-time=` (7 days in seconds). */
const MIN_JOURNALCTL_VACUUM_SECONDS = 7 * 86_400;

/** Minimum forensic retention floor for `journalctl --vacuum-size=` (100 MB in bytes). */
const MIN_JOURNALCTL_VACUUM_BYTES = 100_000_000;

/** Minimum path segments (`HIVE\Sub1\Sub2`) required for `DELETE_REGISTRY`. */
export const MIN_DELETE_REGISTRY_SEGMENTS = 3;

/** Maximum expanded argv length for `RUN_SYSTEM_TOOL`. */
const MAX_SYSTEM_TOOL_ARGS = 16;

/** Shell metacharacters forbidden in config values. */
const SHELL_METACHARS = /[\0\r\n;|&`$()<>'"\\{}!*?^%]/;

/** Shell metacharacters forbidden in `RUN_SYSTEM_TOOL` arguments. */
const SYSTEM_TOOL_BAD_CHARS = /[\0\r\n;|&`$()<>]/;

/** Platform-scoped `RUN_SYSTEM_TOOL` allowlists (subsets of `WHITELISTED_SYSTEM_TOOLS`). */
const PLATFORM_SYSTEM_TOOLS: Record<TargetPlatform, ReadonlySet<string>> = {
  windows: new Set([
    "sfc",
    "dism",
    "chkdsk",
    "chkntfs",
    "diskcleanup",
    "ipconfig",
    "netsh",
    "mpcmdrun",
    "officeclicktorun",
    // Reconciled with PR #36 `WHITELISTED_SYSTEM_TOOLS` and Rust `operations.rs`.
    "cleanmgr",
    "wsreset",
  ]),
  macos: new Set([
    "dscacheutil",
    "tmutil",
    "diskutil",
    "sw_vers",
    "system_profiler",
    "mdutil",
    "softwareupdate",
    "networksetup",
    "spctl",
    "purge",
    "nvram",
    "pmset",
    "socketfilterfw",
    "systemsetup",
    "sntp",
    "fdesetup",
    "defaults",
  ]),
  linux: new Set(["systemctl", "journalctl", "lsblk", "uname"]),
};

/**
 * Every canonical `RUN_SYSTEM_TOOL` name that has an explicit argv policy in
 * `validateSystemToolArgs`. `executor.ts` routes these through the same
 * policy; a tool missing from the switch now fails closed (no `default: break`).
 */
export const SYSTEM_TOOLS_WITH_ARGV_POLICY: ReadonlySet<string> = new Set([
  ...PLATFORM_SYSTEM_TOOLS.windows,
  ...PLATFORM_SYSTEM_TOOLS.macos,
  ...PLATFORM_SYSTEM_TOOLS.linux,
]);

/** Options for `validateSystemToolArgs`. */
export interface SystemToolArgPolicyOptions {
  /**
   * When `true`, additionally accept the exact argv shapes emitted by typed
   * translator ops (`RESET_NETWORK_ADAPTER` disable phase, `SET_DNS_SERVER`).
   * Only `executor.ts` sets this (it cannot tell a typed op from a
   * `RUN_SYSTEM_TOOL`); translator `RUN_SYSTEM_TOOL` paths keep the strict default.
   */
  allowTypedOpShapes?: boolean;
}

/**
 * Vetted macOS `defaults` write/delete/read `(domain, key)` pairs matching Rust
 * `command_whitelist.rs::is_allowed_macos_ui_defaults_pair` 1:1.
 */
function isAllowedMacosUiDefaultsPair(domain: string, key: string): boolean {
  return (
    (domain === "com.apple.universalaccess" &&
      (key === "reduceTransparency" || key === "reduceMotion")) ||
    (domain === "NSGlobalDomain" && key === "NSAutomaticWindowAnimationsEnabled") ||
    (domain === "com.apple.dock" && key === "expose-animation-duration")
  );
}

/** Vetted public NTP servers matching Rust `command_whitelist.rs::ALLOWED_NTP_SERVERS`. */
const VETTED_NTP_HOSTS = new Set([
  "time.apple.com",
  "time.euro.apple.com",
  "time.asia.apple.com",
  "time.windows.com",
  "time.cloudflare.com",
  "time.google.com",
  "pool.ntp.org",
]);

/** Allowed single-flag read-only `systemsetup` queries matching Rust `command_whitelist.rs`. */
const MACOS_ALLOWED_SYSTEMSETUP_GETTERS = new Set([
  "-getusingnetworktime",
  "-getnetworktimeserver",
  "-gettimezone",
]);

/** Read-only `networksetup` flags taking no operand. */
const MACOS_NETWORKSETUP_NOARG_FLAGS = new Set(["-listallnetworkservices", "-listallhardwareports"]);

/** `networksetup` flags taking exactly one service/device operand. */
const MACOS_NETWORKSETUP_ONEARG_FLAGS = new Set([
  "-getdnsservers",
  "-getinfo",
  "-getnetworkserviceenabled",
  "-getairportpower",
  "-getairportnetwork",
  "-getwebproxy",
  "-getsecurewebproxy",
  "-setdhcp",
  "-setv6automatic",
]);

/** Maximum DNS resolvers accepted by `networksetup -setdnsservers`. */
const MAX_NETWORKSETUP_DNS_SERVERS = 4;

/** Read-only `netsh` nouns allowed after `interface ip show`. */
const NETSH_IP_SHOW_NOUNS = new Set(["config", "addresses", "dnsservers", "interfaces"]);

/** Read-only `netsh wlan show` nouns. */
const NETSH_WLAN_SHOW_NOUNS = new Set(["interfaces", "profiles", "networks", "drivers"]);

/** `netsh advfirewall` profile selectors. */
const NETSH_FIREWALL_PROFILES = new Set([
  "allprofiles",
  "currentprofile",
  "domainprofile",
  "privateprofile",
  "publicprofile",
]);

/** Exact `dism /Online /Cleanup-Image <action>` actions (no `/Source`, `/LogPath`, packages, features). */
const DISM_CLEANUP_IMAGE_ACTIONS = new Set([
  "/restorehealth",
  "/scanhealth",
  "/checkhealth",
  "/startcomponentcleanup",
  "/analyzecomponentstore",
]);

/** Single-switch `ipconfig` repair/inspection actions. */
const IPCONFIG_ALLOWED_SWITCHES = new Set([
  "/flushdns",
  "/release",
  "/renew",
  "/registerdns",
  "/all",
  "/displaydns",
]);

/** Optional run-mode switches for `cleanmgr` / legacy `diskcleanup` after `/d <drive>:`. */
const CLEANMGR_MODE_SWITCH_RE = /^\/(?:sagerun:\d{1,4}|verylowdisk|lowdisk|autoclean)$/;

/** `sw_vers` single-key query flags. */
const SW_VERS_FLAGS = new Set(["-productname", "-productversion", "-productversionextra", "-buildversion"]);

/** `uname` single-flag queries. */
const UNAME_FLAGS = new Set(["-a", "-s", "-r", "-v", "-m", "-n", "-o", "-p"]);

/** Read-only `lsblk` flags (no device paths, no column expressions). */
const LSBLK_FLAGS = new Set(["-f", "-l", "-a", "-b", "-d", "-p", "-j", "--json"]);

/** `diskutil` target operand: `/`, `diskN[sM]`, `/dev/diskN[sM]`, or `/Volumes/<name>`. */
function isAllowedDiskutilTarget(val: string): boolean {
  if (val === "/") return true;
  if (/^(?:\/dev\/)?disk\d+(?:s\d+)*$/.test(val)) return true;
  return /^\/Volumes\/[A-Za-z0-9 ._-]{1,64}$/.test(val) && !val.includes("..");
}

/** Validates a service/device operand for `networksetup` / `netsh` (rejects flags). */
function isSafeNetworkOperand(val: string | undefined): boolean {
  if (typeof val !== "string") return false;
  try {
    validateAdapterName(val);
    return true;
  } catch {
    return false;
  }
}

/**
 * Unconditionally security-critical OS and endpoint-protection services that
 * must never be stopped or disabled (`STOP_SERVICE`, `DISABLE_SERVICE`,
 * `RESTART_SERVICE`, `systemctl stop/disable/restart`).
 */
export const UNCONDITIONALLY_CRITICAL_SERVICES: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.services.criticalServices.filter(
    (svc) => !SECURITY_POLICY_V1.services.transientStopExemptServices.includes(svc),
  ),
);

/**
 * Windows Cryptographic Services (`cryptsvc`): unconditionally blocked for
 * `DISABLE_SERVICE` and `RESTART_SERVICE`, and blocked for `STOP_SERVICE`
 * unless paired with a matching `START_SERVICE` in both execution and rollback.
 */
export const CRYPTSVC_SERVICE = "cryptsvc";

/** Complete set of security-critical services (unconditional + transient-stop-exempt). */
export const CRITICAL_SERVICES: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.services.criticalServices,
);

/**
 * Security-critical OS and endpoint-protection processes that must never be
 * terminated via `KILL_PROCESS` or `STOP_PROCESS`. Matched case-insensitively
 * with or without `.exe`.
 */
export const CRITICAL_PROCESSES: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.processes.criticalProcesses,
);

/**
 * Persistence and security-critical Windows registry key/value patterns blocked
 * for `SET_REGISTRY` and `DELETE_REGISTRY` (case-insensitive segment match).
 */
export const BLOCKED_MUTATING_REGISTRY_PATTERNS: readonly string[] =
  SECURITY_POLICY_V1.registry.mutatingDeniedPatterns;

/** Normalizes a service name for critical-service denylist checks. */
export function normalizeServiceNameForPolicy(name: string): string {
  return normalizeServiceNamePolicy(name);
}

/** Returns true if `name` is an unconditionally blocked critical service. */
export function isUnconditionallyCriticalService(name: string): boolean {
  return isUnconditionallyCriticalServicePolicy(name);
}

/** Returns true if `name` refers to Windows `cryptsvc`. */
export function isCryptsvcService(name: string): boolean {
  return normalizeServiceNamePolicy(name) === CRYPTSVC_SERVICE;
}

/** Returns true if `name` is eligible for transient paired `STOP_SERVICE` + `START_SERVICE`. */
export function isTransientStopExemptService(name: string): boolean {
  return isTransientStopExemptServicePolicy(name);
}

/** Returns true if `name` is any security-critical service (unconditional or transient-stop-exempt). */
export function isCriticalService(name: string): boolean {
  return isCriticalServicePolicy(name);
}

/** Returns true if `name` is a security-critical OS or endpoint-protection process. */
export function isCriticalProcess(name: string): boolean {
  return isCriticalProcessPolicy(name);
}

/**
 * Returns true if `unit` is a forbidden systemd target, slice, shutdown unit,
 * or `debug-shell`, which must never be mutated via `systemctl` or typed service ops.
 */
export function isBlockedSystemdTargetUnit(unit: string): boolean {
  return isForbiddenSystemdTargetPolicy(unit);
}

/**
 * Returns true if a Windows registry key path (or combined `keyPath\\valueName`)
 * targets a persistence or security-critical subtree blocked for mutation.
 */
export function isBlockedMutatingRegistryKey(
  regPath: string,
  valueName?: string,
  writeValue?: string,
): boolean {
  try {
    validateMutatingRegistryTargetPolicy(regPath, {
      valueName,
      writeValue,
      isDelete: false,
    });
    return false;
  } catch {
    return true;
  }
}

/**
 * Validates that a filesystem or registry path contains only ASCII characters
 * (prevents Unicode homoglyph bypasses such as Cyrillic `е` in `/еtc/passwd`).
 *
 * @param val - Raw path string.
 * @throws {Error} If any code unit is non-ASCII (`> 0x7f`).
 */
export function validatePathAscii(val: string): void {
  for (let i = 0; i < val.length; i++) {
    if (val.charCodeAt(i) > 0x7f) {
      throw new Error(`Path contains non-ASCII characters (potential homoglyph): "${val}"`);
    }
  }
}

/**
 * Validates that a path does not exceed `MAX_PATH_LENGTH` (`4096` characters).
 *
 * @param val - Raw path string.
 * @throws {Error} If length exceeds `MAX_PATH_LENGTH`.
 */
export function validatePathLength(val: string): void {
  if (val.length > MAX_PATH_LENGTH) {
    throw new Error(`Path exceeds maximum length of ${MAX_PATH_LENGTH} characters`);
  }
}

/**
 * Parses a `journalctl --vacuum-time=` duration value into seconds and returns
 * `null` if malformed. Enforces an explicit unit suffix matching systemd
 * time-span units.
 */
function parseJournalctlVacuumSeconds(raw: string): number | null {
  const match = /^(\d+)(s|m|min|h|d|day|days|w|week|weeks|month|months|y|year|years)$/.exec(raw);
  if (!match) {
    return null;
  }
  const amount = Number(match[1]);
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return null;
  }
  const unit = match[2];
  let multiplier: number;
  switch (unit) {
    case "s":
      multiplier = 1;
      break;
    case "m":
    case "min":
      multiplier = 60;
      break;
    case "h":
      multiplier = 3600;
      break;
    case "d":
    case "day":
    case "days":
      multiplier = 86_400;
      break;
    case "w":
    case "week":
    case "weeks":
      multiplier = 7 * 86_400;
      break;
    case "month":
    case "months":
      multiplier = 30 * 86_400;
      break;
    case "y":
    case "year":
    case "years":
      multiplier = 365 * 86_400;
      break;
    default:
      return null;
  }
  return amount * multiplier;
}

/**
 * Parses a `journalctl --vacuum-size=` byte limit value and returns `null` if
 * malformed. Uses conservative base-1000 multipliers so `100M` == `100_000_000`.
 */
function parseJournalctlVacuumBytes(raw: string): number | null {
  const match = /^(\d+(?:\.\d{1,3})?)(b|k|m|g|t)$/.exec(raw);
  if (!match) {
    return null;
  }
  const amount = Number(match[1]);
  if (!Number.isFinite(amount) || amount <= 0) {
    return null;
  }
  const multipliers: Record<string, number> = {
    b: 1,
    k: 1_000,
    m: 1_000_000,
    g: 1_000_000_000,
    t: 1_000_000_000_000,
  };
  return amount * multipliers[match[2]];
}

/** Returns true if a string contains any ASCII control character (`< 0x20` or `0x7f`). */
export function hasControlChar(val: string): boolean {
  for (let i = 0; i < val.length; i++) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether an already lexically normalized path targets an exact denied
 * root, bare Windows drive root, or sensitive path.
 *
 * @param rawPath - Raw path operand.
 * @returns `true` if mutating or accessing this path is forbidden.
 */
export function isDeniedOrSensitivePath(rawPath: string): boolean {
  return isDeniedPath(rawPath) || isSensitivePath(rawPath);
}

/** Validates a process name operand (rejects regex metacharacters and bare/trailing `.`). */
export function validateProcessName(val: string | undefined): string {
  if (typeof val !== "string") {
    throw new Error('Invalid process name: ""');
  }
  return validateProcessNamePolicy(val);
}

/** Validates a typed `*_SERVICE` operand (rejects `--*` flags, URLs, `./*`, slashes). */
export function validateServiceOperand(val: string | undefined): string {
  if (typeof val !== "string") {
    throw new Error('Invalid service name: ""');
  }
  return validateServiceOperandPolicy(val);
}

/** Validates a typed `*_PACKAGE` operand (rejects `--*` flags, URLs, `./*`, slashes). */
export function validatePackageOperand(val: string | undefined): string {
  if (typeof val !== "string") {
    throw new Error('Invalid package name: ""');
  }
  return validatePackageOperandPolicy(val);
}

/** Validates an optional package version operand. */
export function validatePackageVersionOperand(val: string | undefined): string {
  if (typeof val !== "string") {
    throw new Error('Invalid package version: ""');
  }
  return validatePackageVersionOperandPolicy(val);
}

/** Validates a strict Unix octal permission mode (`0000..=0777`). */
export function validateUnixOctalMode(val: string | undefined): number {
  if (typeof val !== "string") {
    throw new Error('Invalid Unix octal permission mode: ""');
  }
  return validateUnixOctalModePolicy(val);
}

/**
 * Validates a service, process, package, or permission mode identifier.
 *
 * @param val - Raw operand from parsed JFX operation.
 * @param label - Human-readable operand name for error diagnostics.
 * @returns The validated identifier string.
 * @throws {Error} If empty, too long, starts with `-`, contains `..`, or uses disallowed chars.
 */
export function validateIdentifier(val: string | undefined, label: string): string {
  if (
    typeof val !== "string" ||
    val.length === 0 ||
    val.length > MAX_IDENTIFIER_LEN ||
    val.startsWith("-") ||
    val.includes("..") ||
    !/^[A-Za-z0-9._:@+-]+$/.test(val)
  ) {
    throw new Error(`Invalid ${label}: "${val ?? ""}"`);
  }
  return val;
}

/**
 * Validates a network adapter name (allows internal spaces such as `Wi-Fi` or
 * `Ethernet 2`, but rejects leading/trailing whitespace and option flags).
 *
 * @param val - Raw adapter operand.
 * @returns The validated adapter name.
 * @throws {Error} If blank, has leading/trailing whitespace, starts with `-`, or uses disallowed chars.
 */
export function validateAdapterName(val: string | undefined): string {
  if (
    typeof val !== "string" ||
    val.length === 0 ||
    val.trim() !== val ||
    val.length > MAX_IDENTIFIER_LEN ||
    val.startsWith("-") ||
    val.includes("..") ||
    !/^[A-Za-z0-9._ -]+$/.test(val)
  ) {
    throw new Error(`Invalid network adapter name: "${val ?? ""}"`);
  }
  return val;
}

/**
 * Validates a browser name for `CLEAR_BROWSER_CACHE` (no traversal, hidden dirs,
 * leading/trailing whitespace, path separators, globs, or metacharacters).
 *
 * @param val - Raw browser operand.
 * @returns The validated browser name.
 * @throws {Error} If invalid or unsafe.
 */
export function validateBrowserName(val: string | undefined): string {
  if (
    typeof val !== "string" ||
    val.length === 0 ||
    val.trim() !== val ||
    val.length > MAX_BROWSER_NAME_LEN ||
    val.startsWith("-") ||
    val.startsWith(".") ||
    val.includes("..") ||
    !/^[A-Za-z0-9._ -]+$/.test(val)
  ) {
    throw new Error(`Invalid browser name: "${val ?? ""}"`);
  }
  return val;
}

/**
 * Validates a read-only filesystem path argument (blocks option injection and
 * control bytes while allowing read-only probes such as `/` or `/Library/...`).
 *
 * @param val - Raw path operand.
 * @returns The validated path string.
 * @throws {Error} If empty, starts with `-`, or contains control characters.
 */
export function validateReadonlyPathArg(val: string | undefined): string {
  if (typeof val !== "string" || val.length === 0 || val.startsWith("-") || hasControlChar(val)) {
    throw new Error(`Invalid path argument: "${val ?? ""}"`);
  }
  validatePathLength(val);
  validatePathAscii(val);
  const analysis = analyzePath(val);
  if (analysis.syntaxError !== null) {
    throw new Error(analysis.syntaxError);
  }
  if (analysis.isUnc) {
    throw new Error(`UNC paths are not allowed: "${val}"`);
  }
  if (isSensitiveStatPath(val)) {
    throw new Error(`Denied sensitive path: "${val}"`);
  }
  const expanded = expandHomePrefix(val);
  validatePathLength(expanded);
  validatePathAscii(expanded);
  return expanded;
}

/**
 * Validates a mutating filesystem path argument: expands `~` / `$HOME` first,
 * rejects Win32 device prefixes, traversal `..`, Windows 8.3 short names,
 * ADS, non-C drives, UNC, sensitive `%ENV%`, lexically normalized denied
 * roots, and sensitive paths (including home-relative credential entries).
 *
 * @param val - Raw mutating path operand.
 * @returns The validated, home-expanded path string ready for `execFile()` argv.
 * @throws {Error} If invalid, traverses via `..`, or targets a denied/sensitive path.
 */
export function validatePathArg(val: string | undefined): string {
  if (typeof val !== "string" || val.length === 0 || val.startsWith("-") || hasControlChar(val)) {
    throw new Error(`Invalid path argument: "${val ?? ""}"`);
  }
  validatePathLength(val);
  validatePathAscii(val);
  const analysis = analyzePath(val);
  if (analysis.syntaxError !== null) {
    throw new Error(analysis.syntaxError);
  }
  if (analysis.isUnc) {
    throw new Error(`UNC paths are not allowed: "${val}"`);
  }
  if (analysis.isNonCDrive) {
    throw new Error(`Non-C: Windows drive letters are not allowed: "${val}"`);
  }
  if (analysis.isBareDriveRoot) {
    throw new Error(`Bare Windows drive root is not allowed: "${val}"`);
  }
  if (analysis.hasSystemEnvPrefix || analysis.isBareProfileEnv) {
    throw new Error(`Blocked sensitive unexpanded Windows environment prefix in "${val}"`);
  }
  const expanded = expandHomePrefix(val);
  validatePathLength(expanded);
  validatePathAscii(expanded);
  if (isDeniedOrSensitivePath(val) || isDeniedOrSensitivePath(expanded)) {
    throw new Error(`Denied path: "${expanded}"`);
  }
  return expanded;
}

/**
 * Validates a mutating Windows path passed to Windows CLI tools such as
 * `icacls.exe`, where a leading `/` is parsed as an option switch (e.g. `/reset`).
 *
 * @param val - Raw Windows path operand.
 * @returns The validated path string.
 * @throws {Error} If invalid, starts with `/`, traverses via `..`, or targets a denied path.
 */
export function validateWindowsCliPathArg(val: string | undefined): string {
  const path = validatePathArg(val);
  if (path.startsWith("/")) {
    throw new Error(`Invalid Windows CLI path (leading '/' rejected): "${path}"`);
  }
  return path;
}

/**
 * Validates a configuration key or Windows registry value name (no leading `-`,
 * `..`, or path separators).
 *
 * @param val - Raw key operand.
 * @returns The validated key string.
 * @throws {Error} If empty, too long, starts with `-`, contains `..`, or uses disallowed chars.
 */
export function validateConfigKey(val: string | undefined): string {
  if (
    typeof val !== "string" ||
    val.length === 0 ||
    val.length > MAX_IDENTIFIER_LEN ||
    val.startsWith("-") ||
    val.includes("..") ||
    !/^[A-Za-z0-9_.-]+$/.test(val)
  ) {
    throw new Error(`Invalid config key: "${val ?? ""}"`);
  }
  return val;
}

/**
 * Validates a configuration value for `MODIFY_CONFIG` (printable ASCII without
 * shell/quote metacharacters).
 *
 * @param val - Raw config value operand.
 * @returns The validated value string.
 * @throws {Error} If too long, non-ASCII, or contains control/shell metacharacters.
 */
export function validateConfigValue(val: string | undefined): string {
  if (
    typeof val !== "string" ||
    val.length > MAX_CONFIG_VALUE_LEN ||
    !/^[\x20-\x7e]*$/.test(val) ||
    SHELL_METACHARS.test(val)
  ) {
    throw new Error(`Unsafe config value: "${val ?? ""}"`);
  }
  return val;
}

/**
 * Parses and validates `MODIFY_CONFIG` arguments into a normalized native argv
 * tuple that explicitly preserves the action verb (`set`, `delete`, or `remove`).
 *
 * Supported forms:
 *   - `MODIFY_CONFIG <path> <key> <value>` (implicit `"set"`)
 *   - `MODIFY_CONFIG <path> set <key> <value>`
 *   - `MODIFY_CONFIG <path> delete|remove <key>`
 *
 * @param rawArgs - Parsed JFX operation arguments.
 * @returns Native argv array `["modify-config", action, path, key, ...optionalValue]`.
 * @throws {Error} If action verb or argument count is invalid.
 */
export function buildModifyConfigArgs(rawArgs: readonly string[]): string[] {
  const path = validatePathArg(rawArgs[0]);
  if (rawArgs.length === 3) {
    const maybeAction = rawArgs[1].toLowerCase();
    if (maybeAction === "delete" || maybeAction === "remove") {
      const key = validateConfigKey(rawArgs[2]);
      return ["modify-config", maybeAction, path, key];
    }
    if (maybeAction === "set") {
      throw new Error("MODIFY_CONFIG 'set' requires both key and value arguments");
    }
    const key = validateConfigKey(rawArgs[1]);
    const value = validateConfigValue(rawArgs[2]);
    return ["modify-config", "set", path, key, value];
  }
  if (rawArgs.length === 4) {
    const action = rawArgs[1].toLowerCase();
    if (action !== "set") {
      throw new Error(`Invalid MODIFY_CONFIG action for 4 arguments: "${rawArgs[1]}"`);
    }
    const key = validateConfigKey(rawArgs[2]);
    const value = validateConfigValue(rawArgs[3]);
    return ["modify-config", "set", path, key, value];
  }
  throw new Error(`Invalid MODIFY_CONFIG argument count: ${rawArgs.length}`);
}

/**
 * Validates a hostname or IP address for `CHECK_NETWORK` / `CHECK_DNS`.
 *
 * @param val - Raw hostname or IP operand.
 * @param label - Human-readable label for diagnostics.
 * @returns The validated hostname or IP string.
 * @throws {Error} If empty, malformed, or starts/ends with disallowed characters.
 */
export function validateHostnameOrIp(val: string | undefined, label: string): string {
  if (
    typeof val !== "string" ||
    val.length === 0 ||
    val.length > MAX_HOSTNAME_LEN ||
    val.startsWith("-") ||
    val.startsWith("+") ||
    val.startsWith("@") ||
    val.startsWith(".") ||
    val.endsWith(".") ||
    val.endsWith("-") ||
    hasControlChar(val)
  ) {
    throw new Error(`Invalid ${label}: "${val ?? ""}"`);
  }
  if (isIpLiteral(val)) {
    return val;
  }
  if (!/^[A-Za-z0-9.-]+$/.test(val) || val.includes("..")) {
    throw new Error(`Invalid ${label}: "${val}"`);
  }
  return val;
}

/**
 * Validates a DNS server address for `SET_DNS_SERVER` (IPv4/IPv6, or `"empty"`
 * on macOS to reset to DHCP).
 *
 * @param val - Raw DNS server operand.
 * @param allowEmptyKeyword - Whether macOS `"empty"` keyword is accepted.
 * @returns The validated DNS server string.
 * @throws {Error} If not a valid IP address (or `"empty"` when allowed).
 */
export function validateDnsServer(val: string | undefined, allowEmptyKeyword: boolean): string {
  if (typeof val !== "string" || val.length === 0) {
    throw new Error(`Invalid DNS server IP: "${val ?? ""}"`);
  }
  if (allowEmptyKeyword && val.toLowerCase() === "empty") {
    return "empty";
  }
  if (!isIpLiteral(val)) {
    throw new Error(`Invalid DNS server IP: "${val}"`);
  }
  return val;
}

/**
 * Validates a TCP/UDP port number (`MIN_PORT..=MAX_PORT`).
 *
 * @param val - Raw port string.
 * @returns Canonical decimal port string.
 * @throws {Error} If not an integer in `1..=65535`.
 */
export function validatePort(val: string | undefined): string {
  if (typeof val !== "string" || !/^\d{1,5}$/.test(val)) {
    throw new Error(`Invalid port number: "${val ?? ""}"`);
  }
  const num = Number(val);
  if (!Number.isInteger(num) || num < MIN_PORT || num > MAX_PORT) {
    throw new Error(`Invalid port number: "${val}"`);
  }
  return String(num);
}

/**
 * Validates a wait duration in seconds (`0..=MAX_WAIT_SECONDS`).
 *
 * @param val - Raw seconds string.
 * @returns Canonical integer seconds string.
 * @throws {Error} If not an integer in `0..=3600`.
 */
export function validateSeconds(val: string | undefined): string {
  if (typeof val !== "string" || !/^\d{1,4}$/.test(val)) {
    throw new Error(`Invalid seconds duration: "${val ?? ""}"`);
  }
  const num = Number(val);
  if (!Number.isInteger(num) || num < 0 || num > MAX_WAIT_SECONDS) {
    throw new Error(`Invalid seconds duration: "${val}"`);
  }
  return String(num);
}

/**
 * Validates a Windows registry path: requires a recognized hive prefix followed
 * by a non-empty subkey path, rejects control characters, leading `-`, `..`,
 * and sensitive security hives (`HKLM\SAM`, `HKLM\SECURITY`).
 *
 * @param val - Raw registry path operand.
 * @returns The validated registry path.
 * @throws {Error} If missing a valid hive/subkey or targets a sensitive hive.
 */
export function validateWindowsRegistryPath(val: string | undefined): string {
  if (typeof val !== "string" || val.length === 0 || val.trim() !== val || val.startsWith("-")) {
    throw new Error(`Invalid Windows registry path: "${val ?? ""}"`);
  }
  try {
    normalizeRegistryPathPolicy(val);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid Windows registry path (${msg}): "${val}"`, { cause: err });
  }
  if (isSensitiveRegistryPathPolicy(val)) {
    throw new Error(`Denied sensitive Windows registry hive: "${val}"`);
  }
  return val;
}

/**
 * Validates a mutating Windows registry path (`SET_REGISTRY` / `DELETE_REGISTRY`).
 *
 * Enforces base hive/syntax/ASCII/length checks, `ControlSet001..999` normalization,
 * blocks persistence and security-critical keys, enforces minimum segments (`>= 3`
 * default, `>= 4` for `HKLM\\SOFTWARE\\*` & `HKLM\\SYSTEM\\*`), and blocks deleting
 * ancestors of protected subtrees.
 */
export function validateMutatingWindowsRegistryPath(
  val: string | undefined,
  options: { isDelete?: boolean; valueName?: string; writeValue?: string } = {},
): string {
  const validated = validateWindowsRegistryPath(val);
  validateMutatingRegistryTargetPolicy(validated, options);
  return validated;
}

/**
 * Returns `true` when a validated Windows registry path targets a machine-wide
 * hive (`HKLM`, `HKCR`, `HKU`, `HKCC`), requiring administrator elevation.
 * Only `HKCU` / `HKEY_CURRENT_USER` runs unelevated.
 *
 * @param keyPath - Validated Windows registry path.
 * @returns `true` if administrator elevation is required.
 */
export function isWindowsMachineRegistryHive(keyPath: string): boolean {
  const upper = keyPath.toUpperCase();
  return !(upper.startsWith("HKCU\\") || upper.startsWith("HKEY_CURRENT_USER\\"));
}

/**
 * Validates a `RUN_SYSTEM_TOOL` tool name against the target platform's scoped
 * allowlist (`PLATFORM_SYSTEM_TOOLS[platform]`).
 *
 * Rejects path separators, traversal, whitespace, control characters, and tools
 * not permitted on `platform`.
 *
 * @param tool - Raw tool name from parsed JFX op.
 * @param platform - Target execution platform.
 * @returns The canonical lowercase whitelisted tool name.
 * @throws {Error} If the tool is disallowed on `platform` or malformed.
 */
export function validateSystemTool(tool: string | undefined, platform: TargetPlatform): string {
  if (
    typeof tool !== "string" ||
    tool.length === 0 ||
    tool.includes("/") ||
    tool.includes("\\") ||
    tool.includes("..") ||
    /\s/.test(tool) ||
    hasControlChar(tool)
  ) {
    throw new Error(`Disallowed system tool: "${tool ?? ""}"`);
  }
  const normalized = tool.toLowerCase().replace(/\.exe$/, "");
  if (!PLATFORM_SYSTEM_TOOLS[platform].has(normalized)) {
    throw new Error(`Disallowed system tool for ${platform}: "${tool}"`);
  }
  return normalized;
}

/**
 * Expands bundled whitespace-separated flags when a fixture passes all flags
 * inside a single quoted second argument (e.g. `RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image /RestoreHealth'`),
 * and enforces `MAX_SYSTEM_TOOL_ARGS` across all input forms.
 *
 * @param rawArgs - Raw args after the tool name.
 * @returns Normalized argv array.
 * @throws {Error} If expanded argv exceeds `MAX_SYSTEM_TOOL_ARGS`.
 */
export function expandSystemToolArgs(rawArgs: readonly string[]): string[] {
  let result: string[];
  if (rawArgs.length === 1) {
    const single = rawArgs[0].trim();
    if (single.length === 0) return [];
    result = /\s/.test(single) ? single.split(/\s+/) : [single];
  } else {
    result = rawArgs.filter((a) => a.length > 0);
  }
  if (result.length > MAX_SYSTEM_TOOL_ARGS) {
    throw new Error(`RUN_SYSTEM_TOOL accepts at most ${MAX_SYSTEM_TOOL_ARGS} arguments`);
  }
  return result;
}

/**
 * Enforces fail-closed per-tool argument security policies (mirroring Rust
 * `command_whitelist.rs`), blocking destructive or security-weakening switches
 * in `RUN_SYSTEM_TOOL` and `executor.ts`.
 *
 * @param canonical - Canonical lowercase tool name (without `.exe`).
 * @param args - Expanded argv list.
 * @throws {Error} If any argument contains unsafe chars or violates tool policy.
 */
export function validateSystemToolArgs(
  canonical: string,
  args: readonly string[],
  options: SystemToolArgPolicyOptions = {},
): void {
  const allowTypedOpShapes = options.allowTypedOpShapes === true;
  for (const arg of args) {
    if (hasControlChar(arg) || SYSTEM_TOOL_BAD_CHARS.test(arg)) {
      throw new Error(`Unsafe character in system tool argument: "${arg}"`);
    }
  }

  const lowerArgs = args.map((a) => a.toLowerCase());
  const first = lowerArgs[0] ?? "";

  switch (canonical) {
    case "diskutil": {
      // Exact allowlist matching Rust `command_whitelist.rs`.
      const allowed = ["list", "info", "verifyvolume", "repairvolume", "verifydisk", "repairdisk"];
      if (!allowed.includes(first)) {
        throw new Error(`Blocked non-allowlisted diskutil subcommand: "${args[0] ?? ""}"`);
      }
      // Pin trailing args: `list` takes at most one filter/target; every other
      // subcommand takes exactly one vetted target (no extra flags or operands).
      const target = args[1];
      const okTrailing =
        first === "list"
          ? args.length === 1 ||
            (args.length === 2 &&
              (["internal", "external", "physical", "virtual"].includes(lowerArgs[1]) ||
                isAllowedDiskutilTarget(target)))
          : args.length === 2 && isAllowedDiskutilTarget(target);
      if (!okTrailing) {
        throw new Error(`Blocked non-allowlisted diskutil arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "spctl": {
      // Exact allowlist matching Rust `command_whitelist.rs`.
      if (first === "--status" || first === "--master-enable") {
        if (args.length !== 1) {
          throw new Error(`Blocked extra arguments for spctl ${args[0]}`);
        }
        break;
      }
      if (first === "--assess") {
        for (const arg of lowerArgs.slice(1)) {
          if (
            arg.startsWith("-") &&
            !["-v", "--verbose", "-t", "--type", "--raw"].includes(arg) &&
            !arg.startsWith("--type=")
          ) {
            throw new Error(`Blocked non-allowlisted spctl --assess flag: "${arg}"`);
          }
        }
        break;
      }
      throw new Error(`Blocked non-allowlisted spctl flag: "${args[0] ?? ""}"`);
    }
    case "socketfilterfw": {
      validateSocketfilterfwArgsPolicy(args);
      break;
    }
    case "fdesetup": {
      if (!(lowerArgs.length === 1 && (first === "status" || first === "isactive"))) {
        throw new Error(`Blocked non-read-only fdesetup arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "defaults": {
      // Exact 1:1 parity with Rust `command_whitelist.rs` (4 vetted macOS UI keys + `read com.apple.finder`).
      let allowed = false;
      if (args.length === 2 && args[0] === "read" && args[1] === "com.apple.finder") {
        allowed = true;
      } else if (
        args.length === 3 &&
        (args[0] === "read" || args[0] === "delete") &&
        isAllowedMacosUiDefaultsPair(args[1], args[2])
      ) {
        allowed = true;
      } else if (
        args.length === 5 &&
        args[0] === "write" &&
        args[3] === "-bool" &&
        (args[4] === "true" || args[4] === "false") &&
        ((args[1] === "com.apple.universalaccess" &&
          (args[2] === "reduceTransparency" || args[2] === "reduceMotion")) ||
          (args[1] === "NSGlobalDomain" && args[2] === "NSAutomaticWindowAnimationsEnabled"))
      ) {
        allowed = true;
      } else if (
        args.length === 5 &&
        args[0] === "write" &&
        args[1] === "com.apple.dock" &&
        args[2] === "expose-animation-duration" &&
        args[3] === "-float"
      ) {
        const val = args[4];
        const parsed = Number(val);
        allowed =
          val.length > 0 &&
          val.length <= 8 &&
          /^[0-9.]+$/.test(val) &&
          Number.isFinite(parsed) &&
          parsed >= 0 &&
          parsed <= 2;
      }
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted defaults arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "tmutil": {
      // Exact subcommand + pinned trailing-argument policy matching Rust `command_whitelist.rs`
      // (forbids `thinlocalsnapshots`, `delete`, `deletelocalsnapshots`, `disable`, arbitrary flags).
      if (first === "status" || first === "localsnapshot" || first === "stopbackup") {
        if (args.length !== 1) {
          throw new Error(`Blocked extra arguments for tmutil ${args[0]}: "${args.join(" ")}"`);
        }
        break;
      }
      if (first === "listlocalsnapshots") {
        const ok =
          args.length === 1 ||
          (args.length === 2 &&
            (args[1] === "/" ||
              (/^\/Volumes\/[A-Za-z0-9 ._-]{1,64}$/.test(args[1]) && !args[1].includes(".."))));
        if (!ok) {
          throw new Error(`Blocked non-allowlisted tmutil listlocalsnapshots arguments: "${args.join(" ")}"`);
        }
        break;
      }
      if (first === "startbackup") {
        const allowedFlags = new Set(["--auto", "--block", "--rotation"]);
        const seen = new Set<string>();
        for (const flag of lowerArgs.slice(1)) {
          if (!allowedFlags.has(flag) || seen.has(flag)) {
            throw new Error(`Blocked non-allowlisted tmutil startbackup flag: "${flag}"`);
          }
          seen.add(flag);
        }
        break;
      }
      throw new Error(`Blocked non-allowlisted tmutil subcommand: "${args[0] ?? ""}"`);
    }
    case "nvram": {
      // Exact allowlist matching Rust `command_whitelist.rs`: read-only inspection only.
      if (args.length === 0 || !args.every((a) => ["-p", "-x", "-xp", "-px"].includes(a))) {
        throw new Error(`Blocked non-read-only nvram arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "mdutil": {
      if (args.length === 0) {
        throw new Error("mdutil requires an explicit safe flag (-s, -E, -i on|off)");
      }
      let idx = 0;
      while (idx < args.length) {
        const cur = lowerArgs[idx];
        if (cur === "-i") {
          const next = lowerArgs[idx + 1];
          if (next !== "on" && next !== "off") {
            throw new Error("mdutil -i requires an explicit 'on' or 'off' value");
          }
          idx += 2;
          continue;
        }
        if (cur.startsWith("-") && !["-s", "-e", "-a"].includes(cur)) {
          throw new Error(`Blocked non-allowlisted mdutil flag: "${args[idx]}"`);
        }
        idx += 1;
      }
      break;
    }
    case "sntp": {
      // Exact allowlist matching Rust `command_whitelist.rs` (case-sensitive sync flags `-s|-S|-sS|-Ss`).
      const allowed =
        (args.length === 1 && VETTED_NTP_HOSTS.has(lowerArgs[0])) ||
        (args.length === 2 &&
          ["-s", "-S", "-sS", "-Ss"].includes(args[0]) &&
          VETTED_NTP_HOSTS.has(lowerArgs[1]));
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted sntp arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "systemsetup": {
      // Exact allowlist matching Rust `command_whitelist.rs`.
      if (args.length === 1 && MACOS_ALLOWED_SYSTEMSETUP_GETTERS.has(first)) {
        break;
      }
      if (args.length === 2 && first === "-setusingnetworktime" && lowerArgs[1] === "on") {
        break;
      }
      if (args.length === 2 && first === "-setnetworktimeserver" && VETTED_NTP_HOSTS.has(lowerArgs[1])) {
        break;
      }
      throw new Error(`Blocked disallowed systemsetup invocation: "${args.join(" ")}"`);
    }
    case "networksetup": {
      // Exact-arity policy. `-setdnsservers` accepts only IP literals or `Empty`
      // (never hostnames/flags); `-setnetworkserviceenabled <svc> off` is only
      // accepted for the typed `RESET_NETWORK_ADAPTER` executor shape.
      let allowed = false;
      if (args.length === 1 && MACOS_NETWORKSETUP_NOARG_FLAGS.has(first)) {
        allowed = true;
      } else if (args.length === 2 && MACOS_NETWORKSETUP_ONEARG_FLAGS.has(first)) {
        allowed = isSafeNetworkOperand(args[1]);
      } else if (args.length === 3 && first === "-setairportpower") {
        allowed = isSafeNetworkOperand(args[1]) && ["on", "off"].includes(lowerArgs[2]);
      } else if (
        args.length === 3 &&
        (first === "-setwebproxystate" || first === "-setsecurewebproxystate")
      ) {
        // Only disabling a hijacked proxy (`off`) is allowlisted; never permit enabling arbitrary proxies.
        allowed = isSafeNetworkOperand(args[1]) && lowerArgs[2] === "off";
      } else if (args.length === 3 && first === "-setnetworkserviceenabled") {
        allowed =
          isSafeNetworkOperand(args[1]) &&
          (lowerArgs[2] === "on" || (allowTypedOpShapes && lowerArgs[2] === "off"));
      } else if (
        args.length >= 3 &&
        args.length <= 2 + MAX_NETWORKSETUP_DNS_SERVERS &&
        first === "-setdnsservers"
      ) {
        const servers = args.slice(2);
        allowed =
          isSafeNetworkOperand(args[1]) &&
          ((servers.length === 1 && servers[0].toLowerCase() === "empty") ||
            servers.every((srv) => isIpLiteral(srv)));
      }
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted networksetup arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "pmset": {
      const allowed =
        (args.length === 1 && first === "-g") ||
        (args.length === 2 && first === "-g" && /^[a-z0-9]{1,24}$/.test(lowerArgs[1])) ||
        (args.length === 2 && lowerArgs[0] === "-a" && lowerArgs[1] === "restoredefaults") ||
        (args.length === 3 &&
          ["-a", "-b", "-c"].includes(lowerArgs[0]) &&
          lowerArgs[1] === "lowpowermode" &&
          (lowerArgs[2] === "0" || lowerArgs[2] === "1"));
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted pmset arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "softwareupdate": {
      const allowed =
        (args.length === 1 && ["-l", "--list", "--background-critical"].includes(first)) ||
        (args.length === 2 &&
          first === "--install-rosetta" &&
          lowerArgs[1] === "--agree-to-license") ||
        (args.length === 2 &&
          ["-i", "--install"].includes(first) &&
          ["-r", "--recommended"].includes(lowerArgs[1]));
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted softwareupdate arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "mpcmdrun": {
      // Exact allowlist matching Rust `command_whitelist.rs` (forbids `-RemoveDefinitions -All`).
      const allowed =
        (lowerArgs.length === 1 &&
          (lowerArgs[0] === "-restoredefaults" || lowerArgs[0] === "-signatureupdate")) ||
        (lowerArgs.length === 3 &&
          lowerArgs[0] === "-scan" &&
          lowerArgs[1] === "-scantype" &&
          (lowerArgs[2] === "1" || lowerArgs[2] === "2"));
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted mpcmdrun arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "netsh": {
      // Exact catalog argv only (forbids `firewall set opmode disable`,
      // `advfirewall reset`, rule adds, `state off`, static addresses, reset log
      // paths, and any trailing parameters riding along on `set`).
      const iface = first === "int" || first === "interface";
      const allowed =
        (args.length === 2 && first === "winsock" && lowerArgs[1] === "reset") ||
        (args.length === 3 &&
          first === "winsock" &&
          lowerArgs[1] === "show" &&
          lowerArgs[2] === "catalog") ||
        (args.length === 3 && iface && lowerArgs[1] === "ip" && lowerArgs[2] === "reset") ||
        (args.length === 4 &&
          iface &&
          lowerArgs[1] === "ip" &&
          lowerArgs[2] === "show" &&
          NETSH_IP_SHOW_NOUNS.has(lowerArgs[3])) ||
        (args.length === 3 && iface && lowerArgs[1] === "show" && lowerArgs[2] === "interface") ||
        // `interface set interface <adapter> enable` (+ `disable` for typed RESET_NETWORK_ADAPTER).
        (args.length === 5 &&
          iface &&
          lowerArgs[1] === "set" &&
          lowerArgs[2] === "interface" &&
          isSafeNetworkOperand(args[3]) &&
          (lowerArgs[4] === "enable" || (allowTypedOpShapes && lowerArgs[4] === "disable"))) ||
        // `interface ip set dns <adapter> dhcp` (RUN_SYSTEM_TOOL) or `... static <IP>` (typed SET_DNS_SERVER).
        (args.length === 6 &&
          iface &&
          lowerArgs[1] === "ip" &&
          lowerArgs[2] === "set" &&
          lowerArgs[3] === "dns" &&
          isSafeNetworkOperand(args[4]) &&
          lowerArgs[5] === "dhcp") ||
        (allowTypedOpShapes &&
          args.length === 7 &&
          iface &&
          lowerArgs[1] === "ip" &&
          lowerArgs[2] === "set" &&
          lowerArgs[3] === "dns" &&
          isSafeNetworkOperand(args[4]) &&
          lowerArgs[5] === "static" &&
          isIpLiteral(args[6])) ||
        (args.length === 3 &&
          first === "wlan" &&
          lowerArgs[1] === "show" &&
          NETSH_WLAN_SHOW_NOUNS.has(lowerArgs[2])) ||
        (args.length === 2 && first === "wlan" && lowerArgs[1] === "disconnect") ||
        (args.length === 3 &&
          first === "advfirewall" &&
          lowerArgs[1] === "show" &&
          NETSH_FIREWALL_PROFILES.has(lowerArgs[2])) ||
        (args.length === 5 &&
          first === "advfirewall" &&
          lowerArgs[1] === "set" &&
          NETSH_FIREWALL_PROFILES.has(lowerArgs[2]) &&
          lowerArgs[3] === "state" &&
          lowerArgs[4] === "on");
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted netsh arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "chkdsk": {
      for (const arg of lowerArgs) {
        if (
          (arg.startsWith("/") || arg.startsWith("-")) &&
          !["/f", "/r", "/x", "/scan", "/spotfix", "/v", "/i", "/c", "/b", "/perf"].includes(arg)
        ) {
          throw new Error(`Blocked non-allowlisted chkdsk flag: "${arg}"`);
        }
      }
      break;
    }
    case "chkntfs": {
      for (const arg of lowerArgs) {
        if (
          (arg.startsWith("/") || arg.startsWith("-")) &&
          !["/x", "/d", "/c", "/t"].includes(arg) &&
          !/^\/t:\d+$/.test(arg)
        ) {
          throw new Error(`Blocked non-allowlisted chkntfs flag: "${arg}"`);
        }
      }
      break;
    }
    case "systemctl": {
      if (args.some((a) => a.includes("/") || a.includes("\\") || a.includes(".."))) {
        throw new Error("Blocked path argument in systemctl invocation");
      }
      // Exact parity with Rust `command_whitelist.rs`: pin zero-operand verbs
      // (`--failed`, `daemon-reload`) to arity 1 so GNU getopt_long cannot
      // smuggle another verb (`--failed poweroff`), and reject arbitrary flags
      // (`-H`, `--host=`, `-M`, `--root`, `--now`).
      const SAFE_UNIT_RE = /^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$/;
      const isSafeUnit = (u: string): boolean =>
        SAFE_UNIT_RE.test(u) && !u.includes("..") && !u.startsWith("-");

      let allowed = false;
      if (first === "--failed" || first === "daemon-reload") {
        allowed = args.length === 1;
      } else if (first === "list-units" || first === "list-unit-files") {
        allowed =
          args.length === 1 || (args.length === 2 && lowerArgs[1] === "--no-pager");
      } else if (first === "reset-failed") {
        const unitArg = args.length === 2 ? args[1] : args.length === 3 ? args[2] : undefined;
        if (unitArg !== undefined && isBlockedSystemdTargetUnit(unitArg)) {
          throw new Error(`Blocked systemd target/unit in systemctl reset-failed: "${unitArg}"`);
        }
        allowed =
          args.length === 1 ||
          (args.length === 2 && isSafeUnit(args[1])) ||
          (args.length === 3 && args[1] === "--" && isSafeUnit(args[2]));
      } else if (
        [
          "status",
          "is-active",
          "is-enabled",
          "start",
          "stop",
          "restart",
          "reload",
          "enable",
          "disable",
        ].includes(first)
      ) {
        const isReadonly = ["status", "is-active", "is-enabled"].includes(first);
        const isDisruptive = ["stop", "disable", "restart", "reload"].includes(first);
        let seenDoubleDash = false;
        let units = 0;
        let valid = true;
        for (const arg of args.slice(1)) {
          if (!seenDoubleDash && arg === "--") {
            seenDoubleDash = true;
            continue;
          }
          if (!seenDoubleDash && isReadonly && arg.toLowerCase() === "--no-pager") {
            continue;
          }
          if (isSafeUnit(arg)) {
            if (!isReadonly && isBlockedSystemdTargetUnit(arg)) {
              throw new Error(`Blocked systemd target/unit in mutating systemctl ${first}: "${arg}"`);
            }
            if (isDisruptive && isCriticalService(arg)) {
              throw new Error(`Blocked critical service target in systemctl ${first}: "${arg}"`);
            }
            units += 1;
          } else {
            valid = false;
            break;
          }
        }
        allowed = valid && units > 0;
      }

      if (!allowed) {
        throw new Error(`Blocked non-allowlisted systemctl arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "dism": {
      // Exact: `/Online /Cleanup-Image <health action>` only. No `/Source`,
      // `/LogPath`, `/Remove-Package`, `/Disable-Feature`, `/Apply-Image`, etc.
      const allowed =
        args.length === 3 &&
        lowerArgs[0] === "/online" &&
        lowerArgs[1] === "/cleanup-image" &&
        DISM_CLEANUP_IMAGE_ACTIONS.has(lowerArgs[2]);
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted dism arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "sfc": {
      if (!(args.length === 1 && (first === "/scannow" || first === "/verifyonly"))) {
        throw new Error(`Blocked non-allowlisted sfc arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "ipconfig": {
      if (!(args.length === 1 && IPCONFIG_ALLOWED_SWITCHES.has(first))) {
        throw new Error(`Blocked non-allowlisted ipconfig arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "diskcleanup":
    case "cleanmgr": {
      // `/d <drive>:` optionally followed by one run-mode switch (no `/sageset` UI, no paths).
      const allowed =
        (args.length === 2 || args.length === 3) &&
        first === "/d" &&
        /^[a-z]:$/.test(lowerArgs[1]) &&
        (args.length === 2 || CLEANMGR_MODE_SWITCH_RE.test(lowerArgs[2]));
      if (!allowed) {
        throw new Error(`Blocked non-allowlisted ${canonical} arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "wsreset": {
      if (args.length !== 0) {
        throw new Error(`wsreset does not accept arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "officeclicktorun": {
      // 1:1 with Rust `command_whitelist.rs` `officeclicktorun` arm (scenario=Repair required).
      if (args.length === 0) {
        throw new Error("OfficeClickToRun.exe requires explicit repair arguments (scenario=Repair)");
      }
      let hasRepairScenario = false;
      const seenKeys = new Set<string>();
      for (const arg of args) {
        const eq = arg.indexOf("=");
        if (eq < 0) {
          throw new Error(`OfficeClickToRun.exe argument "${arg}" must be a key=value pair`);
        }
        const key = arg.slice(0, eq).toLowerCase();
        const val = arg.slice(eq + 1).toLowerCase();
        if (seenKeys.has(key)) {
          throw new Error(`OfficeClickToRun.exe duplicate argument key "${arg.slice(0, eq)}"`);
        }
        seenKeys.add(key);
        switch (key) {
          case "scenario":
            if (val !== "repair") {
              throw new Error(`OfficeClickToRun.exe scenario "${arg}" is forbidden (only Repair)`);
            }
            hasRepairScenario = true;
            break;
          case "platform":
            if (val !== "x64" && val !== "x86") {
              throw new Error(`OfficeClickToRun.exe platform "${arg}" is not allowed`);
            }
            break;
          case "culture": {
            const segs = val.split("-");
            const validCulture =
              val.length > 0 &&
              val.length <= 12 &&
              segs.length <= 3 &&
              segs.every((seg) => /^[a-z]{2,4}$/.test(seg));
            if (!validCulture) {
              throw new Error(`OfficeClickToRun.exe culture "${arg}" is not a valid locale tag`);
            }
            break;
          }
          case "forceappshutdown":
          case "displaylevel":
            if (val !== "true" && val !== "false") {
              throw new Error(`OfficeClickToRun.exe boolean flag "${arg}" must be True or False`);
            }
            break;
          case "repairtype":
            if (val !== "quickrepair" && val !== "fullrepair") {
              throw new Error(`OfficeClickToRun.exe repairtype "${arg}" is not allowed`);
            }
            break;
          default:
            throw new Error(`OfficeClickToRun.exe parameter "${arg}" is not on the repair allowlist`);
        }
      }
      if (!hasRepairScenario) {
        throw new Error("OfficeClickToRun.exe must specify scenario=Repair");
      }
      break;
    }
    case "journalctl": {
      // Read-only inspection flags plus forensic-safe vacuum retention floors:
      // `--vacuum-time >= 7d` and `--vacuum-size >= 100M` (inline `=` syntax only).
      // Blocks `--vacuum-files`, `--rotate`, `--flush`, `--relinquish-var`, and
      // separate-argument vacuum flags.
      if (args.length === 0) {
        throw new Error("journalctl requires explicit safe inspection or bounded vacuum flags");
      }
      const noValueFlags = new Set([
        "--no-pager",
        "--disk-usage",
        "-b",
        "--boot",
        "-e",
        "-r",
        "--reverse",
        "-q",
        "--quiet",
        "--utc",
      ]);
      const valueFlags = new Set([
        "-u",
        "--unit",
        "-n",
        "--lines",
        "-p",
        "--priority",
        "--since",
        "--until",
        "-o",
        "--output",
      ]);
      const inlineValuePrefixes = [
        "--unit=",
        "--lines=",
        "--priority=",
        "--since=",
        "--until=",
        "--output=",
      ];
      let idx = 0;
      while (idx < args.length) {
        const arg = args[idx];
        const lower = lowerArgs[idx];
        if (lower.startsWith("--vacuum-time=")) {
          const val = lower.slice("--vacuum-time=".length);
          const seconds = parseJournalctlVacuumSeconds(val);
          if (seconds === null || seconds < MIN_JOURNALCTL_VACUUM_SECONDS) {
            throw new Error(
              `journalctl --vacuum-time value "${arg}" violates minimum 7d forensic retention floor`,
            );
          }
          idx += 1;
          continue;
        }
        if (lower.startsWith("--vacuum-size=")) {
          const val = lower.slice("--vacuum-size=".length);
          const bytes = parseJournalctlVacuumBytes(val);
          if (bytes === null || bytes < MIN_JOURNALCTL_VACUUM_BYTES) {
            throw new Error(
              `journalctl --vacuum-size value "${arg}" violates minimum 100M forensic retention floor`,
            );
          }
          idx += 1;
          continue;
        }
        if (noValueFlags.has(lower)) {
          idx += 1;
          continue;
        }
        if (valueFlags.has(lower)) {
          const val = args[idx + 1];
          if (val === undefined || val.length === 0 || val.startsWith("-")) {
            throw new Error(`journalctl flag "${arg}" requires a valid value`);
          }
          idx += 2;
          continue;
        }
        if (inlineValuePrefixes.some((prefix) => lower.startsWith(prefix))) {
          if (arg.slice(arg.indexOf("=") + 1).length === 0) {
            throw new Error(`journalctl flag "${arg}" requires a non-empty value`);
          }
          idx += 1;
          continue;
        }
        throw new Error(`journalctl argument "${arg}" is not on the safe allowlist`);
      }
      break;
    }
    case "dscacheutil": {
      if (!(args.length === 1 && (first === "-flushcache" || first === "-statistics"))) {
        throw new Error(`Blocked non-allowlisted dscacheutil arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "purge": {
      if (args.length !== 0) {
        throw new Error(`purge does not accept arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "system_profiler": {
      // Only `SP*DataType` report names, optional `-json`/`-xml`, optional `-detailLevel mini|basic|full`.
      let idx = 0;
      let dataTypes = 0;
      while (idx < args.length) {
        const arg = args[idx];
        const lower = lowerArgs[idx];
        if (/^SP[A-Za-z0-9]{1,48}DataType$/.test(arg)) {
          dataTypes += 1;
          idx += 1;
          continue;
        }
        if (lower === "-json" || lower === "-xml") {
          idx += 1;
          continue;
        }
        if (lower === "-detaillevel" && ["mini", "basic", "full"].includes(lowerArgs[idx + 1] ?? "")) {
          idx += 2;
          continue;
        }
        throw new Error(`Blocked non-allowlisted system_profiler argument: "${arg}"`);
      }
      if (dataTypes === 0 && args.length > 0) {
        throw new Error("system_profiler flags require at least one SP*DataType");
      }
      break;
    }
    case "sw_vers": {
      if (!(args.length === 0 || (args.length === 1 && SW_VERS_FLAGS.has(first)))) {
        throw new Error(`Blocked non-allowlisted sw_vers arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "uname": {
      if (!(args.length === 0 || (args.length === 1 && UNAME_FLAGS.has(first)))) {
        throw new Error(`Blocked non-allowlisted uname arguments: "${args.join(" ")}"`);
      }
      break;
    }
    case "lsblk": {
      if (!lowerArgs.every((a) => LSBLK_FLAGS.has(a))) {
        throw new Error(`Blocked non-allowlisted lsblk arguments: "${args.join(" ")}"`);
      }
      break;
    }
    default:
      // Fail closed: a tool reaching here has no argv policy and must not run.
      throw new Error(`No argv policy for system tool "${canonical}" (fail-closed)`);
  }
}

/**
 * Determines whether a macOS `RUN_SYSTEM_TOOL` invocation requires root
 * privileges, keeping per-user `defaults` and read-only inspection utilities
 * unelevated (exact parity with Rust `platform/macos.rs`).
 *
 * @param canonical - Canonical lowercase tool name from `validateSystemTool`.
 * @param args - Expanded argv list.
 * @returns `true` if root elevation is required; `false` otherwise.
 */
export function macosSystemToolRequiresAdmin(
  canonical: string,
  args: readonly string[],
): boolean {
  switch (canonical) {
    case "sw_vers":
    case "system_profiler":
    case "uname":
    case "lsblk":
      return false;
    case "fdesetup":
      return !(args.length > 0 && ["status", "isactive"].includes(args[0].toLowerCase()));
    case "defaults":
      return args.some((a) => a.startsWith("/Library"));
    case "socketfilterfw":
      return args.some((a) => a.toLowerCase().startsWith("--set"));
    case "sntp":
      return args.some((a) => ["-s", "-ss"].includes(a.toLowerCase()));
    case "diskutil":
      return (
        args.length > 0 &&
        ["repairvolume", "repairdisk", "erasedisk", "erasevolume"].includes(
          args[0].toLowerCase(),
        )
      );
    case "mdutil":
      return args.some((a) => a.startsWith("-") && a.toLowerCase() !== "-s");
    case "pmset":
      return args.some((a) => ["-a", "-b", "-c", "-u", "restoredefaults"].includes(a));
    case "networksetup":
      return args.some((a) => {
        const lower = a.toLowerCase();
        return (
          lower.startsWith("-set") ||
          [
            "-createnetworkservice",
            "-removenetworkservice",
            "-removepreferredwirelessnetwork",
            "-createlocation",
            "-deletelocation",
            "-switchtolocation",
          ].includes(lower)
        );
      });
    case "softwareupdate":
      return args.some(
        (a) =>
          ["--install", "--install-rosetta", "--background-critical"].includes(a) ||
          (a.startsWith("-") && !a.startsWith("--") && a.slice(1).includes("i")),
      );
    case "tmutil":
      return (
        args.length > 0 &&
        !["status", "listlocalsnapshots"].includes(args[0].toLowerCase())
      );
    case "nvram":
      return !args.every((a) => ["-p", "-x", "-xp", "-px"].includes(a));
    default:
      return true;
  }
}
