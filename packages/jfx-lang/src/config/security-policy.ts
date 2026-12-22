/**
 * Unified security policy engine loaded from `security-policy.v1.json`.
 *
 * Implements the identical fail-closed normalization, fixed-point alias unwrapping,
 * service/systemd/socketfilterfw, process/mode/package, and Windows registry state
 * machine as Rust `justfixit_jfx::policy`.
 */

import rawPolicy from "./security-policy.v1.json" with { type: "json" };

export interface PathNormalizationPolicy {
  readonly maxAliasIterations: number;
  readonly systemBlockedEnvPrefixes: readonly string[];
  readonly profileEnvPrefixes: readonly string[];
  readonly envExpansions: Readonly<Record<string, string>>;
  readonly exactDeniedRoots: readonly string[];
}

export interface ServicePolicy {
  readonly unitTypeSuffixes: readonly string[];
  readonly criticalServices: readonly string[];
  readonly criticalServicePrefixes: readonly string[];
  readonly transientStopExemptServices: readonly string[];
  readonly blockedSystemdUnitSuffixes: readonly string[];
  readonly blockedSystemdUnits: readonly string[];
  readonly systemdShutDownAliases: readonly string[];
}

export interface SocketfilterfwPolicy {
  readonly canonicalPath: string;
  readonly readonlySingleFlags: readonly string[];
  readonly onOnlyFlags: readonly string[];
}

export interface ProcessPolicy {
  readonly maxNameLength: number;
  readonly criticalProcesses: readonly string[];
  readonly bannedRegexMetachars: readonly string[];
}

export interface RegistryPolicy {
  readonly minDeleteSegmentsDefault: number;
  readonly minDeleteSegmentsHklmSoftwareSystem: number;
  readonly avDisableValuesAllowZero: readonly string[];
  readonly sensitiveReadFullPaths: readonly string[];
  readonly sensitiveReadSubtreeContains: readonly string[];
  readonly sensitiveReadSegmentNames: readonly string[];
  readonly mutatingDeniedHivePrefixes: readonly string[];
  readonly mutatingDeniedPatterns: readonly string[];
  readonly mutatingAllowedExactTargets: readonly string[];
}

export interface SecurityPolicyV1 {
  readonly schemaVersion: number;
  readonly maxPathLength: number;
  readonly pathNormalization: PathNormalizationPolicy;
  readonly deniedWritePaths: readonly string[];
  readonly deniedReadPaths: readonly string[];
  readonly deniedReadPathSuffixes: readonly string[];
  readonly deniedReadExtensions: readonly string[];
  readonly deniedReadFilenames: readonly string[];
  readonly deniedReadFilenamePrefixes: readonly string[];
  readonly services: ServicePolicy;
  readonly socketfilterfw: SocketfilterfwPolicy;
  readonly processes: ProcessPolicy;
  readonly registry: RegistryPolicy;
}

export const SECURITY_POLICY_V1: SecurityPolicyV1 = rawPolicy as SecurityPolicyV1;

if (SECURITY_POLICY_V1.schemaVersion !== 1) {
  throw new Error(`Unsupported security policy schemaVersion: ${SECURITY_POLICY_V1.schemaVersion}`);
}

export interface PathAnalysis {
  readonly syntaxError: string | null;
  readonly isUnc: boolean;
  readonly isBareDriveRoot: boolean;
  readonly isNonCDrive: boolean;
  readonly hasSystemEnvPrefix: boolean;
  readonly isBareProfileEnv: boolean;
  readonly hadTrailingDotOrSpace: boolean;
  readonly candidates: readonly string[];
}

function isAsciiLetter(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiLetter(code) || isAsciiDigit(code);
}

function hasControlCharByte(val: string): boolean {
  for (let i = 0; i < val.length; i += 1) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isAsciiString(val: string): boolean {
  for (let i = 0; i < val.length; i += 1) {
    if (val.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

function isWindowsShortNameSegment(segLower: string): boolean {
  const checkPart = (part: string): boolean => {
    const tildeIdx = part.lastIndexOf("~");
    if (tildeIdx === -1) {
      return false;
    }
    const digits = part.slice(tildeIdx + 1);
    if (digits.length === 0) {
      return false;
    }
    for (let i = 0; i < digits.length; i += 1) {
      if (!isAsciiDigit(digits.charCodeAt(i))) {
        return false;
      }
    }
    return true;
  };
  if (checkPart(segLower)) {
    return true;
  }
  const dotIdx = segLower.lastIndexOf(".");
  if (dotIdx > 0) {
    const stem = segLower.slice(0, dotIdx);
    if (checkPart(stem)) {
      return true;
    }
  }
  return false;
}

function parseUncShareAlias(s: string): string | null {
  if (!s.startsWith("//")) {
    return null;
  }
  const withoutPrefix = s.slice(2);
  const slashIdx = withoutPrefix.indexOf("/");
  if (slashIdx <= 0) {
    return null;
  }
  const afterHost = withoutPrefix.slice(slashIdx + 1);
  const tailSlash = afterHost.indexOf("/");
  const share = tailSlash === -1 ? afterHost : afterHost.slice(0, tailSlash);
  const tail = tailSlash === -1 ? null : afterHost.slice(tailSlash + 1);

  if (share === "admin$") {
    return tail && tail.length > 0 ? `c:/windows/${tail}` : "c:/windows";
  }
  if (share.length === 2 && isAsciiLetter(share.charCodeAt(0)) && share.charAt(1) === "$") {
    const drive = share.charAt(0);
    return tail && tail.length > 0 ? `${drive}:/${tail}` : `${drive}:/`;
  }
  return null;
}

interface CleanMutableState {
  syntaxError: string | null;
  hadTrailingDotOrSpace: boolean;
  isBareDriveRoot: boolean;
  isNonCDrive: boolean;
}

function canonicalizeCleanSegments(rawCandidate: string, state: CleanMutableState): string {
  let prefix = "";
  let rest = rawCandidate;

  if (
    rawCandidate.length >= 2 &&
    isAsciiLetter(rawCandidate.charCodeAt(0)) &&
    rawCandidate.charAt(1) === ":"
  ) {
    if (rawCandidate.charAt(0) !== "c") {
      state.isNonCDrive = true;
    }
    if (rawCandidate.length === 2) {
      state.isBareDriveRoot = true;
      return rawCandidate;
    }
    if (rawCandidate.charAt(2) !== "/") {
      if (state.syntaxError === null) {
        state.syntaxError = `Drive-relative Windows path rejected: '${rawCandidate}'`;
      }
      return rawCandidate;
    }
    prefix = `${rawCandidate.charAt(0)}:/`;
    rest = rawCandidate.slice(3);
  } else if (rawCandidate.startsWith("/")) {
    prefix = "/";
    rest = rawCandidate.slice(1);
  }

  const stack: string[] = [];
  for (const seg of rest.split("/")) {
    if (seg === "" || seg === ".") {
      continue;
    }
    if (seg === "..") {
      if (state.syntaxError === null) {
        state.syntaxError = "Path parent traversal ('..') is not allowed";
      }
      return rawCandidate;
    }
    if (seg.includes(":")) {
      if (state.syntaxError === null) {
        state.syntaxError = `Windows alternate data stream syntax (':') is not allowed in '${rawCandidate}'`;
      }
      return rawCandidate;
    }
    const cleaned = seg.replace(/[. ]+$/, "");
    if (cleaned.length !== seg.length) {
      state.hadTrailingDotOrSpace = true;
    }
    if (cleaned === "" || cleaned === ".") {
      continue;
    }
    if (cleaned === "..") {
      if (state.syntaxError === null) {
        state.syntaxError = "Path parent traversal ('..') is not allowed";
      }
      return rawCandidate;
    }
    if (isWindowsShortNameSegment(cleaned)) {
      if (state.syntaxError === null) {
        state.syntaxError = `Windows 8.3 short-name path segment '${cleaned}' is not allowed`;
      }
      return rawCandidate;
    }
    stack.push(cleaned);
  }

  return `${prefix}${stack.join("/")}`;
}

function stepAliasUnwrap(cur: string, pol: SecurityPolicyV1): string | null {
  if (cur.startsWith("//")) {
    const afterUnc = cur.slice(2);
    if (afterUnc.includes("//")) {
      return `//${afterUnc.replace(/\/+/g, "/")}`;
    }
    const uncMapped = parseUncShareAlias(cur);
    if (uncMapped !== null) {
      return uncMapped;
    }
  } else if (cur.includes("//")) {
    return cur.replace(/\/+/g, "/");
  }

  const slashIdx = cur.indexOf("/");
  const firstSeg = slashIdx === -1 ? cur : cur.slice(0, slashIdx);
  const tailAfterFirst = slashIdx === -1 ? null : cur.slice(slashIdx + 1);
  const envRepl = pol.pathNormalization.envExpansions[firstSeg];
  if (envRepl !== undefined) {
    if (tailAfterFirst !== null && tailAfterFirst.length > 0) {
      return envRepl === "c:" ? `c:/${tailAfterFirst}` : `${envRepl}/${tailAfterFirst}`;
    }
    return envRepl;
  }

  if (cur.length >= 2 && isAsciiLetter(cur.charCodeAt(0)) && cur.charAt(0) !== "c" && cur.charAt(1) === ":") {
    if (cur.length === 2) {
      return "c:";
    }
    if (cur.charAt(2) === "/") {
      return `c:${cur.slice(2)}`;
    }
  }

  if (cur === "/system/volumes/data") {
    return "/";
  }
  if (cur.startsWith("/system/volumes/data/")) {
    return `/${cur.slice("/system/volumes/data/".length)}`;
  }

  if (cur.startsWith("/volumes/") && cur.length > "/volumes/".length) {
    const afterVolumes = cur.slice("/volumes/".length);
    const nextSlash = afterVolumes.indexOf("/");
    if (nextSlash === -1) {
      return "/";
    }
    const tail = afterVolumes.slice(nextSlash + 1);
    return tail.length > 0 ? `/${tail}` : "/";
  }

  if (cur.startsWith("/private/") && cur.length > "/private/".length) {
    return `/${cur.slice("/private/".length)}`;
  }

  if (cur.startsWith("/proc/")) {
    const afterProc = cur.slice("/proc/".length);
    const nextSlash = afterProc.indexOf("/");
    if (nextSlash > 0) {
      const pidSeg = afterProc.slice(0, nextSlash);
      const afterPid = afterProc.slice(nextSlash + 1);
      const isDigits = [...pidSeg].every((ch) => isAsciiDigit(ch.charCodeAt(0)));
      if (pidSeg === "self" || pidSeg === "thread-self" || isDigits) {
        if (afterPid === "root") {
          return "/";
        }
        if (afterPid.startsWith("root/")) {
          return `/${afterPid.slice("root/".length)}`;
        }
      }
    }
  }

  if (cur.startsWith("c:/documents and settings/") && cur.length > "c:/documents and settings/".length) {
    const afterDs = cur.slice("c:/documents and settings/".length);
    const nextSlash = afterDs.indexOf("/");
    if (nextSlash === -1) {
      return "~";
    }
    const tail = afterDs.slice(nextSlash + 1);
    return tail.length > 0 ? `~/${tail}` : "~";
  }

  if (cur.startsWith("c:/users/") && cur.length > "c:/users/".length) {
    const afterWinUsers = cur.slice("c:/users/".length);
    const nextSlash = afterWinUsers.indexOf("/");
    if (nextSlash === -1) {
      return "~";
    }
    const tail = afterWinUsers.slice(nextSlash + 1);
    return tail.length > 0 ? `~/${tail}` : "~";
  }

  if (cur === "/root" || cur === "/var/root") {
    return "~";
  }
  for (const rootPrefix of ["/root/", "/var/root/"]) {
    if (cur.startsWith(rootPrefix)) {
      const tail = cur.slice(rootPrefix.length);
      return tail.length > 0 ? `~/${tail}` : "~";
    }
  }

  for (const prefix of ["/users/", "/home/"]) {
    if (cur.startsWith(prefix) && cur.length > prefix.length) {
      const afterRoot = cur.slice(prefix.length);
      const nextSlash = afterRoot.indexOf("/");
      if (nextSlash === -1) {
        return "~";
      }
      const tail = afterRoot.slice(nextSlash + 1);
      return tail.length > 0 ? `~/${tail}` : "~";
    }
  }

  if (cur.startsWith("~") && cur.length > 1 && !cur.startsWith("~/")) {
    const nextSlash = cur.indexOf("/");
    if (nextSlash === -1) {
      return "~";
    }
    const tail = cur.slice(nextSlash + 1);
    return tail.length > 0 ? `~/${tail}` : "~";
  }

  return null;
}

export function analyzePath(raw: string): PathAnalysis {
  const maxLen = SECURITY_POLICY_V1.maxPathLength;
  const maxIters = SECURITY_POLICY_V1.pathNormalization.maxAliasIterations;

  if (raw.length > maxLen) {
    return {
      syntaxError: `Path exceeds maximum length (${raw.length} > ${maxLen})`,
      isUnc: false,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: [],
    };
  }
  if (hasControlCharByte(raw)) {
    return {
      syntaxError: "Path contains control characters",
      isUnc: false,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: [],
    };
  }
  if (!isAsciiString(raw)) {
    return {
      syntaxError: "Path contains non-ASCII characters",
      isUnc: false,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: [],
    };
  }

  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return {
      syntaxError: "Path cannot be empty",
      isUnc: false,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: [],
    };
  }

  const s = trimmed.replace(/\\/g, "/").toLowerCase();
  if (/^\/+$/.test(s)) {
    return {
      syntaxError: null,
      isUnc: false,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: ["/"],
    };
  }

  if (s.startsWith("//?/") || s.startsWith("//./")) {
    return {
      syntaxError: `Win32 device/verbatim prefix rejected: '${raw}'`,
      isUnc: true,
      isBareDriveRoot: false,
      isNonCDrive: false,
      hasSystemEnvPrefix: false,
      isBareProfileEnv: false,
      hadTrailingDotOrSpace: false,
      candidates: [s],
    };
  }

  const isUnc = s.startsWith("//");
  const firstSlash = s.indexOf("/");
  const firstSeg = firstSlash === -1 ? s : s.slice(0, firstSlash);
  const hasSystemEnvPrefix =
    SECURITY_POLICY_V1.pathNormalization.systemBlockedEnvPrefixes.includes(firstSeg);
  const isBareProfileEnv =
    firstSlash === -1 && SECURITY_POLICY_V1.pathNormalization.profileEnvPrefixes.includes(firstSeg);

  const state: CleanMutableState = {
    syntaxError: null,
    hadTrailingDotOrSpace: false,
    isBareDriveRoot: false,
    isNonCDrive: false,
  };
  const candidates: string[] = [];
  const pushUnique = (val: string): void => {
    if (val.length > 0 && !candidates.includes(val)) {
      candidates.push(val);
    }
  };

  const queue: string[] = [];
  if (isUnc) {
    const uncMapped = parseUncShareAlias(s);
    if (uncMapped !== null) {
      queue.push(uncMapped);
    }
    queue.push(`/${s.replace(/^\/+/, "")}`);
  } else {
    queue.push(s);
  }

  for (const seed of queue) {
    let cur = canonicalizeCleanSegments(seed, state);
    pushUnique(cur);

    let converged = false;
    for (let iter = 0; iter < maxIters; iter += 1) {
      const next = stepAliasUnwrap(cur, SECURITY_POLICY_V1);
      if (next === null) {
        converged = true;
        break;
      }
      const cleanedNext = canonicalizeCleanSegments(next, state);
      if (cleanedNext === cur) {
        converged = true;
        break;
      }
      cur = cleanedNext;
      pushUnique(cur);
    }
    if (!converged && state.syntaxError === null) {
      state.syntaxError = "Path alias expansion exceeded iteration limit";
    }
  }

  return {
    syntaxError: state.syntaxError,
    isUnc,
    isBareDriveRoot: state.isBareDriveRoot,
    isNonCDrive: state.isNonCDrive,
    hasSystemEnvPrefix,
    isBareProfileEnv,
    hadTrailingDotOrSpace: state.hadTrailingDotOrSpace,
    candidates,
  };
}

function wildcardMatchSegment(text: string, pattern: string): boolean {
  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < text.length) {
    if (pi < pattern.length && (pattern[pi] === "?" || pattern[pi] === text[ti])) {
      ti += 1;
      pi += 1;
    } else if (pi < pattern.length && pattern[pi] === "*") {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < pattern.length && pattern[pi] === "*") {
    pi += 1;
  }
  return pi === pattern.length;
}

export function pathMatchesPattern(candidate: string, rawPattern: string): boolean {
  const patNorm = rawPattern.trim().replace(/\\/g, "/").toLowerCase();
  if (patNorm === "/") {
    return candidate === "/";
  }
  const patTrimmed = patNorm.replace(/\/+$/, "");
  const candTrimmed = candidate === "/" ? "/" : candidate.replace(/\/+$/, "");

  if (!patTrimmed.includes("*") && !patTrimmed.includes("?")) {
    if (!patTrimmed.includes("/") && !patTrimmed.startsWith("~") && !patTrimmed.includes(":")) {
      return candTrimmed.split("/").some((seg) => seg === patTrimmed);
    }
    return candTrimmed === patTrimmed || candTrimmed.startsWith(`${patTrimmed}/`);
  }

  const candIsAbs = candTrimmed.startsWith("/");
  const patIsAbs = patTrimmed.startsWith("/");
  if (candIsAbs !== patIsAbs) {
    return false;
  }

  const patSegs = patTrimmed.split("/").filter((seg) => seg.length > 0);
  const candSegs = candTrimmed.split("/").filter((seg) => seg.length > 0);
  if (candSegs.length < patSegs.length) {
    return false;
  }
  for (let i = 0; i < patSegs.length; i += 1) {
    if (!wildcardMatchSegment(candSegs[i], patSegs[i])) {
      return false;
    }
  }
  return true;
}

export function isDeniedWritePathPolicy(rawPath: string, extraPatterns: readonly string[] = []): boolean {
  const analysis = analyzePath(rawPath);
  if (
    analysis.syntaxError !== null ||
    analysis.isUnc ||
    analysis.isBareDriveRoot ||
    analysis.isNonCDrive ||
    analysis.hasSystemEnvPrefix ||
    analysis.isBareProfileEnv
  ) {
    return true;
  }

  for (const cand of analysis.candidates) {
    const trimmed = cand === "/" ? "/" : cand.replace(/\/+$/, "");
    if (SECURITY_POLICY_V1.pathNormalization.exactDeniedRoots.includes(trimmed)) {
      return true;
    }
    for (const pat of SECURITY_POLICY_V1.deniedWritePaths) {
      if (pathMatchesPattern(trimmed, pat)) {
        return true;
      }
    }
    for (const pat of extraPatterns) {
      if (pathMatchesPattern(trimmed, pat)) {
        return true;
      }
    }
  }
  return false;
}

export function isSensitiveStatPathPolicy(
  rawPath: string,
  extraReadPaths: readonly string[] = [],
  extraReadExtensions: readonly string[] = [],
  extraReadFilenames: readonly string[] = [],
): boolean {
  const analysis = analyzePath(rawPath);
  if (analysis.syntaxError !== null || analysis.isUnc) {
    return true;
  }

  for (const cand of analysis.candidates) {
    const trimmed = cand === "/" ? "/" : cand.replace(/\/+$/, "");
    for (const pat of SECURITY_POLICY_V1.deniedReadPaths) {
      if (pathMatchesPattern(trimmed, pat)) {
        return true;
      }
    }
    if (
      SECURITY_POLICY_V1.deniedReadPathSuffixes.some(
        (suf) => trimmed === suf || trimmed.endsWith(suf),
      )
    ) {
      return true;
    }
    for (const pat of extraReadPaths) {
      if (pathMatchesPattern(trimmed, pat)) {
        return true;
      }
    }
    const lastSlash = trimmed.lastIndexOf("/");
    const filename = lastSlash === -1 ? trimmed : trimmed.slice(lastSlash + 1);
    if (filename.length > 0) {
      if (
        SECURITY_POLICY_V1.deniedReadFilenames.includes(filename) ||
        extraReadFilenames.some((name) => name.toLowerCase() === filename)
      ) {
        return true;
      }
      if (SECURITY_POLICY_V1.deniedReadFilenamePrefixes.some((pref) => filename.startsWith(pref))) {
        return true;
      }
      if (
        SECURITY_POLICY_V1.deniedReadExtensions.some((ext) => filename.endsWith(ext)) ||
        extraReadExtensions.some((ext) => filename.endsWith(ext.toLowerCase()))
      ) {
        return true;
      }
    }
  }
  return false;
}

function stripServiceDomainPrefix(rawLower: string): string {
  let s = rawLower;
  while (true) {
    if (s.startsWith("system/")) {
      s = s.slice("system/".length);
      continue;
    }
    if (s.startsWith("gui/")) {
      const afterGui = s.slice("gui/".length);
      const slash = afterGui.indexOf("/");
      if (slash > 0) {
        const uid = afterGui.slice(0, slash);
        if ([...uid].every((ch) => isAsciiDigit(ch.charCodeAt(0)))) {
          s = afterGui.slice(slash + 1);
          continue;
        }
      }
    }
    break;
  }
  return s;
}

export function normalizeServiceNamePolicy(name: string): string {
  const lower = name.trim().toLowerCase();
  let base = stripServiceDomainPrefix(lower);
  for (const suffix of SECURITY_POLICY_V1.services.unitTypeSuffixes) {
    if (base.endsWith(suffix)) {
      base = base.slice(0, -suffix.length);
      break;
    }
  }
  const atIdx = base.indexOf("@");
  if (atIdx !== -1) {
    base = base.slice(0, atIdx);
  }
  return base;
}

const CRITICAL_SERVICE_SET: ReadonlySet<string> = new Set(SECURITY_POLICY_V1.services.criticalServices);
const TRANSIENT_STOP_EXEMPT_SET: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.services.transientStopExemptServices,
);
const BLOCKED_SYSTEMD_UNIT_SET: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.services.blockedSystemdUnits,
);
const SYSTEMD_SHUTDOWN_ALIAS_SET: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.services.systemdShutDownAliases,
);
const CRITICAL_PROCESS_SET: ReadonlySet<string> = new Set(
  SECURITY_POLICY_V1.processes.criticalProcesses,
);

export function isCriticalServicePolicy(name: string): boolean {
  const norm = normalizeServiceNamePolicy(name);
  if (CRITICAL_SERVICE_SET.has(norm)) {
    return true;
  }
  return SECURITY_POLICY_V1.services.criticalServicePrefixes.some((pref) => norm.startsWith(pref));
}

export function isTransientStopExemptServicePolicy(name: string): boolean {
  return TRANSIENT_STOP_EXEMPT_SET.has(normalizeServiceNamePolicy(name));
}

export function isUnconditionallyCriticalServicePolicy(name: string): boolean {
  return isCriticalServicePolicy(name) && !isTransientStopExemptServicePolicy(name);
}

export function isForbiddenSystemdTargetPolicy(unit: string): boolean {
  const domainStripped = stripServiceDomainPrefix(unit.trim().toLowerCase());
  if (
    SECURITY_POLICY_V1.services.blockedSystemdUnitSuffixes.some((suf) =>
      domainStripped.endsWith(suf),
    )
  ) {
    return true;
  }
  const norm = normalizeServiceNamePolicy(unit);
  return BLOCKED_SYSTEMD_UNIT_SET.has(norm) || SYSTEMD_SHUTDOWN_ALIAS_SET.has(norm);
}

export function isProtectedSystemdUnitPolicy(unit: string): boolean {
  return isCriticalServicePolicy(unit) || isForbiddenSystemdTargetPolicy(unit);
}

export function validateServiceOperandPolicy(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 256 ||
    !isAsciiString(trimmed) ||
    hasControlCharByte(trimmed)
  ) {
    throw new Error(`Invalid service name: "${raw}"`);
  }
  if (trimmed.startsWith("-")) {
    throw new Error(`Invalid service operand (leading '-' flag rejected): "${raw}"`);
  }
  if (trimmed.includes("://")) {
    throw new Error(`Invalid service operand (URLs are not valid service names): "${raw}"`);
  }
  if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.includes("..")) {
    throw new Error(`Invalid service operand (slashes or path traversal not allowed): "${raw}"`);
  }
  if (!/^[A-Za-z0-9._@ -]+$/.test(trimmed) || trimmed === "." || trimmed.endsWith(".")) {
    throw new Error(`Invalid characters in service name: "${raw}"`);
  }
  return trimmed;
}

export function validatePackageOperandPolicy(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 256 ||
    !isAsciiString(trimmed) ||
    hasControlCharByte(trimmed)
  ) {
    throw new Error(`Invalid package name: "${raw}"`);
  }
  if (trimmed.startsWith("-")) {
    throw new Error(`Invalid package operand (leading '-' flag rejected): "${raw}"`);
  }
  if (trimmed.includes("://")) {
    throw new Error(`Invalid package operand (URLs are not valid package names): "${raw}"`);
  }
  if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.includes("..")) {
    throw new Error(`Invalid package operand (slashes or path traversal not allowed): "${raw}"`);
  }
  if (!isAsciiAlnum(trimmed.charCodeAt(0)) || !/^[A-Za-z0-9._+:-]+$/.test(trimmed)) {
    throw new Error(`Invalid characters in package name: "${raw}"`);
  }
  return trimmed;
}

export function validatePackageVersionOperandPolicy(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 128 ||
    !isAsciiString(trimmed) ||
    hasControlCharByte(trimmed)
  ) {
    throw new Error(`Invalid package version: "${raw}"`);
  }
  if (
    trimmed.startsWith("-") ||
    trimmed.includes("://") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..")
  ) {
    throw new Error(`Invalid package version syntax: "${raw}"`);
  }
  if (!/^[A-Za-z0-9._+-]+$/.test(trimmed)) {
    throw new Error(`Invalid characters in package version: "${raw}"`);
  }
  return trimmed;
}

export function validateSocketfilterfwArgsPolicy(args: readonly string[]): boolean {
  const lowerArgs = args.map((a) => a.trim().toLowerCase());
  if (lowerArgs.some((a) => a.includes("="))) {
    throw new Error(`Blocked getopt '=' syntax in socketfilterfw flag: "${args.join(" ")}"`);
  }
  if (
    lowerArgs.length === 1 &&
    SECURITY_POLICY_V1.socketfilterfw.readonlySingleFlags.includes(lowerArgs[0])
  ) {
    return false;
  }
  if (
    lowerArgs.length === 2 &&
    SECURITY_POLICY_V1.socketfilterfw.onOnlyFlags.includes(lowerArgs[0]) &&
    lowerArgs[1] === "on"
  ) {
    return true;
  }
  throw new Error(`Blocked non-allowlisted socketfilterfw arguments: "${args.join(" ")}"`);
}

export function validateProcessNamePolicy(raw: string): string {
  const maxLen = SECURITY_POLICY_V1.processes.maxNameLength;
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > maxLen ||
    !isAsciiString(trimmed) ||
    hasControlCharByte(trimmed)
  ) {
    throw new Error(`Invalid process name: "${raw}"`);
  }
  if (trimmed.startsWith("-") || trimmed.includes("..")) {
    throw new Error(`Invalid process name: "${raw}"`);
  }
  if (trimmed === "." || trimmed.endsWith(".")) {
    throw new Error(`Bare or trailing '.' is not allowed in process name: "${raw}"`);
  }
  if (trimmed.includes("/") || trimmed.includes("\\")) {
    throw new Error(`Path separators are not allowed in process name: "${raw}"`);
  }
  for (const meta of SECURITY_POLICY_V1.processes.bannedRegexMetachars) {
    if (trimmed.includes(meta)) {
      throw new Error(`Regex metacharacter '${meta}' is not allowed in process name: "${raw}"`);
    }
  }
  if (!/^[A-Za-z0-9._\- ]+$/.test(trimmed)) {
    throw new Error(`Invalid characters in process name: "${raw}"`);
  }
  return trimmed;
}

export function isCriticalProcessPolicy(name: string): boolean {
  const norm = name.trim().toLowerCase().replace(/\.exe$/, "");
  return CRITICAL_PROCESS_SET.has(norm);
}

export function validateUnixOctalModePolicy(raw: string): number {
  const trimmed = raw.trim();
  if (!/^[0-7]{3,4}$/.test(trimmed)) {
    throw new Error(
      `Invalid Unix octal permission mode (expected 3-4 octal digits 0000..=0777): "${raw}"`,
    );
  }
  const mode = Number.parseInt(trimmed, 8);
  if (mode > 0o0777) {
    throw new Error(`Refusing special permission bits (setuid/setgid/sticky) in mode: "${raw}"`);
  }
  return mode;
}

function canonicalizeHive(rawHive: string): string | null {
  switch (rawHive.toUpperCase()) {
    case "HKLM":
    case "HKEY_LOCAL_MACHINE":
      return "HKLM";
    case "HKCU":
    case "HKEY_CURRENT_USER":
      return "HKCU";
    case "HKCR":
    case "HKEY_CLASSES_ROOT":
      return "HKCR";
    case "HKU":
    case "HKEY_USERS":
      return "HKU";
    case "HKCC":
    case "HKEY_CURRENT_CONFIG":
      return "HKCC";
    default:
      return null;
  }
}

function normalizeControlSetSegment(segUpper: string): string {
  if (/^CONTROLSET[0-9]{3}$/.test(segUpper)) {
    return "CURRENTCONTROLSET";
  }
  return segUpper;
}

export function normalizeRegistryPathPolicy(raw: string): {
  readonly fullUpper: string;
  readonly segments: readonly string[];
} {
  const maxLen = SECURITY_POLICY_V1.maxPathLength;
  if (raw.length > maxLen) {
    throw new Error(`Registry path exceeds maximum length (${maxLen})`);
  }
  if (hasControlCharByte(raw)) {
    throw new Error("Registry path contains control characters");
  }
  if (!isAsciiString(raw)) {
    throw new Error("Registry path contains non-ASCII characters");
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error("Registry path cannot be empty");
  }
  if (trimmed.includes("/")) {
    throw new Error(`Invalid Windows registry path separator '/': "${raw}"`);
  }
  if (trimmed.includes("..")) {
    throw new Error(`Parent traversal '..' is not allowed in registry path: "${raw}"`);
  }
  const parts = trimmed.split("\\");
  if (parts.length < 2 || (parts.length === 2 && parts[1].trim().length === 0)) {
    throw new Error(`Windows registry path must include hive and non-empty subkey: "${raw}"`);
  }
  if (parts.some((seg) => seg.trim().length === 0)) {
    throw new Error(`Empty or whitespace Windows registry path segment rejected: "${raw}"`);
  }
  const hive = canonicalizeHive(parts[0].trim());
  if (hive === null) {
    throw new Error(
      `Invalid Windows registry hive in "${raw}" (expected HKLM/HKCU/HKCR/HKU/HKCC)`,
    );
  }
  const segments = [hive, ...parts.slice(1).map((seg) => normalizeControlSetSegment(seg.trim().toUpperCase()))];
  return { fullUpper: segments.join("\\"), segments };
}

function regPrefixMatches(fullUpper: string, prefixUpper: string): boolean {
  return fullUpper === prefixUpper || fullUpper.startsWith(`${prefixUpper}\\`);
}

function containsRegistrySegmentPattern(haystackUpper: string, patternUpper: string): boolean {
  let searchStart = 0;
  while (true) {
    const idx = haystackUpper.indexOf(patternUpper, searchStart);
    if (idx === -1) {
      return false;
    }
    const end = idx + patternUpper.length;
    const leftOk = patternUpper.startsWith("\\") || idx === 0 || haystackUpper.charAt(idx - 1) === "\\";
    const rightOk = end === haystackUpper.length || haystackUpper.charAt(end) === "\\";
    if (leftOk && rightOk) {
      return true;
    }
    searchStart = idx + 1;
  }
}

export function isSensitiveRegistryPathPolicy(rawPath: string): boolean {
  let fullUpper: string;
  let segments: readonly string[];
  try {
    ({ fullUpper, segments } = normalizeRegistryPathPolicy(rawPath));
  } catch {
    return true;
  }
  if (
    SECURITY_POLICY_V1.registry.sensitiveReadFullPaths.some((p) => regPrefixMatches(fullUpper, p))
  ) {
    return true;
  }
  if (
    SECURITY_POLICY_V1.registry.sensitiveReadSubtreeContains.some((sub) => fullUpper.includes(sub))
  ) {
    return true;
  }
  if (
    segments
      .slice(1)
      .some((seg) => SECURITY_POLICY_V1.registry.sensitiveReadSegmentNames.includes(seg))
  ) {
    return true;
  }
  return false;
}

const REG_TYPE_KEYWORDS = new Set([
  "REG_SZ",
  "REG_EXPAND_SZ",
  "REG_DWORD",
  "REG_QWORD",
  "REG_MULTI_SZ",
  "REG_BINARY",
]);

function isZeroDwordValue(val: string): boolean {
  const t = val.trim().toLowerCase();
  return t === "0" || /^0x0+$/.test(t);
}

function isAncestorOfProtectedSubtree(fullUpper: string): boolean {
  const allProtected = [
    ...SECURITY_POLICY_V1.registry.sensitiveReadFullPaths,
    ...SECURITY_POLICY_V1.registry.mutatingDeniedHivePrefixes,
  ];
  return allProtected.some((prot) => prot.startsWith(`${fullUpper}\\`));
}

export function validateMutatingRegistryTargetPolicy(
  rawPath: string,
  options: {
    readonly valueName?: string;
    readonly writeValue?: string;
    readonly isDelete?: boolean;
  } = {},
): { readonly fullUpper: string; readonly segments: readonly string[] } {
  const isDelete = options.isDelete === true;
  const { fullUpper, segments } = normalizeRegistryPathPolicy(rawPath);
  if (isSensitiveRegistryPathPolicy(rawPath)) {
    throw new Error(`Denied sensitive Windows registry hive: "${rawPath}"`);
  }

  let combinedUpper = fullUpper;
  let effectiveValLower: string | null = null;
  if (options.valueName !== undefined) {
    const valTrim = options.valueName.trim();
    if (valTrim.length > 0 && !REG_TYPE_KEYWORDS.has(valTrim.toUpperCase())) {
      combinedUpper = `${fullUpper}\\${valTrim.toUpperCase()}`;
      effectiveValLower = valTrim.toLowerCase();
    }
  }
  if (effectiveValLower === null && segments.length > 0) {
    effectiveValLower = segments[segments.length - 1].toLowerCase();
  }

  const isAllowedExact = SECURITY_POLICY_V1.registry.mutatingAllowedExactTargets.some(
    (allowed) => allowed === combinedUpper,
  );
  const isDefenderPolicyReenable =
    !isDelete &&
    (fullUpper === "HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER" ||
      fullUpper === "HKLM\\SOFTWARE\\POLICIES\\MICROSOFT\\WINDOWS DEFENDER\\REAL-TIME PROTECTION") &&
    effectiveValLower !== null &&
    SECURITY_POLICY_V1.registry.avDisableValuesAllowZero.includes(effectiveValLower) &&
    options.writeValue !== undefined &&
    isZeroDwordValue(options.writeValue);

  if (!isAllowedExact && !isDefenderPolicyReenable) {
    if (
      SECURITY_POLICY_V1.registry.mutatingDeniedHivePrefixes.some(
        (pref) => regPrefixMatches(combinedUpper, pref) || regPrefixMatches(fullUpper, pref),
      )
    ) {
      throw new Error(`Blocked protected Windows registry prefix: "${rawPath}"`);
    }
    if (
      SECURITY_POLICY_V1.registry.mutatingDeniedPatterns.some((pat) =>
        containsRegistrySegmentPattern(combinedUpper, pat.toUpperCase()),
      )
    ) {
      throw new Error(`Blocked protected Windows registry target: "${rawPath}"`);
    }
  }

  if (isDelete) {
    const minSegs =
      segments[0] === "HKLM" && (segments[1] === "SOFTWARE" || segments[1] === "SYSTEM")
        ? SECURITY_POLICY_V1.registry.minDeleteSegmentsHklmSoftwareSystem
        : SECURITY_POLICY_V1.registry.minDeleteSegmentsDefault;
    if (segments.length < minSegs) {
      throw new Error(
        `DELETE_REGISTRY path "${rawPath}" must include at least ${minSegs} segments`,
      );
    }
    if (isAncestorOfProtectedSubtree(fullUpper)) {
      throw new Error(
        `DELETE_REGISTRY cannot delete ancestor of protected registry subtree: "${rawPath}"`,
      );
    }
  }

  return { fullUpper, segments };
}
