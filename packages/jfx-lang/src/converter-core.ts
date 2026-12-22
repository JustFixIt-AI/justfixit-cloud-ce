/**
 * Browser-safe deterministic PowerShell / Bash -> JFX 1.0 converter core.
 *
 * Translates a strictly allowlisted subset of safe PowerShell and Bash
 * remediation commands into valid JFX 1.0 operations from the 52-op constrained
 * vocabulary. Uses zero Node built-ins (`node:*`) and zero extra runtime
 * dependencies so it bundles cleanly in both Node (`@justfixit/jfx-lang`) and
 * browser authoring UIs (`@justfixit/jfx-lang/converter-browser`).
 *
 * Security invariants (fail-closed):
 *   - NEVER emits raw shell commands, pipes, subshells, or unmapped commands.
 *   - Rejects pipes (`|`), command chaining (`&&`, `||`, `;`), redirections
 *     (`<`, `>`), command substitutions (`$()`, backticks), variable expansion
 *     in target operands, control-flow blocks, arbitrary script/process runners
 *     (`iex`, `Invoke-Expression`, `Start-Process`, `eval`, `curl|sh`, etc.),
 *     recursive/wildcard deletes, denied/sensitive paths, and sensitive Windows
 *     registry hives (`HKLM\SAM`, `HKLM\SECURITY`).
 *   - Every rejected line is captured in `unsupportedLines` with 1-based line
 *     number, raw text, reason, and JFX rewrite suggestion.
 */

import type {
  JfxPackage,
  JfxStep,
  ProblemCategory,
  RiskLevel,
} from "@justfixit/shared-types";
import { getOperation, type Platform } from "./operations/index.js";
import { isSensitiveStatPath } from "./config/denied-paths.js";
import {
  isBlockedMutatingRegistryKey,
  isDeniedOrSensitivePath,
  isIpLiteral,
} from "./platform/validate.js";

// ─── Configuration Constants ─────────────────────────────────────

/** Maximum script input size accepted by the converter (256 KiB). */
export const MAX_CONVERTER_SCRIPT_BYTES = 256 * 1024;

/** Maximum number of script lines accepted in a single conversion pass. */
export const MAX_CONVERTER_SCRIPT_LINES = 2000;

/** Package ID validation pattern matching `jfx-package.schema.json`. */
const PACKAGE_ID_RE = /^[a-z0-9./-]+$/;

/** Rejects path-like traversal or empty segments in `package_id`. */
function isValidPackageId(id: string): boolean {
  return (
    PACKAGE_ID_RE.test(id) &&
    !id.includes("..") &&
    !id.includes("//") &&
    !/^[./]|[./]$/.test(id)
  );
}

/** Semantic version validation pattern matching `jfx-package.schema.json`. */
const SEMVER_RE = /^\d+\.\d+\.\d+$/;

/** Safe identifier pattern matching `platform/validate.ts::validateIdentifier`. */
const IDENTIFIER_RE = /^[A-Za-z0-9._:@+-]+$/;

/** Safe network adapter pattern matching `platform/validate.ts::validateAdapterName`. */
const ADAPTER_RE = /^[A-Za-z0-9._ -]+$/;

/** Safe config/registry key pattern matching `platform/validate.ts::validateConfigKey`. */
const CONFIG_KEY_RE = /^[A-Za-z0-9_.-]+$/;

/** Shell metacharacters forbidden in config/registry values. */
const CONFIG_VALUE_BAD_CHARS = /[\0\r\n;|&`$()<>'"\\{}!*?^%]/;

/** Maximum identifier length matching `platform/validate.ts`. */
const MAX_IDENTIFIER_LEN = 128;

/** Maximum config/registry value length matching `platform/validate.ts`. */
const MAX_CONFIG_VALUE_LEN = 1024;

/** Maximum wait seconds matching `platform/validate.ts`. */
const MAX_WAIT_SECONDS = 3600;

/** Risk-level severity ordering for computing honest aggregate metadata risk. */
const RISK_ORDER: Record<RiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

// ─── Denied Path & Registry Policy (Browser-Safe Mirror) ─────────

const EXACT_DENIED_ROOTS = new Set([
  "/",
  "/system",
  "/usr",
  "/bin",
  "/sbin",
  "/etc",
  "/private/etc",
  "/var",
  "/private/var",
  "/library",
  "/tmp",
  "/private/tmp",
  "/root",
  "/home",
  "/users",
  "/boot",
  "/dev",
  "/proc",
  "/sys",
  "c:",
  "c:/",
  "c:/windows",
  "c:/windows/system32",
  "c:/program files",
  "c:/program files (x86)",
  "c:/users",
]);

const DENIED_PATH_PREFIXES = [
  "/etc/shadow",
  "/etc/passwd",
  "/etc/sudoers",
  "/boot",
  "/dev",
  "/proc",
  "/sys",
  "/system/library",
  "c:/windows/system32/config/sam",
  "c:/windows/system32/config/system",
  "c:/windows/system32/config/security",
  "c:/bootmgr",
  "c:/boot",
  "~/.ssh",
  "/root/.ssh",
  "/var/root/.ssh",
  "~/.gnupg",
  "~/.aws/credentials",
  "~/.aws/config",
  "~/.config/gcloud",
  "~/.kube/config",
  "~/.docker/config.json",
  "~/library/keychains",
  "/library/keychains",
];

/** Windows per-user sensitive credential/key subpaths (case-insensitive after normalization). */
const WINDOWS_USER_SENSITIVE_RE =
  /^c:\/users\/[^/]+\/(?:appdata\/(?:local|roaming)\/microsoft\/credentials|\.ssh|\.gnupg|\.aws\/(?:credentials|config)|\.kube\/config|\.docker\/config\.json)(?:\/|$)/;

const DENIED_EXTENSIONS = [
  ".env",
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".keychain",
  ".keychain-db",
  ".jks",
];

const DENIED_FILENAMES = new Set([
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "id_dsa",
  "credentials.json",
  "service-account.json",
  ".netrc",
  ".npmrc",
  ".pypirc",
]);

const SENSITIVE_REGISTRY_PREFIXES = [
  "HKLM\\SAM",
  "HKLM\\SECURITY",
  "HKEY_LOCAL_MACHINE\\SAM",
  "HKEY_LOCAL_MACHINE\\SECURITY",
];

// ─── Control-Flow & Dangerous Command Sets ───────────────────────

const CONTROL_FLOW_TOKENS = new Set([
  "if",
  "else",
  "elseif",
  "elif",
  "fi",
  "then",
  "for",
  "foreach",
  "foreach-object",
  "while",
  "until",
  "do",
  "done",
  "switch",
  "case",
  "esac",
  "try",
  "catch",
  "finally",
  "function",
  "param",
  "trap",
  "{",
  "}",
]);

const DANGEROUS_PS_COMMANDS = new Set([
  "invoke-expression",
  "iex",
  "invoke-command",
  "icm",
  "invoke-webrequest",
  "iwr",
  "invoke-restmethod",
  "irm",
  "start-process",
  "saps",
  "start",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "pwsh.exe",
  "wscript",
  "cscript",
  "mshta",
  "rundll32",
  "regsvr32",
  "certutil",
  "bitsadmin",
  "curl",
  "wget",
  "format-volume",
  "clear-disk",
]);

const DANGEROUS_BASH_COMMANDS = new Set([
  "eval",
  "exec",
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "python",
  "python3",
  "perl",
  "ruby",
  "node",
  "curl",
  "wget",
  "nc",
  "ncat",
  "socat",
  "dd",
  "mkfs",
  "fdisk",
  "parted",
  "shred",
  "su",
  "source",
  ".",
]);

// ─── Public Types ────────────────────────────────────────────────

/** Requested script language (`auto` infers from shebang, cmdlets, or platform). */
export type ScriptLanguage = "powershell" | "bash" | "auto";

/** Resolved concrete script language. */
export type DetectedScriptLanguage = "powershell" | "bash";

/** Options for converting a PowerShell or Bash script to a JFX 1.0 package. */
export interface ConvertScriptOptions {
  /** Source script language (`"powershell"`, `"bash"`, or `"auto"`). Defaults to `"auto"`. */
  language?: ScriptLanguage;
  /** Target execution OS platform. */
  platform: Platform;
  /** Reverse-DNS package identifier (defaults to `org.community.<slug>`). */
  packageId?: string;
  /** Human-readable package title. */
  name?: string;
  /** Plain-English package description. */
  description?: string;
  /** Package author label. */
  author?: string;
  /** Semver package version (defaults to `"1.0.0"`). */
  version?: string;
  /** Problem category (auto-inferred from mapped ops when omitted). */
  category?: ProblemCategory;
  /** Optional catalog tier (`"vendor" | "community" | "experimental"`). */
  tier?: "vendor" | "community" | "experimental";
  /**
   * When `true` (the default), any unsupported or unsafe line causes `valid: false`
   * and suppresses package emission (`package: null`). Set `false` explicitly to
   * opt into best-effort partial conversion annotated as unverified.
   */
  strict?: boolean;
}

/** A single source script line that could not be safely converted to JFX 1.0. */
export interface UnsupportedScriptLine {
  /** 1-based line number in the source script. */
  lineNumber: number;
  /** Trimmed raw source line. */
  raw: string;
  /** Concrete reason the line was rejected or could not be mapped. */
  reason: string;
  /** Actionable suggestion for rewriting the intent into constrained JFX 1.0. */
  suggestion?: string;
}

/** A single source script line successfully mapped to a constrained JFX 1.0 op. */
export interface MappedScriptStep {
  /** 1-based line number in the source script. */
  lineNumber: number;
  /** Trimmed raw source line. */
  raw: string;
  /** Emitted JFX 1.0 `op` string. */
  op: string;
  /** Optional synthesized pre-flight op (e.g. `BACKUP_FILE` before `DELETE_FILE`). */
  preFlightOp?: string;
  /** Optional ordered pre-flight ops (e.g. conditional `BACKUP_FILE` or `READ_REGISTRY` capture). */
  preFlightOps?: Array<{
    op: string;
    on_fail?: JfxStep["on_fail"];
    timeout_seconds?: number;
  }>;
  /** Optional synthesized rollback op (e.g. `START_SERVICE` for `STOP_SERVICE`). */
  rollbackOp?: string;
  /** Optional additional rollback ops (e.g. `IF ... END_IF` restore/cleanup blocks). */
  extraRollbackOps?: string[];
  /** Optional synthesized verification check (e.g. `CHECK_SERVICE status '<svc>'`). */
  verificationCriterion?: string;
}

/** Result of converting a PowerShell or Bash script into a JFX 1.0 package. */
export interface ScriptConversionResult {
  /** `true` only when at least one valid JFX step was produced and all gates passed. */
  valid: boolean;
  /** Resolved concrete script language (`"powershell"` or `"bash"`). */
  language: DetectedScriptLanguage;
  /** Target platform for the converted package. */
  platform: Platform;
  /** Generated JFX 1.0 package (`null` when conversion fails or `strict` rejects). */
  package: JfxPackage | null;
  /** Ordered list of successfully mapped JFX operations. */
  mappedSteps: MappedScriptStep[];
  /** Lines rejected or skipped fail-closed (never emitted as raw shell). */
  unsupportedLines: UnsupportedScriptLine[];
  /** Actionable error diagnostics when `valid` is `false`. */
  diagnostics: string[];
  /** Non-fatal authoring notes (snapshot guidance, skipped lines in non-strict mode, etc.). */
  warnings: string[];
  /** Canonical RFC 8785 `sha256:<hex>` content hash when computed (populated by Node API). */
  contentHash: string | null;
}

// ─── Language Detection ──────────────────────────────────────────

const POWERSHELL_HINTS = [
  /\b(?:restart|start|stop|get|set)-service\b/i,
  /\bclear-dnsclientcache\b/i,
  /\b(?:set|get|remove)-itemproperty(?:value)?\b/i,
  /\bremove-item\b/i,
  /\btest-path\b/i,
  /\b(?:stop|get)-process\b/i,
  /\bstart-mpscan\b/i,
  /\bupdate-mpsignature\b/i,
  /\bwrite-(?:host|output)\b/i,
  /\bstart-sleep\b/i,
  /\binvoke-(?:expression|command|webrequest|restmethod)\b/i,
  /\b(?:hk(?:lm|cu|cr|u|cc)|hkey_local_machine|hkey_current_user):\\/i,
  /\b(?:winget|sfc|dism|netsh|ipconfig|vssadmin|pnputil)\b/i,
];

const BASH_HINTS = [
  /^\s*#!\/(?:usr\/bin\/env\s+)?(?:bin\/)?(?:ba|z|da|k)?sh\b/m,
  /\b(?:systemctl|launchctl|dscacheutil|resolvectl|systemd-resolve)\b/,
  /\b(?:apt-get|apt|brew|dnf)\s+(?:install|upgrade|remove|uninstall|reinstall)\b/,
  /\b(?:pkill|killall)\b/,
  /^\s*(?:sudo\s+)?(?:rm|echo|mkdir|cp|mv|sleep)\s+/m,
];

/**
 * Deterministically infer whether `script` is PowerShell or Bash.
 *
 * Explicit `"powershell"` or `"bash"` values are returned unchanged. When
 * `"auto"` is supplied, shebangs and command markers are inspected first, with
 * `platform` (`windows` -> PowerShell, `macos`/`linux` -> Bash) as the tiebreaker.
 */
export function detectScriptLanguage(
  script: string,
  requested: ScriptLanguage | undefined,
  platform: Platform,
): DetectedScriptLanguage {
  if (requested === "powershell" || requested === "bash") {
    return requested;
  }
  if (/^\s*#!\/.*sh\b/m.test(script)) {
    return "bash";
  }
  let psScore = 0;
  let bashScore = 0;
  for (const re of POWERSHELL_HINTS) {
    if (re.test(script)) psScore += 1;
  }
  for (const re of BASH_HINTS) {
    if (re.test(script)) bashScore += 1;
  }
  if (psScore > bashScore) return "powershell";
  if (bashScore > psScore) return "bash";
  return platform === "windows" ? "powershell" : "bash";
}

// ─── Validation Helpers ──────────────────────────────────────────

function hasControlChar(val: string): boolean {
  for (let i = 0; i < val.length; i += 1) {
    const code = val.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function isSafeIdentifier(val: string | undefined): val is string {
  return (
    typeof val === "string" &&
    val.length > 0 &&
    val.length <= MAX_IDENTIFIER_LEN &&
    !val.startsWith("-") &&
    !val.includes("..") &&
    !val.includes("'") &&
    IDENTIFIER_RE.test(val)
  );
}

function isSafeAdapterName(val: string | undefined): val is string {
  return (
    typeof val === "string" &&
    val.length > 0 &&
    val.trim() === val &&
    val.length <= MAX_IDENTIFIER_LEN &&
    !val.startsWith("-") &&
    !val.includes("..") &&
    !val.includes("'") &&
    ADAPTER_RE.test(val)
  );
}

function isSafeConfigKey(val: string | undefined): val is string {
  return (
    typeof val === "string" &&
    val.length > 0 &&
    val.length <= MAX_IDENTIFIER_LEN &&
    !val.startsWith("-") &&
    !val.includes("..") &&
    CONFIG_KEY_RE.test(val)
  );
}

function isSafeConfigValue(val: string | undefined): val is string {
  return (
    typeof val === "string" &&
    val.length <= MAX_CONFIG_VALUE_LEN &&
    /^[\x20-\x7e]*$/.test(val) &&
    !CONFIG_VALUE_BAD_CHARS.test(val)
  );
}

function hasDynamicShellVar(val: string): boolean {
  return val.includes("$") || /%[A-Za-z0-9_]+%/.test(val);
}

function normalizePathForCheck(raw: string): string {
  let unified = raw.trim().replace(/\\/g, "/").toLowerCase();
  if (unified.startsWith("//?/") || unified.startsWith("//./")) {
    unified = unified.slice(4);
  }
  const isAbsPosix = unified.startsWith("/");
  const driveMatch = /^([a-z]:)(?:\/(.*))?$/.exec(unified);
  if (driveMatch) {
    const drive = driveMatch[1];
    const rest = driveMatch[2] ?? "";
    const parts = rest.split("/").filter((seg) => seg.length > 0 && seg !== ".");
    if (parts.length === 0) {
      return unified.includes("/") ? `${drive}/` : drive;
    }
    return `${drive}/${parts.join("/")}`;
  }
  const parts = unified.split("/").filter((seg) => seg.length > 0 && seg !== ".");
  if (isAbsPosix) {
    return parts.length === 0 ? "/" : `/${parts.join("/")}`;
  }
  return parts.join("/");
}

function buildNormalizedPathCandidates(rawPath: string): {
  norm: string;
  candidates: Set<string>;
} {
  const norm = normalizePathForCheck(rawPath);
  const candidates = new Set<string>([norm]);
  if (norm.startsWith("/private/")) {
    candidates.add(norm.slice("/private".length));
  }
  const userHome = /^\/(?:users|home)\/[^/]+(\/.*)?$/.exec(norm);
  if (userHome) {
    const rest = userHome[1] ?? "";
    candidates.add(rest ? `~${rest}` : "~");
  }
  return { norm, candidates };
}

/**
 * Checks whether `rawPath` targets a sensitive credential/key/system location
 * (shared by both mutating ops and read-only `Test-Path`/`test -e` checks).
 */
function isSensitiveFsPath(rawPath: string): boolean {
  const { norm, candidates } = buildNormalizedPathCandidates(rawPath);

  for (const prefix of DENIED_PATH_PREFIXES) {
    for (const c of candidates) {
      if (c === prefix || c.startsWith(`${prefix}/`)) {
        return true;
      }
    }
  }
  if (WINDOWS_USER_SENSITIVE_RE.test(norm)) {
    return true;
  }

  const filename = norm.split("/").pop() ?? norm;
  if (DENIED_FILENAMES.has(filename)) {
    return true;
  }
  for (const ext of DENIED_EXTENSIONS) {
    if (filename.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

function isDeniedOrSensitiveFsPath(rawPath: string): boolean {
  const { norm, candidates } = buildNormalizedPathCandidates(rawPath);
  if (norm.length === 0 || /^[a-z]:\/?$/.test(norm)) {
    return true;
  }
  for (const c of candidates) {
    if (EXACT_DENIED_ROOTS.has(c) || c === "~") {
      return true;
    }
  }
  return isSensitiveFsPath(rawPath);
}

function validateSafeTargetFilePath(
  rawPath: string | undefined,
  allowReadOnlyRoot: boolean,
): { ok: true; path: string } | { ok: false; reason: string } {
  if (!rawPath || rawPath.trim().length === 0) {
    return { ok: false, reason: "missing file path argument" };
  }
  const trimmed = rawPath.trim();
  if (trimmed.startsWith("-")) {
    return { ok: false, reason: `path "${trimmed}" starts with '-' (option injection risk)` };
  }
  if (trimmed.includes("'") || hasControlChar(trimmed)) {
    return { ok: false, reason: `path "${trimmed}" contains disallowed quotes or control characters` };
  }
  if (hasDynamicShellVar(trimmed)) {
    return { ok: false, reason: `dynamic variable expansion in path "${trimmed}" cannot be statically verified` };
  }
  // Reject Windows drive-relative paths (e.g. `C:Windows\System32\config\SAM`) fail-closed.
  if (/^[A-Za-z]:(?![\\/])/.test(trimmed)) {
    return {
      ok: false,
      reason: `Windows drive-relative path "${trimmed}" is forbidden (use an explicit absolute path like C:\\...)`,
    };
  }
  if (trimmed.includes("*") || trimmed.includes("?") || trimmed.includes("[")) {
    return { ok: false, reason: `wildcards/globs are forbidden in JFX file paths ("${trimmed}")` };
  }
  const slashNorm = trimmed.replace(/\\/g, "/");
  if (slashNorm.startsWith("//?/") || slashNorm.startsWith("//./")) {
    return { ok: false, reason: `Win32 device path prefix is denied ("${trimmed}")` };
  }
  const segments = trimmed.split(/[/\\]/);
  if (segments.some((s) => s === "..")) {
    return { ok: false, reason: `path traversal ('..') is forbidden ("${trimmed}")` };
  }
  if (!allowReadOnlyRoot && (isDeniedOrSensitiveFsPath(trimmed) || isDeniedOrSensitivePath(trimmed))) {
    return { ok: false, reason: `path "${trimmed}" targets a protected root or sensitive location` };
  }
  if (allowReadOnlyRoot && (isSensitiveFsPath(trimmed) || isSensitiveStatPath(trimmed))) {
    return { ok: false, reason: `path "${trimmed}" targets a sensitive location` };
  }
  return { ok: true, path: trimmed };
}

/**
 * Normalize PowerShell registry paths (`HKLM:\Software\...`, `Registry::HKEY_LOCAL_MACHINE\...`)
 * into canonical JFX/reg.exe format (`HKLM\Software\...`) and enforce hive safety.
 */
function normalizeAndValidateRegistryPath(
  rawPath: string | undefined,
): { ok: true; path: string } | { ok: false; reason: string } {
  if (!rawPath || rawPath.trim().length === 0) {
    return { ok: false, reason: "missing Windows registry path" };
  }
  let p = rawPath.trim();
  if (hasDynamicShellVar(p) || p.includes("'") || hasControlChar(p)) {
    return { ok: false, reason: `registry path "${p}" contains disallowed characters or variables` };
  }
  if (/^registry::/i.test(p)) {
    p = p.slice("registry::".length);
  }
  // Convert PowerShell drive syntax (`HKLM:\...`, `HKCU:/...`) to `HKLM\...`
  p = p.replace(/^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG):([\\/])/i, "$1\\");
  p = p.replace(/\//g, "\\");

  if (p.startsWith("-") || p.includes("..") || p.includes("\\\\")) {
    return { ok: false, reason: `invalid or unsafe Windows registry path "${p}"` };
  }
  // Strip trailing backslashes so combining `${path}\\${valueName}` never creates `\\`.
  p = p.replace(/\\+$/, "");
  const upper = p.toUpperCase();
  const validHives = [
    "HKLM\\",
    "HKCU\\",
    "HKCR\\",
    "HKU\\",
    "HKCC\\",
    "HKEY_LOCAL_MACHINE\\",
    "HKEY_CURRENT_USER\\",
    "HKEY_CLASSES_ROOT\\",
    "HKEY_USERS\\",
    "HKEY_CURRENT_CONFIG\\",
  ];
  const matched = validHives.find((h) => upper.startsWith(h));
  if (!matched) {
    return { ok: false, reason: `registry path "${p}" must start with a supported local hive (e.g. HKLM:\\ or HKCU:\\)` };
  }
  const subkey = p.slice(matched.length).trim().replace(/^\\+|\\+$/g, "");
  if (subkey.length === 0) {
    return { ok: false, reason: `registry path "${p}" must specify a non-empty subkey` };
  }
  if (
    SENSITIVE_REGISTRY_PREFIXES.some(
      (prefix) => upper === prefix || upper.startsWith(`${prefix}\\`),
    )
  ) {
    return { ok: false, reason: `denied sensitive Windows registry hive "${p}"` };
  }
  return { ok: true, path: p };
}

function isRegistryPathCandidate(rawPath: string | undefined): boolean {
  if (!rawPath) return false;
  return /^(?:registry::)?(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG):?[\\/]/i.test(
    rawPath.trim(),
  );
}

// ─── Quote-Aware Shell Tokenizer & Metacharacter Guard ───────────

interface TokenizedLine {
  ok: true;
  tokens: string[];
  hadInlineComment: boolean;
}

interface TokenizeFailure {
  ok: false;
  reason: string;
  suggestion?: string;
}

/**
 * Quote-aware shell line tokenizer that fails closed on pipes, command
 * chaining, redirections, command substitutions, backticks, unclosed quotes,
 * and trailing line continuations.
 */
function tokenizeScriptLine(
  rawLine: string,
  language: DetectedScriptLanguage,
): TokenizedLine | TokenizeFailure {
  const line = rawLine.trim();
  if (hasControlChar(line.replace(/\t/g, " "))) {
    return { ok: false, reason: "line contains ASCII control characters" };
  }

  // Reject trailing line continuation (`\` in Bash, `` ` `` in PowerShell)
  if (language === "bash" && /(?:^|[^\\])\\$/.test(line)) {
    return {
      ok: false,
      reason: "multi-line backslash continuation is not supported",
      suggestion: "Combine the command onto a single line before converting to JFX.",
    };
  }
  if (language === "powershell" && /`$/.test(line)) {
    return {
      ok: false,
      reason: "multi-line PowerShell backtick continuation is not supported",
      suggestion: "Combine the cmdlet onto a single line before converting to JFX.",
    };
  }

  const tokens: string[] = [];
  let current = "";
  let inQuote: "'" | '"' | null = null;
  let tokenStarted = false;
  let hadInlineComment = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];

    if (inQuote === "'") {
      if (ch === "'") {
        // PowerShell escaped single quote `''` inside single quotes
        if (language === "powershell" && next === "'") {
          current += "'";
          i += 1;
        } else {
          inQuote = null;
        }
      } else {
        current += ch;
      }
      continue;
    }

    if (inQuote === '"') {
      // Command substitution inside double quotes is always blocked fail-closed.
      if (ch === "$" && next === "(") {
        return {
          ok: false,
          reason: "command substitution '$(...)' is forbidden in JFX conversion",
          suggestion: "Replace dynamic subshell expressions with explicit static JFX operations.",
        };
      }
      if (ch === "`") {
        return {
          ok: false,
          reason: "backtick command substitution or escape is forbidden in JFX conversion",
          suggestion: "Remove backticks and pass explicit static values.",
        };
      }
      if (ch === '"') {
        inQuote = null;
      } else if (language === "bash" && ch === "\\" && (next === '"' || next === "\\")) {
        current += next;
        i += 1;
      } else {
        current += ch;
      }
      continue;
    }

    // Outside quotes: strip inline comment when `#` begins a token
    if (ch === "#" && !tokenStarted) {
      hadInlineComment = true;
      break;
    }

    // Reject shell operators outside quotes
    if (ch === "|") {
      return {
        ok: false,
        reason: "pipes ('|' / '||') cannot be expressed as raw shell in JFX 1.0",
        suggestion: "Split each intended remediation action into discrete JFX operations.",
      };
    }
    if (ch === ";") {
      return {
        ok: false,
        reason: "command chaining (';') is not allowed on a single line",
        suggestion: "Put each command on its own line so each step maps to a JFX op.",
      };
    }
    if (ch === "&") {
      return {
        ok: false,
        reason: "shell chaining/backgrounding ('&' / '&&') or PowerShell call operator is forbidden",
        suggestion: "Put each safe command on its own line; JFX handles step sequencing and on_fail.",
      };
    }
    if (ch === ">" || ch === "<") {
      return {
        ok: false,
        reason: `I/O redirection ('${ch}') is forbidden in JFX conversion`,
        suggestion: "Use JFX file operations (MODIFY_CONFIG, COPY_FILE, READ_FILE_CONTENT) or LOG.",
      };
    }
    if (ch === "`") {
      return {
        ok: false,
        reason: "backtick command substitution is forbidden in JFX conversion",
        suggestion: "Replace backtick evaluation with explicit JFX operations.",
      };
    }
    if (ch === "$" && next === "(") {
      return {
        ok: false,
        reason: "command substitution '$(...)' is forbidden in JFX conversion",
        suggestion: "Replace subshell output with explicit JFX diagnostic/remediation ops.",
      };
    }

    if (ch === "'" || ch === '"') {
      inQuote = ch;
      tokenStarted = true;
      continue;
    }

    if (/\s/.test(ch)) {
      if (tokenStarted) {
        tokens.push(current);
        current = "";
        tokenStarted = false;
      }
      continue;
    }

    current += ch;
    tokenStarted = true;
  }

  if (inQuote !== null) {
    return { ok: false, reason: `unclosed ${inQuote === "'" ? "single" : "double"} quote` };
  }
  if (tokenStarted) {
    tokens.push(current);
  }
  return { ok: true, tokens, hadInlineComment };
}

function sanitizeLogMessage(parts: string[]): string | null {
  const joined = parts
    .join(" ")
    .replace(/[\0\r\n]+/g, " ")
    .replace(/'/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (joined.length === 0) return null;
  // Cap log length to prevent bloated package payloads
  return joined.length > 240 ? `${joined.slice(0, 237)}...` : joined;
}

// ─── Named Parameter Helper (PowerShell) ─────────────────────────

interface ParsedPsArgs {
  params: Map<string, string>;
  switches: Set<string>;
  positionals: string[];
}

function parsePsCmdletArgs(
  args: readonly string[],
  knownValueParams: ReadonlySet<string>,
  knownSwitches: ReadonlySet<string>,
): { ok: true; parsed: ParsedPsArgs } | { ok: false; reason: string } {
  const params = new Map<string, string>();
  const switches = new Set<string>();
  const positionals: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (tok.startsWith("-")) {
      const colonIdx = tok.indexOf(":");
      const rawName = (colonIdx >= 0 ? tok.slice(1, colonIdx) : tok.slice(1)).toLowerCase();
      const inlineVal = colonIdx >= 0 ? tok.slice(colonIdx + 1) : undefined;

      if (knownSwitches.has(rawName)) {
        if (inlineVal !== undefined && !["true", "false", "$true", "$false"].includes(inlineVal.toLowerCase())) {
          return { ok: false, reason: `invalid switch value on -${rawName}` };
        }
        if (inlineVal === undefined || inlineVal.toLowerCase() === "true" || inlineVal.toLowerCase() === "$true") {
          switches.add(rawName);
        }
        continue;
      }

      if (knownValueParams.has(rawName)) {
        const val = inlineVal !== undefined ? inlineVal : args[i + 1];
        if (val === undefined || (inlineVal === undefined && val.startsWith("-"))) {
          return { ok: false, reason: `parameter -${rawName} requires a value` };
        }
        if (inlineVal === undefined) {
          i += 1;
        }
        params.set(rawName, val);
        continue;
      }

      return { ok: false, reason: `unsupported PowerShell parameter '-${rawName}'` };
    }
    positionals.push(tok);
  }

  return { ok: true, parsed: { params, switches, positionals } };
}

/**
 * Resolve PowerShell named parameters and positional fallback slots fail-closed,
 * rejecting conflicting aliases (e.g. `-Path` + `-LiteralPath`) and any extra
 * positional arguments that would otherwise be silently ignored.
 */
function resolvePsSlots(
  parsed: ParsedPsArgs,
  slots: readonly (readonly string[])[],
  cmdRaw: string,
): { ok: true; values: Array<string | undefined> } | { ok: false; reason: string } {
  const values: Array<string | undefined> = [];
  let posIdx = 0;

  for (const names of slots) {
    let found: string | undefined;
    for (const n of names) {
      if (parsed.params.has(n)) {
        if (found !== undefined) {
          return {
            ok: false,
            reason: `${cmdRaw}: conflicting named parameters (${names.map((x) => `-${x}`).join(" / ")})`,
          };
        }
        found = parsed.params.get(n);
      }
    }
    if (found !== undefined) {
      values.push(found);
    } else if (posIdx < parsed.positionals.length) {
      values.push(parsed.positionals[posIdx]);
      posIdx += 1;
    } else {
      values.push(undefined);
    }
  }

  if (posIdx < parsed.positionals.length) {
    const extra = parsed.positionals.slice(posIdx).join(" ");
    return {
      ok: false,
      reason: `${cmdRaw}: unexpected extra positional argument(s) "${extra}"`,
    };
  }
  return { ok: true, values };
}

/**
 * Strip PowerShell `<# ... #>` block comment segments from a single line while
 * preserving any code before `<#`, between inline `<# ... #>` segments, or
 * trailing after `#>` so executable code can never hide on a comment line.
 */
function stripPowerShellBlockComments(
  line: string,
  initiallyInBlock: boolean,
): { remaining: string; inBlockComment: boolean; openedBlock: boolean } {
  let out = "";
  let inBlock = initiallyInBlock;
  let openedBlock = false;
  let inQuote: "'" | '"' | null = null;

  for (let i = 0; i < line.length; i += 1) {
    if (inBlock) {
      if (line[i] === "#" && line[i + 1] === ">") {
        inBlock = false;
        out += " ";
        i += 1;
      }
      continue;
    }

    const ch = line[i];
    const next = line[i + 1];

    if (inQuote === "'") {
      out += ch;
      if (ch === "'") {
        if (next === "'") {
          out += next;
          i += 1;
        } else {
          inQuote = null;
        }
      }
      continue;
    }

    if (inQuote === '"') {
      out += ch;
      if (ch === '"') {
        inQuote = null;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      inQuote = ch;
      out += ch;
      continue;
    }

    // Standard `#` line comment outside quotes terminates scanning for `<#`.
    if (ch === "#" && (out.length === 0 || /\s/.test(out[out.length - 1]))) {
      out += line.slice(i);
      break;
    }

    if (ch === "<" && next === "#") {
      inBlock = true;
      openedBlock = true;
      i += 1;
      continue;
    }

    out += ch;
  }

  return { remaining: out.trim(), inBlockComment: inBlock, openedBlock };
}

// ─── Mapping Outcome Type ────────────────────────────────────────

type LineMapOutcome =
  | {
      kind: "mapped";
      steps: Array<{
        op: string;
        preFlightOp?: string;
        preFlightOps?: Array<{
          op: string;
          on_fail?: JfxStep["on_fail"];
          timeout_seconds?: number;
        }>;
        rollbackOp?: string;
        extraRollbackOps?: string[];
        verificationCriterion?: string;
      }>;
      warning?: string;
    }
  | {
      kind: "unsupported";
      reason: string;
      suggestion?: string;
    };

/**
 * Shared fail-safe `COPY_FILE` step builder for both Bash `cp` and PowerShell `Copy-Item`:
 *   - Pre-flight: backs up `dstPath` only if it already exists (`IF CHECK_FILE exists ...`).
 *   - Rollback: restores `dstPath` from `dstPath.bak` when a backup was captured, or
 *     deletes the newly created `dstPath` when no backup existed.
 */
function buildSafeCopyFileStep(srcPath: string, dstPath: string) {
  return {
    op: `COPY_FILE '${srcPath}' '${dstPath}'`,
    preFlightOps: [
      {
        op: `IF CHECK_FILE exists '${dstPath}'`,
        on_fail: "CONTINUE" as const,
        timeout_seconds: 30,
      },
      {
        op: `BACKUP_FILE '${dstPath}'`,
        on_fail: "ABORT" as const,
        timeout_seconds: 30,
      },
      {
        op: "END_IF",
        on_fail: "CONTINUE" as const,
        timeout_seconds: 15,
      },
    ],
    rollbackOp: `IF CHECK_FILE exists '${dstPath}.bak'`,
    extraRollbackOps: [
      `RESTORE_FILE '${dstPath}'`,
      "END_IF",
      `IF CHECK_FILE exists '${dstPath}.bak' == false`,
      `DELETE_FILE '${dstPath}'`,
      "END_IF",
    ],
    verificationCriterion: `CHECK_FILE exists '${dstPath}'`,
  };
}

// ─── PowerShell Command Mapper ───────────────────────────────────

function mapNetshCommand(args: readonly string[], platform: Platform): LineMapOutcome {
  if (platform !== "windows") {
    return {
      kind: "unsupported",
      reason: "`netsh` is Windows-only and cannot target platform `" + platform + "`",
      suggestion: "Set --platform windows or replace with a cross-platform JFX network op.",
    };
  }
  const lower = args.map((a) => a.toLowerCase());
  const first = lower[0] ?? "";
  const iface = first === "int" || first === "interface";

  // Typed SET_DNS_SERVER when `netsh interface ip set dns <adapter> static <IP>`
  if (
    args.length === 7 &&
    iface &&
    lower[1] === "ip" &&
    lower[2] === "set" &&
    lower[3] === "dns" &&
    isSafeAdapterName(args[4]) &&
    lower[5] === "static" &&
    isIpLiteral(args[6])
  ) {
    return {
      kind: "mapped",
      steps: [
        {
          op: `SET_DNS_SERVER '${args[4]}' '${args[6]}'`,
          rollbackOp: `RUN_SYSTEM_TOOL 'netsh' 'interface' 'ip' 'set' 'dns' '${args[4]}' 'dhcp'`,
          verificationCriterion: "CHECK_DNS resolve example.com",
        },
      ],
    };
  }

  // Exact parity with `platform/validate.ts::validateSystemToolArgs("netsh", ...)`
  const ipShowNouns = new Set(["config", "addresses", "dnsservers", "interfaces"]);
  const wlanShowNouns = new Set(["interfaces", "profiles", "networks", "drivers"]);
  const fwProfiles = new Set([
    "allprofiles",
    "currentprofile",
    "domainprofile",
    "privateprofile",
    "publicprofile",
  ]);

  const allowed =
    (args.length === 2 && first === "winsock" && lower[1] === "reset") ||
    (args.length === 3 && first === "winsock" && lower[1] === "show" && lower[2] === "catalog") ||
    (args.length === 3 && iface && lower[1] === "ip" && lower[2] === "reset") ||
    (args.length === 4 && iface && lower[1] === "ip" && lower[2] === "show" && ipShowNouns.has(lower[3])) ||
    (args.length === 3 && iface && lower[1] === "show" && lower[2] === "interface") ||
    (args.length === 5 &&
      iface &&
      lower[1] === "set" &&
      lower[2] === "interface" &&
      isSafeAdapterName(args[3]) &&
      lower[4] === "enable") ||
    (args.length === 6 &&
      iface &&
      lower[1] === "ip" &&
      lower[2] === "set" &&
      lower[3] === "dns" &&
      isSafeAdapterName(args[4]) &&
      lower[5] === "dhcp") ||
    (args.length === 3 && first === "wlan" && lower[1] === "show" && wlanShowNouns.has(lower[2])) ||
    (args.length === 2 && first === "wlan" && lower[1] === "disconnect") ||
    (args.length === 3 && first === "advfirewall" && lower[1] === "show" && fwProfiles.has(lower[2])) ||
    (args.length === 5 &&
      first === "advfirewall" &&
      lower[1] === "set" &&
      fwProfiles.has(lower[2]) &&
      lower[3] === "state" &&
      lower[4] === "on");

  if (!allowed) {
    return {
      kind: "unsupported",
      reason: `netsh arguments "${args.join(" ")}" are outside the safe JFX allowlist`,
      suggestion:
        "Use allowlisted netsh commands (e.g. `winsock reset`, `int ip reset`, `advfirewall set allprofiles state on`) or typed JFX network ops (`FLUSH_DNS`, `SET_DNS_SERVER`, `RESET_NETWORK_ADAPTER`).",
    };
  }

  // Ensure no single quotes or whitespace-splitting ambiguity in adapter args
  if (args.some((a) => a.includes("'") || hasDynamicShellVar(a))) {
    return {
      kind: "unsupported",
      reason: "netsh arguments contain disallowed quotes or shell variables",
    };
  }

  const quotedArgs = args.map((a) => `'${a}'`).join(" ");
  return {
    kind: "mapped",
    steps: [
      {
        op: `RUN_SYSTEM_TOOL 'netsh' ${quotedArgs}`,
        verificationCriterion:
          first === "winsock" || iface ? "CHECK_NETWORK connectivity 1.1.1.1" : undefined,
      },
    ],
  };
}

function mapWingetCommand(args: readonly string[]): LineMapOutcome {
  const sub = (args[0] ?? "").toLowerCase();
  const opMap: Record<string, { op: string; rollback?: string }> = {
    install: { op: "INSTALL_PACKAGE", rollback: "UNINSTALL_PACKAGE" },
    upgrade: { op: "UPDATE_PACKAGE" },
    repair: { op: "REPAIR_PACKAGE" },
    uninstall: { op: "UNINSTALL_PACKAGE" },
  };
  const targetOp = opMap[sub];
  if (!targetOp) {
    return {
      kind: "unsupported",
      reason: `winget subcommand "${sub || "(none)"}" is not supported`,
      suggestion: "Use `winget install|upgrade|repair|uninstall --id <Package.Id>`.",
    };
  }

  let pkgId: string | undefined;
  for (let i = 1; i < args.length; i += 1) {
    const a = args[i];
    const lower = a.toLowerCase();
    if (lower === "--id" || lower === "-i") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        return { kind: "unsupported", reason: "winget --id requires a package identifier" };
      }
      pkgId = next;
      i += 1;
    } else if (lower.startsWith("--id=")) {
      pkgId = a.slice("--id=".length);
    } else if (lower === "--source" || lower === "-s") {
      const src = (args[i + 1] ?? "").toLowerCase();
      if (src !== "winget") {
        return {
          kind: "unsupported",
          reason: `custom winget source "${args[i + 1] ?? ""}" is rejected (only official 'winget' source is allowed)`,
          suggestion: "Remove custom --source flags; JFX pins WinGet installs to --source winget.",
        };
      }
      i += 1;
    } else if (lower.startsWith("--source=")) {
      const src = lower.slice("--source=".length);
      if (src !== "winget") {
        return {
          kind: "unsupported",
          reason: `custom winget source "${src}" is rejected (only official 'winget' source is allowed)`,
        };
      }
    } else if (
      [
        "-e",
        "--exact",
        "-h",
        "--silent",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--force",
      ].includes(lower)
    ) {
      continue;
    } else if (a.startsWith("-")) {
      return { kind: "unsupported", reason: `unsupported winget flag "${a}"` };
    } else if (!pkgId) {
      pkgId = a;
    } else {
      return { kind: "unsupported", reason: `unexpected extra winget argument "${a}"` };
    }
  }

  if (!isSafeIdentifier(pkgId)) {
    return {
      kind: "unsupported",
      reason: `winget package identifier "${pkgId ?? ""}" is missing or invalid`,
      suggestion: "Pass an explicit static WinGet package ID (e.g. `winget upgrade --id Mozilla.Firefox`).",
    };
  }

  return {
    kind: "mapped",
    steps: [
      {
        op: `${targetOp.op} '${pkgId}'`,
        rollbackOp: targetOp.rollback ? `${targetOp.rollback} '${pkgId}'` : undefined,
      },
    ],
  };
}

function mapPowerShellTokens(
  tokens: readonly string[],
  platform: Platform,
  readRegCounter: { value: number },
  prevRegCounter: { value: number },
): LineMapOutcome {
  if (tokens.length === 0) {
    return { kind: "unsupported", reason: "empty command" };
  }
  const cmdRaw = tokens[0];
  const cmd = cmdRaw.toLowerCase().replace(/\.exe$/, "");
  const args = tokens.slice(1);

  if (CONTROL_FLOW_TOKENS.has(cmd)) {
    return {
      kind: "unsupported",
      reason: `PowerShell control-flow keyword '${cmdRaw}' cannot be auto-converted`,
      suggestion: "Express conditional logic using explicit JFX `diagnostics.detection_rules` or `IF`/`END_IF` steps.",
    };
  }
  if (DANGEROUS_PS_COMMANDS.has(cmd) || cmd.startsWith("$")) {
    return {
      kind: "unsupported",
      reason: `arbitrary or unsafe PowerShell command '${cmdRaw}' is blocked fail-closed`,
      suggestion: "Replace arbitrary shell/download/process execution with constrained JFX 1.0 operations.",
    };
  }

  // ── Service cmdlets ──
  if (
    cmd === "restart-service" ||
    cmd === "start-service" ||
    cmd === "stop-service" ||
    cmd === "get-service"
  ) {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["name", "erroraction"]),
      new Set(["force", "passthru"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(parsed.parsed, [["name"]], cmdRaw);
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [svc] = resolved.values;
    if (!isSafeIdentifier(svc)) {
      return {
        kind: "unsupported",
        reason: `${cmdRaw}: requires a single static service identifier`,
        suggestion: `Use \`${cmdRaw} -Name <ServiceName>\` with a literal service name.`,
      };
    }
    if (cmd === "restart-service") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `RESTART_SERVICE '${svc}'`,
            rollbackOp: `START_SERVICE '${svc}'`,
            verificationCriterion: `CHECK_SERVICE status '${svc}'`,
          },
        ],
      };
    }
    if (cmd === "start-service") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `START_SERVICE '${svc}'`,
            rollbackOp: `STOP_SERVICE '${svc}'`,
            verificationCriterion: `CHECK_SERVICE status '${svc}'`,
          },
        ],
      };
    }
    if (cmd === "stop-service") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `STOP_SERVICE '${svc}'`,
            rollbackOp: `START_SERVICE '${svc}'`,
            verificationCriterion: `CHECK_SERVICE status '${svc}'`,
          },
        ],
      };
    }
    return {
      kind: "mapped",
      steps: [{ op: `CHECK_SERVICE status '${svc}'` }],
    };
  }

  if (cmd === "set-service") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["name", "startuptype", "erroraction"]),
      new Set(["passthru"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(parsed.parsed, [["name"]], cmdRaw);
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [svc] = resolved.values;
    const startup = parsed.parsed.params.get("startuptype")?.toLowerCase();
    if (!isSafeIdentifier(svc)) {
      return { kind: "unsupported", reason: "Set-Service requires a single static service name" };
    }
    if (startup === "automatic" || startup === "automaticdelayedstart") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `ENABLE_SERVICE '${svc}'`,
            rollbackOp: `DISABLE_SERVICE '${svc}'`,
            verificationCriterion: `CHECK_SERVICE status '${svc}'`,
          },
        ],
      };
    }
    if (startup === "disabled") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `DISABLE_SERVICE '${svc}'`,
            rollbackOp: `ENABLE_SERVICE '${svc}'`,
            verificationCriterion: `CHECK_SERVICE status '${svc}'`,
          },
        ],
      };
    }
    return {
      kind: "unsupported",
      reason: `Set-Service -StartupType '${startup ?? ""}' has no direct JFX equivalent (only Automatic or Disabled)`,
      suggestion: "Use `ENABLE_SERVICE` (Automatic) or `DISABLE_SERVICE` (Disabled).",
    };
  }

  // ── DNS flush & ipconfig ──
  if (cmd === "clear-dnsclientcache") {
    if (args.length > 0) {
      return { kind: "unsupported", reason: "Clear-DnsClientCache does not accept arguments in JFX conversion" };
    }
    return {
      kind: "mapped",
      steps: [
        {
          op: "FLUSH_DNS",
          verificationCriterion: "CHECK_DNS resolve example.com",
        },
      ],
    };
  }

  if (cmd === "ipconfig") {
    if (args.length === 1 && args[0].toLowerCase() === "/flushdns") {
      return {
        kind: "mapped",
        steps: [
          {
            op: "FLUSH_DNS",
            verificationCriterion: "CHECK_DNS resolve example.com",
          },
        ],
      };
    }
    const allowedIpconfig = new Set(["/release", "/renew", "/registerdns", "/all", "/displaydns"]);
    if (platform === "windows" && args.length === 1 && allowedIpconfig.has(args[0].toLowerCase())) {
      return {
        kind: "mapped",
        steps: [
          {
            op: `RUN_SYSTEM_TOOL 'ipconfig' '${args[0].toLowerCase()}'`,
            verificationCriterion: "CHECK_NETWORK connectivity 1.1.1.1",
          },
        ],
      };
    }
    return {
      kind: "unsupported",
      reason: `ipconfig arguments "${args.join(" ")}" are not allowlisted for platform "${platform}"`,
      suggestion: "Use `FLUSH_DNS` for DNS cache clearing or allowlisted Windows `ipconfig` switches.",
    };
  }

  // ── Registry cmdlets (Windows-only) ──
  if (cmd === "set-itemproperty") {
    if (platform !== "windows") {
      return {
        kind: "unsupported",
        reason: `Set-ItemProperty (registry) is Windows-only and cannot target platform "${platform}"`,
      };
    }
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "name", "value", "type", "erroraction"]),
      new Set(["force", "passthru"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(
      parsed.parsed,
      [["path", "literalpath"], ["name"], ["value"]],
      cmdRaw,
    );
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [rawPath, valName, valData] = resolved.values;

    const regCheck = normalizeAndValidateRegistryPath(rawPath);
    if (!regCheck.ok) return { kind: "unsupported", reason: regCheck.reason };
    if (!isSafeConfigKey(valName)) {
      return {
        kind: "unsupported",
        reason: `Set-ItemProperty -Name "${valName ?? ""}" is missing or invalid`,
      };
    }
    if (isBlockedMutatingRegistryKey(regCheck.path, valName)) {
      return {
        kind: "unsupported",
        reason: `Set-ItemProperty denied on persistence or security-critical Windows registry key "${regCheck.path}\\${valName}"`,
        suggestion: "Security-critical registry keys (UAC EnableLUA, Run/RunOnce, Winlogon, Defender, LSA, SAM, SECURITY) cannot be mutated in JFX packages.",
      };
    }
    if (!isSafeConfigValue(valData)) {
      return {
        kind: "unsupported",
        reason: `Set-ItemProperty -Value "${valData ?? ""}" is missing or contains unsafe characters`,
      };
    }

    const explicitType = parsed.parsed.params.get("type");
    prevRegCounter.value += 1;
    const prevRegVar = `prev_reg_${prevRegCounter.value}`;
    const combinedRegPath = `${regCheck.path}\\${valName}`;
    return {
      kind: "mapped",
      steps: [
        {
          op: `SET_REGISTRY '${regCheck.path}' '${valName}' '${valData}'`,
          preFlightOps: [
            {
              op: `READ_REGISTRY '${combinedRegPath}' → $${prevRegVar}`,
              on_fail: "CONTINUE",
              timeout_seconds: 30,
            },
          ],
          rollbackOp: `IF $${prevRegVar}`,
          extraRollbackOps: [
            `SET_REGISTRY '${regCheck.path}' '${valName}' '$${prevRegVar}'`,
            "END_IF",
          ],
          verificationCriterion: `CHECK_REGISTRY exists '${regCheck.path}'`,
        },
      ],
      ...(explicitType !== undefined
        ? {
            warning: `Set-ItemProperty -Type '${explicitType}' is not preserved by JFX SET_REGISTRY (defaults to REG_SZ); verify target registry value type before publishing.`,
          }
        : {}),
    };
  }

  if (cmd === "get-itemproperty" || cmd === "get-itempropertyvalue") {
    if (platform !== "windows") {
      return {
        kind: "unsupported",
        reason: `${cmdRaw} (registry) is Windows-only and cannot target platform "${platform}"`,
      };
    }
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "name", "erroraction"]),
      new Set([]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(
      parsed.parsed,
      [["path", "literalpath"], ["name"]],
      cmdRaw,
    );
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [rawPath, valName] = resolved.values;
    const regCheck = normalizeAndValidateRegistryPath(rawPath);
    if (!regCheck.ok) return { kind: "unsupported", reason: regCheck.reason };

    let fullPath = regCheck.path;
    if (valName !== undefined) {
      if (!isSafeConfigKey(valName)) {
        return { kind: "unsupported", reason: `${cmdRaw} -Name "${valName}" is invalid` };
      }
      fullPath = `${regCheck.path}\\${valName}`;
    }

    readRegCounter.value += 1;
    return {
      kind: "mapped",
      steps: [
        {
          op: `READ_REGISTRY '${fullPath}' → $reg_val_${readRegCounter.value}`,
        },
      ],
    };
  }

  if (cmd === "remove-itemproperty") {
    if (platform !== "windows") {
      return {
        kind: "unsupported",
        reason: `Remove-ItemProperty (registry) is Windows-only and cannot target platform "${platform}"`,
      };
    }
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "name", "erroraction"]),
      new Set(["force"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(
      parsed.parsed,
      [["path", "literalpath"], ["name"]],
      cmdRaw,
    );
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [rawPath, valName] = resolved.values;
    const regCheck = normalizeAndValidateRegistryPath(rawPath);
    if (!regCheck.ok) return { kind: "unsupported", reason: regCheck.reason };
    if (!isSafeConfigKey(valName)) {
      return {
        kind: "unsupported",
        reason: `Remove-ItemProperty requires a valid static -Name value (got "${valName ?? ""}")`,
      };
    }
    if (isBlockedMutatingRegistryKey(regCheck.path, valName)) {
      return {
        kind: "unsupported",
        reason: `Remove-ItemProperty denied on persistence or security-critical Windows registry key "${regCheck.path}\\${valName}"`,
      };
    }

    const combined = `${regCheck.path}\\${valName}`;
    return {
      kind: "mapped",
      steps: [
        {
          op: `DELETE_REGISTRY '${combined}'`,
          rollbackOp: `LOG 'Rollback hint: restore deleted registry entry ${combined} from pre-flight snapshot'`,
        },
      ],
      warning: `Verify DELETE_REGISTRY '${combined}' carefully: JFX DELETE_REGISTRY deletes the full specified registry path.`,
    };
  }

  // ── Filesystem cmdlets ──
  if (cmd === "remove-item" || cmd === "ri" || cmd === "del" || cmd === "erase") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "erroraction"]),
      new Set(["force", "recurse"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    if (parsed.parsed.switches.has("recurse")) {
      return {
        kind: "unsupported",
        reason: "recursive deletion (`Remove-Item -Recurse`) is forbidden in JFX 1.0",
        suggestion:
          "Use `CLEAR_TEMP_FILES`, `CLEAR_BROWSER_CACHE`, or delete specific individual files with `DELETE_FILE`.",
      };
    }
    const resolved = resolvePsSlots(parsed.parsed, [["path", "literalpath"]], cmdRaw);
    if (!resolved.ok) {
      return {
        kind: "unsupported",
        reason: resolved.reason,
        suggestion: "Specify a single explicit file path per line.",
      };
    }
    const [target] = resolved.values;
    const pathCheck = validateSafeTargetFilePath(target, false);
    if (!pathCheck.ok) {
      return {
        kind: "unsupported",
        reason: `Remove-Item blocked fail-closed: ${pathCheck.reason}`,
        suggestion:
          "Target a single non-system file path without wildcards, or use `CLEAR_TEMP_FILES` for temp cleanup.",
      };
    }
    return {
      kind: "mapped",
      steps: [
        {
          op: `DELETE_FILE '${pathCheck.path}'`,
          preFlightOp: `BACKUP_FILE '${pathCheck.path}'`,
          rollbackOp: `RESTORE_FILE '${pathCheck.path}'`,
        },
      ],
    };
  }

  if (cmd === "copy-item" || cmd === "copy" || cmd === "cpi" || cmd === "cp") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "destination", "erroraction"]),
      new Set(["force", "passthru", "recurse"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    if (parsed.parsed.switches.has("recurse")) {
      return {
        kind: "unsupported",
        reason: "recursive copy (`Copy-Item -Recurse`) is forbidden in JFX 1.0 auto-conversion",
        suggestion: "Specify individual file paths with `COPY_FILE '<source>' '<destination>'`.",
      };
    }
    const resolved = resolvePsSlots(
      parsed.parsed,
      [["path", "literalpath"], ["destination"]],
      cmdRaw,
    );
    if (!resolved.ok) {
      return {
        kind: "unsupported",
        reason: resolved.reason,
        suggestion: "Specify explicit `<source>` and `<destination>` file paths.",
      };
    }
    const [rawSrc, rawDst] = resolved.values;
    const src = validateSafeTargetFilePath(rawSrc, false);
    if (!src.ok) return { kind: "unsupported", reason: `${cmdRaw} source blocked: ${src.reason}` };
    const dst = validateSafeTargetFilePath(rawDst, false);
    if (!dst.ok) return { kind: "unsupported", reason: `${cmdRaw} destination blocked: ${dst.reason}` };
    return {
      kind: "mapped",
      steps: [buildSafeCopyFileStep(src.path, dst.path)],
    };
  }

  if (cmd === "test-path") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["path", "literalpath", "pathtype", "erroraction"]),
      new Set([]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(parsed.parsed, [["path", "literalpath"]], cmdRaw);
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [target] = resolved.values;
    if (isRegistryPathCandidate(target)) {
      if (platform !== "windows") {
        return {
          kind: "unsupported",
          reason: `Test-Path registry check is Windows-only and cannot target platform "${platform}"`,
        };
      }
      const regCheck = normalizeAndValidateRegistryPath(target);
      if (!regCheck.ok) return { kind: "unsupported", reason: regCheck.reason };
      return {
        kind: "mapped",
        steps: [{ op: `CHECK_REGISTRY exists '${regCheck.path}'` }],
      };
    }
    const pathCheck = validateSafeTargetFilePath(target, true);
    if (!pathCheck.ok) {
      return { kind: "unsupported", reason: `Test-Path blocked: ${pathCheck.reason}` };
    }
    return {
      kind: "mapped",
      steps: [{ op: `CHECK_FILE exists '${pathCheck.path}'` }],
    };
  }

  // ── Process cmdlets ──
  if (cmd === "stop-process" || cmd === "get-process") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["name", "erroraction"]),
      new Set(["force", "passthru"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(parsed.parsed, [["name"]], cmdRaw);
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [proc] = resolved.values;
    if (!isSafeIdentifier(proc)) {
      return {
        kind: "unsupported",
        reason: `${cmdRaw}: requires a single static process name (numeric -Id PIDs are not portable)`,
        suggestion: `Use \`${cmdRaw} -Name <ProcessName>\` with a static executable/process name.`,
      };
    }
    if (cmd === "get-process") {
      return {
        kind: "mapped",
        steps: [{ op: `CHECK_PROCESS running '${proc}'` }],
      };
    }
    const opName = parsed.parsed.switches.has("force") ? "KILL_PROCESS" : "STOP_PROCESS";
    return {
      kind: "mapped",
      steps: [{ op: `${opName} '${proc}'` }],
    };
  }

  // ── WinGet ──
  if (cmd === "winget") {
    return mapWingetCommand(args);
  }

  // ── System repair tools (Windows-only) ──
  if (cmd === "sfc") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `sfc is Windows-only (target platform: ${platform})` };
    }
    const flag = args.length === 1 ? args[0].toLowerCase() : "";
    if (flag === "/scannow" || flag === "/verifyonly") {
      return {
        kind: "mapped",
        steps: [{ op: `RUN_SYSTEM_TOOL 'sfc' '${flag}'` }],
      };
    }
    return {
      kind: "unsupported",
      reason: `sfc arguments "${args.join(" ")}" are not allowlisted (only /scannow or /verifyonly)`,
      suggestion: "Use `sfc /scannow` or `sfc /verifyonly`.",
    };
  }

  if (cmd === "dism") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `dism is Windows-only (target platform: ${platform})` };
    }
    const lower = args.map((a) => a.toLowerCase());
    const allowedActions: Record<string, string> = {
      "/restorehealth": "/RestoreHealth",
      "/checkhealth": "/CheckHealth",
      "/scanhealth": "/ScanHealth",
      "/startcomponentcleanup": "/StartComponentCleanup",
      "/analyzecomponentstore": "/AnalyzeComponentStore",
    };
    if (
      args.length === 3 &&
      lower[0] === "/online" &&
      lower[1] === "/cleanup-image" &&
      lower[2] in allowedActions
    ) {
      const action = allowedActions[lower[2]];
      return {
        kind: "mapped",
        steps: [{ op: `RUN_SYSTEM_TOOL 'dism' '/Online /Cleanup-Image ${action}'` }],
      };
    }
    return {
      kind: "unsupported",
      reason: `dism arguments "${args.join(" ")}" are outside the safe JFX allowlist`,
      suggestion:
        "Use `dism /Online /Cleanup-Image /CheckHealth` or `/RestoreHealth` (no `/Source`, `/LogPath`, or feature/package mutations).",
    };
  }

  if (cmd === "netsh") {
    return mapNetshCommand(args, platform);
  }

  if (cmd === "start-mpscan") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `Start-MpScan is Windows-only (target platform: ${platform})` };
    }
    const parsed = parsePsCmdletArgs(args, new Set(["scantype", "erroraction"]), new Set([]));
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    if (parsed.parsed.positionals.length > 0) {
      return {
        kind: "unsupported",
        reason: `Start-MpScan: unexpected extra positional argument(s) "${parsed.parsed.positionals.join(" ")}"`,
      };
    }
    const scanType = (parsed.parsed.params.get("scantype") ?? "quickscan").toLowerCase();
    if (scanType === "quickscan") {
      return {
        kind: "mapped",
        steps: [{ op: "RUN_SYSTEM_TOOL 'mpcmdrun' '-Scan -ScanType 1'" }],
      };
    }
    if (scanType === "fullscan") {
      return {
        kind: "mapped",
        steps: [{ op: "RUN_SYSTEM_TOOL 'mpcmdrun' '-Scan -ScanType 2'" }],
      };
    }
    return {
      kind: "unsupported",
      reason: `Start-MpScan -ScanType '${scanType}' is not supported (only QuickScan or FullScan)`,
    };
  }

  if (cmd === "update-mpsignature") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `Update-MpSignature is Windows-only (target platform: ${platform})` };
    }
    if (args.length > 0) {
      return { kind: "unsupported", reason: "Update-MpSignature does not accept arguments in JFX conversion" };
    }
    return {
      kind: "mapped",
      steps: [{ op: "RUN_SYSTEM_TOOL 'mpcmdrun' '-SignatureUpdate'" }],
    };
  }

  if (cmd === "vssadmin") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `vssadmin is Windows-only (target platform: ${platform})` };
    }
    const lower = args.map((a) => a.toLowerCase());
    if (lower.length === 2 && lower[0] === "list" && lower[1] === "writers") {
      return {
        kind: "mapped",
        steps: [
          {
            op: "CHECK_SERVICE status 'VSS'",
            verificationCriterion: "CHECK_SERVICE status 'VSS'",
          },
        ],
        warning:
          "Mapped `vssadmin list writers` to `CHECK_SERVICE status 'VSS'` (`vssadmin` is outside the `RUN_SYSTEM_TOOL` allowlist).",
      };
    }
    return {
      kind: "unsupported",
      reason: `vssadmin arguments "${args.join(" ")}" are blocked fail-closed (only read-only \`vssadmin list writers\` maps to VSS check)`,
      suggestion: "Never delete shadow copies in fixes; use `CHECK_SERVICE status 'VSS'` to check Volume Shadow Copy.",
    };
  }

  if (cmd === "pnputil") {
    if (platform !== "windows") {
      return { kind: "unsupported", reason: `pnputil is Windows-only (target platform: ${platform})` };
    }
    const lower = args.map((a) => a.toLowerCase());
    if (lower.length === 1 && (lower[0] === "/enum-drivers" || lower[0] === "/enum-devices")) {
      return {
        kind: "mapped",
        steps: [{ op: "GET_SYSTEM_INFO → $system_info" }],
        warning: `Mapped read-only \`pnputil ${args[0]}\` to \`GET_SYSTEM_INFO → $system_info\` (driver tools are outside the JFX \`RUN_SYSTEM_TOOL\` allowlist).`,
      };
    }
    return {
      kind: "unsupported",
      reason: `mutating pnputil command "${tokens.join(" ")}" is excluded from the constrained JFX 1.0 vocabulary`,
      suggestion:
        "Kernel driver installation/removal is intentionally outside JFX; use signed OS updates or vendor `REPAIR_PACKAGE` instead.",
    };
  }

  // ── Logging & Wait ──
  if (cmd === "write-host" || cmd === "write-output") {
    const parsed = parsePsCmdletArgs(
      args,
      new Set(["object", "inputobject", "foregroundcolor", "backgroundcolor", "separator"]),
      new Set(["nonewline"]),
    );
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const explicitMsg = parsed.parsed.params.get("object") ?? parsed.parsed.params.get("inputobject");
    const msgParts = explicitMsg ? [explicitMsg, ...parsed.parsed.positionals] : parsed.parsed.positionals;
    const sanitized = sanitizeLogMessage(msgParts);
    if (!sanitized) {
      return { kind: "unsupported", reason: `${cmdRaw}: empty log message` };
    }
    return {
      kind: "mapped",
      steps: [{ op: `LOG '${sanitized}'` }],
    };
  }

  if (cmd === "start-sleep") {
    const parsed = parsePsCmdletArgs(args, new Set(["seconds", "s"]), new Set([]));
    if (!parsed.ok) return { kind: "unsupported", reason: parsed.reason };
    const resolved = resolvePsSlots(parsed.parsed, [["seconds", "s"]], cmdRaw);
    if (!resolved.ok) return { kind: "unsupported", reason: resolved.reason };
    const [rawSecs] = resolved.values;
    if (!rawSecs || !/^\d{1,4}$/.test(rawSecs) || Number(rawSecs) > MAX_WAIT_SECONDS) {
      return {
        kind: "unsupported",
        reason: `Start-Sleep duration "${rawSecs ?? ""}" must be an integer 0..${MAX_WAIT_SECONDS} seconds`,
      };
    }
    return {
      kind: "mapped",
      steps: [{ op: `WAIT ${Number(rawSecs)}` }],
    };
  }

  return {
    kind: "unsupported",
    reason: `PowerShell command '${cmdRaw}' has no safe JFX 1.0 mapping`,
    suggestion:
      "Rewrite this step using an operation from the 52-op JFX vocabulary (see packages/jfx-lang/README.md).",
  };
}

// ─── Bash Command Mapper ─────────────────────────────────────────

function mapSystemctlCommand(args: readonly string[], platform: Platform): LineMapOutcome {
  if (args.length === 0) {
    return { kind: "unsupported", reason: "systemctl requires a subcommand" };
  }
  const sub = args[0].toLowerCase();
  const rest = args.slice(1);

  if (sub === "daemon-reload" && rest.length === 0) {
    if (platform !== "linux") {
      return { kind: "unsupported", reason: "systemctl daemon-reload is Linux-only" };
    }
    return {
      kind: "mapped",
      steps: [{ op: "RUN_SYSTEM_TOOL 'systemctl' 'daemon-reload'" }],
    };
  }

  // Filter optional `--` and `--no-pager` (on read-only status/is-active) while rejecting arbitrary flags
  const isReadonly = sub === "status" || sub === "is-active";
  const units: string[] = [];
  let seenDoubleDash = false;
  for (const arg of rest) {
    if (!seenDoubleDash && arg === "--") {
      seenDoubleDash = true;
      continue;
    }
    if (!seenDoubleDash && isReadonly && arg.toLowerCase() === "--no-pager") {
      continue;
    }
    if (arg.startsWith("-") || arg.includes("/") || arg.includes("\\") || !isSafeIdentifier(arg)) {
      return {
        kind: "unsupported",
        reason: `systemctl argument "${arg}" is blocked or unsupported`,
        suggestion: "Use a single plain systemd unit name without remote/root flags.",
      };
    }
    units.push(arg);
  }

  if (units.length !== 1) {
    return {
      kind: "unsupported",
      reason: `systemctl ${sub} requires exactly one unit name (received ${units.length})`,
    };
  }
  const unit = units[0];

  switch (sub) {
    case "restart":
      return {
        kind: "mapped",
        steps: [
          {
            op: `RESTART_SERVICE '${unit}'`,
            rollbackOp: `START_SERVICE '${unit}'`,
            verificationCriterion: `CHECK_SERVICE status '${unit}'`,
          },
        ],
      };
    case "start":
      return {
        kind: "mapped",
        steps: [
          {
            op: `START_SERVICE '${unit}'`,
            rollbackOp: `STOP_SERVICE '${unit}'`,
            verificationCriterion: `CHECK_SERVICE status '${unit}'`,
          },
        ],
      };
    case "stop":
      return {
        kind: "mapped",
        steps: [
          {
            op: `STOP_SERVICE '${unit}'`,
            rollbackOp: `START_SERVICE '${unit}'`,
            verificationCriterion: `CHECK_SERVICE status '${unit}'`,
          },
        ],
      };
    case "enable":
      return {
        kind: "mapped",
        steps: [
          {
            op: `ENABLE_SERVICE '${unit}'`,
            rollbackOp: `DISABLE_SERVICE '${unit}'`,
            verificationCriterion: `CHECK_SERVICE status '${unit}'`,
          },
        ],
      };
    case "disable":
      return {
        kind: "mapped",
        steps: [
          {
            op: `DISABLE_SERVICE '${unit}'`,
            rollbackOp: `ENABLE_SERVICE '${unit}'`,
            verificationCriterion: `CHECK_SERVICE status '${unit}'`,
          },
        ],
      };
    case "status":
    case "is-active":
      return {
        kind: "mapped",
        steps: [{ op: `CHECK_SERVICE status '${unit}'` }],
      };
    default:
      return {
        kind: "unsupported",
        reason: `systemctl subcommand '${sub}' has no safe JFX 1.0 mapping`,
        suggestion: "Use restart, start, stop, enable, disable, or status/is-active.",
      };
  }
}

function extractLaunchdLabel(rawTarget: string | undefined): string | null {
  if (!rawTarget) return null;
  let candidate = rawTarget;
  if (candidate.startsWith("system/")) {
    candidate = candidate.slice("system/".length);
  } else if (/^gui\/\d+\//.test(candidate)) {
    candidate = candidate.replace(/^gui\/\d+\//, "");
  }
  if (candidate.includes("/") || candidate.includes("\\")) {
    return null;
  }
  return isSafeIdentifier(candidate) ? candidate : null;
}

function mapLaunchctlCommand(args: readonly string[]): LineMapOutcome {
  if (args.length === 0) {
    return { kind: "unsupported", reason: "launchctl requires a subcommand" };
  }
  const sub = args[0].toLowerCase();
  const rest = args.slice(1);

  if (sub === "kickstart") {
    const filtered = rest.filter((a) => a !== "-k" && a !== "-p");
    if (filtered.length !== 1) {
      return { kind: "unsupported", reason: "launchctl kickstart requires a single service target" };
    }
    const label = extractLaunchdLabel(filtered[0]);
    if (!label) {
      return { kind: "unsupported", reason: `invalid launchd service target "${filtered[0]}"` };
    }
    return {
      kind: "mapped",
      steps: [
        {
          op: `RESTART_SERVICE '${label}'`,
          rollbackOp: `START_SERVICE '${label}'`,
          verificationCriterion: `CHECK_SERVICE status '${label}'`,
        },
      ],
    };
  }

  if (sub === "start" || sub === "stop" || sub === "list" || sub === "enable" || sub === "disable") {
    if (rest.length !== 1) {
      return { kind: "unsupported", reason: `launchctl ${sub} requires exactly one service label` };
    }
    const label = extractLaunchdLabel(rest[0]);
    if (!label) {
      return { kind: "unsupported", reason: `invalid launchd service label "${rest[0]}"` };
    }
    if (sub === "start") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `START_SERVICE '${label}'`,
            rollbackOp: `STOP_SERVICE '${label}'`,
            verificationCriterion: `CHECK_SERVICE status '${label}'`,
          },
        ],
      };
    }
    if (sub === "stop") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `STOP_SERVICE '${label}'`,
            rollbackOp: `START_SERVICE '${label}'`,
            verificationCriterion: `CHECK_SERVICE status '${label}'`,
          },
        ],
      };
    }
    if (sub === "enable") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `ENABLE_SERVICE '${label}'`,
            rollbackOp: `DISABLE_SERVICE '${label}'`,
            verificationCriterion: `CHECK_SERVICE status '${label}'`,
          },
        ],
      };
    }
    if (sub === "disable") {
      return {
        kind: "mapped",
        steps: [
          {
            op: `DISABLE_SERVICE '${label}'`,
            rollbackOp: `ENABLE_SERVICE '${label}'`,
            verificationCriterion: `CHECK_SERVICE status '${label}'`,
          },
        ],
      };
    }
    return {
      kind: "mapped",
      steps: [{ op: `CHECK_SERVICE status '${label}'` }],
    };
  }

  return {
    kind: "unsupported",
    reason: `launchctl subcommand '${sub}' is not mapped (arbitrary plist load/bootstrap is excluded)`,
    suggestion: "Use typed JFX service operations (`RESTART_SERVICE`, `START_SERVICE`, `STOP_SERVICE`, `CHECK_SERVICE`).",
  };
}

function mapPackageManagerCommand(tool: string, args: readonly string[]): LineMapOutcome {
  if (args.length === 0) {
    return { kind: "unsupported", reason: `${tool} requires a subcommand` };
  }
  const sub = args[0].toLowerCase();
  const rest = args.slice(1);

  let mode: "install" | "upgrade" | "repair" | "uninstall" | null = null;
  if (sub === "install") {
    mode = "install";
  } else if (sub === "upgrade" || sub === "update") {
    // Reject bare `apt update` / `apt-get update` metadata refresh without a package target
    if ((tool === "apt" || tool === "apt-get") && sub === "update") {
      return {
        kind: "unsupported",
        reason: `\`${tool} update\` refreshes indexes without naming a package`,
        suggestion: "Remove standalone index refresh or specify an explicit `UPDATE_PACKAGE '<pkg>'` step.",
      };
    }
    mode = "upgrade";
  } else if (sub === "reinstall") {
    mode = "repair";
  } else if (sub === "remove" || sub === "uninstall") {
    mode = "uninstall";
  } else {
    return {
      kind: "unsupported",
      reason: `${tool} subcommand '${sub}' is not mapped to a JFX software operation`,
      suggestion: "Use install, upgrade, reinstall, or remove/uninstall with an explicit package name.",
    };
  }

  const packages: string[] = [];
  for (const a of rest) {
    const lower = a.toLowerCase();
    if (lower === "--only-upgrade" && mode === "install") {
      mode = "upgrade";
      continue;
    }
    if (lower === "--reinstall" && mode === "install") {
      mode = "repair";
      continue;
    }
    if (["-y", "--yes", "-q", "--quiet", "--"].includes(lower)) {
      continue;
    }
    if (a.startsWith("-")) {
      return { kind: "unsupported", reason: `unsupported ${tool} flag "${a}"` };
    }
    if (a.includes("/") || a.includes("\\") || !isSafeIdentifier(a)) {
      return {
        kind: "unsupported",
        reason: `invalid ${tool} package identifier "${a}" (local files/URLs are blocked)`,
      };
    }
    packages.push(a);
  }

  if (packages.length === 0) {
    return {
      kind: "unsupported",
      reason: `${tool} ${sub} requires at least one explicit package name`,
      suggestion: "Name each target package explicitly (e.g. `UPDATE_PACKAGE '<pkg>'`).",
    };
  }

  const opName =
    mode === "install"
      ? "INSTALL_PACKAGE"
      : mode === "upgrade"
        ? "UPDATE_PACKAGE"
        : mode === "repair"
          ? "REPAIR_PACKAGE"
          : "UNINSTALL_PACKAGE";

  return {
    kind: "mapped",
    steps: packages.map((pkg) => ({
      op: `${opName} '${pkg}'`,
      rollbackOp: mode === "install" ? `UNINSTALL_PACKAGE '${pkg}'` : undefined,
    })),
  };
}

function mapBashTokens(tokens: readonly string[], platform: Platform): LineMapOutcome {
  if (tokens.length === 0) {
    return { kind: "unsupported", reason: "empty command" };
  }

  let startIdx = 0;
  // Strip bare leading `sudo` (no flags) because JFX handles elevation per operation natively.
  if (tokens[0] === "sudo") {
    if (tokens.length < 2 || tokens[1].startsWith("-")) {
      return {
        kind: "unsupported",
        reason: "sudo with flags or no command is blocked fail-closed",
        suggestion: "Write the underlying safe command without sudo flags; JFX manages elevation per operation.",
      };
    }
    startIdx = 1;
  }

  const cmd = tokens[startIdx];
  const args = tokens.slice(startIdx + 1);

  if (CONTROL_FLOW_TOKENS.has(cmd)) {
    return {
      kind: "unsupported",
      reason: `shell control-flow keyword '${cmd}' cannot be auto-converted`,
      suggestion: "Express conditions via JFX `diagnostics.detection_rules` or explicit `IF`/`END_IF` steps.",
    };
  }
  if (DANGEROUS_BASH_COMMANDS.has(cmd) || cmd.includes("=")) {
    return {
      kind: "unsupported",
      reason: `unsafe or unmapped shell statement '${cmd}' is blocked fail-closed`,
      suggestion: "Replace arbitrary shells, variable assignments, or network pipes with constrained JFX 1.0 ops.",
    };
  }

  if (cmd === "systemctl") {
    return mapSystemctlCommand(args, platform);
  }

  if (cmd === "launchctl") {
    return mapLaunchctlCommand(args);
  }

  // ── DNS flush ──
  if (cmd === "dscacheutil") {
    if (args.length === 1 && args[0] === "-flushcache") {
      return {
        kind: "mapped",
        steps: [
          {
            op: "FLUSH_DNS",
            verificationCriterion: "CHECK_DNS resolve example.com",
          },
        ],
      };
    }
    return {
      kind: "unsupported",
      reason: `dscacheutil arguments "${args.join(" ")}" are not supported (expected -flushcache)`,
    };
  }

  if (
    (cmd === "resolvectl" && args.length === 1 && args[0] === "flush-caches") ||
    (cmd === "systemd-resolve" && args.length === 1 && args[0] === "--flush-caches")
  ) {
    return {
      kind: "mapped",
      steps: [
        {
          op: "FLUSH_DNS",
          verificationCriterion: "CHECK_DNS resolve example.com",
        },
      ],
    };
  }

  // ── Process termination ──
  if (cmd === "pkill" || cmd === "killall" || cmd === "kill") {
    const allowedSignals = new Set([
      "-9",
      "-15",
      "-term",
      "-sigterm",
      "-kill",
      "-sigkill",
      "-hup",
      "-sighup",
      "-x",
      "--",
    ]);
    let target: string | undefined;
    for (let i = 0; i < args.length; i += 1) {
      const a = args[i];
      const lower = a.toLowerCase();
      if (lower === "-s" || lower === "--signal") {
        const sig = (args[i + 1] ?? "").toLowerCase();
        if (!["term", "sigterm", "kill", "sigkill", "9", "15", "hup", "sighup"].includes(sig)) {
          return { kind: "unsupported", reason: `unsupported signal "${args[i + 1] ?? ""}" for ${cmd}` };
        }
        i += 1;
        continue;
      }
      if (allowedSignals.has(lower)) {
        continue;
      }
      if (a.startsWith("-")) {
        return { kind: "unsupported", reason: `unsupported ${cmd} flag "${a}"` };
      }
      if (target !== undefined) {
        return { kind: "unsupported", reason: `${cmd} accepts a single process name per JFX step` };
      }
      target = a;
    }

    if (!target || !isSafeIdentifier(target)) {
      return {
        kind: "unsupported",
        reason: `${cmd} requires a valid static process name`,
        suggestion: "Use `pkill <process_name>` or `KILL_PROCESS '<process_name>'`.",
      };
    }
    if (cmd === "kill" && /^\d+$/.test(target)) {
      return {
        kind: "unsupported",
        reason: `hardcoded numeric PID '${target}' in \`kill\` is not portable in JFX 1.0`,
        suggestion: "Use a process name with `pkill <process_name>` or `KILL_PROCESS '<process_name>'`.",
      };
    }
    return {
      kind: "mapped",
      steps: [{ op: `KILL_PROCESS '${target}'` }],
    };
  }

  // ── Safe single-file rm ──
  if (cmd === "rm") {
    const paths: string[] = [];
    let endOfFlags = false;
    for (const a of args) {
      if (!endOfFlags && a === "--") {
        endOfFlags = true;
        continue;
      }
      if (!endOfFlags && a.startsWith("-")) {
        // Explicitly reject any recursive flag (`-r`, `-R`, `-rf`, `-fr`, `--recursive`)
        if (/^-[A-Za-z]*[rR]/.test(a) || a === "--recursive") {
          return {
            kind: "unsupported",
            reason: `recursive deletion (\`rm ${a}\`) is strictly forbidden in JFX 1.0`,
            suggestion:
              "Use `CLEAR_TEMP_FILES`, `CLEAR_BROWSER_CACHE`, or delete individual non-system files with `DELETE_FILE`.",
          };
        }
        if (a === "-f" || a === "--force") {
          continue;
        }
        return { kind: "unsupported", reason: `unsupported rm flag "${a}"` };
      }
      paths.push(a);
    }

    if (paths.length !== 1) {
      return {
        kind: "unsupported",
        reason: `rm must target exactly one explicit file path (received ${paths.length})`,
        suggestion: "Put each individual file path on its own line (no wildcards or bulk deletes).",
      };
    }

    const pathCheck = validateSafeTargetFilePath(paths[0], false);
    if (!pathCheck.ok) {
      return {
        kind: "unsupported",
        reason: `rm blocked fail-closed: ${pathCheck.reason}`,
        suggestion:
          "Only single non-system, non-sensitive file paths without wildcards can map to `DELETE_FILE`.",
      };
    }

    return {
      kind: "mapped",
      steps: [
        {
          op: `DELETE_FILE '${pathCheck.path}'`,
          preFlightOp: `BACKUP_FILE '${pathCheck.path}'`,
          rollbackOp: `RESTORE_FILE '${pathCheck.path}'`,
        },
      ],
    };
  }

  // ── Package managers ──
  if (cmd === "apt" || cmd === "apt-get" || cmd === "brew" || cmd === "dnf") {
    return mapPackageManagerCommand(cmd, args);
  }

  // ── Logging ──
  if (cmd === "echo") {
    let idx = 0;
    while (idx < args.length && (args[idx] === "-n" || args[idx] === "-e")) {
      idx += 1;
    }
    const sanitized = sanitizeLogMessage(args.slice(idx));
    if (!sanitized) {
      return { kind: "unsupported", reason: "echo: empty log message" };
    }
    return {
      kind: "mapped",
      steps: [{ op: `LOG '${sanitized}'` }],
    };
  }

  // ── Wait ──
  if (cmd === "sleep") {
    if (args.length !== 1 || !/^\d{1,4}$/.test(args[0]) || Number(args[0]) > MAX_WAIT_SECONDS) {
      return {
        kind: "unsupported",
        reason: `sleep duration "${args.join(" ")}" must be an integer 0..${MAX_WAIT_SECONDS} seconds`,
      };
    }
    return {
      kind: "mapped",
      steps: [{ op: `WAIT ${Number(args[0])}` }],
    };
  }

  // ── Safe file helpers (mkdir / cp / mv / test) ──
  if (cmd === "mkdir") {
    const filtered = args.filter((a) => a !== "-p" && a !== "--parents");
    if (filtered.length !== 1) {
      return { kind: "unsupported", reason: "mkdir requires a single target directory path" };
    }
    const check = validateSafeTargetFilePath(filtered[0], false);
    if (!check.ok) return { kind: "unsupported", reason: `mkdir blocked: ${check.reason}` };
    return {
      kind: "mapped",
      steps: [
        {
          op: `CREATE_DIRECTORY '${check.path}'`,
          verificationCriterion: `CHECK_FILE exists '${check.path}'`,
        },
      ],
    };
  }

  if (cmd === "cp" || cmd === "mv") {
    if (args.some((a) => a.startsWith("-"))) {
      return { kind: "unsupported", reason: `${cmd} flags are not supported in auto-conversion` };
    }
    if (args.length !== 2) {
      return { kind: "unsupported", reason: `${cmd} requires exact <source> <destination> file paths` };
    }
    const src = validateSafeTargetFilePath(args[0], false);
    if (!src.ok) return { kind: "unsupported", reason: `${cmd} source blocked: ${src.reason}` };
    const dst = validateSafeTargetFilePath(args[1], false);
    if (!dst.ok) return { kind: "unsupported", reason: `${cmd} destination blocked: ${dst.reason}` };
    if (cmd === "cp") {
      return {
        kind: "mapped",
        steps: [buildSafeCopyFileStep(src.path, dst.path)],
      };
    }
    return {
      kind: "mapped",
      steps: [
        {
          op: `MOVE_FILE '${src.path}' '${dst.path}'`,
          rollbackOp: `MOVE_FILE '${dst.path}' '${src.path}'`,
          verificationCriterion: `CHECK_FILE exists '${dst.path}'`,
        },
      ],
    };
  }

  if (cmd === "test") {
    if (args.length === 2 && (args[0] === "-e" || args[0] === "-f" || args[0] === "-d")) {
      const check = validateSafeTargetFilePath(args[1], true);
      if (!check.ok) return { kind: "unsupported", reason: `test blocked: ${check.reason}` };
      return {
        kind: "mapped",
        steps: [{ op: `CHECK_FILE exists '${check.path}'` }],
      };
    }
    return {
      kind: "unsupported",
      reason: `test expression "${args.join(" ")}" is not mapped`,
      suggestion: "Use `test -e <path>` (maps to `CHECK_FILE exists '<path>'`).",
    };
  }

  return {
    kind: "unsupported",
    reason: `Bash command '${cmd}' has no safe JFX 1.0 mapping`,
    suggestion:
      "Rewrite this step using an operation from the 52-op JFX vocabulary (see packages/jfx-lang/README.md).",
  };
}

// ─── Category & Metadata Derivation ──────────────────────────────

function deriveSlug(input: string): string {
  const slug = input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return slug || "converted-fix";
}

function inferCategory(ops: readonly string[]): ProblemCategory {
  if (ops.some((o) => o.startsWith("FLUSH_DNS") || o.startsWith("SET_DNS_SERVER") || o.startsWith("RUN_SYSTEM_TOOL 'netsh'") || o.startsWith("RUN_SYSTEM_TOOL 'ipconfig'"))) {
    return "network";
  }
  if (ops.some((o) => o.includes("Spooler") || o.startsWith("CLEAR_PRINT_QUEUE"))) {
    return "printer";
  }
  if (ops.some((o) => o.startsWith("RUN_SYSTEM_TOOL 'mpcmdrun'"))) {
    return "security";
  }
  if (ops.some((o) => o.startsWith("INSTALL_PACKAGE") || o.startsWith("UPDATE_PACKAGE") || o.startsWith("REPAIR_PACKAGE") || o.startsWith("UNINSTALL_PACKAGE"))) {
    return "software-repair";
  }
  if (ops.some((o) => o.startsWith("RUN_SYSTEM_TOOL 'sfc'") || o.startsWith("RUN_SYSTEM_TOOL 'dism'"))) {
    return "system-update";
  }
  return "other";
}

function computeAggregateRisk(ops: readonly string[]): RiskLevel {
  let highest: RiskLevel = "low";
  for (const opLine of ops) {
    const opName = opLine.split(/\s+/)[0] ?? "";
    const def = getOperation(opName);
    const level: RiskLevel = def?.riskLevel ?? "medium";
    if (RISK_ORDER[level] > RISK_ORDER[highest]) {
      highest = level;
    }
  }
  return highest;
}

function isMutatingOperation(opLine: string): boolean {
  const opName = opLine.split(/\s+/)[0] ?? "";
  const def = getOperation(opName);
  if (!def) return true;
  return def.category !== "diagnostic" && def.category !== "flow";
}

// ─── Core Conversion Entrypoint (Browser-Safe) ───────────────────

/**
 * Convert a PowerShell or Bash script into an unsigned JFX 1.0 draft package
 * without Node-only dependencies (browser-safe).
 *
 * Callers in Node should use {@link convertScriptToJfx} from `converter.ts`,
 * which additionally attaches the RFC 8785 `signatures.content_hash` and runs
 * `validatePackage()` + `dryRunPackage()`. Browser callers (e.g. `platform-ui`)
 * attach `signatures.content_hash` via WebCrypto `computeCanonicalContentHash`.
 *
 * @param script - Raw PowerShell or Bash source text (max 256 KiB).
 * @param options - Platform, language, metadata, and strictness options.
 * @returns Structured {@link ScriptConversionResult} with mapped steps,
 *   unsupported-line diagnostics, warnings, and draft package (`content_hash`
 *   placeholder until hashed).
 */
export function convertScriptToJfxDraft(
  script: string,
  options: ConvertScriptOptions,
): ScriptConversionResult {
  const platform = options.platform;
  const fallbackLanguage: DetectedScriptLanguage =
    options.language === "powershell" || options.language === "bash"
      ? options.language
      : platform === "windows"
        ? "powershell"
        : "bash";
  const diagnostics: string[] = [];
  const warnings: string[] = [];
  const mappedSteps: MappedScriptStep[] = [];
  const unsupportedLines: UnsupportedScriptLine[] = [];

  if (typeof script !== "string") {
    diagnostics.push("Input script is empty. Paste PowerShell or Bash remediation commands to convert.");
    return {
      valid: false,
      language: fallbackLanguage,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  // O(1) fast-path ceiling BEFORE regex language detection, `.trim()`, or UTF-8 encoding.
  // Every UTF-16 code unit encodes to >= 1 UTF-8 byte, so `length > max` guarantees oversize.
  if (script.length > MAX_CONVERTER_SCRIPT_BYTES) {
    diagnostics.push(
      `Input script exceeds maximum allowed size of ${MAX_CONVERTER_SCRIPT_BYTES} bytes (${script.length} characters supplied).`,
    );
    return {
      valid: false,
      language: fallbackLanguage,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const byteLen = new TextEncoder().encode(script).byteLength;
  if (byteLen > MAX_CONVERTER_SCRIPT_BYTES) {
    diagnostics.push(
      `Input script exceeds maximum allowed size of ${MAX_CONVERTER_SCRIPT_BYTES} bytes (${byteLen} bytes supplied).`,
    );
    return {
      valid: false,
      language: fallbackLanguage,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const language = detectScriptLanguage(script, options.language, platform);

  if (script.trim().length === 0) {
    diagnostics.push("Input script is empty. Paste PowerShell or Bash remediation commands to convert.");
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const lines = script.split(/\r?\n/);
  if (lines.length > MAX_CONVERTER_SCRIPT_LINES) {
    diagnostics.push(
      `Input script exceeds maximum allowed line count of ${MAX_CONVERTER_SCRIPT_LINES} lines (${lines.length} lines supplied).`,
    );
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const packageName = options.name?.trim() || "Converted Remediation Package";
  const packageId = options.packageId?.trim() || `org.community.${deriveSlug(packageName)}`;
  const version = options.version?.trim() || "1.0.0";

  if (!isValidPackageId(packageId)) {
    diagnostics.push(
      `Invalid package_id "${packageId}": must match ${PACKAGE_ID_RE.source} without '..', '//', or leading/trailing '.' or '/' (e.g. org.example.dns-reset).`,
    );
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }
  if (!SEMVER_RE.test(version)) {
    diagnostics.push(`Invalid version "${version}": must be semantic version X.Y.Z.`);
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const readRegCounter = { value: 0 };
  const prevRegCounter = { value: 0 };
  let inPsBlockComment = false;
  let psBlockCommentStartLine = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNumber = i + 1;
    let effectiveLine = lines[i].trim();

    if (effectiveLine.length === 0) {
      continue;
    }

    // PowerShell multi-line & inline block comments `<# ... #>`: strip comment
    // segments while keeping any code before/after so trailing commands never bypass checks.
    if (language === "powershell") {
      const stripped = stripPowerShellBlockComments(effectiveLine, inPsBlockComment);
      if (!inPsBlockComment && stripped.inBlockComment && stripped.openedBlock) {
        psBlockCommentStartLine = lineNumber;
      }
      inPsBlockComment = stripped.inBlockComment;
      effectiveLine = stripped.remaining;
      if (effectiveLine.length === 0) {
        continue;
      }
    }

    // Standard single-line comments and shebangs (`# ...`)
    if (effectiveLine.startsWith("#")) {
      continue;
    }

    const tokenized = tokenizeScriptLine(effectiveLine, language);
    if (!tokenized.ok) {
      unsupportedLines.push({
        lineNumber,
        raw: effectiveLine,
        reason: tokenized.reason,
        suggestion: tokenized.suggestion,
      });
      continue;
    }

    if (tokenized.tokens.length === 0) {
      continue;
    }

    const outcome =
      language === "powershell"
        ? mapPowerShellTokens(tokenized.tokens, platform, readRegCounter, prevRegCounter)
        : mapBashTokens(tokenized.tokens, platform);

    if (outcome.kind === "unsupported") {
      unsupportedLines.push({
        lineNumber,
        raw: effectiveLine,
        reason: outcome.reason,
        suggestion: outcome.suggestion,
      });
      continue;
    }

    if (outcome.warning) {
      warnings.push(`Line ${lineNumber}: ${outcome.warning}`);
    }

    for (const step of outcome.steps) {
      mappedSteps.push({
        lineNumber,
        raw: effectiveLine,
        op: step.op,
        preFlightOp: step.preFlightOp,
        preFlightOps: step.preFlightOps,
        rollbackOp: step.rollbackOp,
        extraRollbackOps: step.extraRollbackOps,
        verificationCriterion: step.verificationCriterion,
      });
    }
  }

  if (inPsBlockComment) {
    unsupportedLines.push({
      lineNumber: psBlockCommentStartLine,
      raw: "<#",
      reason: "unclosed PowerShell block comment `<#`",
      suggestion: "Close the block comment with `#>`.",
    });
  }

  if (mappedSteps.length === 0) {
    diagnostics.push(
      "Conversion produced 0 valid JFX 1.0 operations. Review unsupportedLines and rewrite commands using the 52-operation JFX vocabulary.",
    );
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  const strict = options.strict ?? true;

  if (strict && unsupportedLines.length > 0) {
    diagnostics.push(
      `Strict mode rejected conversion: ${unsupportedLines.length} unsupported or unsafe line(s) found. Remove or rewrite them into constrained JFX 1.0 operations:`,
    );
    for (const u of unsupportedLines) {
      const hint = u.suggestion ? ` Suggestion: ${u.suggestion}` : "";
      diagnostics.push(`  Line ${u.lineNumber}: ${u.reason}.${hint}`);
    }
    return {
      valid: false,
      language,
      platform,
      package: null,
      mappedSteps,
      unsupportedLines,
      diagnostics,
      warnings,
      contentHash: null,
    };
  }

  if (!strict) {
    if (unsupportedLines.length > 0) {
      warnings.push(
        `Unverified non-strict conversion: ${unsupportedLines.length} unsupported or unsafe line(s) were excluded and NOT emitted as shell. Review unsupportedLines before submitting.`,
      );
    } else {
      warnings.push(
        "Unverified non-strict conversion mode enabled (strict: false): verify all converted operations before publishing.",
      );
    }
  }

  // ── Synthesize pre-flight, execution, rollback, and verification ──

  const ops = mappedSteps.map((s) => s.op);
  const hasMutating = ops.some(isMutatingOperation);

  const preFlightSteps: JfxStep[] = [];
  const seenPreFlight = new Set<string>();
  if (hasMutating) {
    preFlightSteps.push({
      step: 1,
      op: "LOG 'Pre-flight note: runtime captures pre-execution target file backup manifest before mutating steps (service/registry state relies on explicit pre-flight/rollback steps)'",
      on_fail: "CONTINUE",
      timeout_seconds: 15,
    });
  }
  for (const s of mappedSteps) {
    if (s.preFlightOps && s.preFlightOps.length > 0) {
      const blockKey = s.preFlightOps.map((p) => `${p.op}\0${p.on_fail ?? "ABORT"}`).join("\n");
      if (!seenPreFlight.has(blockKey)) {
        seenPreFlight.add(blockKey);
        for (const pf of s.preFlightOps) {
          preFlightSteps.push({
            step: preFlightSteps.length + 1,
            op: pf.op,
            on_fail: pf.on_fail ?? "ABORT",
            timeout_seconds: pf.timeout_seconds ?? 30,
          });
        }
      }
    } else if (s.preFlightOp && !seenPreFlight.has(s.preFlightOp)) {
      seenPreFlight.add(s.preFlightOp);
      preFlightSteps.push({
        step: preFlightSteps.length + 1,
        op: s.preFlightOp,
        on_fail: "ABORT",
        timeout_seconds: 30,
      });
    }
  }

  const executionSteps: JfxStep[] = mappedSteps.map((s, idx) => ({
    step: idx + 1,
    op: s.op,
    on_fail: isMutatingOperation(s.op) ? "ROLLBACK" : "CONTINUE",
    timeout_seconds: s.op.startsWith("RUN_SYSTEM_TOOL") ? 300 : 60,
  }));

  // Reverse-order rollback synthesis for deterministic undo (atomic block dedup preserves IF/END_IF balance)
  const rollbackOps: string[] = [];
  const seenRollbackBlocks = new Set<string>();
  for (let i = mappedSteps.length - 1; i >= 0; i -= 1) {
    const stepBlock: string[] = [];
    if (mappedSteps[i].rollbackOp) {
      stepBlock.push(mappedSteps[i].rollbackOp!);
    }
    for (const extra of mappedSteps[i].extraRollbackOps ?? []) {
      if (extra) {
        stepBlock.push(extra);
      }
    }
    if (stepBlock.length === 0) {
      continue;
    }
    const blockKey = stepBlock.join("\n");
    if (!seenRollbackBlocks.has(blockKey)) {
      seenRollbackBlocks.add(blockKey);
      rollbackOps.push(...stepBlock);
    }
  }
  const rollbackSteps: JfxStep[] = rollbackOps.map((op, idx) => ({
    step: idx + 1,
    op,
    on_fail: "LOG_WARNING",
    timeout_seconds: 60,
  }));

  const successCriteria: string[] = [];
  const seenCriteria = new Set<string>();
  for (const s of mappedSteps) {
    if (s.verificationCriterion && !seenCriteria.has(s.verificationCriterion)) {
      seenCriteria.add(s.verificationCriterion);
      successCriteria.push(s.verificationCriterion);
    }
  }

  if (successCriteria.length === 0) {
    warnings.push(
      "No automatic verification criterion could be inferred; add explicit JFX checks in verification.success_criteria before publishing.",
    );
  }

  const category = options.category ?? inferCategory(ops);
  const riskLevel = computeAggregateRisk(ops);
  const baseDescription =
    options.description?.trim() ||
    `Deterministically converted from ${language === "powershell" ? "PowerShell" : "Bash"} script to constrained JFX 1.0 operations.`;
  const description = !strict
    ? `${baseDescription} [UNVERIFIED / NON-STRICT CONVERSION${unsupportedLines.length > 0 ? `: ${unsupportedLines.length} unsupported line(s) excluded` : ""}]`
    : baseDescription;

  const pkg: JfxPackage = {
    jfx_version: "1.0",
    package_id: packageId,
    version,
    metadata: {
      name: packageName,
      description,
      author: options.author?.trim() || "community-contributor",
      platform: [platform],
      category,
      risk_level: riskLevel,
      estimated_time_minutes: Math.max(1, Math.ceil(executionSteps.length * 0.5)),
      requires_reboot: false,
      tags: Array.from(new Set([category, language, "converted"])),
      ...(options.tier ? { tier: options.tier } : {}),
    },
    signatures: {
      content_hash: "sha256:pending",
    },
    diagnostics: {
      detection_rules: successCriteria.length > 0 ? [successCriteria[0]] : [],
      applies_when: "ANY",
    },
    prerequisites: [],
    execution: {
      ...(preFlightSteps.length > 0 ? { pre_flight: preFlightSteps } : {}),
      steps: executionSteps,
    },
    rollback: {
      steps: rollbackSteps,
    },
    verification: {
      success_criteria: successCriteria,
      timeout_minutes: 5,
    },
    provenance: {
      generated_by: "converted",
    },
  };

  return {
    valid: true,
    language,
    platform,
    package: pkg,
    mappedSteps,
    unsupportedLines,
    diagnostics,
    warnings,
    contentHash: null,
  };
}
