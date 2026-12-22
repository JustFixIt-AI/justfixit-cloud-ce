/**
 * Denied Paths Configuration
 *
 * Loadable security policy for file operation restrictions.
 * Import this module and call `loadDeniedPathsConfig()` to override defaults.
 *
 * To customize: modify the default config below or load from an external
 * source at runtime via `loadDeniedPathsConfig()`.
 */

function getDefaultHomeDir(): string {
  const proc = (
    globalThis as { process?: { env?: Record<string, string | undefined> } }
  ).process;
  return proc?.env?.HOME ?? proc?.env?.USERPROFILE ?? "";
}

import {
  SECURITY_POLICY_V1,
  analyzePath,
  isDeniedWritePathPolicy,
  isSensitiveStatPathPolicy,
  pathMatchesPattern,
} from "./security-policy.js";

// ─── Types ───────────────────────────────────────────────────────

export interface DeniedPathsConfig {
  /** Paths that must NEVER be read, written, or deleted. */
  denied_paths: string[];

  /** Additional paths denied specifically for read operations (credentials, keys). */
  denied_read_paths: string[];

  /** File extension patterns denied for read operations (e.g., ".env", ".pem"). */
  denied_read_extensions: string[];

  /** Filename patterns denied for read operations (e.g., "id_rsa", "credentials.json"). */
  denied_read_filenames: string[];
}

// ─── Default Configuration ───────────────────────────────────────

export const defaultDeniedPathsConfig: DeniedPathsConfig = {
  denied_paths: [...SECURITY_POLICY_V1.deniedWritePaths],
  denied_read_paths: [...SECURITY_POLICY_V1.deniedReadPaths],
  denied_read_extensions: [...SECURITY_POLICY_V1.deniedReadExtensions],
  denied_read_filenames: [...SECURITY_POLICY_V1.deniedReadFilenames],
};

// ─── Runtime config (mutable singleton) ──────────────────────────

let activeConfig: DeniedPathsConfig = { ...defaultDeniedPathsConfig };

/**
 * Load a custom denied paths configuration, replacing the defaults.
 * Call this at startup to customize the security policy.
 */
export function loadDeniedPathsConfig(config: Partial<DeniedPathsConfig>): void {
  activeConfig = {
    denied_paths: config.denied_paths ?? defaultDeniedPathsConfig.denied_paths,
    denied_read_paths: config.denied_read_paths ?? defaultDeniedPathsConfig.denied_read_paths,
    denied_read_extensions:
      config.denied_read_extensions ?? defaultDeniedPathsConfig.denied_read_extensions,
    denied_read_filenames:
      config.denied_read_filenames ?? defaultDeniedPathsConfig.denied_read_filenames,
  };
}

/** Reset to default configuration (useful for testing). */
export function resetDeniedPathsConfig(): void {
  activeConfig = { ...defaultDeniedPathsConfig };
}

/** Get the currently active configuration. */
export function getDeniedPathsConfig(): Readonly<DeniedPathsConfig> {
  return activeConfig;
}

/**
 * Expands a leading POSIX home shortcut (`~`, `~/...`, `~\...`, `$HOME`,
 * `$HOME/...`, `${HOME}/...`) using `homeDir` (defaulting to `HOME`/`USERPROFILE`
 * when available, or `""` in browser environments).
 *
 * Runs before deny-list checks and before building `execFile()` argv so:
 *   1. `/Users/<user>/.aws/credentials` and `~/.aws/credentials` resolve to the
 *      same canonical path for security comparisons.
 *   2. `execFile("rm", ["-f", "--", path])` never receives an unexpanded literal
 *      `~` (which POSIX `execFile` treats as a relative directory named `~`).
 *
 * @param raw - Raw path argument.
 * @param homeDir - Optional explicit home directory.
 * @returns Path with leading `~` / `$HOME` expanded when present.
 */
export function expandHomePrefix(raw: string, homeDir: string = getDefaultHomeDir()): string {
  if (!homeDir) {
    return raw;
  }
  const cleanHome = homeDir.replace(/[/\\]+$/, "");
  if (raw === "~" || raw === "$HOME" || raw === "${HOME}") {
    if (cleanHome === "") {
      return homeDir.startsWith("\\") ? "\\" : "/";
    }
    if (/^[a-zA-Z]:$/.test(cleanHome) && homeDir.length > 2) {
      return `${cleanHome}${homeDir[2]}`;
    }
    return cleanHome;
  }
  const suffix =
    raw.startsWith("~/") || raw.startsWith("~\\")
      ? raw.slice(1)
      : raw.startsWith("$HOME/") || raw.startsWith("$HOME\\")
        ? raw.slice(5)
        : raw.startsWith("${HOME}/") || raw.startsWith("${HOME}\\")
          ? raw.slice(7)
          : null;
  if (suffix !== null) {
    // Match `cleanHome`'s path separator so Windows home paths (`C:\Users\...`,
    // `C:\`, `\\server\share`) expand `~/prefs.conf` with `\` instead of mixing
    // `/` and `\`, while forward-slash Windows (`C:/Users/...`) and POSIX
    // (`/Users/...`, `/`) home paths preserve `/` on every host OS.
    const useBackslash =
      cleanHome.includes("\\") ||
      (/^[a-zA-Z]:$/.test(cleanHome) && !homeDir.includes("/")) ||
      (cleanHome === "" && homeDir.startsWith("\\"));
    const normalizedSuffix = useBackslash
      ? suffix.replace(/\//g, "\\")
      : suffix.replace(/\\/g, "/");
    return `${cleanHome}${normalizedSuffix}`;
  }
  return raw;
}

/**
 * Lexically normalizes a filesystem path for fail-closed deny-list checks.
 *
 * Converts backslashes to forward slashes, lowercases, collapses repeated
 * slashes (`//`) and `.` segments, strips NTFS ADS suffixes and trailing
 * dots/spaces on non-dot segments, and preserves leading `/`, UNC `//`, or
 * Windows drive prefixes (`c:` / `c:/...`, including drive-relative `c:foo`).
 * Mirrors Rust `normalize_for_denied_check`.
 *
 * Note: does NOT resolve `..` segments; callers checking traversal must reject
 * literal `..` segments separately before or alongside this helper.
 *
 * @param raw - Unnormalized POSIX or Windows path.
 * @returns Normalized lowercase slash-separated path.
 */
export function normalizePathForDeniedCheck(raw: string): string {
  const analysis = analyzePath(raw);
  if (analysis.candidates.length > 0) {
    return analysis.candidates[0];
  }
  return raw.trim().replace(/\\/g, "/").toLowerCase();
}

function customDeniedEntries(
  active: readonly string[],
  defaults: readonly string[],
): string[] {
  if (active === defaults) {
    return [];
  }
  const defaultSet = new Set(defaults);
  return active.filter((item) => !defaultSet.has(item));
}

/** Returns true if the path matches the base deny-list or fails path safety checks. */
export function isDeniedPath(filePath: string): boolean {
  const config = getDeniedPathsConfig();
  const extraWritePatterns = customDeniedEntries(
    config.denied_paths,
    defaultDeniedPathsConfig.denied_paths,
  );
  if (isDeniedWritePathPolicy(filePath, extraWritePatterns)) {
    return true;
  }
  const expanded = expandHomePrefix(filePath);
  if (expanded !== filePath && isDeniedWritePathPolicy(expanded, extraWritePatterns)) {
    return true;
  }
  // Check explicit custom overrides loaded via `loadDeniedPathsConfig` against expanded forms.
  if (extraWritePatterns.length > 0) {
    const cands = new Set<string>([
      ...analyzePath(filePath).candidates,
      ...analyzePath(expanded).candidates,
    ]);
    for (const pat of extraWritePatterns) {
      for (const c of cands) {
        if (pathMatchesPattern(c, pat) || pathMatchesPattern(c, expandHomePrefix(pat))) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Returns true if the path references credential/secret files or credential OS
 * databases without flagging benign OS roots or standard system binaries.
 * Used strictly for read-only stat checks (`CHECK_FILE`, `CHECK_DISK`,
 * `CHECK_PERMISSION`).
 */
export function isSensitiveStatPath(filePath: string): boolean {
  const config = getDeniedPathsConfig();
  const extraReadPaths = customDeniedEntries(
    config.denied_read_paths,
    defaultDeniedPathsConfig.denied_read_paths,
  );
  const extraExts = customDeniedEntries(
    config.denied_read_extensions,
    defaultDeniedPathsConfig.denied_read_extensions,
  );
  const extraNames = customDeniedEntries(
    config.denied_read_filenames,
    defaultDeniedPathsConfig.denied_read_filenames,
  );
  if (isSensitiveStatPathPolicy(filePath, extraReadPaths, extraExts, extraNames)) {
    return true;
  }
  const expanded = expandHomePrefix(filePath);
  return expanded !== filePath && isSensitiveStatPathPolicy(expanded, extraReadPaths, extraExts, extraNames);
}

/**
 * Returns true if the path is sensitive for read operations.
 * Checks the base deny list plus read-specific paths, extensions, and filenames.
 */
export function isSensitivePath(filePath: string): boolean {
  return isDeniedPath(filePath) || isSensitiveStatPath(filePath);
}
