/**
 * Denied Paths Configuration
 *
 * Loadable security policy for file operation restrictions.
 * Import this module and call `loadDeniedPathsConfig()` to override defaults.
 *
 * To customize: modify the default config below or load from an external
 * source at runtime via `loadDeniedPathsConfig()`.
 */

import { homedir } from "node:os";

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
  denied_paths: [
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/boot",
    "/boot/grub",
    "/boot/efi",
    "/System/Library",
    "C:\\Windows\\System32\\config\\SAM",
    "C:\\Windows\\System32\\config\\SYSTEM",
    "C:\\Windows\\System32\\config\\SECURITY",
    "C:\\bootmgr",
    "C:\\Boot",
  ],

  denied_read_paths: [
    "~/.ssh",
    "/root/.ssh",
    // macOS root home (`/private/var/root` is unwrapped to `/var/root` by deny checks).
    "/var/root/.ssh",
    "~/.gnupg",
    "~/.aws/credentials",
    "~/.aws/config",
    "~/.config/gcloud",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/Library/Keychains",
    "/Library/Keychains",
    "C:\\Users\\*\\AppData\\Local\\Microsoft\\Credentials",
    "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Credentials",
    "C:\\Users\\*\\.ssh",
    "C:\\Users\\*\\.aws\\credentials",
  ],

  denied_read_extensions: [
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".keychain",
    ".keychain-db",
    ".jks",
  ],

  denied_read_filenames: [
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "credentials.json",
    "service-account.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
  ],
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
 * `$HOME/...`, `${HOME}/...`) using `homeDir` (defaulting to `os.homedir()`).
 *
 * Runs before deny-list checks and before building `execFile()` argv so:
 *   1. `/Users/<user>/.aws/credentials` and `~/.aws/credentials` resolve to the
 *      same canonical path for security comparisons.
 *   2. `execFile("rm", ["-f", "--", path])` never receives an unexpanded literal
 *      `~` (which POSIX `execFile` treats as a relative directory named `~`).
 *
 * @param raw - Raw path argument.
 * @param homeDir - Optional explicit home directory (defaults to `os.homedir()`).
 * @returns Path with leading `~` / `$HOME` expanded when present.
 */
export function expandHomePrefix(raw: string, homeDir: string = homedir()): string {
  if (!homeDir) {
    return raw;
  }
  const cleanHome = homeDir.replace(/[/\\]+$/, "");
  if (raw === "~" || raw === "$HOME" || raw === "${HOME}") {
    return cleanHome;
  }
  if (raw.startsWith("~/") || raw.startsWith("~\\")) {
    return `${cleanHome}${raw.slice(1)}`;
  }
  if (raw.startsWith("$HOME/") || raw.startsWith("$HOME\\")) {
    return `${cleanHome}${raw.slice(5)}`;
  }
  if (raw.startsWith("${HOME}/") || raw.startsWith("${HOME}\\")) {
    return `${cleanHome}${raw.slice(7)}`;
  }
  return raw;
}

/**
 * Lexically normalizes a filesystem path for fail-closed deny-list checks.
 *
 * Converts backslashes to forward slashes, lowercases, collapses repeated
 * slashes (`//`) and `.` segments, and preserves leading `/` or Windows drive
 * prefixes (`c:` / `c:/...`). Mirrors Rust `normalize_for_denied_check`.
 *
 * Note: does NOT resolve `..` segments; callers checking traversal must reject
 * literal `..` segments separately before or alongside this helper.
 *
 * @param raw - Unnormalized POSIX or Windows path.
 * @returns Normalized lowercase slash-separated path.
 */
export function normalizePathForDeniedCheck(raw: string): string {
  // Strip Win32 extended-length / device prefixes (`\\?\`, `\\.\`, `//?/`, `//./`) so they cannot evade deny checks.
  let unified = raw.trim().replace(/\\/g, "/").toLowerCase();
  if (unified.startsWith("//?/") || unified.startsWith("//./")) {
    unified = unified.slice(4);
    if (unified.startsWith("unc/")) {
      unified = `//${unified.slice(4)}`;
    }
  }
  const isAbsolutePosix = unified.startsWith("/");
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
  if (isAbsolutePosix) {
    return parts.length === 0 ? "/" : `/${parts.join("/")}`;
  }
  return parts.join("/");
}
