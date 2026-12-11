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
    "/",
    "/System",
    "/System/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/Library/Apple",
    "/var/db",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/boot",
    "/boot/grub",
    "/boot/efi",
    "C:\\Windows",
    "C:\\Program Files",
    "C:\\Program Files (x86)",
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
 * Strips NTFS Alternate Data Stream suffixes (`file.pem::$DATA` -> `file.pem`)
 * and Win32 trailing dots/spaces (`id_rsa.` -> `id_rsa`) from a non-dot path
 * segment so those OS quirks cannot bypass deny-list or extension checks.
 */
function stripSegmentAdsAndTrailing(seg: string): string {
  if (seg === "." || seg === "..") {
    return seg;
  }
  const colonIdx = seg.indexOf(":");
  const withoutAds = colonIdx >= 0 ? seg.slice(0, colonIdx) : seg;
  return withoutAds.replace(/[. ]+$/, "");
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
  // Strip Win32 extended-length / device prefixes (`\\?\`, `\\.\`, `//?/`, `//./`) so they cannot evade deny checks.
  let unified = raw.trim().replace(/\\/g, "/").toLowerCase();
  if (unified.startsWith("//?/") || unified.startsWith("//./")) {
    unified = unified.slice(4);
    if (unified.startsWith("unc/")) {
      unified = `//${unified.slice(4)}`;
    }
  }
  const isAbsolutePosix = unified.startsWith("/");
  // Match both rooted (`c:/windows`) and drive-relative (`c:windows`) Windows paths.
  const driveMatch = /^([a-z]:)\/?(.*)$/.exec(unified);

  if (driveMatch) {
    const drive = driveMatch[1];
    const rest = driveMatch[2] ?? "";
    const parts = rest
      .split("/")
      .map(stripSegmentAdsAndTrailing)
      .filter((seg) => seg.length > 0 && seg !== ".");
    if (parts.length === 0) {
      return unified.includes("/") ? `${drive}/` : drive;
    }
    return `${drive}/${parts.join("/")}`;
  }

  const parts = unified
    .split("/")
    .map(stripSegmentAdsAndTrailing)
    .filter((seg) => seg.length > 0 && seg !== ".");
  if (isAbsolutePosix) {
    return parts.length === 0 ? "/" : `/${parts.join("/")}`;
  }
  return parts.join("/");
}

/**
 * Returns normalized candidates for deny checks by chaining:
 *   - Home prefix expansion (`~`, `$HOME`, `${HOME}`).
 *   - macOS APFS Data firmlink unwrapping (`/System/Volumes/Data/...` -> `/...`).
 *   - macOS `/private/` alias unwrapping (applied after firmlink unwrapping too).
 *   - Concrete `/users/<any>/...` & `/home/<any>/...` -> `~/...` aliasing.
 *   - Windows UNC administrative share unwrapping (`//server/c$/...` -> `c:/...`).
 *   - Drive-agnostic Windows root aliasing (`d:/windows/...` -> `c:/windows/...`).
 */
function deniedPathCandidates(filePath: string): string[] {
  const expanded = expandHomePrefix(filePath);
  const normalized = normalizePathForDeniedCheck(expanded);
  const rawNorm = normalizePathForDeniedCheck(filePath);
  const candidates = new Set<string>([normalized, rawNorm]);

  // Fixed-point expansion so chained prefixes (e.g. `/System/Volumes/Data/private/etc/shadow`
  // or `//server/d$/Windows/System32/config/SAM`) produce every canonical alias.
  const queue: string[] = [...candidates];
  const pushCandidate = (c: string): void => {
    if (!candidates.has(c)) {
      candidates.add(c);
      queue.push(c);
    }
  };

  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur.startsWith("/system/volumes/data/")) {
      pushCandidate(cur.slice("/system/volumes/data".length));
    } else if (cur === "/system/volumes/data") {
      pushCandidate("/");
    }
    if (cur.startsWith("/private/")) {
      pushCandidate(cur.slice("/private".length));
    }
    const userHomeMatch = /^\/(?:users|home)\/[^/]+(\/.*)?$/.exec(cur);
    if (userHomeMatch) {
      const rest = userHomeMatch[1] ?? "";
      pushCandidate(rest ? `~${rest}` : "~");
    }
    // Windows UNC administrative drive share (`//host/c$/Windows/...` -> normalized `/host/c$/windows/...` -> `c:/windows/...`)
    const uncAdminShare = /^\/\/?[^/]+\/([a-z])\$(\/.*)?$/.exec(cur);
    if (uncAdminShare) {
      const drive = uncAdminShare[1];
      const rest = uncAdminShare[2] ?? "/";
      pushCandidate(`${drive}:${rest}`);
    }
    // Drive-agnostic Windows root check (`d:/windows/...` -> `c:/windows/...`)
    const nonCDrive = /^([a-bd-z]):(\/.*)?$/.exec(cur);
    if (nonCDrive) {
      const rest = nonCDrive[2] ?? "";
      pushCandidate(`c:${rest}`);
    }
  }

  return [...candidates];
}

/** Returns true if the path matches the base deny-list. */
export function isDeniedPath(filePath: string): boolean {
  const config = getDeniedPathsConfig();
  const candidates = deniedPathCandidates(filePath);
  return config.denied_paths.some((d) => {
    const norm = normalizePathForDeniedCheck(expandHomePrefix(d));
    if (norm === "/") {
      return candidates.some((c) => c === "/");
    }
    return candidates.some((c) => c === norm || c.startsWith(norm + "/"));
  });
}

/** Credential-bearing OS system files blocked even for read-only stat checks. */
const CREDENTIAL_SYSTEM_PREFIXES = [
  "/etc/shadow",
  "/etc/sudoers",
  "/etc/sudoers.d",
  "/etc/master.passwd",
  "/var/db/dslocal",
];

/** Windows registry hive file suffixes under System32/config blocked even for stat checks. */
const CREDENTIAL_WINDOWS_HIVE_SUFFIXES = [
  "/system32/config/sam",
  "/system32/config/system",
  "/system32/config/security",
];

function matchesReadDenyPatterns(candidates: readonly string[], config: Readonly<DeniedPathsConfig>): boolean {
  for (const denied of config.denied_read_paths) {
    const deniedForms = new Set<string>([
      normalizePathForDeniedCheck(denied),
      normalizePathForDeniedCheck(expandHomePrefix(denied)),
    ]);

    for (const normDenied of deniedForms) {
      if (normDenied.includes("*")) {
        const parts = normDenied.split("*");
        if (parts.length === 2) {
          const [prefix, suffix] = parts;
          for (const normalized of candidates) {
            if (normalized.startsWith(prefix)) {
              const remainder = normalized.slice(prefix.length);
              const slashPos = remainder.indexOf("/");
              if (slashPos >= 0) {
                const afterSegment = remainder.slice(slashPos);
                if (afterSegment === suffix || afterSegment.startsWith(suffix + "/")) {
                  return true;
                }
              } else if (suffix === "" || remainder === suffix.replace(/^\//, "")) {
                return true;
              }
            }
          }
        }
      } else if (
        candidates.some((normalized) => normalized === normDenied || normalized.startsWith(normDenied + "/"))
      ) {
        return true;
      }
    }
  }

  const primary = candidates[0];
  const filename = primary.split("/").pop() ?? primary;
  const filenameLower = filename.toLowerCase();

  for (const ext of config.denied_read_extensions) {
    if (filenameLower.endsWith(ext)) {
      return true;
    }
  }

  for (const name of config.denied_read_filenames) {
    if (filenameLower === name.toLowerCase()) {
      return true;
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
  const candidates = deniedPathCandidates(filePath);
  if (matchesReadDenyPatterns(candidates, config)) {
    return true;
  }
  for (const c of candidates) {
    if (CREDENTIAL_SYSTEM_PREFIXES.some((p) => c === p || c.startsWith(p + "/"))) {
      return true;
    }
    if (
      CREDENTIAL_WINDOWS_HIVE_SUFFIXES.some(
        (hive) => c.endsWith(hive) || c.includes(hive + "/"),
      )
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true if the path is sensitive for read operations.
 * Checks the base deny list plus read-specific paths, extensions, and filenames.
 */
export function isSensitivePath(filePath: string): boolean {
  // Base deny list
  if (isDeniedPath(filePath)) {
    return true;
  }

  const config = getDeniedPathsConfig();
  const candidates = deniedPathCandidates(filePath);
  return matchesReadDenyPatterns(candidates, config);
}
