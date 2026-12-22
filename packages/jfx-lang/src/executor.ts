/**
 * Real command executor for JFX packages (fail-closed, zero-shell).
 *
 * Executes allowlisted platform commands via `child_process.execFile()` (never
 * `exec()` / shell). Enforces target-executable allowlist validation AND
 * structured per-binary argument policies *before* elevation so `elevated: true`
 * can never bypass `ALLOWED_EXECUTABLES` via `sudo`.
 */

import { execFile as nodeExecFile } from "node:child_process";
import { isIP } from "node:net";
import type { CommandExecutor, CommandResult, PlatformCommand } from "./interpreter.js";
import {
  CANONICAL_MACOS_SOCKETFILTERFW,
  SYSTEM_TOOLS_WITH_ARGV_POLICY,
  hasControlChar,
  isCriticalProcess,
  isDeniedOrSensitivePath,
  validateAdapterName,
  validateConfigKey,
  validateConfigValue,
  validateHostnameOrIp,
  validateIdentifier,
  validatePort,
  validateProcessName,
  validateReadonlyPathArg,
  validateSeconds,
  validateSystemToolArgs,
  validateWindowsCliPathArg,
  validateWindowsRegistryPath,
} from "./platform/validate.js";

/** Maximum captured stdout/stderr buffer per process (1 MiB). */
const MAX_OUTPUT_BUFFER_BYTES = 1024 * 1024;

/** Standard POSIX exit code returned when a command is blocked by security policy. */
const EXIT_CODE_BLOCKED = 126;

/** Standard POSIX exit code returned when a command times out. */
const EXIT_CODE_TIMEOUT = 124;

/**
 * Shell interpreters, script runtimes, downloaders, and privilege wrappers
 * that must NEVER be executed — even if elevated.
 */
const DENIED_EXECUTABLES = new Set([
  "sh", "bash", "zsh", "fish", "dash", "csh", "tcsh", "ksh",
  "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
  "python", "python3", "perl", "ruby", "node", "php", "lua",
  "osascript", "wscript", "cscript",
  "sudo", "su", "doas", "env", "xargs", "curl", "wget",
  "msiexec", "msiexec.exe",
]);

/**
 * Allowed target executables for JFX package execution (lowercase canonical names).
 *
 * Security invariants:
 *   - `"sudo"`, shells, downloaders (`curl`/`wget`), `"msiexec"`, and `"noop"`
 *     are intentionally absent.
 *   - Every binary here corresponds directly to an OS binary emitted by
 *     `src/platform/{macos,linux,windows}.ts`.
 *   - Elevation validates the target executable against this set *before*
 *     wrapping with POSIX `sudo -- <target> ...`.
 */
const ALLOWED_EXECUTABLES = new Set([
  // Package managers
  "brew", "apt-get", "winget.exe", "dpkg",
  // System services & processes
  "launchctl", "systemctl", "resolvectl", "sc.exe",
  "killall", "pkill", "pgrep", "taskkill.exe", "tasklist.exe",
  // System info & diagnostics
  "uname", "sw_vers", "system_profiler", "systeminfo.exe",
  "test", "df", "ss", "nc", "cat", "sleep", "ping", "ping.exe", "dig", "nslookup.exe",
  // Safe file & permission ops
  "cp", "mv", "mkdir", "rm", "chmod", "icacls.exe",
  // Network & registry tools
  "ip", "ipconfig.exe", "netsh.exe", "reg.exe", "dscacheutil", "networksetup",
  // Whitelisted OS repair utilities
  "sfc.exe", "dism.exe", "chkdsk.exe", "chkntfs.exe", "diskcleanup.exe",
  "mpcmdrun.exe", "officeclicktorun.exe", "cleanmgr.exe", "wsreset.exe",
  "diskutil", "mdutil", "tmutil", "softwareupdate", "spctl", "purge",
  "nvram", "pmset", "fdesetup", "sntp", "systemsetup", "defaults",
  "journalctl", "lsblk", "shutdown", "shutdown.exe",
]);

/** Runs a throwing validator and reports success as a boolean. */
function passes(check: () => unknown): boolean {
  try {
    check();
    return true;
  } catch {
    return false;
  }
}

/** Service, process, or package identifier accepted by the translators. */
const isId = (val: string | undefined): boolean =>
  passes(() => validateIdentifier(val, "identifier"));

/**
 * Escaped `pkill`/`pgrep` `-x` literal-dot pattern validator:
 * - Rejects any backslash not immediately followed by `.`.
 * - When `requireEscapedDots` is true (`pkill`), rejects unescaped `.` so translators cannot
 *   pass regex wildcard dots.
 * - Unescapes `\.` -> `.` and enforces `validateProcessName`, plus `!isCriticalProcess` when specified.
 */
function isEscapedProcessPattern(
  val: string | undefined,
  opts: { requireEscapedDots: boolean; blockCritical: boolean },
): boolean {
  if (typeof val !== "string" || val.length === 0) return false;
  for (let i = 0; i < val.length; i++) {
    const ch = val[i];
    if (ch === "\\") {
      if (val[i + 1] !== ".") return false;
      i += 1;
    } else if (opts.requireEscapedDots && ch === ".") {
      return false;
    }
  }
  const unescaped = val.replaceAll("\\.", ".");
  if (!passes(() => validateProcessName(unescaped))) return false;
  if (opts.blockCritical && isCriticalProcess(unescaped)) return false;
  return true;
}

/** Network adapter / service name accepted by the translators. */
const isAdapter = (val: string | undefined): boolean => passes(() => validateAdapterName(val));

/** Hostname or IP literal accepted by `CHECK_NETWORK` / `CHECK_DNS`. */
const isHost = (val: string | undefined): boolean =>
  passes(() => validateHostnameOrIp(val, "host"));

/** Read-only path probe operand (`test -e`, `df`): no flags, no traversal. */
const isReadonlyPath = (val: string | undefined): boolean =>
  passes(() => validateReadonlyPathArg(val)) &&
  !(val ?? "").split(/[/\\]/).some((seg) => seg === "..");

/** `launchctl` `system/<label>` domain target. */
const isSystemLabel = (val: string | undefined): boolean =>
  typeof val === "string" && val.startsWith("system/") && isId(val.slice("system/".length));

/** `reg.exe` exact shapes emitted by `SET_REGISTRY`, `DELETE_REGISTRY`, `CHECK_REGISTRY`/`READ_REGISTRY`. */
function isAllowedRegArgv(a: readonly string[]): boolean {
  const keyOk = (k: string | undefined): boolean => passes(() => validateWindowsRegistryPath(k));
  return (
    (a.length === 7 &&
      a[0] === "add" &&
      keyOk(a[1]) &&
      a[2] === "/v" &&
      passes(() => validateConfigKey(a[3])) &&
      a[4] === "/d" &&
      passes(() => validateConfigValue(a[5])) &&
      a[6] === "/f") ||
    (a.length === 3 && a[0] === "delete" && keyOk(a[1]) && a[2] === "/f") ||
    (a.length === 2 && a[0] === "query" && keyOk(a[1]))
  );
}

/**
 * Exact argv shapes for every non-`RUN_SYSTEM_TOOL` executable in
 * `ALLOWED_EXECUTABLES`, mirroring what `src/platform/{macos,linux,windows}.ts`
 * emit. Anything else fails closed, including under `elevated: true` / `sudo`
 * (validation runs before the elevation wrapper). Keyed by lowercase target.
 */
const EXECUTOR_ARGV_POLICIES: Readonly<Record<string, (a: readonly string[]) => boolean>> = {
  // Package managers (INSTALL/UNINSTALL/UPDATE/REPAIR_PACKAGE, LIST_INSTALLED_SOFTWARE).
  brew: (a) =>
    (a.length === 3 &&
      ["install", "uninstall", "upgrade", "reinstall"].includes(a[0]) &&
      a[1] === "--" &&
      isId(a[2])) ||
    (a.length === 2 && a[0] === "list" && a[1] === "--versions"),
  "apt-get": (a) =>
    (a.length === 4 &&
      (a[0] === "install" || a[0] === "remove") &&
      a[1] === "-y" &&
      a[2] === "--" &&
      isId(a[3])) ||
    (a.length === 5 &&
      a[0] === "install" &&
      (a[1] === "--only-upgrade" || a[1] === "--reinstall") &&
      a[2] === "-y" &&
      a[3] === "--" &&
      isId(a[4])),
  "winget.exe": (a) =>
    (a.length === 1 && a[0] === "list") ||
    (a.length === 9 &&
      ["install", "upgrade", "repair"].includes(a[0]) &&
      a[1] === "--id" &&
      isId(a[2]) &&
      a[3] === "--exact" &&
      a[4] === "--source" &&
      a[5] === "winget" &&
      a[6] === "--silent" &&
      a[7] === "--accept-package-agreements" &&
      a[8] === "--disable-interactivity") ||
    (a.length === 4 && a[0] === "uninstall" && a[1] === "--id" && isId(a[2]) && a[3] === "--silent"),
  // `dpkg -l` only (no `-i <deb>`, `--purge`, etc.).
  dpkg: (a) => a.length === 1 && a[0] === "-l",
  // Services.
  launchctl: (a) =>
    (a.length === 3 && a[0] === "kickstart" && a[1] === "-k" && isSystemLabel(a[2])) ||
    (a.length === 2 && ["start", "stop", "list"].includes(a[0]) && isId(a[1])) ||
    (a.length === 2 && (a[0] === "enable" || a[0] === "disable") && isSystemLabel(a[1])),
  resolvectl: (a) =>
    (a.length === 1 && a[0] === "flush-caches") ||
    (a.length === 3 && a[0] === "dns" && isAdapter(a[1]) && isIP(a[2]) !== 0),
  "sc.exe": (a) =>
    (a.length === 2 && ["start", "stop", "query"].includes(a[0]) && isId(a[1])) ||
    (a.length === 3 &&
      a[0] === "config" &&
      isId(a[1]) &&
      (a[2] === "start=auto" || a[2] === "start=disabled")),
  // Processes.
  killall: (a) => a.length === 2 && a[0] === "--" && isId(a[1]),
  pkill: (a) =>
    a.length === 4 &&
    a[0] === "-TERM" &&
    a[1] === "-x" &&
    a[2] === "--" &&
    isEscapedProcessPattern(a[3], { requireEscapedDots: true, blockCritical: true }),
  pgrep: (a) =>
    a.length === 3 &&
    a[0] === "-x" &&
    a[1] === "--" &&
    isEscapedProcessPattern(a[2], { requireEscapedDots: false, blockCritical: false }),
  "taskkill.exe": (a) =>
    (a.length === 3 && a[0] === "/F" && a[1] === "/IM" && isId(a[2])) ||
    (a.length === 2 && a[0] === "/IM" && isId(a[1])),
  "tasklist.exe": (a) =>
    a.length === 2 &&
    a[0] === "/FI" &&
    a[1].startsWith("IMAGENAME eq ") &&
    isId(a[1].slice("IMAGENAME eq ".length)),
  // Diagnostics.
  "systeminfo.exe": (a) => a.length === 0,
  test: (a) => a.length === 2 && a[0] === "-e" && isReadonlyPath(a[1]),
  df: (a) => a.length === 2 && (a[0] === "-g" || a[0] === "--block-size=G") && isReadonlyPath(a[1]),
  ss: (a) =>
    a.length === 2 &&
    a[0] === "-tln" &&
    /^sport = :\d{1,5}$/.test(a[1]) &&
    passes(() => validatePort(a[1].slice("sport = :".length))),
  sleep: (a) => a.length === 1 && passes(() => validateSeconds(a[0])),
  ping: (a) => a.length === 3 && a[0] === "-c" && a[1] === "1" && isHost(a[2]),
  "ping.exe": (a) => a.length === 3 && a[0] === "-n" && a[1] === "1" && isHost(a[2]),
  dig: (a) => a.length === 2 && a[0] === "+short" && isHost(a[1]),
  "nslookup.exe": (a) => a.length === 1 && isHost(a[0]),
  // Permissions / network / registry / power.
  "icacls.exe": (a) =>
    a.length === 3 &&
    passes(() => validateWindowsCliPathArg(a[0])) &&
    a[1] === "/grant" &&
    isId(a[2]),
  ip: (a) =>
    a.length === 4 &&
    a[0] === "link" &&
    a[1] === "set" &&
    isAdapter(a[2]) &&
    (a[3] === "down" || a[3] === "up"),
  "reg.exe": isAllowedRegArgv,
  shutdown: (a) => a.length === 2 && a[0] === "-r" && a[1] === "now",
  "shutdown.exe": (a) => a.length === 3 && a[0] === "/r" && a[1] === "/t" && a[2] === "0",
};

/** Minimal execFile signature allowing deterministic injection in unit tests. */
export type ExecFileRunner = (
  file: string,
  args: readonly string[],
  options: { timeout: number; maxBuffer: number; env: NodeJS.ProcessEnv },
  callback: (
    error: (Error & { code?: number | string | null; killed?: boolean }) | null,
    stdout: string | Buffer,
    stderr: string | Buffer,
  ) => void,
) => void;

/** `rm` flags emitted by `DELETE_FILE` (fail-closed against `-r`, `-R`, `--recursive`, `-d`). */
const RM_ALLOWED_FLAGS: ReadonlySet<string> = new Set(["-f"]);

/** Allowed flags for POSIX file binaries (fail-closed against `-t`/`--target-directory`/`--reference`). */
const ALLOWED_FILE_BIN_FLAGS: Record<string, ReadonlySet<string>> = {
  chmod: new Set(["-R", "-f", "-v"]),
  cp: new Set(["-f", "-p", "-r", "-R", "-n", "-v"]),
  mv: new Set(["-f", "-n", "-v"]),
  mkdir: new Set(["-p", "-v"]),
  cat: new Set(["-n", "-b", "-v"]),
};

/**
 * Splits POSIX-style argv into validated option flags and positional operands
 * (respecting `--`). When `allowedFlags` is provided, rejects any unrecognized
 * flag (blocking `--target-directory=`, `-t<dir>`, `--reference=`, etc.).
 */
function parsePositionalArgs(
  args: readonly string[],
  allowedFlags?: ReadonlySet<string>,
): { positionals: string[]; error: string | null } {
  const positionals: string[] = [];
  let afterEndOfOptions = false;
  for (const arg of args) {
    if (!afterEndOfOptions && arg === "--") {
      afterEndOfOptions = true;
      continue;
    }
    if (!afterEndOfOptions && arg.startsWith("-")) {
      if (allowedFlags && !allowedFlags.has(arg)) {
        return { positionals: [], error: `Blocked: disallowed flag "${arg}"` };
      }
      continue;
    }
    positionals.push(arg);
  }
  return { positionals, error: null };
}

/** Returns true if a path operand contains a literal `..` traversal segment. */
function hasParentTraversal(path: string): boolean {
  return path.split(/[/\\]/).some((seg) => seg === "..");
}

/**
 * Returns true if a `chmod` mode string grants SUID/SGID/sticky special bits,
 * grants world-writable permissions, or uses unrecognized/malformed syntax.
 */
function isUnsafeChmodMode(mode: string): boolean {
  // Numeric octal modes (any length, including 5-digit leading-zero forms like 04755 / 00777).
  if (/^[0-7]+$/.test(mode)) {
    if (mode.length < 3 || mode.length > 4) {
      return true;
    }
    const parsed = Number.parseInt(mode, 8);
    // Block SUID/SGID/sticky special bits (0o7000) and world-write bit (0o0002).
    if ((parsed & 0o7000) !== 0 || (parsed & 0o0002) !== 0) {
      return true;
    }
    return false;
  }

  // Strict symbolic mode syntax: `[ugoa]*[+-=][rwxXst]+` (comma-separated clauses).
  const clauses = mode.split(",");
  if (clauses.length === 0) {
    return true;
  }
  for (const clause of clauses) {
    const match = /^([ugoa]*)([+-=])([rwxXst]+)$/.exec(clause);
    if (!match) {
      return true;
    }
    const [, who, op, perms] = match;
    // Block SUID/SGID (`s`) and sticky (`t`) symbolic mutations outright.
    if (perms.includes("s") || perms.includes("t")) {
      return true;
    }
    // Block adding or assigning world-write (`o`, `a`, or omitted who which implies `a`).
    const targetsWorld = who === "" || who.includes("a") || who.includes("o");
    if (targetsWorld && (op === "+" || op === "=") && perms.includes("w")) {
      return true;
    }
  }
  return false;
}

/**
 * Enforces structured, case-insensitive per-binary argument policies.
 *
 * Replaces fragile regex matching so uppercase binaries (`RM`), GNU long flags
 * (`--recursive`, `--no-preserve-root`, `--target-directory=`, `--reference=`),
 * multi-operand invocations (`rm -rf /tmp /`), lexical path tricks (`/.`,
 * `/etc//shadow`, `\\?\C:\...`), 5-digit octal or SUID/sticky `chmod`, and
 * unrestricted `nc` are all blocked fail-closed.
 */
function validateBinaryArgs(normalizedTarget: string, args: readonly string[]): string | null {
  const canonicalTool = normalizedTarget.replace(/\.exe$/, "");

  if (normalizedTarget === "rm") {
    for (const arg of args) {
      if (arg === "--no-preserve-root") {
        return "Blocked: rm --no-preserve-root is forbidden";
      }
    }
    // Only the `DELETE_FILE` shape (`rm -f -- <one path>`): no `-r`/`-R`/`--recursive`,
    // no multi-operand deletes.
    const { positionals: paths, error } = parsePositionalArgs(args, RM_ALLOWED_FLAGS);
    if (error) {
      return error;
    }
    if (paths.length !== 1) {
      return "Blocked: rm accepts exactly one path operand";
    }
    for (const path of paths) {
      if (hasParentTraversal(path) || isDeniedOrSensitivePath(path)) {
        return `Blocked: rm targeting denied/sensitive path "${path}"`;
      }
    }
    return null;
  }

  if (normalizedTarget === "chmod") {
    const { positionals, error } = parsePositionalArgs(args, ALLOWED_FILE_BIN_FLAGS.chmod);
    if (error) {
      return error;
    }
    if (positionals.length < 2) {
      return "Blocked: chmod requires a mode and target path";
    }
    const [mode, ...paths] = positionals;
    if (isUnsafeChmodMode(mode)) {
      return `Blocked: unsafe chmod mode "${mode}"`;
    }
    for (const path of paths) {
      if (hasParentTraversal(path) || isDeniedOrSensitivePath(path)) {
        return `Blocked: chmod targeting denied/sensitive path "${path}"`;
      }
    }
    return null;
  }

  if (normalizedTarget === "cat" || normalizedTarget === "cp" || normalizedTarget === "mv" || normalizedTarget === "mkdir") {
    const { positionals: paths, error } = parsePositionalArgs(
      args,
      ALLOWED_FILE_BIN_FLAGS[normalizedTarget],
    );
    if (error) {
      return error;
    }
    for (const path of paths) {
      if (hasParentTraversal(path) || isDeniedOrSensitivePath(path)) {
        return `Blocked: ${normalizedTarget} targeting denied/sensitive path "${path}"`;
      }
    }
    return null;
  }

  if (normalizedTarget === "nc") {
    // Only allow the exact localhost TCP port probe emitted by macOS CHECK_PORT.
    if (args.length !== 3 || args[0] !== "-z" || args[1] !== "localhost") {
      return "Blocked: nc is restricted to `-z localhost <port>`";
    }
    try {
      validatePort(args[2]);
    } catch {
      return `Blocked: invalid port for nc: "${args[2]}"`;
    }
    return null;
  }

  if (SYSTEM_TOOLS_WITH_ARGV_POLICY.has(canonicalTool)) {
    try {
      validateSystemToolArgs(canonicalTool, args, { allowTypedOpShapes: true });
    } catch (err) {
      return `Blocked: ${err instanceof Error ? err.message : String(err)}`;
    }
    return null;
  }

  const policy = EXECUTOR_ARGV_POLICIES[normalizedTarget];
  if (policy) {
    return policy(args)
      ? null
      : `Blocked: argv not on the ${normalizedTarget} allowlist: "${args.join(" ")}"`;
  }

  // Fail closed: an allowlisted executable without an explicit argv policy never runs.
  return `Blocked: no argv policy for executable "${normalizedTarget}"`;
}

/**
 * Validates that a target executable and its argv satisfy executor security rules
 * *before* any elevation wrapper is applied.
 *
 * @param target - Raw target executable from `PlatformCommand`.
 * @param args - Target arguments.
 * @returns `null` when allowed, or an explicit error message when blocked.
 */
export function validateExecutorCommand(
  target: string,
  args: readonly string[],
): string | null {
  if (!target || target.trim() !== target || /[\0\r\n\s]/.test(target)) {
    return `Blocked: invalid executable "${target}"`;
  }
  if (target.startsWith("-") || target.includes("..")) {
    return `Blocked: unsafe executable "${target}"`;
  }

  // Only bare binary names or the exact canonical macOS socketfilterfw path are allowed.
  const hasPathSep = target.includes("/") || target.includes("\\");
  if (hasPathSep && target !== CANONICAL_MACOS_SOCKETFILTERFW) {
    return `Blocked: path-qualified executable '${target}' is not allowed`;
  }

  const normalized = target.toLowerCase();
  const baseName = normalized.split(/[/\\]/).pop() ?? normalized;
  if (DENIED_EXECUTABLES.has(baseName)) {
    return `Blocked: '${target}' is a forbidden shell/wrapper executable`;
  }
  if (target !== CANONICAL_MACOS_SOCKETFILTERFW && !ALLOWED_EXECUTABLES.has(normalized)) {
    return `Blocked: '${target}' is not in the allowed executables list`;
  }

  for (const arg of args) {
    if (arg.includes("\0")) {
      return "Blocked: NUL byte in command argument";
    }
  }

  const argPolicyKey =
    target === CANONICAL_MACOS_SOCKETFILTERFW ? "socketfilterfw" : normalized;
  return validateBinaryArgs(argPolicyKey, args);
}

/**
 * Creates a real command executor that runs allowlisted system commands via
 * `child_process.execFile` (zero shell).
 *
 * Security: validates the target executable *before* elevation (even when
 * `skipElevated: true`) so `elevated: true` can never smuggle a disallowed
 * binary through `sudo`.
 *
 * @param options - Optional execution settings (`verbose`, `skipElevated`, `execFileFn`, `hostPlatform`).
 * @returns A `CommandExecutor` function compatible with `createInterpreter`.
 */
export function createRealExecutor(options?: {
  /** If true, print commands before executing (like set -x). */
  verbose?: boolean;
  /** If true, skip elevated commands instead of running sudo. */
  skipElevated?: boolean;
  /** Injectable `execFile` implementation for deterministic unit testing. */
  execFileFn?: ExecFileRunner;
  /** Override host platform (`process.platform`) for deterministic unit testing. */
  hostPlatform?: NodeJS.Platform;
}): CommandExecutor {
  const verbose = options?.verbose ?? false;
  const skipElevated = options?.skipElevated ?? false;
  const execFileRunner: ExecFileRunner =
    options?.execFileFn ?? (nodeExecFile as unknown as ExecFileRunner);
  const hostPlatform = options?.hostPlatform ?? process.platform;

  return async (cmd: PlatformCommand, timeoutMs: number): Promise<CommandResult> => {
    // Exact lowercase noop commands (VERIFY markers, IF/END_IF); uppercase "NOOP" fails closed below.
    if (cmd.executable === "noop") {
      return { exitCode: 0, stdout: "", stderr: "" };
    }

    // In-process LOG handling so CLI executions print log messages without spawning a shell.
    if (cmd.executable === "justfixit-native" && cmd.args[0] === "log") {
      const logArgs = cmd.args.slice(1);
      if (logArgs.some((a) => hasControlChar(a))) {
        return {
          exitCode: EXIT_CODE_BLOCKED,
          stdout: "",
          stderr: "Blocked: control character in log argument",
        };
      }
      const message = logArgs.join(" ");
      if (verbose) {
        console.log(`  [LOG] ${message}`);
      }
      return { exitCode: 0, stdout: message, stderr: "" };
    }

    // Fail-closed validation on the TARGET executable BEFORE elevation handling.
    const validationError = validateExecutorCommand(cmd.executable, cmd.args);
    if (validationError) {
      return {
        exitCode: EXIT_CODE_BLOCKED,
        stdout: "",
        stderr: validationError,
      };
    }

    let executable = cmd.executable;
    let args = [...cmd.args];

    if (cmd.elevated) {
      if (skipElevated) {
        if (verbose) {
          console.log(`  [SKIP] sudo -- ${executable} ${args.join(" ")} (elevated, skipped)`);
        }
        return { exitCode: 0, stdout: "(skipped - elevated)", stderr: "" };
      }
      if (hostPlatform === "win32") {
        // POSIX `sudo` is unavailable on Windows; fail closed rather than attempting to spawn `sudo`.
        return {
          exitCode: EXIT_CODE_BLOCKED,
          stdout: "",
          stderr:
            "Blocked: elevated execution on Windows requires the privileged helper or an already-elevated host",
        };
      }
      // Use `--` end-of-options so target args can never be parsed as sudo flags.
      args = ["--", executable, ...args];
      executable = "sudo";
    }

    if (verbose) {
      console.log(`  [EXEC] ${executable} ${args.join(" ")}`);
    }

    return new Promise<CommandResult>((resolve) => {
      execFileRunner(
        executable,
        args,
        {
          timeout: timeoutMs,
          maxBuffer: MAX_OUTPUT_BUFFER_BYTES,
          env: process.env,
        },
        (error, stdout, stderr) => {
          if (error) {
            if (error.killed) {
              resolve({
                exitCode: EXIT_CODE_TIMEOUT,
                stdout: stdout?.toString() ?? "",
                stderr: `Command timed out after ${timeoutMs}ms`,
              });
              return;
            }
            resolve({
              exitCode: typeof error.code === "number" ? error.code : 1,
              stdout: stdout?.toString() ?? "",
              stderr: stderr?.toString() ?? error.message,
            });
            return;
          }
          resolve({
            exitCode: 0,
            stdout: stdout?.toString() ?? "",
            stderr: stderr?.toString() ?? "",
          });
        },
      );
    });
  };
}
