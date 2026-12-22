/**
 * macOS platform command translation (zero-shell, 52/52 JFX operation parity).
 *
 * Translates parsed JFX operations into direct macOS argv invocations or
 * `justfixit-native` subcommands — never invokes `bash`, `sh`, or any shell
 * interpreter. Matches Rust `justfixit-jfx/src/platform/macos.rs`.
 */

import type { JFXOperation } from "../parser.js";
import {
  CANONICAL_MACOS_SOCKETFILTERFW,
  buildModifyConfigArgs,
  expandSystemToolArgs,
  isBlockedSystemdTargetUnit,
  isCriticalProcess,
  isCriticalService,
  macosSystemToolRequiresAdmin,
  validateAdapterName,
  validateBrowserName,
  validateDnsServer,
  validateHostnameOrIp,
  validateIdentifier,
  validatePackageOperand,
  validatePackageVersionOperand,
  validatePathArg,
  validatePort,
  validateProcessName,
  validateReadonlyPathArg,
  validateSeconds,
  validateServiceOperand,
  validateSystemTool,
  validateSystemToolArgs,
  validateUnixOctalMode,
  type PlatformCommand,
} from "./validate.js";

export type { PlatformCommand };

/**
 * Translates a validated JFX operation into a zero-shell macOS `PlatformCommand`.
 *
 * @param op - Parsed JFX operation.
 * @returns Typed argv command descriptor (`executable`, `args`, optional `elevated`).
 * @throws {Error} If the operation is unsupported on macOS or any argument fails validation.
 */
export function translateToMacos(op: JFXOperation): PlatformCommand {
  switch (op.type) {
    // ── Services ──
    case "RESTART_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked RESTART_SERVICE on forbidden unit/target: "${name}"`);
      }
      if (isCriticalService(name)) {
        throw new Error(`Blocked RESTART_SERVICE on critical service: "${name}"`);
      }
      return {
        executable: "launchctl",
        args: ["kickstart", "-k", `system/${name}`],
        elevated: true,
      };
    }
    case "START_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked START_SERVICE on forbidden unit/target: "${name}"`);
      }
      return { executable: "launchctl", args: ["start", name], elevated: true };
    }
    case "STOP_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked STOP_SERVICE on forbidden unit/target: "${name}"`);
      }
      if (isCriticalService(name)) {
        throw new Error(`Blocked STOP_SERVICE on critical service: "${name}"`);
      }
      return { executable: "launchctl", args: ["stop", name], elevated: true };
    }
    case "ENABLE_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked ENABLE_SERVICE on forbidden unit/target: "${name}"`);
      }
      return {
        executable: "launchctl",
        args: ["enable", `system/${name}`],
        elevated: true,
      };
    }
    case "DISABLE_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked DISABLE_SERVICE on forbidden unit/target: "${name}"`);
      }
      if (isCriticalService(name)) {
        throw new Error(`Blocked DISABLE_SERVICE on critical service: "${name}"`);
      }
      return {
        executable: "launchctl",
        args: ["disable", `system/${name}`],
        elevated: true,
      };
    }

    // ── Process ──
    case "KILL_PROCESS": {
      const name = validateProcessName(op.args[0]);
      if (isCriticalProcess(name)) {
        throw new Error(`Blocked KILL_PROCESS on critical process: "${name}"`);
      }
      return { executable: "killall", args: ["--", name] };
    }
    case "STOP_PROCESS": {
      const name = validateProcessName(op.args[0]);
      if (isCriticalProcess(name)) {
        throw new Error(`Blocked STOP_PROCESS on critical process: "${name}"`);
      }
      // `pkill -x` treats the operand as an anchored ERE; escape literal `.`.
      return { executable: "pkill", args: ["-TERM", "-x", "--", name.replaceAll(".", "\\.")] };
    }
    case "WAIT_FOR_PROCESS": {
      const name = validateProcessName(op.args[0]);
      if (op.args[1] !== undefined) {
        validateSeconds(op.args[1]);
      }
      // Zero-shell probe: runner polls pgrep rather than invoking `bash -c`.
      return { executable: "pgrep", args: ["-x", "--", name.replaceAll(".", "\\.")] };
    }

    // ── Files ──
    case "DELETE_FILE": {
      const path = validatePathArg(op.args[0]);
      return { executable: "rm", args: ["-f", "--", path] };
    }
    case "COPY_FILE": {
      const src = validatePathArg(op.args[0]);
      const dest = validatePathArg(op.args[1]);
      return { executable: "cp", args: ["--", src, dest] };
    }
    case "MOVE_FILE": {
      const src = validatePathArg(op.args[0]);
      const dest = validatePathArg(op.args[1]);
      return { executable: "mv", args: ["--", src, dest] };
    }
    case "CREATE_DIRECTORY": {
      const path = validatePathArg(op.args[0]);
      return { executable: "mkdir", args: ["-p", "--", path] };
    }
    case "SET_PERMISSIONS":
    case "SET_PERMISSION": {
      const path = validatePathArg(op.args[0]);
      validateUnixOctalMode(op.args[1]);
      const mode = op.args[1].trim();
      return { executable: "chmod", args: [mode, "--", path] };
    }
    case "BACKUP_FILE": {
      const path = validatePathArg(op.args[0]);
      const dest = op.args[1] ? validatePathArg(op.args[1]) : `${path}.bak`;
      return { executable: "cp", args: ["--", path, dest] };
    }
    case "RESTORE_FILE": {
      const path = validatePathArg(op.args[0]);
      const src = op.args[1] ? validatePathArg(op.args[1]) : `${path}.bak`;
      return { executable: "cp", args: ["--", src, path] };
    }
    case "MODIFY_CONFIG":
      return { executable: "justfixit-native", args: buildModifyConfigArgs(op.args) };

    // ── Registry (Windows-only) ──
    case "SET_REGISTRY":
    case "DELETE_REGISTRY":
      throw new Error(`${op.type} is Windows-only`);

    // ── Network ──
    case "FLUSH_DNS":
      return { executable: "dscacheutil", args: ["-flushcache"], elevated: true };
    case "RESET_NETWORK_ADAPTER": {
      const adapter = validateAdapterName(op.args[0]);
      // Emits the disable phase; multi-phase bounce (off -> on) is orchestrated by the native runner.
      return {
        executable: "networksetup",
        args: ["-setnetworkserviceenabled", adapter, "off"],
        elevated: true,
      };
    }
    case "SET_DNS_SERVER": {
      const adapter = validateAdapterName(op.args[0]);
      const server = validateDnsServer(op.args[1], true);
      return {
        executable: "networksetup",
        args: ["-setdnsservers", adapter, server],
        elevated: true,
      };
    }

    // ── Software ──
    case "INSTALL_PACKAGE": {
      const name = validatePackageOperand(op.args[0]);
      if (op.args[1] !== undefined) {
        validatePackageVersionOperand(op.args[1]);
      }
      return { executable: "brew", args: ["install", "--", name] };
    }
    case "UNINSTALL_PACKAGE": {
      const name = validatePackageOperand(op.args[0]);
      return { executable: "brew", args: ["uninstall", "--", name] };
    }
    case "UPDATE_PACKAGE": {
      const name = validatePackageOperand(op.args[0]);
      if (op.args[1] !== undefined) {
        validatePackageVersionOperand(op.args[1]);
      }
      return { executable: "brew", args: ["upgrade", "--", name] };
    }
    case "REPAIR_PACKAGE": {
      const name = validatePackageOperand(op.args[0]);
      return { executable: "brew", args: ["reinstall", "--", name] };
    }

    // ── Cache ──
    case "CLEAR_BROWSER_CACHE": {
      const browser = validateBrowserName(op.args[0]);
      return { executable: "justfixit-native", args: ["clear-browser-cache", browser] };
    }
    case "CLEAR_TEMP_FILES":
      return { executable: "justfixit-native", args: ["clear-temp-files"] };
    case "CLEAR_THUMBNAIL_CACHE":
      return { executable: "justfixit-native", args: ["clear-thumbnail-cache"] };
    case "RESET_WINDOWS_UPDATE_CACHE":
    case "CLEAR_PRINT_QUEUE":
      throw new Error(`${op.type} is Windows-only`);

    // ── System ──
    case "REBOOT":
      return { executable: "shutdown", args: ["-r", "now"], elevated: true };
    case "RUN_SYSTEM_TOOL": {
      const [rawTool, ...rawArgs] = op.args;
      const canonical = validateSystemTool(rawTool, "macos");
      const expandedArgs = expandSystemToolArgs(rawArgs);
      validateSystemToolArgs(canonical, expandedArgs);
      const executable =
        canonical === "socketfilterfw" ? CANONICAL_MACOS_SOCKETFILTERFW : canonical;
      const elevated = macosSystemToolRequiresAdmin(canonical, expandedArgs);
      return { executable, args: expandedArgs, elevated };
    }

    // ── Diagnostics ──
    case "CHECK_SERVICE": {
      const rawName = op.args.length >= 2 ? op.args[1] : op.args[0];
      const name = validateIdentifier(rawName, "service name");
      return { executable: "launchctl", args: ["list", name] };
    }
    case "CHECK_PROCESS": {
      const rawName = op.args.length >= 2 ? op.args[1] : op.args[0];
      const name = validateIdentifier(rawName, "process name");
      return { executable: "pgrep", args: ["-x", "--", name] };
    }
    case "CHECK_FILE": {
      const rawPath = op.args.length >= 2 ? op.args[1] : op.args[0];
      const path = validateReadonlyPathArg(rawPath);
      return { executable: "test", args: ["-e", path] };
    }
    case "CHECK_DISK": {
      const rawPath =
        op.args.length >= 2 && ["space", "free", "used", "total", "usage"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "/";
      const path = validateReadonlyPathArg(rawPath);
      return { executable: "df", args: ["-g", path] };
    }
    case "CHECK_NETWORK": {
      const rawTarget =
        op.args.length >= 2 && ["connectivity", "ping", "reachability", "reachable"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "8.8.8.8";
      const host = validateHostnameOrIp(rawTarget, "network target");
      return { executable: "ping", args: ["-c", "1", host] };
    }
    case "CHECK_DNS": {
      const rawDomain =
        op.args.length >= 2 && ["resolves", "resolve", "lookup"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "example.com";
      const domain = validateHostnameOrIp(rawDomain, "DNS domain");
      return { executable: "dig", args: ["+short", domain] };
    }
    case "CHECK_PORT": {
      const rawPort = op.args.length >= 2 ? op.args[1] : op.args[0];
      const port = validatePort(rawPort);
      return { executable: "nc", args: ["-z", "localhost", port] };
    }
    case "CHECK_PERMISSION": {
      const rawPath =
        op.args.length >= 2 && ["readable", "writable", "executable"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0];
      const path = validateReadonlyPathArg(rawPath);
      return { executable: "justfixit-native", args: ["check-permission", path] };
    }
    case "READ_FILE_CONTENT": {
      const path = validatePathArg(op.args[0]);
      return { executable: "cat", args: ["--", path] };
    }
    case "LIST_INSTALLED_SOFTWARE":
      return { executable: "brew", args: ["list", "--versions"] };
    case "GET_OS_VERSION":
      return { executable: "sw_vers", args: [] };
    case "GET_SYSTEM_INFO":
      return { executable: "system_profiler", args: ["SPSoftwareDataType"] };
    case "CHECK_REGISTRY":
    case "READ_REGISTRY":
      throw new Error(`${op.type} is Windows-only`);

    // ── Flow ──
    case "WAIT": {
      const secs = validateSeconds(op.args[0]);
      return { executable: "sleep", args: [secs] };
    }
    case "LOG":
      return { executable: "justfixit-native", args: ["log", ...op.args] };
    case "VERIFY":
    case "IF":
    case "END_IF":
      return { executable: "noop", args: [] };

    default:
      throw new Error(`No macOS translation for operation: ${op.type}`);
  }
}
