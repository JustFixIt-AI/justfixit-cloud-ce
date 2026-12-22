/**
 * Windows platform command translation (zero-shell, 52/52 JFX operation parity).
 *
 * Translates parsed JFX operations into direct Windows OS binaries (`sc.exe`,
 * `reg.exe`, `netsh.exe`, `ipconfig.exe`, `winget.exe`, etc.) or typed
 * `justfixit-native` subcommands — NEVER emits `cmd.exe` or `powershell.exe`.
 */

import type { JFXOperation } from "../parser.js";
import {
  buildModifyConfigArgs,
  expandSystemToolArgs,
  isBlockedSystemdTargetUnit,
  isCriticalProcess,
  isCriticalService,
  isCryptsvcService,
  isTransientStopExemptService,
  isUnconditionallyCriticalService,
  normalizeServiceNameForPolicy,
  isWindowsMachineRegistryHive,
  validateAdapterName,
  validateBrowserName,
  validateConfigKey,
  validateConfigValue,
  validateDnsServer,
  validateHostnameOrIp,
  validateIdentifier,
  validateMutatingWindowsRegistryPath,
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
  validateWindowsCliPathArg,
  validateWindowsRegistryPath,
  type PlatformCommand,
} from "./validate.js";

export type { PlatformCommand };

/**
 * Translates a validated JFX operation into a zero-shell Windows `PlatformCommand`.
 *
 * @param op - Parsed JFX operation.
 * @returns Typed argv command descriptor (`executable`, `args`, optional `elevated`).
 * @throws {Error} If the operation is unknown or any argument fails validation.
 */
export function translateToWindows(
  op: JFXOperation,
  options: {
    allowPairedCryptsvcStop?: boolean;
    allowedTransientStopServices?: ReadonlySet<string>;
  } = {},
): PlatformCommand {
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
      // Emits the stop phase (`sc.exe` has no single-command restart; multi-phase stop->start runs in the native agent).
      return { executable: "sc.exe", args: ["stop", name], elevated: true };
    }
    case "START_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked START_SERVICE on forbidden unit/target: "${name}"`);
      }
      return { executable: "sc.exe", args: ["start", name], elevated: true };
    }
    case "STOP_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked STOP_SERVICE on forbidden unit/target: "${name}"`);
      }
      if (isUnconditionallyCriticalService(name)) {
        throw new Error(`Blocked STOP_SERVICE on critical service: "${name}"`);
      }
      const norm = normalizeServiceNameForPolicy(name);
      const pairedAllowed =
        options.allowedTransientStopServices?.has(norm) === true ||
        (options.allowPairedCryptsvcStop === true && isCryptsvcService(name));
      if (isTransientStopExemptService(name) && !pairedAllowed) {
        throw new Error(`Blocked unpaired STOP_SERVICE on critical service: "${name}"`);
      }
      return { executable: "sc.exe", args: ["stop", name], elevated: true };
    }
    case "ENABLE_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked ENABLE_SERVICE on forbidden unit/target: "${name}"`);
      }
      return { executable: "sc.exe", args: ["config", name, "start=auto"], elevated: true };
    }
    case "DISABLE_SERVICE": {
      const name = validateServiceOperand(op.args[0]);
      if (isBlockedSystemdTargetUnit(name)) {
        throw new Error(`Blocked DISABLE_SERVICE on forbidden unit/target: "${name}"`);
      }
      if (isCriticalService(name)) {
        throw new Error(`Blocked DISABLE_SERVICE on critical service: "${name}"`);
      }
      return { executable: "sc.exe", args: ["config", name, "start=disabled"], elevated: true };
    }

    // ── Process ──
    case "KILL_PROCESS": {
      const name = validateProcessName(op.args[0]);
      if (isCriticalProcess(name)) {
        throw new Error(`Blocked KILL_PROCESS on critical process: "${name}"`);
      }
      return { executable: "taskkill.exe", args: ["/F", "/IM", name], elevated: true };
    }
    case "STOP_PROCESS": {
      const name = validateProcessName(op.args[0]);
      if (isCriticalProcess(name)) {
        throw new Error(`Blocked STOP_PROCESS on critical process: "${name}"`);
      }
      return { executable: "taskkill.exe", args: ["/IM", name] };
    }
    case "WAIT_FOR_PROCESS": {
      const name = validateProcessName(op.args[0]);
      const timeout = op.args[1] !== undefined ? validateSeconds(op.args[1]) : "60";
      return { executable: "justfixit-native", args: ["wait-for-process", name, timeout] };
    }

    // ── Files (zero cmd.exe — executed via typed native file handlers) ──
    case "DELETE_FILE": {
      const path = validatePathArg(op.args[0]);
      return { executable: "justfixit-native", args: ["delete-file", path] };
    }
    case "COPY_FILE": {
      const src = validatePathArg(op.args[0]);
      const dest = validatePathArg(op.args[1]);
      return { executable: "justfixit-native", args: ["copy-file", src, dest] };
    }
    case "MOVE_FILE": {
      const src = validatePathArg(op.args[0]);
      const dest = validatePathArg(op.args[1]);
      return { executable: "justfixit-native", args: ["move-file", src, dest] };
    }
    case "CREATE_DIRECTORY": {
      const path = validatePathArg(op.args[0]);
      return { executable: "justfixit-native", args: ["create-directory", path] };
    }
    case "SET_PERMISSIONS":
    case "SET_PERMISSION": {
      // Reject leading `/` so a path operand can never be parsed as an icacls.exe switch (e.g. `/reset`).
      const path = validateWindowsCliPathArg(op.args[0]);
      const perm = validateIdentifier(op.args[1], "permission spec");
      return { executable: "icacls.exe", args: [path, "/grant", perm], elevated: true };
    }
    case "BACKUP_FILE": {
      const path = validatePathArg(op.args[0]);
      const dest = op.args[1] ? validatePathArg(op.args[1]) : `${path}.bak`;
      return { executable: "justfixit-native", args: ["backup-file", path, dest] };
    }
    case "RESTORE_FILE": {
      const path = validatePathArg(op.args[0]);
      const src = op.args[1] ? validatePathArg(op.args[1]) : `${path}.bak`;
      return { executable: "justfixit-native", args: ["restore-file", path, src] };
    }
    case "MODIFY_CONFIG":
      return { executable: "justfixit-native", args: buildModifyConfigArgs(op.args) };

    // ── Registry ──
    case "SET_REGISTRY": {
      const valueName = validateConfigKey(op.args[1]);
      const valueData = validateConfigValue(op.args[2]);
      const keyPath = validateMutatingWindowsRegistryPath(op.args[0], {
        valueName,
        writeValue: valueData,
      });
      return {
        executable: "reg.exe",
        args: ["add", keyPath, "/v", valueName, "/d", valueData, "/f"],
        elevated: isWindowsMachineRegistryHive(keyPath),
      };
    }
    case "DELETE_REGISTRY": {
      const keyPath = validateMutatingWindowsRegistryPath(op.args[0], { isDelete: true });
      return {
        executable: "reg.exe",
        args: ["delete", keyPath, "/f"],
        elevated: isWindowsMachineRegistryHive(keyPath),
      };
    }
    case "CHECK_REGISTRY": {
      const rawPath = op.args.length >= 2 ? op.args[1] : op.args[0];
      const keyPath = validateWindowsRegistryPath(rawPath);
      return { executable: "reg.exe", args: ["query", keyPath] };
    }
    case "READ_REGISTRY": {
      const keyPath = validateWindowsRegistryPath(op.args[0]);
      return { executable: "reg.exe", args: ["query", keyPath] };
    }

    // ── Network ──
    case "FLUSH_DNS":
      // `ipconfig.exe /flushdns` runs unelevated on Windows 10/11.
      return { executable: "ipconfig.exe", args: ["/flushdns"], elevated: false };
    case "RESET_NETWORK_ADAPTER": {
      const adapter = validateAdapterName(op.args[0]);
      // Emits the disable phase; multi-phase bounce (disable -> enable) is orchestrated by the native runner.
      return {
        executable: "netsh.exe",
        args: ["interface", "set", "interface", adapter, "disable"],
        elevated: true,
      };
    }
    case "SET_DNS_SERVER": {
      const adapter = validateAdapterName(op.args[0]);
      const server = validateDnsServer(op.args[1], false);
      return {
        executable: "netsh.exe",
        args: ["interface", "ip", "set", "dns", adapter, "static", server],
        elevated: true,
      };
    }

    // ── Software ──
    // Pin WinGet install/upgrade/repair to `--exact --source winget --disable-interactivity`
    // so a rogue custom WinGet source or substring match cannot hijack resolution.
    case "INSTALL_PACKAGE": {
      const id = validatePackageOperand(op.args[0]);
      if (op.args[1] !== undefined) {
        validatePackageVersionOperand(op.args[1]);
      }
      return {
        executable: "winget.exe",
        args: [
          "install",
          "--id",
          id,
          "--exact",
          "--source",
          "winget",
          "--silent",
          "--accept-package-agreements",
          "--disable-interactivity",
        ],
        elevated: true,
      };
    }
    case "UNINSTALL_PACKAGE": {
      const id = validatePackageOperand(op.args[0]);
      return {
        executable: "winget.exe",
        args: ["uninstall", "--id", id, "--silent"],
        elevated: true,
      };
    }
    case "UPDATE_PACKAGE": {
      const id = validatePackageOperand(op.args[0]);
      if (op.args[1] !== undefined) {
        validatePackageVersionOperand(op.args[1]);
      }
      return {
        executable: "winget.exe",
        args: [
          "upgrade",
          "--id",
          id,
          "--exact",
          "--source",
          "winget",
          "--silent",
          "--accept-package-agreements",
          "--disable-interactivity",
        ],
        elevated: true,
      };
    }
    case "REPAIR_PACKAGE": {
      const id = validatePackageOperand(op.args[0]);
      return {
        executable: "winget.exe",
        args: [
          "repair",
          "--id",
          id,
          "--exact",
          "--source",
          "winget",
          "--silent",
          "--accept-package-agreements",
          "--disable-interactivity",
        ],
        elevated: true,
      };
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
      return {
        executable: "justfixit-native",
        args: ["reset-windows-update-cache"],
        elevated: true,
      };
    case "CLEAR_PRINT_QUEUE":
      return {
        executable: "justfixit-native",
        args: ["clear-print-queue"],
        elevated: true,
      };

    // ── System ──
    case "REBOOT":
      return { executable: "shutdown.exe", args: ["/r", "/t", "0"], elevated: true };
    case "RUN_SYSTEM_TOOL": {
      const [rawTool, ...rawArgs] = op.args;
      const canonical = validateSystemTool(rawTool, "windows");
      const expandedArgs = expandSystemToolArgs(rawArgs);
      validateSystemToolArgs(canonical, expandedArgs);
      const executable = canonical.endsWith(".exe") ? canonical : `${canonical}.exe`;
      return { executable, args: expandedArgs, elevated: true };
    }

    // ── Diagnostics ──
    case "CHECK_SERVICE": {
      const rawName = op.args.length >= 2 ? op.args[1] : op.args[0];
      const name = validateIdentifier(rawName, "service name");
      return { executable: "sc.exe", args: ["query", name] };
    }
    case "CHECK_PROCESS": {
      const rawName = op.args.length >= 2 ? op.args[1] : op.args[0];
      const name = validateIdentifier(rawName, "process name");
      return { executable: "tasklist.exe", args: ["/FI", `IMAGENAME eq ${name}`] };
    }
    case "CHECK_FILE": {
      const rawPath = op.args.length >= 2 ? op.args[1] : op.args[0];
      const path = validateReadonlyPathArg(rawPath);
      return { executable: "justfixit-native", args: ["check-file", path] };
    }
    case "CHECK_DISK": {
      const rawPath =
        op.args.length >= 2 && ["space", "free", "used", "total", "usage"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "C:";
      const path = validateReadonlyPathArg(rawPath);
      return { executable: "justfixit-native", args: ["check-disk", path] };
    }
    case "CHECK_NETWORK": {
      const rawTarget =
        op.args.length >= 2 && ["connectivity", "ping", "reachability", "reachable"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "8.8.8.8";
      const host = validateHostnameOrIp(rawTarget, "network target");
      return { executable: "ping.exe", args: ["-n", "1", host] };
    }
    case "CHECK_DNS": {
      const rawDomain =
        op.args.length >= 2 && ["resolves", "resolve", "lookup"].includes(op.args[0].toLowerCase())
          ? op.args[1]
          : op.args[0] ?? "example.com";
      const domain = validateHostnameOrIp(rawDomain, "DNS domain");
      return { executable: "nslookup.exe", args: [domain] };
    }
    case "CHECK_PORT": {
      const rawPort = op.args.length >= 2 ? op.args[1] : op.args[0];
      const port = validatePort(rawPort);
      return { executable: "justfixit-native", args: ["check-port", port] };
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
      return { executable: "justfixit-native", args: ["read-file-content", path] };
    }
    case "LIST_INSTALLED_SOFTWARE":
      return { executable: "winget.exe", args: ["list"] };
    case "GET_OS_VERSION":
      return { executable: "justfixit-native", args: ["get-os-version"] };
    case "GET_SYSTEM_INFO":
      return { executable: "systeminfo.exe", args: [] };

    // ── Flow ──
    case "WAIT": {
      const secs = validateSeconds(op.args[0]);
      return { executable: "justfixit-native", args: ["wait", secs] };
    }
    case "LOG":
      return { executable: "justfixit-native", args: ["log", ...op.args] };
    case "VERIFY":
    case "IF":
    case "END_IF":
      // Flow control is handled by the interpreter, not by platform commands.
      return { executable: "noop", args: [] };

    default:
      throw new Error(`No Windows translation for operation: ${op.type}`);
  }
}
