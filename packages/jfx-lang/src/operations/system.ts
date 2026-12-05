/**
 * System operations — REBOOT, RUN_SYSTEM_TOOL (whitelisted only)
 */

import type { OperationDefinition } from "./index.js";

/** Only these tools may be invoked via RUN_SYSTEM_TOOL. */
export const WHITELISTED_SYSTEM_TOOLS = [
  // Windows
  "sfc",
  "dism",
  "chkdsk",
  "chkntfs",
  "diskcleanup",
  "cleanmgr",
  "ipconfig",
  "netsh",
  "wsreset",
  "mpcmdrun",
  "officeclicktorun",
  // macOS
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
  // Linux
  "systemctl",
  "journalctl",
  "lsblk",
  "uname",
] as const;

export type WhitelistedTool = (typeof WHITELISTED_SYSTEM_TOOLS)[number];

export const systemOperations: Record<string, OperationDefinition> = {
  REBOOT: {
    name: "REBOOT",
    category: "system",
    riskLevel: "critical",
    platforms: ["windows", "macos", "linux"],
    description: "Reboot the system",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  RUN_SYSTEM_TOOL: {
    name: "RUN_SYSTEM_TOOL",
    category: "system",
    riskLevel: "high",
    platforms: ["windows", "macos", "linux"],
    description: "Run a whitelisted system tool (platform-specific, see WHITELISTED_SYSTEM_TOOLS)",
    argSchema: { minArgs: 1, maxArgs: 10, pattern: /^(\S+)(.*)$/ },
    producesVariable: false,
  },
};
