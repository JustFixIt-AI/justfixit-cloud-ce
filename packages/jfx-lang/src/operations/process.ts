/**
 * Process operations — KILL_PROCESS, WAIT_FOR_PROCESS
 */

import type { OperationDefinition } from "./index.js";

export const processOperations: Record<string, OperationDefinition> = {
  KILL_PROCESS: {
    name: "KILL_PROCESS",
    category: "process",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Terminate a running process by name",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  WAIT_FOR_PROCESS: {
    name: "WAIT_FOR_PROCESS",
    category: "process",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Wait for a process to appear or finish",
    argSchema: { minArgs: 1, maxArgs: 2, pattern: /^(.+?)(?:\s+(\d+))?$/ },
    producesVariable: false,
  },
  STOP_PROCESS: {
    name: "STOP_PROCESS",
    category: "process",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Gracefully stop a running process by name (SIGTERM before SIGKILL)",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
};
