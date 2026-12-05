/**
 * Service operations — RESTART, START, STOP, ENABLE, DISABLE
 */

import type { OperationDefinition } from "./index.js";

export const serviceOperations: Record<string, OperationDefinition> = {
  RESTART_SERVICE: {
    name: "RESTART_SERVICE",
    category: "service",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Restart a system service",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  START_SERVICE: {
    name: "START_SERVICE",
    category: "service",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Start a system service",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  STOP_SERVICE: {
    name: "STOP_SERVICE",
    category: "service",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Stop a system service",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  ENABLE_SERVICE: {
    name: "ENABLE_SERVICE",
    category: "service",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Enable a system service to start on boot",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  DISABLE_SERVICE: {
    name: "DISABLE_SERVICE",
    category: "service",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Disable a system service from starting on boot",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
};
