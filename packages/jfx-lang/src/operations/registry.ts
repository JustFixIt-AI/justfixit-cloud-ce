/**
 * Registry operations (Windows only) — SET_REGISTRY, DELETE_REGISTRY
 */

import type { OperationDefinition } from "./index.js";

export const registryOperations: Record<string, OperationDefinition> = {
  SET_REGISTRY: {
    name: "SET_REGISTRY",
    category: "registry",
    riskLevel: "high",
    platforms: ["windows"],
    description: "Set a Windows registry value",
    argSchema: { minArgs: 3, maxArgs: 3, pattern: /^(.+?)\s+(\S+)\s+(.+)$/ },
    producesVariable: false,
  },
  DELETE_REGISTRY: {
    name: "DELETE_REGISTRY",
    category: "registry",
    riskLevel: "high",
    platforms: ["windows"],
    description: "Delete a Windows registry key or value",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
};
