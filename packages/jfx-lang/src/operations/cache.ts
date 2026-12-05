/**
 * Cache operations — CLEAR_BROWSER_CACHE, CLEAR_TEMP_FILES, CLEAR_THUMBNAIL_CACHE,
 * RESET_WINDOWS_UPDATE_CACHE, CLEAR_PRINT_QUEUE
 */

import type { OperationDefinition } from "./index.js";

export const cacheOperations: Record<string, OperationDefinition> = {
  CLEAR_BROWSER_CACHE: {
    name: "CLEAR_BROWSER_CACHE",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear the browser cache for a specified browser",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  CLEAR_TEMP_FILES: {
    name: "CLEAR_TEMP_FILES",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear system temporary files",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  CLEAR_THUMBNAIL_CACHE: {
    name: "CLEAR_THUMBNAIL_CACHE",
    category: "cache",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Clear the thumbnail cache",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  RESET_WINDOWS_UPDATE_CACHE: {
    name: "RESET_WINDOWS_UPDATE_CACHE",
    category: "cache",
    riskLevel: "medium",
    platforms: ["windows"],
    description:
      "Clear Windows Update SoftwareDistribution\\Download and System32\\catroot2 caches natively",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  CLEAR_PRINT_QUEUE: {
    name: "CLEAR_PRINT_QUEUE",
    category: "cache",
    riskLevel: "medium",
    platforms: ["windows"],
    description:
      "Clear pending .SPL and .SHD print jobs from Windows Print Spooler queue natively",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
};
