/**
 * Operations registry — single source of truth for all JFX operations.
 */

import { diagnosticOperations } from "./diagnostic.js";
import { serviceOperations } from "./service.js";
import { processOperations } from "./process.js";
import { fileOperations } from "./file.js";
import { registryOperations } from "./registry.js";
import { networkOperations } from "./network.js";
import { softwareOperations } from "./software.js";
import { cacheOperations } from "./cache.js";
import { systemOperations, WHITELISTED_SYSTEM_TOOLS } from "./system.js";
import { flowOperations } from "./flow.js";

// ─── Types ───────────────────────────────────────────────────────

import type { RiskLevel } from "@justfixit/shared-types";
export type { RiskLevel };

export type OperationCategory =
  | "diagnostic"
  | "service"
  | "process"
  | "file"
  | "registry"
  | "network"
  | "software"
  | "cache"
  | "system"
  | "flow";
export type Platform = "windows" | "macos" | "linux";

export interface ArgSchema {
  minArgs: number;
  maxArgs: number;
  /** Regex applied to the raw arguments string (after the operation name is stripped). */
  pattern: RegExp;
}

export interface OperationDefinition {
  name: string;
  category: OperationCategory;
  riskLevel: RiskLevel;
  platforms: Platform[];
  description: string;
  argSchema: ArgSchema;
  /** Whether this operation produces a variable (uses the → syntax). */
  producesVariable: boolean;
}

// ─── Registry ────────────────────────────────────────────────────

const allOperations: Record<string, OperationDefinition> = {
  ...diagnosticOperations,
  ...serviceOperations,
  ...processOperations,
  ...fileOperations,
  ...registryOperations,
  ...networkOperations,
  ...softwareOperations,
  ...cacheOperations,
  ...systemOperations,
  ...flowOperations,
};

/** Frozen, immutable registry of all known operations. */
export const operationRegistry: Readonly<Record<string, OperationDefinition>> =
  Object.freeze(allOperations);

/** Quick lookup: is this operation name in the vocabulary? */
export function isKnownOperation(name: string): boolean {
  return name in operationRegistry;
}

/** Get an operation definition by name (returns undefined if unknown). */
export function getOperation(name: string): OperationDefinition | undefined {
  return operationRegistry[name];
}

/** All known operation names. */
export function operationNames(): string[] {
  return Object.keys(operationRegistry);
}

// Re-export helpers
export { WHITELISTED_SYSTEM_TOOLS };

// Re-export category modules for direct access
export { diagnosticOperations } from "./diagnostic.js";
export { serviceOperations } from "./service.js";
export { processOperations } from "./process.js";
export { fileOperations } from "./file.js";
export { registryOperations } from "./registry.js";
export { networkOperations } from "./network.js";
export { softwareOperations } from "./software.js";
export { cacheOperations } from "./cache.js";
export { systemOperations } from "./system.js";
export { flowOperations } from "./flow.js";
