/**
 * Software operations — INSTALL_PACKAGE, UNINSTALL_PACKAGE, UPDATE_PACKAGE, REPAIR_PACKAGE
 */

import type { OperationDefinition } from "./index.js";

export const softwareOperations: Record<string, OperationDefinition> = {
  INSTALL_PACKAGE: {
    name: "INSTALL_PACKAGE",
    category: "software",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Install a software package",
    argSchema: { minArgs: 1, maxArgs: 2, pattern: /^(.+?)(?:\s+(.+))?$/ },
    producesVariable: false,
  },
  UNINSTALL_PACKAGE: {
    name: "UNINSTALL_PACKAGE",
    category: "software",
    riskLevel: "high",
    platforms: ["windows", "macos", "linux"],
    description: "Uninstall a software package",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  UPDATE_PACKAGE: {
    name: "UPDATE_PACKAGE",
    category: "software",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Update a software package to latest version",
    argSchema: { minArgs: 1, maxArgs: 2, pattern: /^(.+?)(?:\s+(.+))?$/ },
    producesVariable: false,
  },
  REPAIR_PACKAGE: {
    name: "REPAIR_PACKAGE",
    category: "software",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Repair a software package installation",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
};
