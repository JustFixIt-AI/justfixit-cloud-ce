/**
 * Flow control operations — IF, END_IF, WAIT, LOG, VERIFY
 */

import type { OperationDefinition } from "./index.js";

export const flowOperations: Record<string, OperationDefinition> = {
  IF: {
    name: "IF",
    category: "flow",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Conditional: begin an IF block (condition in args)",
    argSchema: { minArgs: 1, maxArgs: 20, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  END_IF: {
    name: "END_IF",
    category: "flow",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "End an IF block",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  WAIT: {
    name: "WAIT",
    category: "flow",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Wait for a specified number of seconds",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(\d+)$/ },
    producesVariable: false,
  },
  LOG: {
    name: "LOG",
    category: "flow",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Log a message",
    argSchema: { minArgs: 1, maxArgs: 100, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  VERIFY: {
    name: "VERIFY",
    category: "flow",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Verify a condition holds (used for post-step checks)",
    argSchema: { minArgs: 1, maxArgs: 20, pattern: /^(.+)$/ },
    producesVariable: false,
  },
};
