/**
 * Network operations — FLUSH_DNS, RESET_NETWORK_ADAPTER, SET_DNS_SERVER
 */

import type { OperationDefinition } from "./index.js";

export const networkOperations: Record<string, OperationDefinition> = {
  FLUSH_DNS: {
    name: "FLUSH_DNS",
    category: "network",
    riskLevel: "low",
    platforms: ["windows", "macos", "linux"],
    description: "Flush the DNS resolver cache",
    argSchema: { minArgs: 0, maxArgs: 0, pattern: /^$/ },
    producesVariable: false,
  },
  RESET_NETWORK_ADAPTER: {
    name: "RESET_NETWORK_ADAPTER",
    category: "network",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Reset a network adapter",
    argSchema: { minArgs: 1, maxArgs: 1, pattern: /^(.+)$/ },
    producesVariable: false,
  },
  SET_DNS_SERVER: {
    name: "SET_DNS_SERVER",
    category: "network",
    riskLevel: "medium",
    platforms: ["windows", "macos", "linux"],
    description: "Set the DNS server for a network adapter",
    argSchema: { minArgs: 2, maxArgs: 2, pattern: /^(.+?)\s+(.+)$/ },
    producesVariable: false,
  },
};
