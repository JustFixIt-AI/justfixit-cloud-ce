import { describe, it, expect } from "vitest";
import { networkOperations } from "../../src/operations/network.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Network operations", () => {
  it("registers all network operations", () => {
    expect(networkOperations["FLUSH_DNS"]).toBeDefined();
    expect(networkOperations["RESET_NETWORK_ADAPTER"]).toBeDefined();
    expect(networkOperations["SET_DNS_SERVER"]).toBeDefined();
  });

  it("parses FLUSH_DNS (no args)", () => {
    const op = parseOperation("FLUSH_DNS");
    expect(op.type).toBe("FLUSH_DNS");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses RESET_NETWORK_ADAPTER", () => {
    const op = parseOperation("RESET_NETWORK_ADAPTER Ethernet");
    expect(op.type).toBe("RESET_NETWORK_ADAPTER");
    expect(op.args).toEqual(["Ethernet"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses SET_DNS_SERVER", () => {
    const op = parseOperation("SET_DNS_SERVER Ethernet 8.8.8.8");
    expect(op.type).toBe("SET_DNS_SERVER");
    expect(op.args).toEqual(["Ethernet", "8.8.8.8"]);
    expect(validateOperation(op).valid).toBe(true);
  });
});
