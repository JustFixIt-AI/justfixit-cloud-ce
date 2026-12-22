import { describe, it, expect } from "vitest";
import { serviceOperations } from "../../src/operations/service.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Service operations", () => {
  it("registers all service operations", () => {
    const expected = [
      "RESTART_SERVICE",
      "START_SERVICE",
      "STOP_SERVICE",
      "ENABLE_SERVICE",
      "DISABLE_SERVICE",
    ];
    for (const name of expected) {
      expect(serviceOperations[name]).toBeDefined();
      expect(serviceOperations[name].category).toBe("service");
      expect(serviceOperations[name].riskLevel).toBe("medium");
    }
  });

  it("parses RESTART_SERVICE", () => {
    const op = parseOperation("RESTART_SERVICE Spooler");
    expect(op.type).toBe("RESTART_SERVICE");
    expect(op.args).toEqual(["Spooler"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses START_SERVICE", () => {
    const op = parseOperation("START_SERVICE wuauserv");
    expect(op.type).toBe("START_SERVICE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses STOP_SERVICE", () => {
    const op = parseOperation("STOP_SERVICE Spooler");
    expect(op.type).toBe("STOP_SERVICE");
    expect(validateOperation(op).valid).toBe(true);
    expect(validateOperation(parseOperation("STOP_SERVICE wuauserv")).valid).toBe(false);
  });

  it("parses ENABLE_SERVICE", () => {
    const op = parseOperation("ENABLE_SERVICE wuauserv");
    expect(op.type).toBe("ENABLE_SERVICE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses DISABLE_SERVICE", () => {
    const op = parseOperation("DISABLE_SERVICE Spooler");
    expect(op.type).toBe("DISABLE_SERVICE");
    expect(validateOperation(op).valid).toBe(true);
    expect(validateOperation(parseOperation("DISABLE_SERVICE wuauserv")).valid).toBe(false);
  });
});
