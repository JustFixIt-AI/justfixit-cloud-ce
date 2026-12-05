import { describe, it, expect } from "vitest";
import { flowOperations } from "../../src/operations/flow.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Flow operations", () => {
  it("registers all flow operations", () => {
    const expected = ["IF", "END_IF", "WAIT", "LOG", "VERIFY"];
    for (const name of expected) {
      expect(flowOperations[name]).toBeDefined();
      expect(flowOperations[name].category).toBe("flow");
      expect(flowOperations[name].riskLevel).toBe("low");
    }
  });

  it("parses IF with condition", () => {
    const op = parseOperation("IF CHECK_SERVICE status Spooler");
    expect(op.type).toBe("IF");
    expect(op.args.length).toBeGreaterThan(0);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses END_IF (no args)", () => {
    const op = parseOperation("END_IF");
    expect(op.type).toBe("END_IF");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses WAIT with seconds", () => {
    const op = parseOperation("WAIT 30");
    expect(op.type).toBe("WAIT");
    expect(op.args).toEqual(["30"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses LOG with message text", () => {
    const op = parseOperation("LOG Repair step complete");
    expect(op.type).toBe("LOG");
    expect(op.args).toEqual(["Repair", "step", "complete"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses VERIFY with condition", () => {
    const op = parseOperation("VERIFY CHECK_SERVICE status Spooler");
    expect(op.type).toBe("VERIFY");
    expect(op.args.length).toBeGreaterThan(0);
    expect(validateOperation(op).valid).toBe(true);
  });
});
