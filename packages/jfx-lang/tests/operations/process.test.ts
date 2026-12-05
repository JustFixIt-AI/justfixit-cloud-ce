import { describe, it, expect } from "vitest";
import { processOperations } from "../../src/operations/process.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Process operations", () => {
  it("registers KILL_PROCESS and WAIT_FOR_PROCESS", () => {
    expect(processOperations["KILL_PROCESS"]).toBeDefined();
    expect(processOperations["WAIT_FOR_PROCESS"]).toBeDefined();
  });

  it("parses KILL_PROCESS", () => {
    const op = parseOperation("KILL_PROCESS notepad.exe");
    expect(op.type).toBe("KILL_PROCESS");
    expect(op.args).toEqual(["notepad.exe"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses WAIT_FOR_PROCESS with timeout", () => {
    const op = parseOperation("WAIT_FOR_PROCESS explorer.exe 30");
    expect(op.type).toBe("WAIT_FOR_PROCESS");
    expect(op.args).toEqual(["explorer.exe", "30"]);
    expect(validateOperation(op).valid).toBe(true);
  });
});
