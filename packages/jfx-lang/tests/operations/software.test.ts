import { describe, it, expect } from "vitest";
import { softwareOperations } from "../../src/operations/software.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Software operations", () => {
  it("registers all software operations", () => {
    const expected = [
      "INSTALL_PACKAGE",
      "UNINSTALL_PACKAGE",
      "UPDATE_PACKAGE",
      "REPAIR_PACKAGE",
    ];
    for (const name of expected) {
      expect(softwareOperations[name]).toBeDefined();
      expect(softwareOperations[name].category).toBe("software");
    }
  });

  it("parses INSTALL_PACKAGE", () => {
    const op = parseOperation("INSTALL_PACKAGE nodejs");
    expect(op.type).toBe("INSTALL_PACKAGE");
    expect(op.args).toEqual(["nodejs"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses INSTALL_PACKAGE with version", () => {
    const op = parseOperation("INSTALL_PACKAGE nodejs 20.0.0");
    expect(op.type).toBe("INSTALL_PACKAGE");
    expect(op.args).toEqual(["nodejs", "20.0.0"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses UNINSTALL_PACKAGE", () => {
    const op = parseOperation("UNINSTALL_PACKAGE bloatware");
    expect(op.type).toBe("UNINSTALL_PACKAGE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses UPDATE_PACKAGE", () => {
    const op = parseOperation("UPDATE_PACKAGE nodejs");
    expect(op.type).toBe("UPDATE_PACKAGE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses REPAIR_PACKAGE", () => {
    const op = parseOperation("REPAIR_PACKAGE MicrosoftOffice");
    expect(op.type).toBe("REPAIR_PACKAGE");
    expect(validateOperation(op).valid).toBe(true);
  });
});
