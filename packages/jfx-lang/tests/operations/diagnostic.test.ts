import { describe, it, expect } from "vitest";
import { diagnosticOperations } from "../../src/operations/diagnostic.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Diagnostic operations", () => {
  it("registers all expected diagnostic operations", () => {
    const expected = [
      "CHECK_SERVICE",
      "CHECK_PROCESS",
      "CHECK_REGISTRY",
      "CHECK_FILE",
      "CHECK_DISK",
      "CHECK_NETWORK",
      "CHECK_DNS",
      "CHECK_PORT",
      "READ_REGISTRY",
      "READ_FILE_CONTENT",
      "LIST_INSTALLED_SOFTWARE",
      "GET_OS_VERSION",
      "GET_SYSTEM_INFO",
    ];
    for (const name of expected) {
      expect(diagnosticOperations[name]).toBeDefined();
      expect(diagnosticOperations[name].category).toBe("diagnostic");
      expect(diagnosticOperations[name].riskLevel).toBe("low");
    }
  });

  it("parses and validates CHECK_SERVICE", () => {
    const op = parseOperation("CHECK_SERVICE status Spooler");
    expect(op.type).toBe("CHECK_SERVICE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_PROCESS", () => {
    const op = parseOperation("CHECK_PROCESS running explorer.exe");
    expect(op.type).toBe("CHECK_PROCESS");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_REGISTRY", () => {
    const op = parseOperation("CHECK_REGISTRY exists HKLM\\Software\\Test");
    expect(op.type).toBe("CHECK_REGISTRY");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_FILE", () => {
    const op = parseOperation("CHECK_FILE exists C:\\Windows\\notepad.exe");
    expect(op.type).toBe("CHECK_FILE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_DISK", () => {
    const op = parseOperation("CHECK_DISK space C: 10");
    expect(op.type).toBe("CHECK_DISK");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_NETWORK", () => {
    const op = parseOperation("CHECK_NETWORK connectivity google.com");
    expect(op.type).toBe("CHECK_NETWORK");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_DNS", () => {
    const op = parseOperation("CHECK_DNS resolves example.com");
    expect(op.type).toBe("CHECK_DNS");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates CHECK_PORT", () => {
    const op = parseOperation("CHECK_PORT open 443");
    expect(op.type).toBe("CHECK_PORT");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates READ_REGISTRY with variable", () => {
    const op = parseOperation("READ_REGISTRY HKLM\\Software\\Test → $val");
    expect(op.type).toBe("READ_REGISTRY");
    expect(op.variable).toBe("val");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates READ_FILE_CONTENT with variable", () => {
    const op = parseOperation("READ_FILE_CONTENT C:\\test.txt → $content");
    expect(op.type).toBe("READ_FILE_CONTENT");
    expect(op.variable).toBe("content");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates LIST_INSTALLED_SOFTWARE", () => {
    const op = parseOperation("LIST_INSTALLED_SOFTWARE → $sw");
    expect(op.type).toBe("LIST_INSTALLED_SOFTWARE");
    expect(op.variable).toBe("sw");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates GET_OS_VERSION", () => {
    const op = parseOperation("GET_OS_VERSION → $ver");
    expect(op.type).toBe("GET_OS_VERSION");
    expect(op.variable).toBe("ver");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses and validates GET_SYSTEM_INFO", () => {
    const op = parseOperation("GET_SYSTEM_INFO → $info");
    expect(op.type).toBe("GET_SYSTEM_INFO");
    expect(op.variable).toBe("info");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("rejects READ_FILE_CONTENT on denied paths", () => {
    const op = parseOperation("READ_FILE_CONTENT /etc/shadow → $x");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("security policy");
  });
});
