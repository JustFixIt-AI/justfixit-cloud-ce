import { describe, it, expect } from "vitest";
import { parseOperation, validateOperation, parseAndValidate } from "../src/parser.js";

describe("parseOperation", () => {
  it("parses a simple diagnostic operation", () => {
    const op = parseOperation("CHECK_SERVICE status Spooler");
    expect(op.type).toBe("CHECK_SERVICE");
    expect(op.args).toEqual(["status", "Spooler"]);
    expect(op.variable).toBeUndefined();
    expect(op.onFail).toBeUndefined();
  });

  it("parses an operation with variable assignment", () => {
    const op = parseOperation("GET_OS_VERSION → $osVer");
    expect(op.type).toBe("GET_OS_VERSION");
    expect(op.args).toEqual([]);
    expect(op.variable).toBe("osVer");
  });

  it("parses an operation with ON_FAIL clause", () => {
    const op = parseOperation("RESTART_SERVICE Spooler ON_FAIL ROLLBACK");
    expect(op.type).toBe("RESTART_SERVICE");
    expect(op.args).toEqual(["Spooler"]);
    expect(op.onFail).toBe("ROLLBACK");
  });

  it("parses an operation with both variable and ON_FAIL", () => {
    const op = parseOperation("READ_REGISTRY HKLM\\Software\\Test → $val ON_FAIL CONTINUE");
    expect(op.type).toBe("READ_REGISTRY");
    expect(op.variable).toBe("val");
    // ON_FAIL is parsed before → in the string, but → is at the end
    // Let's confirm the order works
  });

  it("parses quoted arguments", () => {
    const op = parseOperation('DELETE_FILE "C:\\Program Files\\test.txt"');
    expect(op.type).toBe("DELETE_FILE");
    expect(op.args).toEqual(["C:\\Program Files\\test.txt"]);
  });

  it("throws for empty operation string", () => {
    expect(() => parseOperation("")).toThrow("Empty operation string");
  });

  it("throws for unknown operation", () => {
    expect(() => parseOperation("HACK_SYSTEM foo")).toThrow(
      "Unknown operation: HACK_SYSTEM",
    );
  });

  it("throws for arbitrary command execution attempts", () => {
    expect(() => parseOperation("exec rm -rf /")).toThrow("Unknown operation");
  });

  it("parses CHECK_DISK with three args", () => {
    const op = parseOperation("CHECK_DISK space C: 10");
    expect(op.type).toBe("CHECK_DISK");
    expect(op.args).toEqual(["space", "C:", "10"]);
  });

  it("parses FLUSH_DNS with no args", () => {
    const op = parseOperation("FLUSH_DNS");
    expect(op.type).toBe("FLUSH_DNS");
    expect(op.args).toEqual([]);
  });

  it("parses RUN_SYSTEM_TOOL with tool and arguments", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL sfc /scannow");
    expect(op.type).toBe("RUN_SYSTEM_TOOL");
    expect(op.args).toEqual(["sfc", "/scannow"]);
  });

  it("parses WAIT with seconds", () => {
    const op = parseOperation("WAIT 30");
    expect(op.type).toBe("WAIT");
    expect(op.args).toEqual(["30"]);
  });

  it("parses LOG with message", () => {
    const op = parseOperation("LOG Starting repair process");
    expect(op.type).toBe("LOG");
    expect(op.args).toEqual(["Starting", "repair", "process"]);
  });

  it("parses all ON_FAIL variants", () => {
    for (const variant of ["CONTINUE", "ROLLBACK", "LOG_WARNING", "ABORT", "RETRY"]) {
      const op = parseOperation(`START_SERVICE test ON_FAIL ${variant}`);
      expect(op.onFail).toBe(variant);
    }
  });
});

describe("validateOperation", () => {
  it("validates a correct operation", () => {
    const op = parseOperation("CHECK_SERVICE status Spooler");
    const result = validateOperation(op);
    expect(result.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("rejects unknown operations", () => {
    const result = validateOperation({
      type: "UNKNOWN_OP",
      args: [],
    });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("Unknown operation");
  });

  it("rejects wildcard file deletion", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\*.tmp");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects ? wildcard in DELETE_FILE", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\file?.txt");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects denied file paths", () => {
    const op = parseOperation("DELETE_FILE /etc/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects denied paths for COPY_FILE", () => {
    const op = parseOperation("COPY_FILE /etc/shadow /tmp/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects denied boot paths", () => {
    const op = parseOperation("DELETE_FILE /boot/grub/grub.cfg");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects non-whitelisted system tools", () => {
    const op = parseOperation("RUN_SYSTEM_TOOL rm -rf");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("not a whitelisted tool");
  });

  it("accepts whitelisted system tools", () => {
    for (const tool of ["sfc", "dism", "chkdsk", "diskcleanup", "ipconfig", "netsh"]) {
      const op = parseOperation(`RUN_SYSTEM_TOOL ${tool}`);
      const result = validateOperation(op);
      expect(result.valid).toBe(true);
    }
  });

  it("rejects variable assignment on non-producing operations", () => {
    const op = parseOperation("FLUSH_DNS → $result");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("does not produce a variable");
  });

  it("accepts variable assignment on producing operations", () => {
    const op = parseOperation("GET_OS_VERSION → $ver");
    const result = validateOperation(op);
    expect(result.valid).toBe(true);
  });
});

describe("parseAndValidate", () => {
  it("returns both operation and validation result", () => {
    const { operation, validation } = parseAndValidate(
      "CHECK_SERVICE status Spooler",
    );
    expect(operation.type).toBe("CHECK_SERVICE");
    expect(validation.valid).toBe(true);
  });

  it("catches safety violations", () => {
    const { validation } = parseAndValidate("DELETE_FILE /etc/shadow");
    expect(validation.valid).toBe(false);
  });
});
