import { describe, it, expect } from "vitest";
import { fileOperations } from "../../src/operations/file.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("File operations", () => {
  it("registers all file operations", () => {
    const expected = [
      "DELETE_FILE",
      "COPY_FILE",
      "MOVE_FILE",
      "CREATE_DIRECTORY",
      "SET_PERMISSIONS",
    ];
    for (const name of expected) {
      expect(fileOperations[name]).toBeDefined();
      expect(fileOperations[name].category).toBe("file");
    }
  });

  it("parses DELETE_FILE", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\junk.txt");
    expect(op.type).toBe("DELETE_FILE");
    expect(op.args).toEqual(["C:\\temp\\junk.txt"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("rejects DELETE_FILE with wildcard *", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\*.txt");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects DELETE_FILE with wildcard ?", () => {
    const op = parseOperation("DELETE_FILE C:\\temp\\file?.txt");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("wildcard");
  });

  it("rejects DELETE_FILE on denied path /etc/shadow", () => {
    const op = parseOperation("DELETE_FILE /etc/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects DELETE_FILE on denied path /boot", () => {
    const op = parseOperation("DELETE_FILE /boot/vmlinuz");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("parses COPY_FILE with two args", () => {
    const op = parseOperation("COPY_FILE C:\\src.txt C:\\dst.txt");
    expect(op.type).toBe("COPY_FILE");
    expect(op.args).toEqual(["C:\\src.txt", "C:\\dst.txt"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("rejects COPY_FILE from denied path", () => {
    const op = parseOperation("COPY_FILE /etc/shadow /tmp/out");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
  });

  it("parses MOVE_FILE", () => {
    const op = parseOperation("MOVE_FILE C:\\old.txt C:\\new.txt");
    expect(op.type).toBe("MOVE_FILE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses CREATE_DIRECTORY", () => {
    const op = parseOperation("CREATE_DIRECTORY C:\\temp\\newdir");
    expect(op.type).toBe("CREATE_DIRECTORY");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses SET_PERMISSIONS", () => {
    const op = parseOperation("SET_PERMISSIONS C:\\temp\\file.txt 755");
    expect(op.type).toBe("SET_PERMISSIONS");
    expect(op.args).toEqual(["C:\\temp\\file.txt", "755"]);
    expect(validateOperation(op).valid).toBe(true);
  });
});
