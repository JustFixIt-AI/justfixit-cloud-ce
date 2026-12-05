/**
 * Edge-case tests for the JFX parser — malformed input, unicode,
 * whitespace variations, tokenizer corner cases.
 */

import { describe, it, expect } from "vitest";
import {
  parseOperation,
  validateOperation,
  parseAndValidate,
  isSensitivePath,
} from "../src/parser.js";

describe("parseOperation — edge cases", () => {
  it("trims leading and trailing whitespace", () => {
    const op = parseOperation("   CHECK_SERVICE status Spooler   ");
    expect(op.type).toBe("CHECK_SERVICE");
    expect(op.args).toEqual(["status", "Spooler"]);
  });

  it("handles multiple spaces between args", () => {
    const op = parseOperation("CHECK_DISK   space   C:   10");
    expect(op.type).toBe("CHECK_DISK");
    expect(op.args).toEqual(["space", "C:", "10"]);
  });

  it("throws for whitespace-only input", () => {
    expect(() => parseOperation("   ")).toThrow("Empty operation string");
  });

  it("throws for tab-only input", () => {
    expect(() => parseOperation("\t\t")).toThrow("Empty operation string");
  });

  it("handles single-quoted arguments", () => {
    const op = parseOperation("DELETE_FILE '/tmp/my file.txt'");
    expect(op.args).toEqual(["/tmp/my file.txt"]);
  });

  it("handles mixed quoted and unquoted args", () => {
    const op = parseOperation('COPY_FILE "/path with spaces/a.txt" /tmp/b.txt');
    expect(op.args).toEqual(["/path with spaces/a.txt", "/tmp/b.txt"]);
  });

  it("handles unicode characters in quoted args", () => {
    const op = parseOperation('LOG "Reparat\u00F6r startar"');
    expect(op.args).toEqual(["Reparat\u00F6r startar"]);
  });

  it("handles empty quoted string as an arg", () => {
    const op = parseOperation('LOG "" hello');
    expect(op.args).toEqual(["", "hello"]);
  });

  it("handles adjacent quoted strings without space", () => {
    // "foo""bar" — the tokenizer ends the first quote and starts the second
    const op = parseOperation('LOG "foo""bar"');
    expect(op.args).toEqual(["foo", "bar"]);
  });

  it("handles unclosed quote (rest of line becomes token)", () => {
    // Unclosed quote: current accumulates but never gets pushed via quote close.
    // The trailing `current` is pushed at end of loop.
    const op = parseOperation('LOG "unclosed');
    // The tokenizer won't close the quote, so "unclosed" stays in `current`
    // and gets pushed at the end
    expect(op.args.length).toBeGreaterThan(0);
  });

  it("parses operation with no args (single word)", () => {
    const op = parseOperation("FLUSH_DNS");
    expect(op.type).toBe("FLUSH_DNS");
    expect(op.args).toEqual([]);
    expect(op.variable).toBeUndefined();
    expect(op.onFail).toBeUndefined();
  });

  it("preserves special characters in unquoted args", () => {
    const op = parseOperation("CHECK_DISK space C: 10");
    expect(op.args[1]).toBe("C:");
  });

  it("handles ON_FAIL at the end with extra spaces", () => {
    const op = parseOperation("RESTART_SERVICE Spooler   ON_FAIL   ROLLBACK   ");
    expect(op.onFail).toBe("ROLLBACK");
    expect(op.args).toEqual(["Spooler"]);
  });

  it("does not match ON_FAIL in the middle of the line as the clause", () => {
    // ON_FAIL only matches at the very end per the regex
    const op = parseOperation("LOG ON_FAIL_message test ON_FAIL CONTINUE");
    expect(op.onFail).toBe("CONTINUE");
  });

  it("rejects unknown ON_FAIL action (not parsed as ON_FAIL clause)", () => {
    // "ON_FAIL DESTROY" should NOT be parsed as an ON_FAIL clause since
    // DESTROY is not in the valid set — it'll just be args
    const op = parseOperation("LOG something ON_FAIL DESTROY");
    expect(op.onFail).toBeUndefined();
    expect(op.args).toContain("ON_FAIL");
    expect(op.args).toContain("DESTROY");
  });

  it("parses variable with underscore in name", () => {
    const op = parseOperation("GET_OS_VERSION \u2192 $os_version");
    expect(op.variable).toBe("os_version");
  });
});

describe("validateOperation — edge cases", () => {
  it("rejects RUN_SYSTEM_TOOL with no tool name (empty args)", () => {
    const result = validateOperation({
      type: "RUN_SYSTEM_TOOL",
      args: [],
    });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("not a whitelisted tool");
  });

  it("accepts RUN_SYSTEM_TOOL case-insensitively", () => {
    const result = validateOperation({
      type: "RUN_SYSTEM_TOOL",
      args: ["SFC", "/scannow"],
    });
    expect(result.valid).toBe(true);
  });

  it("rejects DELETE_FILE on /System/Library path", () => {
    const op = parseOperation("DELETE_FILE /System/Library/something");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects MOVE_FILE when destination is denied", () => {
    const op = parseOperation("MOVE_FILE /tmp/safe.txt /etc/shadow");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects SET_PERMISSIONS on denied path", () => {
    const op = parseOperation("SET_PERMISSIONS /etc/shadow 644");
    const result = validateOperation(op);
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("deny-list");
  });

  it("rejects platform mismatch for platform-specific operations", () => {
    const result = validateOperation({
      type: "CHECK_REGISTRY",
      args: ["exists", "HKLM\\Software\\Test"],
      platform: "macos",
    });
    expect(result.valid).toBe(false);
    expect(result.errors[0]).toContain("not supported on platform");
  });
});

describe("isSensitivePath — edge cases", () => {
  it("blocks .env files", () => {
    expect(isSensitivePath("/app/.env")).toBe(true);
  });

  it("blocks .pem files", () => {
    expect(isSensitivePath("/home/user/server.pem")).toBe(true);
  });

  it("blocks id_rsa", () => {
    expect(isSensitivePath("/home/user/.ssh/id_rsa")).toBe(true);
  });

  it("blocks credentials.json", () => {
    expect(isSensitivePath("/app/credentials.json")).toBe(true);
  });

  it("normalizes backslashes on Windows paths", () => {
    expect(
      isSensitivePath("C:\\Windows\\System32\\config\\SAM")
    ).toBe(true);
  });

  it("is case-insensitive", () => {
    expect(isSensitivePath("/ETC/SHADOW")).toBe(true);
  });

  it("allows safe paths", () => {
    expect(isSensitivePath("/tmp/safe-file.txt")).toBe(false);
  });
});

describe("parseAndValidate — combined edge cases", () => {
  it("propagates parse error for empty string", () => {
    expect(() => parseAndValidate("")).toThrow("Empty operation string");
  });

  it("returns invalid for a valid parse but unsafe operation", () => {
    const { operation, validation } = parseAndValidate(
      "DELETE_FILE /etc/shadow"
    );
    expect(operation.type).toBe("DELETE_FILE");
    expect(validation.valid).toBe(false);
    expect(validation.errors.length).toBeGreaterThan(0);
  });

  it("returns valid for a safe operation", () => {
    const { validation } = parseAndValidate("FLUSH_DNS");
    expect(validation.valid).toBe(true);
  });
});
