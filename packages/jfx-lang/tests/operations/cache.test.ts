import { describe, it, expect } from "vitest";
import { cacheOperations } from "../../src/operations/cache.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Cache operations", () => {
  it("registers all cache operations", () => {
    expect(cacheOperations["CLEAR_BROWSER_CACHE"]).toBeDefined();
    expect(cacheOperations["CLEAR_TEMP_FILES"]).toBeDefined();
    expect(cacheOperations["CLEAR_THUMBNAIL_CACHE"]).toBeDefined();
    expect(cacheOperations["RESET_WINDOWS_UPDATE_CACHE"]).toBeDefined();
    expect(cacheOperations["CLEAR_PRINT_QUEUE"]).toBeDefined();
  });

  it("parses CLEAR_BROWSER_CACHE", () => {
    const op = parseOperation("CLEAR_BROWSER_CACHE Chrome");
    expect(op.type).toBe("CLEAR_BROWSER_CACHE");
    expect(op.args).toEqual(["Chrome"]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses CLEAR_TEMP_FILES (no args)", () => {
    const op = parseOperation("CLEAR_TEMP_FILES");
    expect(op.type).toBe("CLEAR_TEMP_FILES");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses CLEAR_THUMBNAIL_CACHE (no args)", () => {
    const op = parseOperation("CLEAR_THUMBNAIL_CACHE");
    expect(op.type).toBe("CLEAR_THUMBNAIL_CACHE");
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses RESET_WINDOWS_UPDATE_CACHE (no args)", () => {
    const op = parseOperation("RESET_WINDOWS_UPDATE_CACHE");
    expect(op.type).toBe("RESET_WINDOWS_UPDATE_CACHE");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses CLEAR_PRINT_QUEUE (no args)", () => {
    const op = parseOperation("CLEAR_PRINT_QUEUE");
    expect(op.type).toBe("CLEAR_PRINT_QUEUE");
    expect(op.args).toEqual([]);
    expect(validateOperation(op).valid).toBe(true);
  });
});
