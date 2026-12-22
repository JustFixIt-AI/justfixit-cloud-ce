import { describe, it, expect } from "vitest";
import { registryOperations } from "../../src/operations/registry.js";
import { parseOperation, validateOperation } from "../../src/parser.js";

describe("Registry operations", () => {
  it("registers SET_REGISTRY and DELETE_REGISTRY", () => {
    expect(registryOperations["SET_REGISTRY"]).toBeDefined();
    expect(registryOperations["DELETE_REGISTRY"]).toBeDefined();
    expect(registryOperations["SET_REGISTRY"].platforms).toEqual(["windows"]);
  });

  it("parses SET_REGISTRY with three args", () => {
    const op = parseOperation("SET_REGISTRY HKLM\\Software\\Test Value Data");
    expect(op.type).toBe("SET_REGISTRY");
    expect(op.args.length).toBe(3);
    expect(validateOperation(op).valid).toBe(true);
  });

  it("parses DELETE_REGISTRY", () => {
    const op = parseOperation("DELETE_REGISTRY HKLM\\Software\\JustFixIt\\Test");
    expect(op.type).toBe("DELETE_REGISTRY");
    expect(validateOperation(op).valid).toBe(true);
    const shallow = parseOperation("DELETE_REGISTRY HKLM\\Software\\Test");
    expect(validateOperation(shallow).valid).toBe(false);
  });
});
