import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyPackage } from "../src/signature-contract.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const root = resolve(__dirname, "../../..");
const pub = readFileSync(resolve(root, "fixtures/signing/golden-vector.pubkey.hex"), "utf8").trim();
const load = (f: string) => JSON.parse(readFileSync(resolve(root, "fixtures/signing", f), "utf8"));

describe("golden vector (TS)", () => {
  it("accepts the valid vector", () => {
    expect(verifyPackage(load("golden-vector.json"), pub).valid).toBe(true);
  });
  it("rejects the tampered vector", () => {
    expect(verifyPackage(load("golden-vector.tampered.json"), pub).valid).toBe(false);
  });
  // Body-tampered: body field (metadata.name) mutated post-signing, signatures
  // (content_hash + signature) left unchanged. TS already recomputes the
  // canonical hash and binds it, so this rejects — proving both languages now
  // agree on rejecting post-signing body tampering.
  it("rejects the body-tampered vector", () => {
    expect(verifyPackage(load("golden-vector.body-tampered.json"), pub).valid).toBe(false);
  });
});
