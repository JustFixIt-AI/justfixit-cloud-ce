/**
 * Zero-mock contract tests enforcing parity between:
 * 1. `@justfixit/jfx-lang` TypeScript operation vocabulary (52 ops)
 * 2. `packages/jfx-lang/grammar/jfx.gbnf` embedded LLM GBNF grammar
 * 3. Rust `justfixit-jfx/src/operations.rs` `ALL_OPERATION_NAMES` (52 ops)
 */

import { describe, it, expect } from "vitest";
import { readFileSync, existsSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";
import { operationNames } from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(__dirname, "..");
const repoRoot = resolve(pkgRoot, "../..");

describe("JFX GBNF & Rust/TS Vocabulary Parity (Tier 1 Contract Gate)", () => {
  it("GBNF grammar includes every canonical operation in @justfixit/jfx-lang", () => {
    const gbnfPath = resolve(pkgRoot, "grammar/jfx.gbnf");
    const gbnf = readFileSync(gbnfPath, "utf8");
    const tsOps = operationNames();

    expect(tsOps.length).toBe(52);

    const missingInGbnf: string[] = [];
    for (const op of tsOps) {
      // Every op appears as a quoted literal token inside an action rule:
      // `"OP_NAME ..."` (with args/subkeywords) or `"OP_NAME"` (zero-arg ops)
      const pattern = new RegExp(`"${op}(?: |")`);
      if (!pattern.test(gbnf)) {
        missingInGbnf.push(op);
      }
    }

    expect(missingInGbnf).toEqual([]);
  });

  it("TypeScript operationNames() matches Rust justfixit-jfx ALL_OPERATION_NAMES 1-to-1", () => {
    const rustOpsPath = resolve(
      repoRoot,
      "packages/local-agent/crates/justfixit-jfx/src/operations.rs",
    );
    // Skip gracefully only when running inside an isolated OSS export tree without local-agent
    if (!existsSync(rustOpsPath)) {
      return;
    }
    const rustSrc = readFileSync(rustOpsPath, "utf8");
    const blockMatch = rustSrc.match(
      /pub const ALL_OPERATION_NAMES:\s*&\[&str\]\s*=\s*&\[([\s\S]*?)\];/,
    );
    expect(blockMatch).toBeTruthy();

    const rustOps = [...blockMatch![1].matchAll(/"([A-Z0-9_]+)"/g)].map(
      (m) => m[1],
    );
    const tsOps = operationNames();

    expect([...tsOps].sort()).toEqual([...rustOps].sort());
  });
});
