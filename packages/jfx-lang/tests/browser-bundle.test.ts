/**
 * Browser-bundle safety tests for `@justfixit/jfx-lang/browser`.
 *
 * Ensures the pure validation, JCS guard, operation parsing, dry-run, and
 * converter modules contain zero Node built-in (`node:*`) imports and zero
 * `Buffer` references, and execute cleanly even when `globalThis.Buffer` and
 * `globalThis.process` are undefined.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  convertScriptToJfxDraft,
  dryRunPackage,
  validatePackage,
} from "../src/browser.js";

const SRC_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

const BROWSER_REACHABLE_FILES = [
  "browser.ts",
  "validator.ts",
  "parser.ts",
  "jcs-guard.ts",
  "converter-core.ts",
  "dry-run.ts",
  "predicate.ts",
  "config/denied-paths.ts",
  "platform/validate.ts",
  "platform/windows.ts",
  "platform/macos.ts",
  "platform/linux.ts",
  "operations/index.ts",
  "operations/diagnostic.ts",
  "operations/service.ts",
  "operations/process.ts",
  "operations/file.ts",
  "operations/registry.ts",
  "operations/network.ts",
  "operations/software.ts",
  "operations/cache.ts",
  "operations/system.ts",
  "operations/flow.ts",
];

describe("@justfixit/jfx-lang/browser bundle safety", () => {
  it("contains zero node:* imports and zero Buffer usages across all browser-reachable source files", () => {
    for (const relPath of BROWSER_REACHABLE_FILES) {
      const raw = readFileSync(join(SRC_DIR, relPath), "utf-8");
      // Strip block and line comments before checking for Node Buffer identifier usage.
      const codeOnly = raw
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/^\s*\/\/.*$/gm, "");
      expect(raw, `${relPath} must not import node:*`).not.toMatch(/from\s+["']node:/);
      expect(codeOnly, `${relPath} must not reference Node Buffer`).not.toMatch(/\bBuffer\b/);
    }
  });

  it("runs validatePackage, assertSafeJcsJsonText, convertScriptToJfxDraft, and dryRunPackage without Buffer or process globals", () => {
    const origBuffer = globalThis.Buffer;
    const origProcess = globalThis.process;
    try {
      (globalThis as unknown as Record<string, unknown>).Buffer = undefined;
      (globalThis as unknown as Record<string, unknown>).process = undefined;

      const draft = convertScriptToJfxDraft("Restart-Service -Name Spooler\nsfc /scannow", {
        language: "powershell",
        platform: "windows",
      });
      expect(draft.valid).toBe(true);
      expect(draft.package).not.toBeNull();

      const raw = JSON.stringify(draft.package);
      expect(() => assertSafeJcsJsonText(raw)).not.toThrow();
      expect(() => assertSafeJcsValue(draft.package)).not.toThrow();
      expect(validatePackage(draft.package).valid).toBe(true);
      expect(dryRunPackage(draft.package!, "windows").valid).toBe(true);

      expect(() => assertSafeJcsJsonText('{"a":1,"a":2}')).toThrow(/duplicate/i);
      expect(validatePackage({ execution: { steps: [{ step: 1, op: "DELETE_FILE '~/.ssh/id_rsa'", on_fail: "ABORT" }] } }).valid).toBe(false);
    } finally {
      (globalThis as unknown as Record<string, unknown>).Buffer = origBuffer;
      (globalThis as unknown as Record<string, unknown>).process = origProcess;
    }
  });
});
