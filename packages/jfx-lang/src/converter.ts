/**
 * Deterministic PowerShell / Bash -> JFX 1.0 converter (`@justfixit/jfx-lang`).
 *
 * Wraps the browser-safe {@link convertScriptToJfxDraft} core with:
 *   1. RFC 8785 (JCS) canonical `signatures.content_hash` computation via
 *      {@link computeContentHash}.
 *   2. Full JFX 1.0 JSON Schema + semantic validation via {@link validatePackage}.
 *   3. Target-platform dry-run translation verification via {@link dryRunPackage}
 *      (guaranteeing zero validation errors and zero unexpected `noop` fallbacks).
 *
 * Fail-closed guarantee: `convertScriptToJfx()` NEVER returns `valid: true`
 * unless the resulting package passes both `validatePackage()` and
 * `dryRunPackage()` on `options.platform`.
 */

import {
  convertScriptToJfxDraft,
  detectScriptLanguage,
  MAX_CONVERTER_SCRIPT_BYTES,
  MAX_CONVERTER_SCRIPT_LINES,
  type ConvertScriptOptions,
  type DetectedScriptLanguage,
  type MappedScriptStep,
  type ScriptConversionResult,
  type ScriptLanguage,
  type UnsupportedScriptLine,
} from "./converter-core.js";
import { validatePackage } from "./validator.js";
import { dryRunPackage } from "./dry-run.js";
import { computeContentHash } from "./signature-contract.js";

export {
  convertScriptToJfxDraft,
  detectScriptLanguage,
  MAX_CONVERTER_SCRIPT_BYTES,
  MAX_CONVERTER_SCRIPT_LINES,
};
export type {
  ConvertScriptOptions,
  DetectedScriptLanguage,
  MappedScriptStep,
  ScriptConversionResult,
  ScriptLanguage,
  UnsupportedScriptLine,
};

/** Flow operations that legitimately translate to `noop` in dry-run preview. */
const FLOW_NOOP_OPS = new Set(["IF", "END_IF", "VERIFY"]);

/**
 * Convert a PowerShell or Bash script into a fully validated JFX 1.0 package
 * with canonical RFC 8785 `signatures.content_hash`.
 *
 * @param script - Source PowerShell or Bash script text (max 256 KiB).
 * @param options - Platform, language, metadata, and strictness options.
 * @returns Verified {@link ScriptConversionResult}. When `valid === true`,
 *   `package` is guaranteed to pass `validatePackage()` and `dryRunPackage()`.
 */
export function convertScriptToJfx(
  script: string,
  options: ConvertScriptOptions,
): ScriptConversionResult {
  const draft = convertScriptToJfxDraft(script, options);
  if (!draft.valid || !draft.package) {
    return draft;
  }

  // Compute canonical RFC 8785 SHA-256 content_hash over the package body.
  const contentHash = computeContentHash(draft.package);
  const pkg = {
    ...draft.package,
    signatures: {
      content_hash: contentHash,
    },
  };

  // Gate 1: Full JFX 1.0 schema + operation + path/registry/tool validation.
  const validation = validatePackage(pkg);
  if (!validation.valid) {
    return {
      ...draft,
      valid: false,
      package: null,
      contentHash: null,
      diagnostics: [
        ...draft.diagnostics,
        "Converted package failed JFX 1.0 validation:",
        ...validation.errors.map((e) => `  [${e.path}] ${e.message}`),
      ],
    };
  }

  // Gate 2: Target-platform dry-run translation verification (fail-closed on noop fallback).
  const dryRun = dryRunPackage(pkg, options.platform);
  const unexpectedNoops = dryRun.plan.filter(
    (s) => s.platform_command.executable === "noop" && !FLOW_NOOP_OPS.has(s.operation_name),
  );
  if (!dryRun.valid || unexpectedNoops.length > 0) {
    const errors = [
      ...dryRun.validation_errors,
      ...unexpectedNoops.map(
        (s) =>
          `Step ${s.step_number} (${s.action_raw}) failed platform translation on ${options.platform}`,
      ),
    ];
    return {
      ...draft,
      valid: false,
      package: null,
      contentHash: null,
      diagnostics: [
        ...draft.diagnostics,
        `Converted package failed ${options.platform} dry-run verification:`,
        ...errors.map((e) => `  ${e}`),
      ],
    };
  }

  return {
    ...draft,
    valid: true,
    package: pkg,
    contentHash,
  };
}
