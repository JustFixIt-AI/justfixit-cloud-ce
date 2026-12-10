/**
 * JFX Package Validator
 *
 * Validates entire JFX packages against the JSON Schema and also
 * performs semantic checks (operation validity, safety constraints).
 */

import type { JfxPackage } from "@justfixit/shared-types";
import schema from "./schema/jfx-package.schema.json" with { type: "json" };
import { parseOperation, validateOperation } from "./parser.js";

// ─── Types ───────────────────────────────────────────────────────

export interface PackageValidationResult {
  valid: boolean;
  errors: PackageValidationError[];
}

export interface PackageValidationError {
  path: string;
  message: string;
}

// ─── Schema validation (lightweight, no external dep) ───────────

/**
 * Validate a value against a simple type constraint from the schema.
 * This is a minimal JSON Schema validator that covers the subset
 * used by jfx-package.schema.json.
 */
function validateSchema(
  data: unknown,
  schemaDef: Record<string, unknown>,
  definitions: Record<string, unknown>,
  path: string,
  errors: PackageValidationError[],
): void {
  // Handle $ref
  if (schemaDef["$ref"]) {
    const refPath = (schemaDef["$ref"] as string).replace(
      "#/definitions/",
      "",
    );
    const refDef = definitions[refPath] as Record<string, unknown> | undefined;
    if (refDef) {
      validateSchema(data, refDef, definitions, path, errors);
    }
    return;
  }

  const expectedType = schemaDef["type"] as string | undefined;

  // Type check
  if (expectedType) {
    const actualType = Array.isArray(data) ? "array" : typeof data;
    const typeMatch =
      expectedType === "integer"
        ? typeof data === "number" && Number.isInteger(data)
        : actualType === expectedType;

    if (!typeMatch) {
      errors.push({
        path,
        message: `Expected type "${expectedType}" but got "${actualType}"`,
      });
      return;
    }
  }

  // String constraints
  if (expectedType === "string" && typeof data === "string") {
    const minLength = schemaDef["minLength"] as number | undefined;
    if (minLength !== undefined && data.length < minLength) {
      errors.push({
        path,
        message: `String must have minimum length of ${minLength}`,
      });
    }
    const pattern = schemaDef["pattern"] as string | undefined;
    if (pattern && !new RegExp(pattern).test(data)) {
      errors.push({
        path,
        message: `String does not match pattern "${pattern}"`,
      });
    }
    const enumValues = schemaDef["enum"] as string[] | undefined;
    if (enumValues && !enumValues.includes(data)) {
      errors.push({
        path,
        message: `Value must be one of: ${enumValues.join(", ")}`,
      });
    }
  }

  // Number constraints
  if (
    (expectedType === "number" || expectedType === "integer") &&
    typeof data === "number"
  ) {
    const min = schemaDef["minimum"] as number | undefined;
    if (min !== undefined && data < min) {
      errors.push({ path, message: `Value must be >= ${min}` });
    }
    const max = schemaDef["maximum"] as number | undefined;
    if (max !== undefined && data > max) {
      errors.push({ path, message: `Value must be <= ${max}` });
    }
  }

  // Array constraints
  if (expectedType === "array" && Array.isArray(data)) {
    const minItems = schemaDef["minItems"] as number | undefined;
    if (minItems !== undefined && data.length < minItems) {
      errors.push({
        path,
        message: `Array must have at least ${minItems} items`,
      });
    }
    const items = schemaDef["items"] as Record<string, unknown> | undefined;
    if (items) {
      data.forEach((item, i) => {
        validateSchema(item, items, definitions, `${path}[${i}]`, errors);
      });
    }
  }

  // Object constraints
  if (expectedType === "object" && typeof data === "object" && data !== null) {
    const obj = data as Record<string, unknown>;
    const required = (schemaDef["required"] as string[]) ?? [];
    const properties =
      (schemaDef["properties"] as Record<string, Record<string, unknown>>) ??
      {};

    for (const key of required) {
      if (!(key in obj)) {
        errors.push({
          path: `${path}.${key}`,
          message: `Required property "${key}" is missing`,
        });
      }
    }

    for (const [key, propSchema] of Object.entries(properties)) {
      if (key in obj) {
        validateSchema(
          obj[key],
          propSchema,
          definitions,
          `${path}.${key}`,
          errors,
        );
      }
    }

    // additionalProperties check
    if (schemaDef["additionalProperties"] === false) {
      for (const key of Object.keys(obj)) {
        if (!(key in properties)) {
          errors.push({
            path: `${path}.${key}`,
            message: `Additional property "${key}" is not allowed`,
          });
        }
      }
    }
  }
}

// ─── Semantic validation ────────────────────────────────────────

function validateOperationsInList(
  operations: unknown,
  sectionPath: string,
  errors: PackageValidationError[],
): void {
  if (!Array.isArray(operations)) {
    return;
  }
  operations.forEach((line, i) => {
    const itemPath = `${sectionPath}[${i}]`;
    if (typeof line !== "string") {
      if (!errors.some((e) => e.path === itemPath)) {
        errors.push({
          path: itemPath,
          message: "Operation must be a non-empty string",
        });
      }
      return;
    }
    try {
      const op = parseOperation(line);
      const result = validateOperation(op);
      if (!result.valid) {
        for (const err of result.errors) {
          errors.push({
            path: itemPath,
            message: err,
          });
        }
      }
    } catch (e: unknown) {
      errors.push({
        path: itemPath,
        message: e instanceof Error ? e.message : String(e),
      });
    }
  });
}

// ─── Signature integrity (VAL-01) ───────────────────────────────
//
// A package may legitimately arrive UNSIGNED (only `content_hash`, no
// vendor/platform block) — it is then eligible for server-side signing at
// ingest. But a signature that is PRESENT must be well-formed: any vendor or
// platform signature whose value is malformed (missing field or a `signature`
// payload that is not valid hex and could therefore never cryptographically
// verify) is a TAMPERED/invalid signature and is hard-rejected (fail-closed).
// Previously such a signature passed validation as a non-blocking warning.
//
// Per docs/architecture/SIGNATURE_CONTRACT.md the wire format is hex (case-insensitive on input).

const HEX_SIG_RE = /^[0-9a-fA-F]+$/;

function isPlausibleSignatureEncoding(value: string): boolean {
  return value.length > 0 && value.length % 2 === 0 && HEX_SIG_RE.test(value);
}

function validateSignatureBlock(
  sig: unknown,
  sectionPath: string,
  errors: PackageValidationError[],
): void {
  if (sig === undefined || sig === null) {
    return;
  }
  if (typeof sig !== "object" || Array.isArray(sig)) {
    errors.push({ path: sectionPath, message: "Signature must be an object" });
    return;
  }
  const s = sig as Record<string, unknown>;
  for (const field of ["signer", "signature"] as const) {
    if (typeof s[field] !== "string" || (s[field] as string).length === 0) {
      errors.push({
        path: `${sectionPath}.${field}`,
        message: `Signature is present but malformed: "${field}" is missing or empty — unsigned packages are accepted but a present signature must be well-formed (VAL-01)`,
      });
    }
  }
  // Per docs/architecture/SIGNATURE_CONTRACT.md §1.7, `certificate` is optional
  // and reserved (may be absent or empty string ""). Reject non-string values.
  if (
    "certificate" in s &&
    s["certificate"] !== undefined &&
    typeof s["certificate"] !== "string"
  ) {
    errors.push({
      path: `${sectionPath}.certificate`,
      message:
        'Signature is present but malformed: "certificate" must be a string when present (VAL-01)',
    });
  }
  // A present signature value that is not valid hex can never verify —
  // treat it as a tampered/invalid signature and hard-reject.
  if (typeof s["signature"] === "string" && (s["signature"] as string).length > 0) {
    if (!isPlausibleSignatureEncoding(s["signature"] as string)) {
      errors.push({
        path: `${sectionPath}.signature`,
        message:
          "Signature value is not valid hex — invalid/tampered signature, hard-rejected (VAL-01); see SIGNATURE_CONTRACT.md",
      });
    }
  }
}

function validateSignatures(
  signatures: unknown,
  errors: PackageValidationError[],
): void {
  if (typeof signatures !== "object" || signatures === null) {
    return;
  }
  const sigs = signatures as Record<string, unknown>;
  validateSignatureBlock(sigs["vendor"], "$.signatures.vendor", errors);
  validateSignatureBlock(sigs["platform"], "$.signatures.platform", errors);
}

// ─── Provenance validation (additive contract) ──────────────────
//
// Provenance is OPTIONAL — absence is never an error. When present, the
// generated_by enum and generated_at ISO-date are checked semantically
// (the schema walker covers structural shape; this handles enum + date
// semantics that the minimal walker doesn't express).
//
// A package with generated_by:"worker-farm" is signed with the provenance
// block as part of the canonical content (computeContentHash strips only
// `signatures`), so an attacker cannot alter the block without breaking
// the Ed25519 signature. See docs/architecture/PROVENANCE_CONTRACT.md.

const VALID_GENERATED_BY = new Set<string>(["worker-farm", "human"]);

export function validateProvenance(
  provenance: unknown,
  errors: PackageValidationError[],
): void {
  if (provenance === undefined || provenance === null) {
    return; // absent provenance is always valid
  }
  if (typeof provenance !== "object" || Array.isArray(provenance)) {
    errors.push({
      path: "$.provenance",
      message: "provenance must be an object",
    });
    return;
  }
  const p = provenance as Record<string, unknown>;

  // generated_by is required inside the block and must be an allowed enum value
  if (!("generated_by" in p)) {
    errors.push({
      path: "$.provenance.generated_by",
      message: "provenance.generated_by is required",
    });
  } else if (typeof p["generated_by"] !== "string" || !VALID_GENERATED_BY.has(p["generated_by"])) {
    errors.push({
      path: "$.provenance.generated_by",
      message: `provenance.generated_by must be one of: ${[...VALID_GENERATED_BY].join(", ")}`,
    });
  }

  // generated_at is optional but must be a valid ISO date when present
  if ("generated_at" in p) {
    if (typeof p["generated_at"] !== "string" || Number.isNaN(Date.parse(p["generated_at"] as string))) {
      errors.push({
        path: "$.provenance.generated_at",
        message: "provenance.generated_at must be a valid ISO-8601 date string",
      });
    }
  }
}

function validateSteps(
  steps: unknown,
  sectionPath: string,
  errors: PackageValidationError[],
): void {
  if (!Array.isArray(steps)) {
    return;
  }
  steps.forEach((step, i) => {
    const stepPath = `${sectionPath}[${i}]`;
    if (!step || typeof step !== "object" || Array.isArray(step)) {
      if (!errors.some((e) => e.path === stepPath)) {
        errors.push({
          path: stepPath,
          message: "Step must be an object",
        });
      }
      return;
    }
    const record = step as Record<string, unknown>;
    const opValue = record["op"];
    const opPath = `${stepPath}.op`;
    if (typeof opValue !== "string") {
      if (!errors.some((e) => e.path === opPath)) {
        errors.push({
          path: opPath,
          message:
            "action" in record
              ? 'Step is missing required string property "op" (legacy "action" field is not supported)'
              : 'Step must define a non-empty string "op" property',
        });
      }
      return;
    }
    try {
      const op = parseOperation(opValue);
      const result = validateOperation(op);
      if (!result.valid) {
        for (const err of result.errors) {
          errors.push({
            path: opPath,
            message: err,
          });
        }
      }
    } catch (e: unknown) {
      errors.push({
        path: opPath,
        message: e instanceof Error ? e.message : String(e),
      });
    }
  });
}

// ─── Public API ─────────────────────────────────────────────────

/**
 * Validate an entire JFX package — both structural (JSON Schema) and
 * semantic (operation validity, safety checks).
 */
export function validatePackage(pkg: unknown): PackageValidationResult {
  const errors: PackageValidationError[] = [];

  // Phase 1: JSON Schema validation
  const definitions = (schema as Record<string, unknown>)["definitions"] as
    | Record<string, unknown>
    | undefined;
  validateSchema(pkg, schema as Record<string, unknown>, definitions ?? {}, "$", errors);

  // If structural validation fails badly, return early
  if (typeof pkg !== "object" || pkg === null) {
    return { valid: false, errors };
  }

  // Phase 2: Semantic validation of operations
  const jfx = pkg as JfxPackage;

  // Phase 1b: Signature integrity (VAL-01) — a present signature must be
  // well-formed; a malformed/invalid signature is a hard error, not a warning.
  validateSignatures((pkg as Record<string, unknown>)["signatures"], errors);

  // Phase 1c: Provenance — optional, additive; flags bad enum + bad date only
  validateProvenance((pkg as Record<string, unknown>)["provenance"], errors);

  if (jfx.prerequisites) {
    validateOperationsInList(jfx.prerequisites, "$.prerequisites", errors);
  }
  if (jfx.diagnostics?.detection_rules) {
    validateOperationsInList(
      jfx.diagnostics.detection_rules,
      "$.diagnostics.detection_rules",
      errors,
    );
  }
  if (jfx.execution?.pre_flight) {
    validateSteps(jfx.execution.pre_flight, "$.execution.pre_flight", errors);
  }
  if (jfx.execution?.steps) {
    validateSteps(jfx.execution.steps, "$.execution.steps", errors);
  }
  if (jfx.execution?.post_flight) {
    validateSteps(jfx.execution.post_flight, "$.execution.post_flight", errors);
  }
  if (jfx.rollback?.steps) {
    validateSteps(jfx.rollback.steps, "$.rollback.steps", errors);
  }
  if (jfx.verification?.success_criteria) {
    validateOperationsInList(
      jfx.verification.success_criteria,
      "$.verification.success_criteria",
      errors,
    );
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}
