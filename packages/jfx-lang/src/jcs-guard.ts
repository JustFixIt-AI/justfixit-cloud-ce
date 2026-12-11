/**
 * Fail-closed RFC 8785 (JCS) input guards for `@justfixit/jfx-lang`.
 *
 * Enforces:
 *   - Rejection of raw JSON integer literals exceeding IEEE-754 exact safe
 *     integer bounds (`±9007199254740991`, i.e. `±(2^53 - 1)`) BEFORE
 *     `JSON.parse` can silently round them.
 *   - Rejection of non-finite numbers (`NaN`, `±Infinity`), unsafe integers,
 *     `BigInt`, circular object graphs, excessive nesting depth, and unpaired
 *     (lone) UTF-16 surrogates in both object keys and string values.
 */

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);
const MAX_JCS_DEPTH = 128;

/** Matches any unpaired UTF-16 high or low surrogate code unit. */
const LONE_SURROGATE_RE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * Scans raw JSON text BEFORE `JSON.parse` to reject integer literals outside
 * the exact IEEE-754 safe integer range (`±9007199254740991`, i.e. `±(2^53 - 1)`)
 * and non-finite numeric tokens before JS number parsing can silently round them.
 *
 * @param rawJson - Raw UTF-8 JSON document string.
 * @throws {Error} If any numeric token exceeds IEEE-754 safe integer bounds or is non-finite.
 */
export function assertSafeJcsJsonText(rawJson: string): void {
  if (LONE_SURROGATE_RE.test(rawJson)) {
    throw new Error(
      "RFC 8785 canonicalization rejected literal lone UTF-16 surrogate in JSON text",
    );
  }
  const len = rawJson.length;
  let i = 0;

  while (i < len) {
    const ch = rawJson[i];
    if (ch === '"') {
      // Scan JSON string literal, honoring escapes and rejecting lone `\uD800`-`\uDFFF` escapes.
      i += 1;
      while (i < len) {
        const c = rawJson[i];
        if (c === "\\") {
          const next = rawJson[i + 1];
          if (next === "u" && i + 6 <= len) {
            const hex = rawJson.slice(i + 2, i + 6);
            if (/^[0-9a-fA-F]{4}$/.test(hex)) {
              const codeUnit = parseInt(hex, 16);
              if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
                // High surrogate MUST be immediately paired with a `\uDC00`-`\uDFFF` low surrogate.
                const hasLowPair =
                  i + 12 <= len &&
                  rawJson[i + 6] === "\\" &&
                  rawJson[i + 7] === "u" &&
                  /^[0-9a-fA-F]{4}$/.test(rawJson.slice(i + 8, i + 12));
                const lowUnit = hasLowPair ? parseInt(rawJson.slice(i + 8, i + 12), 16) : -1;
                if (!hasLowPair || lowUnit < 0xdc00 || lowUnit > 0xdfff) {
                  throw new Error(
                    "RFC 8785 canonicalization rejected lone UTF-16 high surrogate escape in JSON text",
                  );
                }
                i += 12;
                continue;
              }
              if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
                throw new Error(
                  "RFC 8785 canonicalization rejected lone UTF-16 low surrogate escape in JSON text",
                );
              }
              i += 6;
              continue;
            }
          }
          i += 2;
          continue;
        }
        if (c === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      const start = i;
      if (rawJson[i] === "-") {
        i += 1;
      }
      while (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
        i += 1;
      }
      let isFloat = false;
      if (i < len && rawJson[i] === ".") {
        isFloat = true;
        i += 1;
        while (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
          i += 1;
        }
      }
      if (i < len && (rawJson[i] === "e" || rawJson[i] === "E")) {
        isFloat = true;
        i += 1;
        if (i < len && (rawJson[i] === "+" || rawJson[i] === "-")) {
          i += 1;
        }
        while (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
          i += 1;
        }
      }
      const token = rawJson.slice(start, i);
      if (token === "-" || token.length === 0) {
        continue;
      }
      if (!isFloat && /^-?(?:0|[1-9]\d*)$/.test(token)) {
        const big = BigInt(token);
        if (big > MAX_SAFE_BIGINT || big < MIN_SAFE_BIGINT) {
          throw new Error(
            `RFC 8785 canonicalization rejected unsafe integer literal: ${token}`,
          );
        }
      } else {
        const num = Number(token);
        if (!Number.isFinite(num)) {
          throw new Error(
            `RFC 8785 canonicalization rejected non-finite number literal: ${token}`,
          );
        }
        if (Number.isInteger(num) && !Number.isSafeInteger(num)) {
          throw new Error(
            `RFC 8785 canonicalization rejected unsafe integer literal: ${token}`,
          );
        }
      }
      continue;
    }

    i += 1;
  }
}

/**
 * Recursively validates a JS value prior to RFC 8785 (JCS) canonicalization,
 * rejecting non-finite numbers, unsafe integers (`|n| > 2^53 - 1`), `BigInt`,
 * circular references, excessive nesting depth, and lone UTF-16 surrogates in
 * both object keys and string values.
 *
 * @param value - Value to validate.
 * @throws {Error} On any JCS-unsafe value.
 */
export function assertSafeJcsValue(
  value: unknown,
  seen: WeakSet<object> = new WeakSet(),
  depth = 0,
): void {
  if (depth > MAX_JCS_DEPTH) {
    throw new Error(`RFC 8785 canonicalization exceeded maximum nesting depth (${MAX_JCS_DEPTH})`);
  }
  if (value === null || value === undefined || typeof value === "boolean") {
    return;
  }
  if (typeof value === "string") {
    if (LONE_SURROGATE_RE.test(value)) {
      throw new Error(
        "RFC 8785 canonicalization rejected lone UTF-16 surrogate in string value",
      );
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("RFC 8785 canonicalization rejected non-finite number");
    }
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new Error(
        `RFC 8785 canonicalization rejected unsafe integer exceeding IEEE-754 safe range: ${value}`,
      );
    }
    return;
  }
  if (typeof value === "bigint") {
    throw new Error("RFC 8785 canonicalization rejected BigInt value");
  }
  if (typeof value === "object") {
    if (typeof (value as { toJSON?: unknown }).toJSON === "function") {
      throw new Error(
        "RFC 8785 canonicalization rejected object with custom toJSON() method",
      );
    }
    if (seen.has(value)) {
      throw new Error("RFC 8785 canonicalization rejected circular object reference");
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        for (const item of value) {
          assertSafeJcsValue(item, seen, depth + 1);
        }
        return;
      }
      const record = value as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        const propVal = record[key];
        if (propVal === undefined) {
          continue;
        }
        if (LONE_SURROGATE_RE.test(key)) {
          throw new Error(
            "RFC 8785 canonicalization rejected lone UTF-16 surrogate in object key",
          );
        }
        assertSafeJcsValue(propVal, seen, depth + 1);
      }
    } finally {
      seen.delete(value);
    }
  }
}

/**
 * Validates and prepares a JFX package (object or raw JSON string) for RFC 8785
 * canonicalization by stripping `signatures` and enforcing safe JCS bounds.
 */
export function prepareCanonicalPackageObject(pkg: unknown): Record<string, unknown> {
  let obj: unknown = pkg;
  if (typeof pkg === "string") {
    assertSafeJcsJsonText(pkg);
    obj = JSON.parse(pkg) as unknown;
  }
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    throw new Error("RFC 8785 canonicalization requires a JSON object");
  }
  const rest = { ...(obj as Record<string, unknown>) };
  delete rest.signatures;
  assertSafeJcsValue(rest);
  return rest;
}
