/**
 * Fail-closed RFC 8785 (JCS) input guards for `@justfixit/jfx-lang`.
 *
 * Enforces:
 *   - Rejection of duplicate object keys (including Unicode `\uXXXX` and
 *     surrogate-pair escapes) in raw JSON text via single-pass recursive-descent
 *     scanning before `JSON.parse`.
 *   - Rejection of un-exponented raw JSON integer literals exceeding IEEE-754
 *     exact safe integer bounds (`±9007199254740991`, i.e. `±(2^53 - 1)`) BEFORE
 *     `JSON.parse` can silently round them, while permitting valid finite
 *     IEEE-754 floating-point/scientific literals (e.g. `1e20`, `1e21`,
 *     `1.7976931348623157e308`) per RFC 8785 §3.2.2.3.
 *   - Rejection of non-finite numbers (`NaN`, `±Infinity`), `BigInt`, custom
 *     `toJSON()` methods, circular object graphs, excessive nesting depth
 *     (`MAX_JCS_DEPTH = 127`), and unpaired (lone) UTF-16 surrogates in both
 *     object keys and string values.
 *
 * Zero `node:*` imports so this module bundles cleanly for browser targets.
 */

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);

/** Maximum JSON / JS object nesting depth permitted by RFC 8785 JCS guards. */
export const MAX_JCS_DEPTH = 127;

/** Matches any unpaired UTF-16 high or low surrogate code unit. */
const LONE_SURROGATE_RE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

const HEX4_RE = /^[0-9a-fA-F]{4}$/;

/**
 * Single-pass recursive-descent scanner over raw JSON text BEFORE `JSON.parse`.
 *
 * Rejects:
 *   - Literal or escaped lone UTF-16 surrogates.
 *   - Duplicate object keys at top-level or any nested object (after decoding
 *     JSON string escape sequences, including `\uXXXX` and surrogate pairs).
 *   - Un-exponented integer literals outside `±(2^53 - 1)` before `JSON.parse`
 *     can silently round them.
 *   - Non-finite floating-point literals (e.g. `1e400`).
 *   - Nesting depth exceeding {@link MAX_JCS_DEPTH}.
 *   - Malformed JSON syntax or trailing tokens.
 *
 * @param rawJson - Raw UTF-8 JSON document string.
 * @throws {Error} On duplicate object keys, unsafe integers, non-finite floats,
 *   lone surrogates, excessive nesting, or invalid JSON syntax.
 */
export function assertSafeJcsJsonText(rawJson: string): void {
  if (typeof rawJson !== "string") {
    throw new Error("RFC 8785 canonicalization requires a JSON string");
  }
  if (LONE_SURROGATE_RE.test(rawJson)) {
    throw new Error(
      "RFC 8785 canonicalization rejected literal lone UTF-16 surrogate in JSON text",
    );
  }

  const len = rawJson.length;
  let i = 0;

  function skipWhitespace(): void {
    while (i < len) {
      const code = rawJson.charCodeAt(i);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        i += 1;
      } else {
        break;
      }
    }
  }

  function scanString(decode: boolean): string {
    // Consume opening '"'
    i += 1;
    let decoded = "";
    let segmentStart = i;

    while (i < len) {
      const code = rawJson.charCodeAt(i);
      if (code === 0x22 /* '"' */) {
        if (decode && i > segmentStart) {
          decoded += rawJson.slice(segmentStart, i);
        }
        i += 1;
        return decoded;
      }

      if (code < 0x20) {
        throw new Error(
          "RFC 8785 canonicalization rejected unescaped control character in JSON string",
        );
      }

      if (code === 0x5c /* '\\' */) {
        if (decode && i > segmentStart) {
          decoded += rawJson.slice(segmentStart, i);
        }
        if (i + 1 >= len) {
          throw new Error("RFC 8785 canonicalization rejected unterminated escape in JSON string");
        }
        const next = rawJson[i + 1];
        if (next === "u") {
          if (i + 6 > len) {
            throw new Error("RFC 8785 canonicalization rejected truncated \\uXXXX escape in JSON text");
          }
          const hex = rawJson.slice(i + 2, i + 6);
          if (!HEX4_RE.test(hex)) {
            throw new Error("RFC 8785 canonicalization rejected malformed \\uXXXX escape in JSON text");
          }
          const codeUnit = parseInt(hex, 16);
          if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
            // High surrogate MUST be immediately paired with a `\uDC00`-`\uDFFF` low surrogate.
            const hasLowPair =
              i + 12 <= len &&
              rawJson[i + 6] === "\\" &&
              rawJson[i + 7] === "u" &&
              HEX4_RE.test(rawJson.slice(i + 8, i + 12));
            const lowUnit = hasLowPair ? parseInt(rawJson.slice(i + 8, i + 12), 16) : -1;
            if (!hasLowPair || lowUnit < 0xdc00 || lowUnit > 0xdfff) {
              throw new Error(
                "RFC 8785 canonicalization rejected lone UTF-16 high surrogate escape in JSON text",
              );
            }
            if (decode) {
              decoded += String.fromCharCode(codeUnit, lowUnit);
            }
            i += 12;
            segmentStart = i;
            continue;
          }
          if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
            throw new Error(
              "RFC 8785 canonicalization rejected lone UTF-16 low surrogate escape in JSON text",
            );
          }
          if (decode) {
            decoded += String.fromCharCode(codeUnit);
          }
          i += 6;
          segmentStart = i;
          continue;
        }

        let escapedChar: string;
        switch (next) {
          case '"':
            escapedChar = '"';
            break;
          case "\\":
            escapedChar = "\\";
            break;
          case "/":
            escapedChar = "/";
            break;
          case "b":
            escapedChar = "\b";
            break;
          case "f":
            escapedChar = "\f";
            break;
          case "n":
            escapedChar = "\n";
            break;
          case "r":
            escapedChar = "\r";
            break;
          case "t":
            escapedChar = "\t";
            break;
          default:
            throw new Error(`Invalid JSON escape sequence: \\${next}`);
        }
        if (decode) {
          decoded += escapedChar;
        }
        i += 2;
        segmentStart = i;
        continue;
      }

      i += 1;
    }

    throw new Error("RFC 8785 canonicalization rejected unterminated JSON string");
  }

  function scanNumber(): void {
    const start = i;
    if (rawJson[i] === "-") {
      i += 1;
    }
    if (i >= len) {
      throw new Error("Invalid JSON number literal");
    }
    if (rawJson[i] === "0") {
      i += 1;
      if (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
        throw new Error("Invalid JSON number literal with leading zero");
      }
    } else if (rawJson[i] >= "1" && rawJson[i] <= "9") {
      i += 1;
      while (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
        i += 1;
      }
    } else {
      throw new Error("Invalid JSON number literal");
    }

    let isFloat = false;
    if (i < len && rawJson[i] === ".") {
      isFloat = true;
      i += 1;
      if (i >= len || rawJson[i] < "0" || rawJson[i] > "9") {
        throw new Error("Invalid JSON number literal: missing fractional digits");
      }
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
      if (i >= len || rawJson[i] < "0" || rawJson[i] > "9") {
        throw new Error("Invalid JSON number literal: missing exponent digits");
      }
      while (i < len && rawJson[i] >= "0" && rawJson[i] <= "9") {
        i += 1;
      }
    }

    const token = rawJson.slice(start, i);
    if (!isFloat) {
      // Un-exponented integer literal: reject huge digit strings (> 21 digits) BEFORE BigInt
      // to prevent quadratic BigInt work, and require either IEEE-754 safe-integer range OR an
      // exact lossless ES6/RFC-8785 decimal integer representation (so e.g. `1e16`/`1e20`
      // canonicalized without exponents round-trip cleanly without silent rounding).
      const digitCount = token.startsWith("-") ? token.length - 1 : token.length;
      if (digitCount > 21) {
        throw new Error(
          `RFC 8785 canonicalization rejected unsafe integer literal: ${token}`,
        );
      }
      if (token !== "-0") {
        const big = BigInt(token);
        if (big > MAX_SAFE_BIGINT || big < MIN_SAFE_BIGINT) {
          const num = Number(token);
          if (!Number.isFinite(num) || String(num) !== token || BigInt(num) !== big) {
            throw new Error(
              `RFC 8785 canonicalization rejected unsafe integer literal: ${token}`,
            );
          }
        }
      }
    } else {
      // Explicit float / scientific literal (e.g. `1e20`, `1e21`, `1.7976931348623157e308`):
      // allow any finite IEEE-754 double per RFC 8785 §3.2.2.3 and Rust `ryu-js` parity.
      const num = Number(token);
      if (!Number.isFinite(num)) {
        throw new Error(
          `RFC 8785 canonicalization rejected non-finite number literal: ${token}`,
        );
      }
    }
  }

  function scanObject(depth: number): void {
    // Consume '{'
    i += 1;
    skipWhitespace();
    if (i < len && rawJson[i] === "}") {
      i += 1;
      return;
    }

    const keys = new Set<string>();
    while (true) {
      skipWhitespace();
      if (i >= len || rawJson[i] !== '"') {
        throw new Error("Invalid JSON object: expected string property name");
      }
      const key = scanString(true);
      if (keys.has(key)) {
        throw new Error(
          `RFC 8785 canonicalization rejected duplicate object key "${key}"`,
        );
      }
      keys.add(key);

      skipWhitespace();
      if (i >= len || rawJson[i] !== ":") {
        throw new Error("Invalid JSON object: expected ':' after property name");
      }
      i += 1;

      skipWhitespace();
      scanValue(depth + 1);
      skipWhitespace();

      if (i < len && rawJson[i] === ",") {
        i += 1;
        continue;
      }
      if (i < len && rawJson[i] === "}") {
        i += 1;
        return;
      }
      throw new Error("Invalid JSON object: expected ',' or '}'");
    }
  }

  function scanArray(depth: number): void {
    // Consume '['
    i += 1;
    skipWhitespace();
    if (i < len && rawJson[i] === "]") {
      i += 1;
      return;
    }

    while (true) {
      skipWhitespace();
      scanValue(depth + 1);
      skipWhitespace();

      if (i < len && rawJson[i] === ",") {
        i += 1;
        continue;
      }
      if (i < len && rawJson[i] === "]") {
        i += 1;
        return;
      }
      throw new Error("Invalid JSON array: expected ',' or ']'");
    }
  }

  function scanValue(depth: number): void {
    if (depth > MAX_JCS_DEPTH) {
      throw new Error(
        `RFC 8785 canonicalization exceeded maximum nesting depth (${MAX_JCS_DEPTH})`,
      );
    }
    skipWhitespace();
    if (i >= len) {
      throw new Error("Unexpected end of JSON input");
    }
    const ch = rawJson[i];
    if (ch === "{") {
      scanObject(depth);
      return;
    }
    if (ch === "[") {
      scanArray(depth);
      return;
    }
    if (ch === '"') {
      scanString(false);
      return;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      scanNumber();
      return;
    }
    if (ch === "t" && rawJson.startsWith("true", i)) {
      i += 4;
      return;
    }
    if (ch === "f" && rawJson.startsWith("false", i)) {
      i += 5;
      return;
    }
    if (ch === "n" && rawJson.startsWith("null", i)) {
      i += 4;
      return;
    }
    throw new Error(`Unexpected token in JSON input at position ${i}`);
  }

  scanValue(0);
  skipWhitespace();
  if (i < len) {
    throw new Error(`Unexpected trailing content in JSON input at position ${i}`);
  }
}

/**
 * Recursively validates a JS value prior to RFC 8785 (JCS) canonicalization,
 * rejecting non-finite numbers (`NaN`, `±Infinity`), `BigInt`, custom `toJSON()`,
 * circular references, excessive nesting depth, and lone UTF-16 surrogates in
 * both object keys and string values.
 *
 * Note: Finite JS numbers outside `±(2^53 - 1)` (such as `1e20`, `1e21`, and
 * `1.7976931348623157e308`) are valid IEEE-754 doubles under RFC 8785 §3.2.2.3
 * and are formatted identically to Rust `serde_jcs` (`ryu-js`). Raw un-exponented
 * integer literals outside `±(2^53 - 1)` must be checked on raw JSON text via
 * {@link assertSafeJcsJsonText} before `JSON.parse`.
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
