/**
 * RFC 8785 (JCS) duplicate-key rejection, IEEE-754 float parity, and CLI
 * raw-JSON intake tests for `@justfixit/jfx-lang`.
 */

import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_JCS_DEPTH,
  assertSafeJcsJsonText,
  assertSafeJcsValue,
  computeCanonicalPackageBytes,
  computeContentHash,
  derivePublicKeyHex,
  signContentHash,
} from "../src/signature-contract.js";
import { runCli } from "../src/cli.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const GOLDEN_FLOAT_JSON =
  '{"a":1e20,"b":1e21,"c":1.7976931348623157e308,"d":9007199254740991}';
const GOLDEN_FLOAT_CANONICAL =
  '{"a":100000000000000000000,"b":1e+21,"c":1.7976931348623157e+308,"d":9007199254740991}';
const GOLDEN_FLOAT_SHA256 =
  "sha256:7d13e5ec97203a213780cacfb0ac704916061c29017a8f3415788963e3f8c98a";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "jfx-jcs-guard-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildValidPackageJsonWithDuplicate(mode: "top" | "nested" | "escaped"): string {
  const baseSteps = '[{"step":1,"op":"FLUSH_DNS","on_fail":"ABORT","timeout_seconds":15}]';
  const baseBody =
    '"jfx_version":"1.0","package_id":"com.test.dup","version":"1.0.0",' +
    '"metadata":{"name":"Dup","description":"Dup test","author":"qa@example.com",' +
    '"platform":["macos"],"category":"network","risk_level":"low",' +
    '"estimated_time_minutes":1,"requires_reboot":false,"tags":["dns"]},' +
    '"diagnostics":{"detection_rules":["CHECK_NETWORK reachable 1.1.1.1"],"applies_when":"ANY"},' +
    '"prerequisites":[],' +
    '"rollback":{"steps":[]},' +
    '"verification":{"success_criteria":["CHECK_NETWORK reachable 1.1.1.1"],"timeout_minutes":1}';

  if (mode === "top") {
    return `{${baseBody},"execution":{"pre_flight":[],"steps":${baseSteps},"post_flight":[]},"execution":{"pre_flight":[],"steps":${baseSteps},"post_flight":[]}}`;
  }
  if (mode === "escaped") {
    return `{${baseBody},"execution":{"pre_flight":[],"steps":${baseSteps},"post_flight":[]},"\\u0065xecution":{"pre_flight":[],"steps":${baseSteps},"post_flight":[]}}`;
  }
  return `{${baseBody},"execution":{"pre_flight":[],"steps":[{"step":1,"op":"FLUSH_DNS","op":"LOG 'evil'","on_fail":"ABORT","timeout_seconds":15}],"post_flight":[]}}`;
}

describe("JCS duplicate-key rejection & IEEE-754 float parity", () => {
  it("rejects top-level, nested, and Unicode-escaped duplicate object keys", () => {
    expect(() =>
      assertSafeJcsJsonText('{"execution":{"steps":[]},"execution":{"steps":[]}}'),
    ).toThrow('RFC 8785 canonicalization rejected duplicate object key "execution"');

    expect(() =>
      assertSafeJcsJsonText('{"execution":{"steps":[{"op":"FLUSH_DNS","op":"LOG \'x\'"}]}}'),
    ).toThrow('RFC 8785 canonicalization rejected duplicate object key "op"');

    expect(() =>
      assertSafeJcsJsonText('{"execution":{"steps":[]},"\\u0065xecution":{"steps":[]}}'),
    ).toThrow('RFC 8785 canonicalization rejected duplicate object key "execution"');

    expect(() => assertSafeJcsJsonText('{"\\ud83d\\ude00":1,"😀":2}')).toThrow(
      'RFC 8785 canonicalization rejected duplicate object key "😀"',
    );

    expect(() => assertSafeJcsJsonText('{"__proto__":1,"__proto__":2}')).toThrow(
      'RFC 8785 canonicalization rejected duplicate object key "__proto__"',
    );
  });

  it("permits identical keys in distinct sibling objects", () => {
    expect(() =>
      assertSafeJcsJsonText('{"first":{"op":"FLUSH_DNS"},"second":{"op":"LOG \'ok\'"}}'),
    ).not.toThrow();
  });

  it("matches Rust canonical bytes and SHA-256 for 1e20, 1e21, MAX_VALUE, and MAX_SAFE_INTEGER", () => {
    expect(() => assertSafeJcsJsonText(GOLDEN_FLOAT_JSON)).not.toThrow();
    const rawCanonical = computeCanonicalPackageBytes(GOLDEN_FLOAT_JSON).toString("utf8");
    expect(rawCanonical).toBe(GOLDEN_FLOAT_CANONICAL);
    expect(computeContentHash(GOLDEN_FLOAT_JSON)).toBe(GOLDEN_FLOAT_SHA256);

    const parsedObj = JSON.parse(GOLDEN_FLOAT_JSON) as Record<string, unknown>;
    expect(() => assertSafeJcsValue(parsedObj)).not.toThrow();
    expect(computeCanonicalPackageBytes(parsedObj).toString("utf8")).toBe(GOLDEN_FLOAT_CANONICAL);
    expect(computeContentHash(parsedObj)).toBe(GOLDEN_FLOAT_SHA256);

    // Canonical fixed-point 1e20 (`100000000000000000000`) and 1e16 MUST round-trip through raw intake.
    expect(() => assertSafeJcsJsonText(GOLDEN_FLOAT_CANONICAL)).not.toThrow();
    expect(computeCanonicalPackageBytes(GOLDEN_FLOAT_CANONICAL).toString("utf8")).toBe(
      GOLDEN_FLOAT_CANONICAL,
    );
    expect(computeContentHash(GOLDEN_FLOAT_CANONICAL)).toBe(GOLDEN_FLOAT_SHA256);
    expect(computeCanonicalPackageBytes('{"a":10000000000000000}').toString("utf8")).toBe(
      '{"a":10000000000000000}',
    );
  });

  it("rejects unsafe un-exponented integers, 1e400, lone surrogates, and excessive nesting", () => {
    expect(() => assertSafeJcsJsonText('{"n":9007199254740993}')).toThrow(/unsafe integer/i);
    expect(() => assertSafeJcsJsonText('{"n":-9007199254740993}')).toThrow(/unsafe integer/i);
    expect(() => assertSafeJcsJsonText('{"n":18446744073709551616}')).toThrow(/unsafe integer/i);
    expect(() => assertSafeJcsJsonText('{"n":99999999999999999999}')).toThrow(/unsafe integer/i);
    expect(() => assertSafeJcsJsonText('{"n":-9223372036854775809}')).toThrow(/unsafe integer/i);
    expect(() => assertSafeJcsJsonText('{"n":1e400}')).toThrow(/non-finite/i);
    expect(() => assertSafeJcsJsonText('{"n":-1e400}')).toThrow(/non-finite/i);
    expect(() => assertSafeJcsJsonText('{"s":"\\ud800"}')).toThrow(/lone UTF-16/i);
    expect(() => assertSafeJcsJsonText('{"s":"\\udc00"}')).toThrow(/lone UTF-16/i);
    expect(() => assertSafeJcsJsonText('{"s":"\ud800"}')).toThrow(/lone UTF-16/i);
    expect(() => assertSafeJcsJsonText('{"a":1}{"a":2}')).toThrow(/trailing/i);

    const atLimit = `${"[".repeat(MAX_JCS_DEPTH)}null${"]".repeat(MAX_JCS_DEPTH)}`;
    const overLimit = `${"[".repeat(MAX_JCS_DEPTH + 1)}null${"]".repeat(MAX_JCS_DEPTH + 1)}`;
    expect(() => assertSafeJcsJsonText(atLimit)).not.toThrow();
    expect(() => assertSafeJcsJsonText(overLimit)).toThrow(/maximum nesting depth/i);
  });

  it("keeps jcs-guard.ts free of node:* imports for browser compatibility", () => {
    const src = readFileSync(resolve(__dirname, "../src/jcs-guard.ts"), "utf8");
    expect(src).not.toMatch(/["']node:/);
  });

  it("rejects duplicate-key JSON across jfx CLI dry-run, sign, and verify intakes", async () => {
    const dir = makeTempDir();
    const privHex = "11".repeat(32);
    const pubHex = derivePublicKeyHex(privHex);
    const keyPath = join(dir, "priv.hex");
    writeFileSync(keyPath, `${privHex}\n`, "utf8");

    for (const mode of ["top", "nested", "escaped"] as const) {
      const pkgPath = join(dir, `dup-${mode}.json`);
      const rawJson = buildValidPackageJsonWithDuplicate(mode);
      writeFileSync(pkgPath, rawJson, "utf8");

      const dryErrs: string[] = [];
      const dryCode = await runCli([pkgPath], {
        platform: "macos",
        stdout: () => {},
        stderr: (l) => dryErrs.push(l),
      });
      expect(dryCode).toBe(1);
      expect(dryErrs.join("\n")).toMatch(/duplicate object key/i);

      const signErrs: string[] = [];
      const signCode = await runCli(["sign", pkgPath, "--private-key", keyPath], {
        stdout: () => {},
        stderr: (l) => signErrs.push(l),
      });
      expect(signCode).toBe(1);
      expect(signErrs.join("\n")).toMatch(/duplicate object key/i);

      // Even with a signatures block attached to the duplicate-key JSON, verify must reject.
      const parsed = JSON.parse(rawJson) as Record<string, unknown>;
      const contentHash = computeContentHash(parsed);
      const sig = signContentHash(contentHash, privHex);
      const signedDupJson = `${rawJson.slice(0, -1)},"signatures":${JSON.stringify({
        content_hash: contentHash,
        signature_format: "ed25519",
        platform: { signer: "qa", signature: sig, certificate: "" },
      })}}`;
      const signedDupPath = join(dir, `signed-dup-${mode}.json`);
      writeFileSync(signedDupPath, signedDupJson, "utf8");

      const verifyErrs: string[] = [];
      const verifyCode = await runCli(["verify", signedDupPath, "--trusted-key", pubHex], {
        stdout: () => {},
        stderr: (l) => verifyErrs.push(l),
      });
      expect(verifyCode).toBe(1);
      expect(verifyErrs.join("\n")).toMatch(/duplicate object key/i);
    }
  });
});
