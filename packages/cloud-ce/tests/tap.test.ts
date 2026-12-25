import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSignedCatalog,
  generateSigningKeypair,
  RESERVED_VENDOR_LABELS,
  validateCommunityTapDescriptor,
  verifyTapCatalogCompliance,
  type CommunityTapDescriptor,
} from "../src/index.js";
import { runCatalogCli } from "../src/catalog-cli.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeSamplePkg(dir: string, packageId: string): void {
  writeFileSync(
    join(dir, `${packageId}.jfx`),
    JSON.stringify({
      jfx_version: "1.0",
      package_id: packageId,
      version: "1.0.0",
      metadata: {
        name: "Homelab Sample Fix",
        description: "Sample read-only tap check.",
        author: "Homelab Group",
        platform: ["linux"],
        category: "other",
        risk_level: "low",
        estimated_time_minutes: 1,
        requires_reboot: false,
        tags: ["homelab"],
      },
      diagnostics: { detection_rules: [], applies_when: "ALL" },
      prerequisites: [],
      execution: { steps: [{ step: 1, op: "GET_OS_VERSION → $os", on_fail: "ABORT" }] },
      rollback: { steps: [{ step: 1, op: "LOG 'read-only'", on_fail: "CONTINUE" }] },
      verification: { success_criteria: [] },
      signatures: { content_hash: `sha256:${"0".repeat(64)}` },
    }),
    "utf8",
  );
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("OSS-4 Opt-In Community Catalog Taps", () => {
  it("validates valid descriptors and rejects reserved IDs, official namespace squatting, and non-HTTPS URLs", () => {
    const kp = generateSigningKeypair();
    const ok = validateCommunityTapDescriptor({
      tap_id: "homelab-fixes",
      display_name: "Homelab Community Fixes",
      catalog_url: "https://homelab-fixes.example.org/",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    });
    expect(ok.catalog_url).toBe("https://homelab-fixes.example.org");
    expect(ok.schema_version).toBe(1);
    expect(ok.enabled).toBe(true);

    expect(() =>
      validateCommunityTapDescriptor({ ...ok, tap_id: "official" }),
    ).toThrow(/Reserved tap_id/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com.justfixit."] }),
    ).toThrow(/official namespace/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com."] }),
    ).toThrow(/two reverse-DNS labels/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, allowed_namespace_prefixes: ["com.justfixit.sub."] }),
    ).toThrow(/official namespace/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, catalog_url: "http://homelab-fixes.example.org" }),
    ).toThrow(/https/);
    expect(() =>
      validateCommunityTapDescriptor({ ...ok, catalog_url: "https://u:p@homelab-fixes.example.org" }),
    ).toThrow(/credentials/);
  });

  it("rejects catalog_url hosts that are private, loopback, link-local, metadata, or IPv4-mapped forms", () => {
    const kp = generateSigningKeypair();
    const base = {
      tap_id: "homelab-fixes",
      display_name: "Homelab Community Fixes",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    };
    const bad = [
      "https://10.0.0.5",
      "https://172.16.4.1",
      "https://172.31.255.255",
      "https://192.168.1.10",
      "https://127.0.0.1",
      "https://127.1",
      "https://2130706433",
      "https://0x7f.0.0.1",
      "https://169.254.169.254/latest",
      "https://0.0.0.0",
      "https://100.100.100.200",
      "https://[::1]",
      "https://[::]",
      "https://[fe80::1]",
      "https://[fd00::1]",
      "https://[fc00::1]",
      "https://[::ffff:169.254.169.254]",
      "https://[::ffff:a9fe:a9fe]",
      "https://[::ffff:10.0.0.1]",
      "https://[::ffff:7f00:1]",
      "https://[64:ff9b::a9fe:a9fe]",
      "https://localhost",
      "https://foo.localhost",
      "https://metadata.google.internal",
      "https://metadata.google.internal.",
      "https://printer.local",
    ];
    for (const catalog_url of bad) {
      expect(() => validateCommunityTapDescriptor({ ...base, catalog_url }), catalog_url).toThrow(
        /non-public address/,
      );
    }
    for (const catalog_url of [
      "https://homelab-fixes.example.org",
      "https://8.8.8.8",
      "https://172.32.0.1",
      "https://[2606:4700:4700::1111]",
      "https://[::ffff:8.8.8.8]",
    ]) {
      expect(() => validateCommunityTapDescriptor({ ...base, catalog_url }), catalog_url).not.toThrow();
    }
    // Existing dev exception still works: plain http loopback only with the explicit option.
    expect(() =>
      validateCommunityTapDescriptor({ ...base, catalog_url: "http://127.0.0.1:8080" }),
    ).toThrow(/https/);
    expect(
      validateCommunityTapDescriptor(
        { ...base, catalog_url: "http://127.0.0.1:8080" },
        { allowDevHttpLoopback: true },
      ).catalog_url,
    ).toBe("http://127.0.0.1:8080");
    expect(
      validateCommunityTapDescriptor(
        { ...base, catalog_url: "http://localhost:8080" },
        { allowDevHttpLoopback: true },
      ).catalog_url,
    ).toBe("http://localhost:8080");
    expect(() =>
      validateCommunityTapDescriptor(
        { ...base, catalog_url: "http://10.0.0.5" },
        { allowDevHttpLoopback: true },
      ),
    ).toThrow(/https/);
  });

  it("rejects namespace prefixes that claim reserved vendor namespaces", () => {
    const kp = generateSigningKeypair();
    const base = {
      tap_id: "homelab-fixes",
      display_name: "Homelab Community Fixes",
      catalog_url: "https://homelab-fixes.example.org",
      public_key: kp.publicKeyHex,
    };
    for (const vendor of RESERVED_VENDOR_LABELS) {
      for (const prefix of [`com.${vendor}.`, `org.${vendor}.tools.`]) {
        expect(() =>
          validateCommunityTapDescriptor({ ...base, allowed_namespace_prefixes: [prefix] }),
        ).toThrow(/reserved vendor|official namespace/);
      }
    }
    expect(() =>
      validateCommunityTapDescriptor({ ...base, allowed_namespace_prefixes: ["com.microsoft."] }),
    ).toThrow(/reserved vendor/);
    expect(() =>
      validateCommunityTapDescriptor({ ...base, allowed_namespace_prefixes: ["com.mojang."] }),
    ).toThrow(/reserved vendor/);
    expect(
      validateCommunityTapDescriptor({ ...base, allowed_namespace_prefixes: ["org.homelab."] })
        .allowed_namespace_prefixes,
    ).toEqual(["org.homelab."]);
  });

  it("verifies signed tap catalogs inside declared namespace and rejects out-of-namespace packages", () => {
    const kp = generateSigningKeypair();
    const srcOk = makeTempDir("jfi-tap-src-ok-");
    const catOk = makeTempDir("jfi-tap-cat-ok-");
    writeSamplePkg(srcOk, "org.homelab.nas-check");
    buildSignedCatalog(srcOk, catOk, kp.privateKeyPem);

    const desc = validateCommunityTapDescriptor({
      tap_id: "homelab-fixes",
      display_name: "Homelab Fixes",
      catalog_url: "https://homelab-fixes.example.org",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    });
    const res = verifyTapCatalogCompliance(desc, catOk);
    expect(res.packageCount).toBe(1);

    // Out-of-namespace package MUST fail closed
    const srcBad = makeTempDir("jfi-tap-src-bad-");
    const catBad = makeTempDir("jfi-tap-cat-bad-");
    writeSamplePkg(srcBad, "org.other.unauthorized-fix");
    buildSignedCatalog(srcBad, catBad, kp.privateKeyPem);
    expect(() => verifyTapCatalogCompliance(desc, catBad)).toThrow(/outside allowed_namespace_prefixes/);

    // CLI tap-init + tap-verify roundtrip
    const outDir = makeTempDir("jfi-tap-cli-");
    const tapPath = join(outDir, "justfixit-tap.json");
    const errInit: string[] = [];
    const codeInit = runCatalogCli(
      [
        "tap-init",
        "--tap-id",
        "homelab-fixes",
        "--name",
        "Homelab Fixes",
        "--url",
        "https://homelab-fixes.example.org",
        "--public-key",
        kp.publicKeyHex,
        "--namespace",
        "org.homelab.",
        "--out",
        tapPath,
      ],
      { stdout: () => {}, stderr: (l) => errInit.push(l) },
    );
    expect(codeInit, errInit.join("\n")).toBe(0);
    expect(JSON.parse(readFileSync(tapPath, "utf8")).tap_id).toBe("homelab-fixes");

    const errVerify: string[] = [];
    const codeVerify = runCatalogCli(
      ["tap-verify", "--tap", tapPath, "--catalog", catOk],
      { stdout: () => {}, stderr: (l) => errVerify.push(l) },
    );
    expect(codeVerify, errVerify.join("\n")).toBe(0);
  });
  it("trims catalog_url trailing slashes in linear time on hostile input", () => {
    const kp = generateSigningKeypair();
    const started = Date.now();
    try {
      validateCommunityTapDescriptor({
        tap_id: "homelab-fixes",
        display_name: "Homelab Community Fixes",
        catalog_url: `https://homelab-fixes.example.org/${"/".repeat(200_000)}x`,
        public_key: kp.publicKeyHex,
        allowed_namespace_prefixes: ["org.homelab."],
      });
    } catch {
      // rejection is fine; only the running time matters here
    }
    expect(Date.now() - started).toBeLessThan(500);
  });

  it("tap-verify refuses symlinked and oversized tap descriptors", () => {
    const dir = makeTempDir("jfi-tap-refuse-");
    const real = join(dir, "real.json");
    writeFileSync(real, "{}");
    const link = join(dir, "link.json");
    symlinkSync(real, link);
    const big = join(dir, "big.json");
    writeFileSync(big, " ".repeat(70_000));
    for (const target of [link, big]) {
      const err: string[] = [];
      const code = runCatalogCli(["tap-verify", "--tap", target, "--catalog", dir], {
        stdout: () => {},
        stderr: (l) => err.push(l),
      });
      expect(code).not.toBe(0);
      expect(err.join("\n")).toMatch(/Refusing to read tap descriptor/);
    }
  });

  it("rejects unsupported schema_version, non-boolean enabled, and canonicalizes catalog_url", () => {
    const kp = generateSigningKeypair();
    const base = {
      tap_id: "homelab-fixes",
      display_name: "Homelab",
      catalog_url: "https://Taps.Example.org:443/homelab/",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    };
    expect(() => validateCommunityTapDescriptor({ ...base, schema_version: 2 })).toThrow(/schema_version/);
    expect(() => validateCommunityTapDescriptor({ ...base, schema_version: "1" })).toThrow(/schema_version/);
    expect(() => validateCommunityTapDescriptor({ ...base, enabled: "false" })).toThrow(/enabled/);
    expect(() => validateCommunityTapDescriptor({ ...base, enabled: 0 })).toThrow(/enabled/);
    expect(validateCommunityTapDescriptor({ ...base, enabled: false }).enabled).toBe(false);

    const a = validateCommunityTapDescriptor(base);
    const b = validateCommunityTapDescriptor({ ...base, catalog_url: "https://taps.example.org/homelab" });
    expect(a.catalog_url).toBe("https://taps.example.org/homelab");
    expect(a.catalog_url).toBe(b.catalog_url);

    expect(() => validateCommunityTapDescriptor({ ...base, display_name: "bad\u0007name" })).toThrow(/display_name/);
  });

  it("refuses descriptors the agent would refuse: unknown fields, wrong types, bare '?' and '#', C1 controls", () => {
    const base: Record<string, unknown> = {
      schema_version: 1,
      tap_id: "homelab-fixes",
      display_name: "Homelab",
      catalog_url: "https://taps.example.org/homelab",
      public_key: generateSigningKeypair().publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    };
    const validate = (over: Record<string, unknown>) =>
      validateCommunityTapDescriptor({ ...base, ...over } as unknown as CommunityTapDescriptor);

    expect(validate({}).enabled).toBe(true);
    expect(() => validate({ enable: false })).toThrow(/unknown field "enable"/);
    expect(() => validate({ enabled: null })).toThrow(/enabled/);
    expect(() => validate({ tap_id: 12345 })).toThrow(/tap_id must be a string/);
    expect(() => validate({ display_name: 5 })).toThrow(/display_name must be a string/);
    expect(() => validate({ allowed_namespace_prefixes: [["org.homelab."]] })).toThrow(/allowed_namespace_prefixes/);
    expect(() => validate({ catalog_url: "https://taps.example.org/x?" })).toThrow(/query strings/);
    expect(() => validate({ catalog_url: "https://taps.example.org/x#" })).toThrow(/query strings/);
    expect(() => validate({ display_name: "bad\u0085name" })).toThrow(/display_name/);
    expect(validate({ display_name: "\u{1F527}".repeat(80) }).display_name).toHaveLength(160);
    expect(() => validate({ display_name: "\u{1F527}".repeat(81) })).toThrow(/display_name/);
  });

  it("trims and lowercases like the agent: BOM, Kelvin sign, lone surrogates", () => {
    const base = {
      tap_id: "homelab-fixes",
      display_name: "Homelab",
      catalog_url: "https://taps.example.org/homelab",
      public_key: generateSigningKeypair().publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    };
    expect(() => validateCommunityTapDescriptor({ ...base, tap_id: "\uFEFFhomelab-fixes" })).toThrow(/tap_id/);
    expect(() => validateCommunityTapDescriptor({ ...base, public_key: `\uFEFF${base.public_key}` })).toThrow(/public_key/);
    expect(() =>
      validateCommunityTapDescriptor({ ...base, allowed_namespace_prefixes: ["org.\u212Aube."] }),
    ).toThrow(/namespace prefix/);
    expect(() => validateCommunityTapDescriptor({ ...base, display_name: "bad\uD800name" })).toThrow(/surrogate/);
    const ok = validateCommunityTapDescriptor({
      ...base,
      tap_id: "\u3000homelab-fixes\n",
      allowed_namespace_prefixes: [" ORG.Homelab. "],
    });
    expect(ok.tap_id).toBe("homelab-fixes");
    expect(ok.allowed_namespace_prefixes).toEqual(["org.homelab."]);
  });

  it("tap-verify refuses JSON the agent refuses: duplicate keys and non-integer schema_version", () => {
    const kp = generateSigningKeypair();
    const src = makeTempDir("jfi-tap-src-");
    const cat = makeTempDir("jfi-tap-cat-");
    writeSamplePkg(src, "org.homelab.nas-check");
    buildSignedCatalog(src, cat, kp.privateKeyPem);
    const tapPath = join(makeTempDir("jfi-tap-cli-"), "justfixit-tap.json");
    const good = JSON.stringify(
      validateCommunityTapDescriptor({
        tap_id: "homelab-fixes",
        display_name: "Homelab",
        catalog_url: "https://taps.example.org/homelab",
        public_key: kp.publicKeyHex,
        allowed_namespace_prefixes: ["org.homelab."],
      }),
    );
    const verify = (text: string): string => {
      writeFileSync(tapPath, text, "utf8");
      const err: string[] = [];
      const code = runCatalogCli(["tap-verify", "--tap", tapPath, "--catalog", cat], {
        stdout: () => {},
        stderr: (l) => err.push(l),
      });
      return code === 0 ? "ok" : err.join("\n");
    };
    expect(verify(good)).toBe("ok");
    expect(verify(`{"schema_version":999,${good.slice(1)}`)).toMatch(/duplicate/);
    expect(verify(good.replace('"schema_version":1', '"schema_version":1.0'))).toMatch(/schema_version/);
    expect(verify(good.replace('"schema_version":1', '"schema_version":1e0'))).toMatch(/schema_version/);
    expect(verify(good.replace('"Homelab"', '"Home\\ud800lab"'))).toMatch(/surrogate/);
  });

  it("tap-verify requires schema_version 1 and tap-init refuses to overwrite without --force", () => {
    const dir = makeTempDir("jfi-tap-cli-");
    const kp = generateSigningKeypair();
    const tapPath = join(dir, "justfixit-tap.json");
    const initArgs = [
      "tap-init", "--tap-id", "homelab-fixes", "--name", "Homelab", "--url", "https://taps.example.org/x",
      "--public-key", kp.publicKeyHex, "--namespace", "org.homelab.", "--out", tapPath,
    ];
    const err: string[] = [];
    expect(runCatalogCli(initArgs, { stdout: () => {}, stderr: (l) => err.push(l) }), err.join("\n")).toBe(0);
    const first = readFileSync(tapPath, "utf8");
    expect(runCatalogCli(initArgs, { stdout: () => {}, stderr: (l) => err.push(l) })).not.toBe(0);
    expect(err.join("\n")).toMatch(/--force/);
    expect(readFileSync(tapPath, "utf8")).toBe(first);
    expect(runCatalogCli([...initArgs, "--force"], { stdout: () => {}, stderr: () => {} })).toBe(0);

    const bad = JSON.parse(first) as Record<string, unknown>;
    delete bad.schema_version;
    writeFileSync(tapPath, JSON.stringify(bad), "utf8");
    const err2: string[] = [];
    expect(
      runCatalogCli(["tap-verify", "--tap", tapPath, "--catalog", dir], { stdout: () => {}, stderr: (l) => err2.push(l) }),
    ).not.toBe(0);
    expect(err2.join("\n")).toMatch(/schema_version/);
  });

  it("enforces fleet/agent catalog_url parity: rejects port 0, invalid host, encoded path segments, and >2048 chars", () => {
    const kp = generateSigningKeypair();
    const base = {
      tap_id: "homelab-fixes",
      display_name: "Homelab",
      public_key: kp.publicKeyHex,
      allowed_namespace_prefixes: ["org.homelab."],
    };
    for (const badUrl of [
      "https://taps.example.org:0/catalog",
      "https://bad_host.example.org/catalog",
      "https://taps.example.org/%2e%2e/secret",
      "https://taps.example.org/a%5cb",
      "https://taps.example.org/a%00b",
      `https://taps.example.org/${"a".repeat(2040)}`,
    ]) {
      expect(
        () => validateCommunityTapDescriptor({ ...base, catalog_url: badUrl }),
        badUrl,
      ).toThrow(/Invalid catalog_url/);
    }
  });
});
