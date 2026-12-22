/**
 * Deterministic Unit Tests for Reference IoT / Device `ExecutionAgent` Plugins
 * (`ADR-023`).
 *
 * Covers:
 * - `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent`
 * - Hard security invariants: locked `requires_user_consent: true`, cryptographic
 *   single-use `HMAC-SHA384` consent tokens (rejecting static `"aaaaaaaa"`,
 *   replays, expired tokens, wrong package/target, tampered MACs, unconfigured
 *   secrets), strict constrained vocabulary rejection (zero `RUN_COMMAND` /
 *   arbitrary shell), fail-closed persistent `SnapshotStore` (`FileSnapshotStore`
 *   atomic `0600` writes, retention, restart rollback), and DNS/mDNS rebinding
 *   protection (single-lookup IP pinning strictly to RFC1918 / IPv6 ULA).
 */

import { describe, it, expect, vi, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import {
  NetworkSshSnmpAgent,
  PrinterIppMdnsAgent,
  SmartHomePairingAgent,
  MobileCompanionAgent,
  IoTAgentError,
  IOT_DEVICE_JFX_OPS,
  FileSnapshotStore,
  createConsentTokenIssuer,
  isStrictPrivateLanIp,
  resolveAndPinLanHost,
  isValidIpv4Address,
  isValidIpv6Address,
  isLocalLanTargetHost,
  validateLanIppUri,
  assertSafeMobileAppBundleId,
  type ExecutionAgent,
  type JfxPackage,
  type JfxStep,
  type NetworkSshSnmpTransport,
  type PrinterIppMdnsTransport,
  type SmartHomeTransport,
  type MobileCompanionTransport,
} from "../src/index.js";

const FIXED_NOW = () => new Date("2026-12-06T12:00:00.000Z");
const TEST_CONSENT_SECRET = randomBytes(48);
const TEST_CONSENT_ISSUER = createConsentTokenIssuer({
  secret: TEST_CONSENT_SECRET,
  now: FIXED_NOW,
});

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function issueTestConsent(packageId: string, targetId: string): string {
  return TEST_CONSENT_ISSUER.issue({ package_id: packageId, target_id: targetId });
}

function buildPackage(
  packageId: string,
  steps: JfxStep[],
  extra?: Partial<JfxPackage["execution"]>,
): JfxPackage {
  return {
    jfx_version: "1.0",
    package_id: packageId,
    version: "1.0.0",
    metadata: {
      name: `Test Package ${packageId}`,
      description: "Deterministic unit test JFX package",
      author: "test-suite",
      platform: ["openwrt", "linux", "embedded", "ios", "android"],
      category: "network",
      risk_level: "medium",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: ["test"],
    },
    signatures: { content_hash: "sha256:test" },
    diagnostics: { detection_rules: ["test"], applies_when: "ANY" },
    prerequisites: [],
    execution: {
      steps,
      ...extra,
    },
    rollback: { steps: [] },
    verification: { success_criteria: ["ok"] },
  };
}

function createMockNetworkTransport(): NetworkSshSnmpTransport {
  return {
    verifyHostKey: vi.fn().mockResolvedValue({ verified: true, fingerprint: "SHA256:router-fp" }),
    getDeviceHealth: vi.fn().mockResolvedValue({
      reachable: true,
      cpu_percent: 18,
      memory_percent: 42,
      uptime_seconds: 86400,
      snmp_version: "v3_authPriv",
      interfaces: [
        { name: "wan", status: "down", dhcp_lease_valid: false },
        { name: "lan0", status: "up", dhcp_lease_valid: true },
      ],
    }),
    backupConfig: vi.fn().mockResolvedValue({
      config_blob: "uci-config-snapshot-v1",
      commit_confirmed_seconds: 120,
    }),
    restoreConfig: vi.fn().mockResolvedValue({ restored: true }),
    restartInterface: vi.fn().mockResolvedValue({ restarted: true }),
    renewDhcpLease: vi.fn().mockResolvedValue({ leased_ip: "192.168.1.50" }),
    rotateWifiConfig: vi.fn().mockResolvedValue({ applied: true }),
  };
}

function createMockPrinterTransport(): PrinterIppMdnsTransport {
  return {
    discoverPrinters: vi.fn().mockResolvedValue([
      {
        printer_id: "office-laser-1",
        ipp_uri: "ipps://192.168.1.40:631/ipp/print",
        state: "error",
        stalled_jobs: 4,
        tls_enabled: true,
      },
    ]),
    snapshotSpoolerState: vi.fn().mockResolvedValue({
      printer_id: "office-laser-1",
      ipp_uri: "ipps://192.168.1.40:631/ipp/print",
      driver_name: "IPP Everywhere",
      queue_paused: false,
    }),
    restoreSpoolerState: vi.fn().mockResolvedValue({ restored: true }),
    clearPrintQueue: vi.fn().mockResolvedValue({ cleared_jobs: 4 }),
    resetSpooler: vi.fn().mockResolvedValue({ restarted: true }),
    repairIppBinding: vi.fn().mockResolvedValue({ bound: true, tls_enabled: true }),
  };
}

function createMockSmartHomeTransport(): SmartHomeTransport {
  return {
    getPairingStatus: vi.fn().mockResolvedValue({
      device_id: "cam-porch-1",
      paired: false,
      protocol: "matter",
      rssi_dbm: -86,
      wifi_connected: false,
      firmware_version: "2.4.1",
      firmware_signature_valid: true,
    }),
    snapshotWifiProfile: vi.fn().mockResolvedValue({
      device_id: "cam-porch-1",
      profile_id: "home-lan-prev",
      ssid_hash: "sha256:abcd1234",
      band: "2.4ghz",
    }),
    restoreWifiProfile: vi.fn().mockResolvedValue({ restored: true }),
    repairPairing: vi.fn().mockResolvedValue({ paired: true, protocol: "matter" }),
    reconnectWifiProfile: vi.fn().mockResolvedValue({ connected: true, rssi_dbm: -58 }),
    checkFirmwareStatus: vi.fn().mockResolvedValue({
      version: "2.4.1",
      up_to_date: true,
      signature_valid: true,
    }),
  };
}

function createMockMobileTransport(): MobileCompanionTransport {
  return {
    getDeviceHealth: vi.fn().mockResolvedValue({
      device_id: "phone-companion-1",
      platform: "ios",
      os_version: "18.2",
      network_profile_id: "corp-wifi-old",
      dns_reachable: false,
      vpn_active: false,
      storage_free_mb: 320,
    }),
    snapshotNetworkProfile: vi.fn().mockResolvedValue({
      device_id: "phone-companion-1",
      profile_id: "corp-wifi-old",
      dns_servers: ["1.1.1.1"],
    }),
    restoreNetworkProfile: vi.fn().mockResolvedValue({ restored: true }),
    resetNetworkProfile: vi.fn().mockResolvedValue({ applied: true, profile_id: "default-safe-dns" }),
    clearAppCache: vi.fn().mockResolvedValue({ cleared_bytes: 128_000_000 }),
  };
}

describe("Shared IoT ExecutionAgent Security Invariants (ADR-023)", () => {
  const buildAllFour = () => {
    const netTransport = createMockNetworkTransport();
    const printerTransport = createMockPrinterTransport();
    const smartTransport = createMockSmartHomeTransport();
    const mobileTransport = createMockMobileTransport();

    const entries: Array<{
      label: string;
      agent: ExecutionAgent;
      validMutatingOp: string;
      validArgs: Record<string, string>;
      expectedTargetId: string;
      expectedDeviceClass: string;
    }> = [
      {
        label: "NetworkSshSnmpAgent",
        agent: new NetworkSshSnmpAgent({
          targetHost: "192.168.1.1",
          transport: netTransport,
          consentSecret: TEST_CONSENT_SECRET,
          allowEphemeralSnapshots: true,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESTART_NETWORK_INTERFACE",
        validArgs: { interface: "wan" },
        expectedTargetId: "192.168.1.1",
        expectedDeviceClass: "router",
      },
      {
        label: "PrinterIppMdnsAgent",
        agent: new PrinterIppMdnsAgent({
          defaultPrinterId: "office-laser-1",
          transport: printerTransport,
          consentSecret: TEST_CONSENT_SECRET,
          allowEphemeralSnapshots: true,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESET_PRINTER_SPOOLER",
        validArgs: { printer_id: "office-laser-1" },
        expectedTargetId: "office-laser-1",
        expectedDeviceClass: "printer",
      },
      {
        label: "SmartHomePairingAgent",
        agent: new SmartHomePairingAgent({
          defaultDeviceId: "cam-porch-1",
          transport: smartTransport,
          consentSecret: TEST_CONSENT_SECRET,
          allowEphemeralSnapshots: true,
          now: FIXED_NOW,
        }),
        validMutatingOp: "REPAIR_DEVICE_PAIRING",
        validArgs: { device_id: "cam-porch-1", protocol: "matter" },
        expectedTargetId: "cam-porch-1",
        expectedDeviceClass: "smart_home",
      },
      {
        label: "MobileCompanionAgent",
        agent: new MobileCompanionAgent({
          defaultDeviceId: "phone-companion-1",
          transport: mobileTransport,
          consentSecret: TEST_CONSENT_SECRET,
          allowEphemeralSnapshots: true,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESET_NETWORK_PROFILE",
        validArgs: { device_id: "phone-companion-1", profile_id: "default-safe-dns" },
        expectedTargetId: "phone-companion-1",
        expectedDeviceClass: "mobile",
      },
    ];

    return { entries, netTransport, printerTransport, smartTransport, mobileTransport };
  };

  it("locks requires_user_consent === true and declares only registered IOT_DEVICE_JFX_OPS across all 4 plugins", async () => {
    const { entries } = buildAllFour();
    for (const { label, agent, expectedDeviceClass } of entries) {
      const caps = await agent.getCapabilities();
      expect(caps.requires_user_consent, `${label} consent lock`).toBe(true);
      expect(caps.supports_snapshot_rollback, `${label} rollback`).toBe(true);
      expect(caps.device_classes).toEqual([expectedDeviceClass]);
      expect(caps.supported_jfx_ops.length).toBeGreaterThanOrEqual(3);
      for (const op of caps.supported_jfx_ops) {
        expect(IOT_DEVICE_JFX_OPS[op], `${label} op ${op} in IOT_DEVICE_JFX_OPS`).toBeDefined();
      }
    }
  });

  it("fails closed on missing, static, forged, or malformed consent_token when dry_run is false across all 4 plugins", async () => {
    const { entries, netTransport, printerTransport, smartTransport, mobileTransport } =
      buildAllFour();

    for (const { label, agent, validMutatingOp, validArgs, expectedTargetId } of entries) {
      const pkg = buildPackage(`com.test.${label}`, [
        { step: 1, op: validMutatingOp, args: validArgs, on_fail: "ROLLBACK" },
      ]);

      for (const badToken of [
        "",
        "   ",
        "short",
        "aaaaaaaa",
        "forged-static-consent-string",
        "valid_token\nwith_newline",
      ]) {
        await expect(
          agent.executeVerifiedFix({
            package: pkg,
            consent_token: badToken,
            user_confirmed: true,
            dry_run: false,
          }),
          `${label} should reject bad token ${JSON.stringify(badToken)}`,
        ).rejects.toMatchObject({ name: "IoTAgentError", code: "CONSENT_REQUIRED" });
      }

      const validToken = issueTestConsent(pkg.package_id, expectedTargetId);
      await expect(
        agent.executeVerifiedFix({
          package: pkg,
          consent_token: validToken,
          user_confirmed: false as unknown as true,
          dry_run: false,
        }),
      ).rejects.toMatchObject({ name: "IoTAgentError", code: "CONSENT_REQUIRED" });
    }

    // Zero mutating transport calls occurred across all 4 agents
    expect(netTransport.restartInterface).not.toHaveBeenCalled();
    expect(printerTransport.resetSpooler).not.toHaveBeenCalled();
    expect(smartTransport.repairPairing).not.toHaveBeenCalled();
    expect(mobileTransport.resetNetworkProfile).not.toHaveBeenCalled();
  });

  it("strictly rejects RUN_COMMAND, EXEC_SHELL, EVAL, and out-of-vocabulary ops even in dry_run mode across all 4 plugins", async () => {
    const { entries } = buildAllFour();
    const forbiddenOps = ["RUN_COMMAND", "EXEC_SHELL", "EVAL", "SHELL", "SPAWN_SHELL", "SYSTEM_EXEC"];

    for (const { label, agent, validMutatingOp, validArgs, expectedTargetId } of entries) {
      for (const shellOp of forbiddenOps) {
        const shellPkg = buildPackage(`com.test.shell.${shellOp}`, [
          { step: 1, op: shellOp, args: { cmd: "rm -rf /" }, on_fail: "ABORT" },
        ]);
        await expect(
          agent.executeVerifiedFix({
            package: shellPkg,
            consent_token: "",
            user_confirmed: true,
            dry_run: true,
          }),
          `${label} must reject ${shellOp} even in dry_run`,
        ).rejects.toMatchObject({ name: "IoTAgentError", code: "DISALLOWED_OPERATION" });
      }

      // Disallowed op smuggled in pre_flight or post_flight must also fail closed
      const smuggledPkg = buildPackage(
        "com.test.smuggled",
        [{ step: 1, op: validMutatingOp, args: validArgs, on_fail: "ABORT" }],
        {
          post_flight: [{ step: 2, op: "RUN_COMMAND", args: { cmd: "id" }, on_fail: "ABORT" }],
        },
      );
      await expect(
        agent.executeVerifiedFix({
          package: smuggledPkg,
          consent_token: issueTestConsent(smuggledPkg.package_id, expectedTargetId),
          user_confirmed: true,
        }),
      ).rejects.toMatchObject({ name: "IoTAgentError", code: "DISALLOWED_OPERATION" });

      // Out-of-vocabulary unknown op fails closed
      const unknownPkg = buildPackage("com.test.unknown", [
        { step: 1, op: "ARBITRARY_CUSTOM_OP", on_fail: "ABORT" },
      ]);
      await expect(
        agent.executeVerifiedFix({
          package: unknownPkg,
          consent_token: issueTestConsent(unknownPkg.package_id, expectedTargetId),
          user_confirmed: true,
        }),
      ).rejects.toMatchObject({ name: "IoTAgentError", code: "UNSUPPORTED_OPERATION" });
    }
  });

  it("permits dry_run: true for valid ops without executing mutations or requiring consent token", async () => {
    const { entries, netTransport, printerTransport, smartTransport, mobileTransport } =
      buildAllFour();

    for (const { label, agent, validMutatingOp, validArgs } of entries) {
      const pkg = buildPackage(`com.test.dryrun.${label}`, [
        { step: 1, op: validMutatingOp, args: validArgs, on_fail: "ROLLBACK" },
      ]);
      const res = await agent.executeVerifiedFix({
        package: pkg,
        consent_token: "",
        user_confirmed: true,
        dry_run: true,
      });
      expect(res.outcome).toBe("success");
      expect(res.dry_run).toBe(true);
      expect(res.steps_completed).toBe(0);
      expect(res.steps_total).toBe(1);
    }

    expect(netTransport.restartInterface).not.toHaveBeenCalled();
    expect(printerTransport.resetSpooler).not.toHaveBeenCalled();
    expect(smartTransport.repairPairing).not.toHaveBeenCalled();
    expect(mobileTransport.resetNetworkProfile).not.toHaveBeenCalled();
  });

  it("captures pre-execution snapshot before mutations and supports deterministic rollback(snapshotId) across all 4 plugins", async () => {
    const { entries, netTransport, printerTransport, smartTransport, mobileTransport } =
      buildAllFour();

    for (const { label, agent, validMutatingOp, validArgs, expectedTargetId } of entries) {
      const pkg = buildPackage(`com.test.exec.${label}`, [
        { step: 1, op: validMutatingOp, args: validArgs, on_fail: "ROLLBACK" },
      ]);
      const result = await agent.executeVerifiedFix({
        package: pkg,
        consent_token: issueTestConsent(pkg.package_id, expectedTargetId),
        user_confirmed: true,
      });
      expect(result.outcome).toBe("success");
      expect(result.steps_completed).toBe(1);
      expect(result.snapshot_id).toBeDefined();

      // Explicit rollback by snapshotId string succeeds deterministically
      const rb = await agent.rollback(result.snapshot_id!);
      expect(rb.restored).toBe(true);
      expect(rb.snapshot_id).toBe(result.snapshot_id);

      // Unknown snapshot fails closed
      const unknownRb = await agent.rollback("snap_does_not_exist");
      expect(unknownRb.restored).toBe(false);
      expect(unknownRb.error).toMatch(/not found/i);
    }

    expect(netTransport.backupConfig).toHaveBeenCalledOnce();
    expect(netTransport.restoreConfig).toHaveBeenCalledWith("192.168.1.1", "uci-config-snapshot-v1");
    expect(printerTransport.snapshotSpoolerState).toHaveBeenCalledOnce();
    expect(printerTransport.restoreSpoolerState).toHaveBeenCalledOnce();
    expect(smartTransport.snapshotWifiProfile).toHaveBeenCalledOnce();
    expect(smartTransport.restoreWifiProfile).toHaveBeenCalledOnce();
    expect(mobileTransport.snapshotNetworkProfile).toHaveBeenCalledOnce();
    expect(mobileTransport.restoreNetworkProfile).toHaveBeenCalledOnce();
  });
});

describe("Security Hardening: HMAC-SHA384 Consent Tokens, Persistent FileSnapshotStore, and DNS/mDNS Rebinding Protection", () => {
  it("fails closed without consentSecret/verifyConsentToken and rejects forged, replayed, expired, wrong-package, and wrong-target HMAC-SHA384 consent tokens", async () => {
    const transport = createMockNetworkTransport();
    const pkg = buildPackage("com.justfixit.router.restart", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);

    // 1. Agent without consentSecret or verifyConsentToken MUST fail closed on live execution
    const unconfiguredAgent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      allowEphemeralSnapshots: true,
    });
    await expect(
      unconfiguredAgent.executeVerifiedFix({
        package: pkg,
        consent_token: "aaaaaaaa",
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // 2. Short consentSecret (< 32 bytes) rejected fail-closed at construction
    expect(
      () =>
        createConsentTokenIssuer({
          secret: "too-short-secret",
        }),
    ).toThrow(IoTAgentError);

    // 3. Full HMAC-SHA384 single-use lifecycle with deterministic clock
    let clockMs = Date.parse("2026-12-09T12:00:00.000Z");
    const secret = randomBytes(48);
    const issuer = createConsentTokenIssuer({
      secret,
      ttlMs: 30_000,
      now: () => new Date(clockMs),
    });
    const agent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: secret,
      allowEphemeralSnapshots: true,
      now: () => new Date(clockMs),
    });

    // Forged static string rejected
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: "aaaaaaaa",
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Wrong package_id token rejected
    const wrongPkgToken = issuer.issue({
      package_id: "com.justfixit.router.other",
      target_id: "192.168.1.1",
    });
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: wrongPkgToken,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Wrong target_id token rejected
    const wrongTargetToken = issuer.issue({
      package_id: pkg.package_id,
      target_id: "192.168.1.99",
    });
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: wrongTargetToken,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Token signed with wrong secret rejected
    const otherIssuer = createConsentTokenIssuer({
      secret: randomBytes(48),
      now: () => new Date(clockMs),
    });
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: otherIssuer.issue({
          package_id: pkg.package_id,
          target_id: "192.168.1.1",
        }),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Tampered MAC rejected
    const goodToken = issuer.issue({
      package_id: pkg.package_id,
      target_id: "192.168.1.1",
    });
    const parts = goodToken.split(".");
    expect(parts).toHaveLength(3);
    expect(Buffer.from(parts[2], "base64url").length).toBe(48);
    const flipped = parts[2].slice(0, -1) + (parts[2].endsWith("A") ? "B" : "A");
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: `${parts[0]}.${parts[1]}.${flipped}`,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Valid token succeeds ONCE
    const okRes = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: goodToken,
      user_confirmed: true,
    });
    expect(okRes.outcome).toBe("success");

    // Replay of same token MUST fail closed
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: goodToken,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });

    // Expired token rejected after advancing clock past TTL
    const expiringToken = issuer.issue({
      package_id: pkg.package_id,
      target_id: "192.168.1.1",
    });
    clockMs += 31_000;
    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: expiringToken,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "CONSENT_REQUIRED" });
  });

  it("fails closed under ConsentTokenIssuer nonce-map saturation without evicting unexpired nonces (P1-3)", () => {
    let clockMs = Date.parse("2026-12-09T12:00:00.000Z");
    const issuer = createConsentTokenIssuer({
      secret: randomBytes(48),
      ttlMs: 60_000,
      maxConsumedNonces: 100,
      now: () => new Date(clockMs),
    });

    const consumedTokens: string[] = [];
    for (let i = 0; i < 100; i++) {
      const tok = issuer.issue({ package_id: "pkg.sat", target_id: "192.168.1.1" });
      expect(
        issuer.verifyAndConsume(tok, { package_id: "pkg.sat", target_id: "192.168.1.1" }),
      ).toBe(true);
      consumedTokens.push(tok);
    }

    // 101st unexpired token MUST fail closed while ledger is saturated
    const overflowToken = issuer.issue({ package_id: "pkg.sat", target_id: "192.168.1.1" });
    expect(
      issuer.verifyAndConsume(overflowToken, { package_id: "pkg.sat", target_id: "192.168.1.1" }),
    ).toBe(false);

    // Previously consumed unexpired token #1 MUST NOT have been evicted and MUST NOT replay
    expect(
      issuer.verifyAndConsume(consumedTokens[0], {
        package_id: "pkg.sat",
        target_id: "192.168.1.1",
      }),
    ).toBe(false);

    // Once unexpired entries expire, pruning frees capacity and fresh tokens succeed again
    clockMs += 61_000;
    const freshToken = issuer.issue({ package_id: "pkg.sat", target_id: "192.168.1.1" });
    expect(
      issuer.verifyAndConsume(freshToken, { package_id: "pkg.sat", target_id: "192.168.1.1" }),
    ).toBe(true);
  });

  it("refuses mutating execution without persistent snapshotStore (unless allowEphemeralSnapshots: true) and persists 0600 atomic snapshots across restarts via FileSnapshotStore", async () => {
    const transport = createMockNetworkTransport();
    const pkg = buildPackage("com.justfixit.router.persist", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);

    // 1. Default without snapshotStore and without allowEphemeralSnapshots fails closed
    const ephemeralBlockedAgent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      now: FIXED_NOW,
    });
    await expect(
      ephemeralBlockedAgent.executeVerifiedFix({
        package: pkg,
        consent_token: issueTestConsent(pkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SNAPSHOT_REQUIRED" });
    expect(transport.restartInterface).not.toHaveBeenCalled();

    // 2. Durable FileSnapshotStore: writes atomically with 0600 mode, survives restart, enforces retention
    const snapDir = join(makeTempDir("iot-snap-store-"), "snapshots");
    let tick = Date.parse("2026-12-09T10:00:00.000Z");
    const store1 = new FileSnapshotStore({ directory: snapDir, maxSnapshots: 2 });
    const agentBeforeRestart = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      snapshotStore: store1,
      now: () => new Date(tick),
    });

    const issuer = createConsentTokenIssuer({
      secret: TEST_CONSENT_SECRET,
      now: () => new Date(tick),
    });
    const res1 = await agentBeforeRestart.executeVerifiedFix({
      package: pkg,
      consent_token: issuer.issue({ package_id: pkg.package_id, target_id: "192.168.1.1" }),
      user_confirmed: true,
    });
    expect(res1.outcome).toBe("success");
    expect(res1.snapshot_id).toBeDefined();

    // Verify 0600 file permissions on POSIX
    if (process.platform !== "win32") {
      const snapFilePath = join(snapDir, `${res1.snapshot_id}.json`);
      const mode = statSync(snapFilePath).mode & 0o777;
      expect(mode).toBe(0o600);
    }

    // Fresh agent instance (simulating process restart) restores snapshot from FileSnapshotStore
    const store2 = new FileSnapshotStore({ directory: snapDir, maxSnapshots: 2 });
    const agentAfterRestart = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      snapshotStore: store2,
      now: () => new Date(tick),
    });
    const rb = await agentAfterRestart.rollback(res1.snapshot_id!);
    expect(rb.restored).toBe(true);
    expect(transport.restoreConfig).toHaveBeenCalledWith("192.168.1.1", "uci-config-snapshot-v1");

    // Bounded retention (maxSnapshots: 2) prunes oldest snapshot when 3rd is saved
    tick += 1_000;
    const snap2 = await agentAfterRestart.createSnapshot();
    tick += 1_000;
    const snap3 = await agentAfterRestart.createSnapshot();
    const ids = store2.listIds();
    expect(ids).toHaveLength(2);
    expect(ids).not.toContain(res1.snapshot_id);
    expect(ids).toContain(snap2.snapshot_id);
    expect(ids).toContain(snap3.snapshot_id);
  });

  it("refuses symlinked and broken-symlinked files planted inside FileSnapshotStore snapshot dir", async (ctx) => {
    const snapDir = join(makeTempDir("iot-snap-store-"), "snapshots");
    const store2 = new FileSnapshotStore({ directory: snapDir, maxSnapshots: 2 });
    const outsideDir = makeTempDir("iot-snap-outside-");
    const outsideFile = join(outsideDir, "evil.json");
    writeFileSync(outsideFile, JSON.stringify({ snapshot_id: "snap_evil" }), "utf8");

    try {
      symlinkSync(outsideFile, join(snapDir, "snap_evil.json"));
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
    expect(store2.get("snap_evil")).toBeUndefined();

    try {
      symlinkSync(join(outsideDir, "missing-target.json"), join(snapDir, "snap_broken.json"));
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
    expect(store2.get("snap_broken")).toBeUndefined();
    expect(() =>
      store2.save({
        snapshot_id: "snap_broken",
        device_class: "router",
        target_id: "192.168.1.1",
        captured_at: new Date().toISOString(),
        state: {},
      }),
    ).toThrow(IoTAgentError);
    expect(() => store2.delete("snap_broken")).toThrow(IoTAgentError);
  });

  it("enforces DNS/mDNS rebinding protection: resolves .local ONCE, rejects non-private IPs, and pins resolved IP to transports", async () => {
    // Unit checks on isStrictPrivateLanIp
    expect(isStrictPrivateLanIp("10.0.0.1")).toBe(true);
    expect(isStrictPrivateLanIp("172.16.0.5")).toBe(true);
    expect(isStrictPrivateLanIp("192.168.1.20")).toBe(true);
    expect(isStrictPrivateLanIp("fd12:3456:789a::1")).toBe(true);
    expect(isStrictPrivateLanIp("fc00::42")).toBe(true);

    // Reject public, loopback, link-local/metadata, IPv4-mapped IPv6
    for (const forbiddenIp of [
      "8.8.8.8",
      "1.1.1.1",
      "127.0.0.1",
      "127.0.0.2",
      "::1",
      "0.0.0.0",
      "::",
      "169.254.169.254",
      "169.254.10.20",
      "fe80::1",
      "::ffff:192.168.1.1",
      "::ffff:169.254.169.254",
      "::ffff:a9fe:a9fe",
      "::ffff:7f00:1",
      "198.51.100.1",
      [100, 64, 0, 1].join("."),
    ]) {
      expect(isStrictPrivateLanIp(forbiddenIp), `must reject ${forbiddenIp}`).toBe(false);
      await expect(
        resolveAndPinLanHost("router.local", async () => [forbiddenIp]),
        `resolveAndPinLanHost must reject ${forbiddenIp}`,
      ).rejects.toMatchObject({ code: "INVALID_TARGET_HOST" });
    }

    // Dual-record answer mixing RFC1918 + metadata/public IP must fail closed
    await expect(
      resolveAndPinLanHost("router.local", async () => ["192.168.1.1", "169.254.169.254"]),
    ).rejects.toMatchObject({ code: "INVALID_TARGET_HOST" });

    // NetworkSshSnmpAgent resolves router.local ONCE per execution and passes pinned IP to all transport calls
    const netTransport = createMockNetworkTransport();
    const resolveHost = vi
      .fn()
      .mockResolvedValueOnce(["192.168.1.42"])
      .mockResolvedValue(["8.8.8.8"]); // Subsequent call would simulate rebinding!
    const netAgent = new NetworkSshSnmpAgent({
      targetHost: "router.local",
      transport: netTransport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      resolveHost,
      now: FIXED_NOW,
    });

    const netPkg = buildPackage("com.justfixit.router.mdns", [
      { step: 1, op: "CHECK_DEVICE_HEALTH", on_fail: "ABORT" },
      { step: 2, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);
    const netRes = await netAgent.executeVerifiedFix({
      package: netPkg,
      consent_token: issueTestConsent(netPkg.package_id, "router.local"),
      user_confirmed: true,
    });
    expect(netRes.outcome).toBe("success");
    // Resolved strictly ONCE for the entire execution (snapshot + verifyHostKey + steps)
    expect(resolveHost).toHaveBeenCalledTimes(1);
    expect(resolveHost).toHaveBeenCalledWith("router.local");
    // Every transport method received the pinned IP, never raw "router.local"
    expect(netTransport.verifyHostKey).toHaveBeenCalledWith("192.168.1.42");
    expect(netTransport.backupConfig).toHaveBeenCalledWith("192.168.1.42");
    expect(netTransport.getDeviceHealth).toHaveBeenCalledWith("192.168.1.42");
    expect(netTransport.restartInterface).toHaveBeenCalledWith("192.168.1.42", "wan", 120);

    // Next call sees rebinding to 8.8.8.8 -> fails closed with zero transport calls
    vi.mocked(netTransport.getDeviceHealth).mockClear();
    await expect(
      netAgent.diagnose({ device_class: "router", platform: "openwrt", symptoms: [] }),
    ).rejects.toMatchObject({ code: "INVALID_TARGET_HOST" });
    expect(netTransport.getDeviceHealth).not.toHaveBeenCalled();

    // PrinterIppMdnsAgent pins .local hostname in REPAIR_IPP_BINDING and blocks rebinding to metadata IP
    const printerTransport = createMockPrinterTransport();
    const printerResolver = vi
      .fn()
      .mockResolvedValueOnce(["192.168.1.55"])
      .mockResolvedValueOnce(["169.254.169.254"]);
    const printerAgent = new PrinterIppMdnsAgent({
      defaultPrinterId: "office-laser-1",
      transport: printerTransport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      resolveHost: printerResolver,
      now: FIXED_NOW,
    });

    const ippPkg = buildPackage("com.justfixit.printer.mdns-pin", [
      {
        step: 1,
        op: "REPAIR_IPP_BINDING",
        args: {
          printer_id: "office-laser-1",
          ipp_uri: "ipps://office-printer.local:631/ipp/print",
        },
        on_fail: "ROLLBACK",
      },
    ]);
    const ippRes = await printerAgent.executeVerifiedFix({
      package: ippPkg,
      consent_token: issueTestConsent(ippPkg.package_id, "office-laser-1"),
      user_confirmed: true,
    });
    expect(ippRes.outcome).toBe("success");
    expect(printerTransport.repairIppBinding).toHaveBeenCalledWith(
      "office-laser-1",
      "ipps://192.168.1.55:631/ipp/print",
    );

    // Rebinding printer .local to 169.254.169.254 fails closed before transport
    vi.mocked(printerTransport.repairIppBinding).mockClear();
    await expect(
      printerAgent.executeVerifiedFix({
        package: ippPkg,
        consent_token: issueTestConsent(ippPkg.package_id, "office-laser-1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "INVALID_TARGET_HOST" });
    expect(printerTransport.repairIppBinding).not.toHaveBeenCalled();
  });
});

describe("NetworkSshSnmpAgent (Router / Switch / AP)", () => {
  it("enforces RFC1918/ULA/.local LAN-only target hosts and rejects public IPs and malformed IPv6/DNS literals", () => {
    expect(isLocalLanTargetHost("192.168.1.1")).toBe(true);
    expect(isLocalLanTargetHost("10.0.0.1")).toBe(true);
    expect(isLocalLanTargetHost("172.16.4.1")).toBe(true);
    expect(isLocalLanTargetHost("fd12:3456::1")).toBe(true);
    expect(isLocalLanTargetHost("gateway.local")).toBe(true);

    expect(isLocalLanTargetHost("fe80::1")).toBe(false);
    expect(isLocalLanTargetHost("fe90::1")).toBe(false);
    expect(isLocalLanTargetHost("febf::1")).toBe(false);
    expect(isLocalLanTargetHost("8.8.8.8")).toBe(false);
    expect(isLocalLanTargetHost("127.0.0.1")).toBe(false);
    expect(isLocalLanTargetHost("169.254.169.254")).toBe(false);
    expect(isLocalLanTargetHost("router.example.com")).toBe(false);
    // Strict RFC 4291 IPv6 validation rejects malformed strings (P2-2)
    expect(isLocalLanTargetHost("fd00:80")).toBe(false);
    expect(isLocalLanTargetHost("fd00::::1")).toBe(false);
    expect(isLocalLanTargetHost(":fd00::1")).toBe(false);
    expect(isLocalLanTargetHost("fd00::1:")).toBe(false);
    expect(isLocalLanTargetHost("fd00:1:2:3:4:5:6:7:8")).toBe(false);
    expect(isValidIpv4Address("999.999.999.999")).toBe(false);
    expect(isValidIpv4Address("1.1.1.1")).toBe(true);
    expect(isValidIpv6Address("2606:4700:4700::1111")).toBe(true);
    expect(isValidIpv6Address("fd00::::1")).toBe(false);

    const transport = createMockNetworkTransport();
    expect(
      () => new NetworkSshSnmpAgent({ targetHost: "8.8.8.8", transport }),
    ).toThrow(IoTAgentError);
    expect(
      () => new NetworkSshSnmpAgent({ targetHost: "fd00:80", transport }),
    ).toThrow(IoTAgentError);
  });

  it("enforces SSH host-key pinning, executes all constrained router ops, rejects plaintext Wi-Fi passphrases, and auto-rolls back on failure", async () => {
    const transport = createMockNetworkTransport();
    const agent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      now: FIXED_NOW,
    });

    // Diagnose & propose fix
    const diag = await agent.diagnose({
      device_class: "router",
      platform: "openwrt",
      symptoms: ["internet dropped"],
    });
    expect(diag.problems.some((p) => p.id === "router-iface-down-wan")).toBe(true);
    const proposal = await agent.proposeFix(diag);
    expect(proposal.requires_user_consent).toBe(true);
    expect(proposal.requires_snapshot).toBe(true);
    expect(proposal.package.execution.steps[0].op).toBe("RESTART_NETWORK_INTERFACE");

    // Multi-op execution: CHECK_DEVICE_HEALTH + RENEW_DHCP_LEASE + ROTATE_WIFI_CONFIG
    const multiPkg = buildPackage("com.justfixit.router.multi", [
      { step: 1, op: "CHECK_DEVICE_HEALTH", on_fail: "ABORT", capture: "health" },
      { step: 2, op: "RENEW_DHCP_LEASE", args: { interface: "wan" }, on_fail: "ROLLBACK", capture: "dhcp" },
      {
        step: 3,
        op: "ROTATE_WIFI_CONFIG",
        args: { radio: "radio0", security_mode: "wpa3", channel: "36", rotation_id: "rot-2026" },
        on_fail: "ROLLBACK",
      },
    ]);
    const execRes = await agent.executeVerifiedFix({
      package: multiPkg,
      consent_token: issueTestConsent(multiPkg.package_id, "192.168.1.1"),
      user_confirmed: true,
    });
    expect(execRes.outcome).toBe("success");
    expect(execRes.steps_completed).toBe(3);
    expect(transport.renewDhcpLease).toHaveBeenCalledWith("192.168.1.1", "wan");
    expect(transport.rotateWifiConfig).toHaveBeenCalledWith("192.168.1.1", {
      radio: "radio0",
      security_mode: "wpa3",
      channel: 36,
      rotation_id: "rot-2026",
    });

    // Reject plaintext Wi-Fi passphrase case-insensitively across step args (P2-3)
    const secretPkg = buildPackage("com.justfixit.router.bad-secret", [
      { step: 1, op: "ROTATE_WIFI_CONFIG", args: { radio: "radio0", PASSPHRASE: "leaked-password" }, on_fail: "ABORT" },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: secretPkg,
        consent_token: issueTestConsent(secretPkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });

    // Reject invalid DNS IP octets / malformed IPv6 in ROUTER_CONFIGURE_DNS (P2-2)
    transport.configureDns = vi.fn().mockResolvedValue({ applied: true });
    const badDnsPkg = buildPackage("com.justfixit.router.bad-dns", [
      { step: 1, op: "ROUTER_CONFIGURE_DNS", args: { servers: "999.999.999.999" }, on_fail: "ABORT" },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: badDnsPkg,
        consent_token: issueTestConsent(badDnsPkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
    expect(transport.configureDns).not.toHaveBeenCalled();

    // Partial-mutation rollback when step 2 fails with IoTAgentError after step 1 mutated (P2-6)
    const partialMutatePkg = buildPackage("com.justfixit.router.partial-rollback", [
      { step: 1, op: "RENEW_DHCP_LEASE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
      { step: 2, op: "ROTATE_WIFI_CONFIG", args: { radio: "radio0", Password: "secret" }, on_fail: "ABORT" },
    ]);
    vi.mocked(transport.restoreConfig).mockClear();
    await expect(
      agent.executeVerifiedFix({
        package: partialMutatePkg,
        consent_token: issueTestConsent(partialMutatePkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });
    expect(transport.restoreConfig).toHaveBeenCalledOnce();

    // Reject shell metacharacters in interface name
    const injectionPkg = buildPackage("com.justfixit.router.injection", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan; reboot" }, on_fail: "ABORT" },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: injectionPkg,
        consent_token: issueTestConsent(injectionPkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });

    // Auto-rollback on transport error when on_fail === "ROLLBACK"
    vi.mocked(transport.restartInterface).mockRejectedValueOnce(new Error("NETCONF timeout"));
    const failPkg = buildPackage("com.justfixit.router.fail-rollback", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);
    const rbRes = await agent.executeVerifiedFix({
      package: failPkg,
      consent_token: issueTestConsent(failPkg.package_id, "192.168.1.1"),
      user_confirmed: true,
    });
    expect(rbRes.outcome).toBe("rollback");
    expect(rbRes.rollback_performed).toBe(true);
    expect(transport.restoreConfig).toHaveBeenCalled();

    // Fail closed when SSH host key verification fails
    vi.mocked(transport.verifyHostKey).mockResolvedValueOnce({ verified: false });
    await expect(
      agent.diagnose({ device_class: "router", platform: "openwrt", symptoms: [] }),
    ).rejects.toMatchObject({ code: "UNTRUSTED_HOST_KEY" });
  });

  it("enforces requireExplicitSnapshot fail-closed when configured", async () => {
    const transport = createMockNetworkTransport();
    const agent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      requireExplicitSnapshot: true,
      now: FIXED_NOW,
    });
    const pkg = buildPackage("com.justfixit.router.explicit-snap", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);

    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: issueTestConsent(pkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SNAPSHOT_REQUIRED" });
    expect(transport.restartInterface).not.toHaveBeenCalled();

    // After capturing snapshot explicitly, execution succeeds
    const snap = await agent.createSnapshot();
    const res = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: issueTestConsent(pkg.package_id, "192.168.1.1"),
      user_confirmed: true,
      snapshot_id: snap.snapshot_id,
    });
    expect(res.outcome).toBe("success");
    expect(res.snapshot_id).toBe(snap.snapshot_id);

    // Optional cryptographic verifyPackageSignature hook fails closed on rejected package (P2-6)
    const sigAgent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      verifyPackageSignature: () => false,
      now: FIXED_NOW,
    });
    vi.mocked(transport.restartInterface).mockClear();
    await expect(
      sigAgent.executeVerifiedFix({
        package: pkg,
        consent_token: issueTestConsent(pkg.package_id, "192.168.1.1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SIGNATURE_INVALID" });
    expect(transport.restartInterface).not.toHaveBeenCalled();
  });
});

describe("PrinterIppMdnsAgent (Network Printer / Scanner)", () => {
  it("validates LAN-only IPP/IPPS URIs and executes CLEAR_PRINT_QUEUE, RESET_PRINTER_SPOOLER, and REPAIR_IPP_BINDING", async () => {
    expect(validateLanIppUri("ipps://192.168.1.40:631/ipp/print")).toContain("ipps://192.168.1.40");
    expect(validateLanIppUri("ipp://office-printer.local:631/ipp/print")).toContain("ipp://office-printer.local");
    expect(() => validateLanIppUri("http://192.168.1.40/admin")).toThrow(IoTAgentError);
    expect(() => validateLanIppUri("ipps://8.8.8.8:631/ipp/print")).toThrow(IoTAgentError);
    expect(() => validateLanIppUri("ipps://user:pass@192.168.1.40/ipp")).toThrow(IoTAgentError);
    expect(() => validateLanIppUri("ipp://192.168.1.40:631/ipp/print", true)).toThrow(IoTAgentError);

    const transport = createMockPrinterTransport();
    const agent = new PrinterIppMdnsAgent({
      defaultPrinterId: "office-laser-1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      now: FIXED_NOW,
    });

    const diag = await agent.diagnose({
      device_class: "printer",
      platform: "macos",
      symptoms: ["print jobs stuck"],
    });
    expect(diag.problems.length).toBeGreaterThanOrEqual(2);
    const proposal = await agent.proposeFix(diag);
    expect(proposal.package.execution.steps[0].op).toBe("CLEAR_PRINT_QUEUE");

    const pkg = buildPackage("com.justfixit.printer.full", [
      { step: 1, op: "CLEAR_PRINT_QUEUE", args: { printer_id: "office-laser-1" }, on_fail: "ROLLBACK" },
      { step: 2, op: "RESET_PRINTER_SPOOLER", args: { printer_id: "office-laser-1" }, on_fail: "ROLLBACK" },
      {
        step: 3,
        op: "REPAIR_IPP_BINDING",
        args: { printer_id: "office-laser-1", ipp_uri: "ipps://192.168.1.40:631/ipp/print" },
        on_fail: "ROLLBACK",
      },
    ]);
    const res = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: issueTestConsent(pkg.package_id, "office-laser-1"),
      user_confirmed: true,
    });
    expect(res.outcome).toBe("success");
    expect(res.steps_completed).toBe(3);
    expect(transport.clearPrintQueue).toHaveBeenCalledWith("office-laser-1");
    expect(transport.resetSpooler).toHaveBeenCalledWith("office-laser-1");
    expect(transport.repairIppBinding).toHaveBeenCalledWith(
      "office-laser-1",
      "ipps://192.168.1.40:631/ipp/print",
    );

    // P1-4 regression: snapshot captured for printer-A MUST be rejected when mutating printer-B
    vi.mocked(transport.snapshotSpoolerState).mockResolvedValueOnce({
      printer_id: "printer-A",
      ipp_uri: "ipps://192.168.1.41:631/ipp/print",
      driver_name: "IPP Everywhere",
      queue_paused: false,
    });
    const snapA = await agent.createSnapshot("printer-A");
    vi.mocked(transport.clearPrintQueue).mockClear();
    const pkgPrinterB = buildPackage("com.justfixit.printer.mismatch", [
      { step: 1, op: "CLEAR_PRINT_QUEUE", args: { printer_id: "printer-B" }, on_fail: "ROLLBACK" },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: pkgPrinterB,
        consent_token: issueTestConsent(pkgPrinterB.package_id, "printer-B"),
        user_confirmed: true,
        snapshot_id: snapA.snapshot_id,
      }),
    ).rejects.toMatchObject({ code: "SNAPSHOT_TARGET_MISMATCH" });
    expect(transport.clearPrintQueue).not.toHaveBeenCalled();

    // P1-4 regression: multi-step package mutating two distinct printers fails closed before step 1
    const multiTargetPkg = buildPackage("com.justfixit.printer.multi-target", [
      { step: 1, op: "CLEAR_PRINT_QUEUE", args: { printer_id: "printer-A" }, on_fail: "ROLLBACK" },
      { step: 2, op: "RESET_PRINTER_SPOOLER", args: { printer_id: "printer-B" }, on_fail: "ROLLBACK" },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: multiTargetPkg,
        consent_token: issueTestConsent(multiTargetPkg.package_id, "printer-A"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SNAPSHOT_TARGET_MISMATCH" });
    expect(transport.clearPrintQueue).not.toHaveBeenCalled();
  });
});

describe("SmartHomePairingAgent (Smart-Home / Camera Pairing)", () => {
  it("executes REPAIR_DEVICE_PAIRING, RECONNECT_WIFI_PROFILE, CHECK_FIRMWARE_STATUS and rejects cloud credentials or camera stream args", async () => {
    const transport = createMockSmartHomeTransport();
    const agent = new SmartHomePairingAgent({
      defaultDeviceId: "cam-porch-1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      now: FIXED_NOW,
    });

    const diag = await agent.diagnose({
      device_class: "smart_home",
      platform: "embedded",
      symptoms: ["camera offline"],
    });
    expect(diag.problems.some((p) => p.id.startsWith("smart-home-unpaired"))).toBe(true);
    const proposal = await agent.proposeFix(diag);
    expect(proposal.package.execution.steps[0].op).toBe("REPAIR_DEVICE_PAIRING");

    const pkg = buildPackage("com.justfixit.smarthome.repair", [
      { step: 1, op: "CHECK_FIRMWARE_STATUS", args: { device_id: "cam-porch-1" }, on_fail: "ABORT" },
      {
        step: 2,
        op: "REPAIR_DEVICE_PAIRING",
        args: { device_id: "cam-porch-1", protocol: "matter" },
        on_fail: "ROLLBACK",
      },
      {
        step: 3,
        op: "RECONNECT_WIFI_PROFILE",
        args: { device_id: "cam-porch-1", profile_id: "home-lan-primary" },
        on_fail: "ROLLBACK",
      },
    ]);
    const res = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: issueTestConsent(pkg.package_id, "cam-porch-1"),
      user_confirmed: true,
    });
    expect(res.outcome).toBe("success");
    expect(res.steps_completed).toBe(3);

    // Reject plaintext Wi-Fi password, cloud credentials & camera stream URLs case-insensitively (P2-3)
    for (const badArgs of [
      { device_id: "cam-porch-1", wifi_password: "secret" },
      { device_id: "cam-porch-1", Password: "secret" },
      { device_id: "cam-porch-1", rtsp_url: "rtsp://192.168.1.20/stream" },
      { device_id: "cam-porch-1", STREAM_URL: "https://192.168.1.20/live" },
      { device_id: "cam-porch-1", hls_url: "https://192.168.1.20/index.m3u8" },
    ]) {
      const badPkg = buildPackage("com.justfixit.smarthome.bad", [
        { step: 1, op: "RECONNECT_WIFI_PROFILE", args: badArgs, on_fail: "ABORT" },
      ]);
      await expect(
        agent.executeVerifiedFix({
          package: badPkg,
          consent_token: issueTestConsent(badPkg.package_id, "cam-porch-1"),
          user_confirmed: true,
        }),
      ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });
    }

    // Configurable honest supportsSnapshotRollback: false for hardware without dual-profile fallback (P2-6)
    const noRollbackAgent = new SmartHomePairingAgent({
      defaultDeviceId: "ble-sensor-1",
      transport,
      supportsSnapshotRollback: false,
      consentSecret: TEST_CONSENT_SECRET,
      now: FIXED_NOW,
    });
    expect(noRollbackAgent.getCapabilities().supports_snapshot_rollback).toBe(false);
    const noRbProposal = await noRollbackAgent.proposeFix(diag);
    expect(noRbProposal.requires_snapshot).toBe(false);
  });
});

describe("MobileCompanionAgent (iOS / Android Companion)", () => {
  it("executes CHECK_DEVICE_HEALTH, RESET_NETWORK_PROFILE, CLEAR_APP_CACHE and blocks sensitive security/banking/authenticator/IME bundles", async () => {
    // Benign bundles containing "ime" substring ("timer", "prime", "nytimes") MUST NOT false-positive (P2-5)
    expect(assertSafeMobileAppBundleId("com.example.podcast")).toBe("com.example.podcast");
    expect(assertSafeMobileAppBundleId("com.example.timer")).toBe("com.example.timer");
    expect(assertSafeMobileAppBundleId("com.example.prime")).toBe("com.example.prime");
    expect(assertSafeMobileAppBundleId("com.nytimes.android")).toBe("com.nytimes.android");
    for (const sensitive of [
      "com.chase.mobilebanking",
      "com.1password.android",
      "com.google.android.apps.authenticator2",
      "app.phantom.wallet",
      "com.android.inputmethod.latin",
      "com.vendor.ime",
      "com.apple.keychain",
    ]) {
      expect(() => assertSafeMobileAppBundleId(sensitive)).toThrow(IoTAgentError);
    }

    const transport = createMockMobileTransport();
    const agent = new MobileCompanionAgent({
      defaultDeviceId: "phone-companion-1",
      transport,
      consentSecret: TEST_CONSENT_SECRET,
      allowEphemeralSnapshots: true,
      now: FIXED_NOW,
    });

    const diag = await agent.diagnose({
      device_class: "mobile",
      platform: "ios",
      symptoms: ["no dns on wifi"],
    });
    expect(diag.problems.some((p) => p.id.startsWith("mobile-dns-unreachable"))).toBe(true);
    const proposal = await agent.proposeFix(diag);
    expect(proposal.package.execution.steps[0].op).toBe("RESET_NETWORK_PROFILE");

    const pkg = buildPackage("com.justfixit.mobile.repair", [
      { step: 1, op: "CHECK_DEVICE_HEALTH", args: { device_id: "phone-companion-1" }, on_fail: "ABORT" },
      {
        step: 2,
        op: "RESET_NETWORK_PROFILE",
        args: { device_id: "phone-companion-1", profile_id: "default-safe-dns" },
        on_fail: "ROLLBACK",
      },
      {
        step: 3,
        op: "CLEAR_APP_CACHE",
        args: { device_id: "phone-companion-1", app_bundle_id: "com.example.media" },
        on_fail: "ROLLBACK",
      },
    ]);
    const res = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: issueTestConsent(pkg.package_id, "phone-companion-1"),
      user_confirmed: true,
    });
    expect(res.outcome).toBe("success");
    expect(res.steps_completed).toBe(3);
    expect(transport.clearAppCache).toHaveBeenCalledWith("phone-companion-1", "com.example.media");

    // Sensitive banking bundle rejected fail-closed before calling transport
    const bankPkg = buildPackage("com.justfixit.mobile.bank", [
      {
        step: 1,
        op: "CLEAR_APP_CACHE",
        args: { device_id: "phone-companion-1", app_bundle_id: "com.mybank.app" },
        on_fail: "ABORT",
      },
    ]);
    await expect(
      agent.executeVerifiedFix({
        package: bankPkg,
        consent_token: issueTestConsent(bankPkg.package_id, "phone-companion-1"),
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });
  });
});
