/**
 * Deterministic Unit Tests for Reference IoT / Device `ExecutionAgent` Plugins
 * (`FEAT-031` / `ADR-023`).
 *
 * Covers:
 * - `NetworkSshSnmpAgent`, `PrinterIppMdnsAgent`, `SmartHomePairingAgent`, `MobileCompanionAgent`
 * - Hard security invariants: locked `requires_user_consent: true`, fail-closed missing/empty
 *   `consent_token` when `dry_run: false`, strict constrained vocabulary rejection (zero
 *   `RUN_COMMAND` / arbitrary shell), mandatory pre-execution snapshot & deterministic rollback
 * - Domain-specific guardrails (LAN-only targets, SSH host-key pinning, IPP/IPPS validation,
 *   zero plaintext Wi-Fi/cloud credentials, sensitive mobile app bundle blocklist)
 */

import { describe, it, expect, vi } from "vitest";
import {
  NetworkSshSnmpAgent,
  PrinterIppMdnsAgent,
  SmartHomePairingAgent,
  MobileCompanionAgent,
  IoTAgentError,
  IOT_DEVICE_JFX_OPS,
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

const VALID_CONSENT_TOKEN = "consent_tok_verified_2026_abc123";
const FIXED_NOW = () => new Date("2026-12-06T12:00:00.000Z");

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

describe("Shared IoT ExecutionAgent Security Invariants (FEAT-031 / ADR-023)", () => {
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
      expectedDeviceClass: string;
    }> = [
      {
        label: "NetworkSshSnmpAgent",
        agent: new NetworkSshSnmpAgent({
          targetHost: "192.168.1.1",
          transport: netTransport,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESTART_NETWORK_INTERFACE",
        validArgs: { interface: "wan" },
        expectedDeviceClass: "router",
      },
      {
        label: "PrinterIppMdnsAgent",
        agent: new PrinterIppMdnsAgent({
          defaultPrinterId: "office-laser-1",
          transport: printerTransport,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESET_PRINTER_SPOOLER",
        validArgs: { printer_id: "office-laser-1" },
        expectedDeviceClass: "printer",
      },
      {
        label: "SmartHomePairingAgent",
        agent: new SmartHomePairingAgent({
          defaultDeviceId: "cam-porch-1",
          transport: smartTransport,
          now: FIXED_NOW,
        }),
        validMutatingOp: "REPAIR_DEVICE_PAIRING",
        validArgs: { device_id: "cam-porch-1", protocol: "matter" },
        expectedDeviceClass: "smart_home",
      },
      {
        label: "MobileCompanionAgent",
        agent: new MobileCompanionAgent({
          defaultDeviceId: "phone-companion-1",
          transport: mobileTransport,
          now: FIXED_NOW,
        }),
        validMutatingOp: "RESET_NETWORK_PROFILE",
        validArgs: { device_id: "phone-companion-1", profile_id: "default-safe-dns" },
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

  it("fails closed on missing, empty, whitespace, or short consent_token when dry_run is false across all 4 plugins", async () => {
    const { entries, netTransport, printerTransport, smartTransport, mobileTransport } =
      buildAllFour();

    for (const { label, agent, validMutatingOp, validArgs } of entries) {
      const pkg = buildPackage(`com.test.${label}`, [
        { step: 1, op: validMutatingOp, args: validArgs, on_fail: "ROLLBACK" },
      ]);

      for (const badToken of ["", "   ", "short", "valid_token\nwith_newline"]) {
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

      await expect(
        agent.executeVerifiedFix({
          package: pkg,
          consent_token: VALID_CONSENT_TOKEN,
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

    for (const { label, agent, validMutatingOp, validArgs } of entries) {
      for (const shellOp of forbiddenOps) {
        const shellPkg = buildPackage(`com.test.shell.${shellOp}`, [
          { step: 1, op: shellOp, args: { cmd: "rm -rf /" }, on_fail: "ABORT" },
        ]);
        await expect(
          agent.executeVerifiedFix({
            package: shellPkg,
            consent_token: VALID_CONSENT_TOKEN,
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
          consent_token: VALID_CONSENT_TOKEN,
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
          consent_token: VALID_CONSENT_TOKEN,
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

    for (const { label, agent, validMutatingOp, validArgs } of entries) {
      const pkg = buildPackage(`com.test.exec.${label}`, [
        { step: 1, op: validMutatingOp, args: validArgs, on_fail: "ROLLBACK" },
      ]);
      const result = await agent.executeVerifiedFix({
        package: pkg,
        consent_token: VALID_CONSENT_TOKEN,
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

describe("NetworkSshSnmpAgent (Router / Switch / AP)", () => {
  it("enforces RFC1918/ULA/.local LAN-only target hosts and rejects public IPs and malformed IPv6/DNS literals", () => {
    expect(isLocalLanTargetHost("192.168.1.1")).toBe(true);
    expect(isLocalLanTargetHost("10.0.0.1")).toBe(true);
    expect(isLocalLanTargetHost("172.16.4.1")).toBe(true);
    expect(isLocalLanTargetHost("fd12:3456::1")).toBe(true);
    expect(isLocalLanTargetHost("fe80::1")).toBe(true);
    expect(isLocalLanTargetHost("gateway.local")).toBe(true);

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
      consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
      consent_token: VALID_CONSENT_TOKEN,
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
      requireExplicitSnapshot: true,
    });
    const pkg = buildPackage("com.justfixit.router.explicit-snap", [
      { step: 1, op: "RESTART_NETWORK_INTERFACE", args: { interface: "wan" }, on_fail: "ROLLBACK" },
    ]);

    await expect(
      agent.executeVerifiedFix({
        package: pkg,
        consent_token: VALID_CONSENT_TOKEN,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SNAPSHOT_REQUIRED" });
    expect(transport.restartInterface).not.toHaveBeenCalled();

    // After capturing snapshot explicitly, execution succeeds
    const snap = await agent.createSnapshot();
    const res = await agent.executeVerifiedFix({
      package: pkg,
      consent_token: VALID_CONSENT_TOKEN,
      user_confirmed: true,
      snapshot_id: snap.snapshot_id,
    });
    expect(res.outcome).toBe("success");
    expect(res.snapshot_id).toBe(snap.snapshot_id);

    // Optional cryptographic verifyPackageSignature hook fails closed on rejected package (P2-6)
    const sigAgent = new NetworkSshSnmpAgent({
      targetHost: "192.168.1.1",
      transport,
      verifyPackageSignature: () => false,
    });
    vi.mocked(transport.restartInterface).mockClear();
    await expect(
      sigAgent.executeVerifiedFix({
        package: pkg,
        consent_token: VALID_CONSENT_TOKEN,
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
      consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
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
      consent_token: VALID_CONSENT_TOKEN,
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
          consent_token: VALID_CONSENT_TOKEN,
          user_confirmed: true,
        }),
      ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });
    }

    // Configurable honest supportsSnapshotRollback: false for hardware without dual-profile fallback (P2-6)
    const noRollbackAgent = new SmartHomePairingAgent({
      defaultDeviceId: "ble-sensor-1",
      transport,
      supportsSnapshotRollback: false,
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
      consent_token: VALID_CONSENT_TOKEN,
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
        consent_token: VALID_CONSENT_TOKEN,
        user_confirmed: true,
      }),
    ).rejects.toMatchObject({ code: "SENSITIVE_DATA_REJECTED" });
  });
});
