/**
 * End-to-End Lifecycle Tests
 *
 * Proves the full lifecycle: diagnose → fix → verify → rollback.
 * Covers happy path, failure + rollback, PII validation, and denied path enforcement.
 */

import { describe, it, expect, beforeEach } from "vitest";
import { createInterpreter, type StepEvent } from "../src/interpreter.js";
import { parseAndValidate, isSensitivePath, resetDeniedPathsConfig } from "../src/parser.js";
import type { JfxPackage } from "@justfixit/shared-types";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// ─── Fixture loader ──────────────────────────────────────────────

function loadFixture(name: string): JfxPackage {
  const fixturePath = resolve(__dirname, "../../../fixtures/packages", name);
  return JSON.parse(readFileSync(fixturePath, "utf-8"));
}

// ─── Test A: Happy Path ─────────────────────────────────────────

describe("E2E Lifecycle — Happy Path", () => {
  it("executes printer-spooler fix successfully with mock executor", async () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");

    // Track service state and observed sc.exe invocations honestly
    let spoolerRunning = true; // starts running
    const scCalls: string[] = [];
    const events: StepEvent[] = [];

    const interpreter = createInterpreter({
      platform: "windows",
      defaultTimeoutSeconds: 2,
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        // Mock: CHECK_SERVICE returns based on state (must precede sc.exe stop/start)
        if (cmd.executable === "sc.exe" && cmd.args.includes("query")) {
          scCalls.push(cmd.args.join(" "));
          const state = spoolerRunning ? "RUNNING" : "STOPPED";
          return { exitCode: 0, stdout: `STATE : 4 ${state}`, stderr: "" };
        }

        // Mock: STOP_SERVICE / START_SERVICE (and two-phase Windows RESTART_SERVICE: stop -> start)
        if (cmd.executable === "sc.exe" || cmd.executable === "net.exe") {
          scCalls.push(cmd.args.join(" "));
          if (cmd.args.includes("stop")) {
            spoolerRunning = false;
          } else if (cmd.args.includes("start")) {
            spoolerRunning = true;
          }
          return { exitCode: 0, stdout: "", stderr: "" };
        }

        // Mock: CHECK_PROCESS (`tasklist.exe` on Windows)
        if (cmd.executable === "tasklist.exe" || cmd.executable === "tasklist") {
          if (spoolerRunning) {
            return { exitCode: 0, stdout: "spoolsv.exe", stderr: "" };
          }
          return { exitCode: 1, stdout: "", stderr: "not found" };
        }

        // Default: succeed
        return { exitCode: 0, stdout: "", stderr: "" };
      },
      onStep: (event) => events.push(event),
    });

    const result = await interpreter.execute(pkg);

    expect(result.outcome).toBe("success");
    expect(result.rollback_performed).toBe(false);
    expect(result.steps_completed).toBeGreaterThan(0);
    expect(events.length).toBeGreaterThan(0);
    // Verify Windows RESTART_SERVICE ran stop -> query (STOPPED) -> start before VERIFY queried Spooler
    expect(scCalls.slice(0, 4)).toEqual([
      "stop Spooler",
      "query Spooler",
      "start Spooler",
      "query Spooler",
    ]);
    expect(spoolerRunning).toBe(true);
  }, 30000);
});

// ─── Test B: Failure + Rollback ─────────────────────────────────

describe("E2E Lifecycle — Failure + Rollback", () => {
  it("rolls back when RESTART_SERVICE fails", async () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const events: StepEvent[] = [];

    const interpreter = createInterpreter({
      platform: "windows",
      defaultTimeoutSeconds: 2,
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        // Mock: RESTART_SERVICE fails (sc.exe stop Spooler → translates RESTART_SERVICE)
        if (
          (cmd.executable === "sc.exe" || cmd.executable === "net.exe") &&
          cmd.args.some((a) => a === "Spooler")
        ) {
          return { exitCode: 1, stdout: "", stderr: "Service failed" };
        }

        // Everything else succeeds
        return { exitCode: 0, stdout: "", stderr: "" };
      },
      onStep: (event) => events.push(event),
    });

    const result = await interpreter.execute(pkg);

    // Should have triggered rollback since RESTART_SERVICE step has on_fail: ROLLBACK
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);

    // Verify rollback events were fired
    const rollbackEvents = events.filter((e) => e.kind === "rollback");
    expect(rollbackEvents.length).toBeGreaterThan(0);
  }, 30000);
});

// ─── Test C: PII Validation ─────────────────────────────────────

describe("E2E Lifecycle — PII Validation", () => {
  it("captures no PII in transmitted payloads", async () => {
    const pkg = loadFixture("com.generic.printer-spooler.fix.json");
    const capturedPayloads: string[] = [];

    const interpreter = createInterpreter({
      platform: "windows",
      defaultTimeoutSeconds: 2,
      serviceStopPollIntervalMs: 0,
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        // Capture the command details as a "transmitted" payload
        capturedPayloads.push(JSON.stringify(cmd));
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          return { exitCode: 0, stdout: "STATE : 1 STOPPED", stderr: "" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });

    await interpreter.execute(pkg);

    const allPayloads = capturedPayloads.join("\n");

    // No hostname patterns
    expect(allPayloads).not.toMatch(/[a-zA-Z0-9-]+\.(local|home|lan|internal)/);

    // No MAC address patterns
    expect(allPayloads).not.toMatch(
      /[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}/,
    );

    // No private IP patterns
    expect(allPayloads).not.toMatch(/\b(192\.168\.|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.)/);

    // No home directory paths
    expect(allPayloads).not.toMatch(/\/Users\/[a-zA-Z]/);
    expect(allPayloads).not.toMatch(/\/home\/[a-zA-Z]/);
    expect(allPayloads).not.toMatch(/C:\\Users\\[a-zA-Z]/);
  }, 30000);
});

// ─── Test D: Denied Path Enforcement ────────────────────────────

describe("E2E Lifecycle — Denied Path Enforcement", () => {
  beforeEach(() => {
    resetDeniedPathsConfig();
  });

  it("rejects READ_FILE_CONTENT for SSH keys", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT ~/.ssh/id_rsa");
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("security policy");
  });

  it("rejects READ_FILE_CONTENT for .env files", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT /home/user/.env");
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("security policy");
  });

  it("rejects READ_FILE_CONTENT for AWS credentials", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT ~/.aws/credentials");
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("security policy");
  });

  it("rejects READ_FILE_CONTENT for keychain files", () => {
    const { validation } = parseAndValidate(
      "READ_FILE_CONTENT ~/Library/Keychains/login.keychain",
    );
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("security policy");
  });

  it("rejects READ_FILE_CONTENT for .pem files", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT /etc/ssl/server.pem");
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("security policy");
  });

  it("allows READ_FILE_CONTENT for /etc/hosts", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT /etc/hosts");
    expect(validation.valid).toBe(true);
  });

  it("allows READ_FILE_CONTENT for /var/log/syslog", () => {
    const { validation } = parseAndValidate("READ_FILE_CONTENT /var/log/syslog");
    expect(validation.valid).toBe(true);
  });

  it("still blocks base denied paths (DELETE_FILE /etc/shadow)", () => {
    const { validation } = parseAndValidate("DELETE_FILE /etc/shadow");
    expect(validation.valid).toBe(false);
    expect(validation.errors[0]).toContain("deny-list");
  });

  it("isSensitivePath correctly identifies sensitive files", () => {
    expect(isSensitivePath("~/.ssh/id_rsa")).toBe(true);
    expect(isSensitivePath("~/.ssh/id_ed25519")).toBe(true);
    expect(isSensitivePath("~/.aws/credentials")).toBe(true);
    expect(isSensitivePath("~/.config/gcloud/application_default_credentials.json")).toBe(true);
    expect(isSensitivePath("/home/user/.env")).toBe(true);
    expect(isSensitivePath("/app/production.key")).toBe(true);
    expect(isSensitivePath("credentials.json")).toBe(true);

    expect(isSensitivePath("/etc/hosts")).toBe(false);
    expect(isSensitivePath("/var/log/syslog")).toBe(false);
    expect(isSensitivePath("/tmp/diagnostics.txt")).toBe(false);
  });
});
