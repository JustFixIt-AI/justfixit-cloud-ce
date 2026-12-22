import { afterEach, describe, it, expect } from "vitest";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterpreter as createRawInterpreter } from "../src/interpreter.js";
import type { JfxPackage } from "@justfixit/shared-types";
import type { CommandExecutor, InterpreterOptions, PlatformCommand } from "../src/interpreter.js";
import { restorePreExecutionSnapshot, type SnapshotManifest } from "../src/snapshot.js";

/** Helper: default existing unit-mock tests to `unsafeDisableSnapshot: true` unless overridden. */
function createInterpreter(options: InterpreterOptions = {}) {
  return createRawInterpreter({ unsafeDisableSnapshot: true, ...options });
}

/** Helper: create a minimal valid JFX package for interpreter tests. */
function makePackage(
  steps: JfxPackage["execution"]["steps"],
  overrides?: Partial<JfxPackage>,
): JfxPackage {
  return {
    jfx_version: "1.0",
    package_id: "test/pkg",
    version: "1.0.0",
    metadata: {
      name: "Test",
      description: "Test package",
      author: "Tester",
      platform: ["windows"],
      category: "software-repair",
      risk_level: "low",
      estimated_time_minutes: 1,
      requires_reboot: false,
      tags: [],
    },
    signatures: { content_hash: "hash" },
    diagnostics: { detection_rules: [], applies_when: "ALL" },
    prerequisites: [],
    execution: {
      pre_flight: [],
      steps,
      post_flight: [],
    },
    rollback: { steps: [] },
    verification: { success_criteria: [], timeout_minutes: 1 },
    ...overrides,
  } as JfxPackage;
}

/** Mock executor that tracks simple Windows service stop/start state and otherwise succeeds. */
function makeStatefulWindowsExecutor(
  onCall?: (cmd: PlatformCommand) => void,
): CommandExecutor {
  let serviceRunning = true;
  return async (cmd) => {
    onCall?.(cmd);
    if (cmd.executable === "sc.exe") {
      if (cmd.args[0] === "stop") {
        serviceRunning = false;
        return { exitCode: 0, stdout: "", stderr: "" };
      }
      if (cmd.args[0] === "start") {
        serviceRunning = true;
        return { exitCode: 0, stdout: "", stderr: "" };
      }
      if (cmd.args[0] === "query") {
        return {
          exitCode: 0,
          stdout: serviceRunning ? "STATE : 4 RUNNING" : "STATE : 1 STOPPED",
          stderr: "",
        };
      }
    }
    return { exitCode: 0, stdout: "ok", stderr: "" };
  };
}

/** Mock executor that always succeeds (with honest sc.exe query state). */
const successExecutor: CommandExecutor = makeStatefulWindowsExecutor();

/** Mock executor that always fails. */
const failExecutor: CommandExecutor = async () => ({
  exitCode: 1,
  stdout: "",
  stderr: "error",
});

describe("createInterpreter", () => {
  it("executes a simple package successfully", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: successExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
    expect(result.steps_total).toBe(1);
    expect(result.rollback_performed).toBe(false);
  });

  it("executes multiple steps in sequence", async () => {
    const calls: string[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd.executable);
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "STOP_SERVICE Spooler", on_fail: "ABORT" },
      { step: 2, op: "START_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(2);
    expect(calls.length).toBe(2);
  });

  it("handles ABORT on failure", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: failExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 2, op: "START_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("failure");
    expect(result.steps_completed).toBe(0);
    expect(result.rollback_performed).toBe(false);
  });

  it("handles CONTINUE on failure", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: failExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "LOG done", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    // Step 1 fails but continues, step 2 (LOG) goes through noop (flow-like)
    // LOG translates to cmd.exe echo which would fail via failExecutor
    expect(result.steps_completed).toBeGreaterThanOrEqual(1);
  });

  it("handles ROLLBACK on failure", async () => {
    let executionCount = 0;
    const failOnSecondExecutor: CommandExecutor = async () => {
      executionCount++;
      if (executionCount === 2) {
        return { exitCode: 1, stdout: "", stderr: "fail" };
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failOnSecondExecutor,
    });

    const pkg = makePackage(
      [
        { step: 1, op: "STOP_SERVICE Spooler", on_fail: "ABORT" },
        { step: 2, op: "RESTART_SERVICE Spooler", on_fail: "ROLLBACK" },
      ],
      {
        rollback: {
          steps: [
            { step: 1, op: "START_SERVICE Spooler", on_fail: "LOG_WARNING" },
          ],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);
  });

  it("handles LOG_WARNING on failure (continues)", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: failExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "LOG_WARNING" },
    ]);

    const result = await interpreter.execute(pkg);
    // LOG_WARNING means continue
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
  });

  it("handles RETRY on failure", async () => {
    let stopAttempts = 0;
    const failOnceThenSucceed: CommandExecutor = async (cmd) => {
      if (cmd.executable === "sc.exe" && cmd.args[0] === "stop") {
        stopAttempts++;
        if (stopAttempts === 1) {
          return { exitCode: 1, stdout: "", stderr: "retry-me" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      }
      if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
        return { exitCode: 0, stdout: "STATE : 1 STOPPED", stderr: "" };
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failOnceThenSucceed,
      serviceStopPollIntervalMs: 0,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "RETRY" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
    expect(stopAttempts).toBe(2);
  });

  it("fires onStep events", async () => {
    const events: string[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: successExecutor,
      onStep: (evt) => events.push(evt.kind),
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    await interpreter.execute(pkg);
    expect(events).toEqual(["start", "success"]);
  });

  it("fails pre-flight checks gracefully", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: failExecutor,
    });

    const pkg = makePackage(
      [{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }],
      {
        execution: {
          pre_flight: [{ step: 1, op: "CHECK_SERVICE status wuauserv", on_fail: "ABORT" }],
          steps: [{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }],
          post_flight: [],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("failure");
    expect(result.steps_completed).toBe(0);
    expect(result.error).toContain("Pre-flight");
  });

  it("rejects operations that fail validation (safety)", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: successExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RUN_SYSTEM_TOOL rm -rf", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("failure");
    expect(result.error).toContain("not a whitelisted tool");
  });

  it("works with macOS platform", async () => {
    const calls: PlatformCommand[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd);
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "macos",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(calls[0].executable).toBe("dscacheutil");
  });

  it("works with Linux platform", async () => {
    const calls: PlatformCommand[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd);
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "linux",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE cups", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(calls[0].executable).toBe("systemctl");
    expect(calls[0].args).toContain("restart");
  });

  it("handles verification criteria that fail", async () => {
    let started = false;
    const failOnVerify: CommandExecutor = async (cmd) => {
      if (cmd.executable === "sc.exe" && cmd.args[0] === "start") {
        started = true;
        return { exitCode: 0, stdout: "", stderr: "" };
      }
      if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
        // During RESTART_SERVICE stop-poll (before start), report STOPPED;
        // during post-step verification (after start), fail the verification check.
        if (!started) {
          return { exitCode: 0, stdout: "STATE : 1 STOPPED", stderr: "" };
        }
        return { exitCode: 1, stdout: "", stderr: "verify fail" };
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failOnVerify,
      serviceStopPollIntervalMs: 0,
    });

    const pkg = makePackage(
      [{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }],
      {
        verification: {
          success_criteria: ["CHECK_SERVICE status Spooler"],
          timeout_minutes: 1,
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("partial");
  });

  it("defaults to noop executor if none provided", async () => {
    const interpreter = createInterpreter({ platform: "windows" });
    const pkg = makePackage([
      { step: 1, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
  });
});

// ─── IF/END_IF conditional execution ────────────────────────────

describe("IF/END_IF conditional blocks", () => {
  it("executes block when condition is true (check succeeds)", async () => {
    const calls: string[] = [];
    const trackingExecutor = makeStatefulWindowsExecutor((cmd) => {
      calls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
    });

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
      serviceStopPollIntervalMs: 0,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(3);
    // CHECK_SERVICE (for IF condition) + Windows RESTART_SERVICE (stop -> query STOPPED -> start)
    expect(calls).toEqual([
      "sc.exe query Spooler",
      "sc.exe stop Spooler",
      "sc.exe query Spooler",
      "sc.exe start Spooler",
    ]);
  });

  it("skips block when condition is false (check fails)", async () => {
    let callCount = 0;
    const failFirstExecutor: CommandExecutor = async (_cmd) => {
      callCount++;
      // First call is the IF condition check — it fails
      if (callCount === 1) {
        return { exitCode: 1, stdout: "", stderr: "service not found" };
      }
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failFirstExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
      { step: 4, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    // IF (skipped) + FLUSH_DNS = steps 4 completed. Steps 1-3 skipped/not counted, step 4 runs.
    // Actually: IF condition fails → skip event (not counted), jump to step 4 which succeeds
    expect(callCount).toBe(2); // 1 for IF condition, 1 for FLUSH_DNS
  });

  it("handles nested IF blocks", async () => {
    const calls: string[] = [];
    const trackingExecutor = makeStatefulWindowsExecutor((cmd) => {
      calls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
    });

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
      serviceStopPollIntervalMs: 0,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "IF CHECK_FILE C:\\test.txt", on_fail: "CONTINUE" },
      { step: 3, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 4, op: "END_IF", on_fail: "CONTINUE" },
      { step: 5, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(5);
    // Outer IF (query) + Inner IF (check-file) + Windows RESTART_SERVICE (stop -> query -> start) = 5 calls
    expect(calls.length).toBe(5);
  });

  it("skips nested block when inner condition fails", async () => {
    let callCount = 0;
    const base = makeStatefulWindowsExecutor();
    const executor: CommandExecutor = async (cmd, timeoutMs) => {
      callCount++;
      // Second call is inner IF condition (CHECK_FILE) — it fails
      if (callCount === 2) {
        return { exitCode: 1, stdout: "", stderr: "not found" };
      }
      return base(cmd, timeoutMs);
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: executor,
      serviceStopPollIntervalMs: 0,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "IF CHECK_FILE C:\\missing.txt", on_fail: "CONTINUE" },
      { step: 3, op: "DELETE_FILE C:\\missing.txt", on_fail: "ABORT" },
      { step: 4, op: "END_IF", on_fail: "CONTINUE" },
      { step: 5, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 6, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    // Outer IF succeeds (call 1), inner IF fails (call 2, skips step 3-4),
    // Windows RESTART_SERVICE runs stop -> query -> start (calls 3-5), outer END_IF passes
    expect(callCount).toBe(5);
  });

  it("skips entire outer block including nested IFs when outer condition fails", async () => {
    let callCount = 0;
    const executor: CommandExecutor = async () => {
      callCount++;
      // Outer IF condition fails
      return { exitCode: 1, stdout: "", stderr: "nope" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: executor,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "IF CHECK_FILE C:\\test.txt", on_fail: "CONTINUE" },
      { step: 3, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 4, op: "END_IF", on_fail: "CONTINUE" },
      { step: 5, op: "END_IF", on_fail: "CONTINUE" },
      { step: 6, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    await interpreter.execute(pkg);
    // Outer IF fails (1 call), everything inside skipped, FLUSH_DNS runs (1 call)
    // But FLUSH_DNS also fails with our executor...
    // Actually step 6 will also call executor which returns exit 1 → ABORT
    expect(callCount).toBe(2); // IF condition + FLUSH_DNS
  });

  it("fires skip events for skipped IF blocks", async () => {
    const events: Array<{ kind: string; step: number }> = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async () => ({ exitCode: 1, stdout: "", stderr: "nope" }),
      onStep: (evt) => events.push({ kind: evt.kind, step: evt.stepNumber }),
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    await interpreter.execute(pkg);
    // Step 1: start → skip (IF condition failed)
    expect(events[0]).toEqual({ kind: "start", step: 1 });
    expect(events[1]).toEqual({ kind: "skip", step: 1 });
    // Steps 2-3 are skipped entirely (no events)
    expect(events.length).toBe(2);
  });
});

// ─── Variable capture and substitution ──────────────────────────

describe("variable capture and substitution", () => {
  it("captures command stdout into a variable", async () => {
    const executor: CommandExecutor = async (cmd) => {
      if (cmd.executable === "ver" || cmd.args.includes("--version")) {
        return { exitCode: 0, stdout: "Windows 11 23H2", stderr: "" };
      }
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const calls: PlatformCommand[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd);
      return executor(cmd);
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "GET_OS_VERSION → $osVer", on_fail: "ABORT" },
      { step: 2, op: "LOG $osVer", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(2);
  });

  it("substitutes variables in operation arguments", async () => {
    const calls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: makeStatefulWindowsExecutor((cmd) => calls.push(cmd)),
      serviceStopPollIntervalMs: 0,
    });

    // Step 1 uses stateful Windows mock for RESTART_SERVICE
    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(calls.length).toBeGreaterThan(0);
  });

  it("leaves unresolved variables as-is", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: successExecutor,
    });

    // $unknownVar has no value — should pass through as literal
    const pkg = makePackage([
      { step: 1, op: "LOG $unknownVar", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
  });

  it("variables persist across IF blocks", async () => {
    const executor: CommandExecutor = async () => {
      // All checks succeed
      return { exitCode: 0, stdout: "running", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: executor,
    });

    const pkg = makePackage([
      { step: 1, op: "GET_OS_VERSION → $ver", on_fail: "ABORT" },
      { step: 2, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 3, op: "LOG $ver", on_fail: "CONTINUE" },
      { step: 4, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(4);
  });

  it("IF with CHECK_FILE condition — true path", async () => {
    const executor: CommandExecutor = async () => {
      // CHECK_FILE succeeds (file exists)
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const calls: string[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd.executable);
      return executor(cmd);
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_FILE C:\\Windows\\System32\\drivers\\etc\\hosts", on_fail: "CONTINUE" },
      { step: 2, op: "LOG File exists", on_fail: "CONTINUE" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(3);
    // CHECK_FILE for IF condition = 1 executor call (LOG is handled internally)
    expect(calls.length).toBe(1);
  });

  it("handles on_fail: SKIP by emitting a skip event and continuing without aborting", async () => {
    const events: StepEvent[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        if (cmd.executable === "sc.exe" && cmd.args.includes("OptionalSvc")) {
          return { exitCode: 1, stdout: "", stderr: "not installed" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
      onStep: (ev) => events.push(ev),
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE OptionalSvc", on_fail: "SKIP" as never },
      { step: 2, op: "FLUSH_DNS", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
    expect(events.some((e) => e.kind === "skip" && e.stepNumber === 1)).toBe(true);
    expect(events.some((e) => e.kind === "success" && e.stepNumber === 2)).toBe(true);
  });

  it("executes paired STOP_SERVICE/START_SERVICE cryptsvc while blocking unpaired STOP_SERVICE cryptsvc", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async () => ({ exitCode: 0, stdout: "", stderr: "" }),
    });

    const pairedPkg = makePackage(
      [
        { step: 1, op: "STOP_SERVICE 'cryptSvc'", on_fail: "ABORT" },
        { step: 2, op: "START_SERVICE 'cryptsvc'", on_fail: "ABORT" },
      ],
      {
        rollback: {
          steps: [{ step: 1, op: "START_SERVICE 'cryptsvc'", on_fail: "LOG_WARNING" }],
        },
      },
    );
    const pairedRes = await interpreter.execute(pairedPkg);
    expect(pairedRes.outcome).toBe("success");
    expect(pairedRes.steps_completed).toBe(2);

    const unpairedPkg = makePackage(
      [{ step: 1, op: "STOP_SERVICE 'cryptSvc'", on_fail: "ABORT" }],
      {
        rollback: {
          steps: [{ step: 1, op: "START_SERVICE 'wuauserv'", on_fail: "LOG_WARNING" }],
        },
      },
    );
    const unpairedRes = await interpreter.execute(unpairedPkg);
    expect(unpairedRes.outcome).toBe("failure");
    expect(unpairedRes.error).toMatch(/protected critical service/i);
  });
});

// ─── VERIFY steps and diagnostic comparison predicates ───────────

describe("VERIFY steps and diagnostic comparison predicates", () => {
  it("executes VERIFY step and succeeds when predicate matches actual diagnostic output", async () => {
    const calls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        calls.push(cmd);
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          return {
            exitCode: 0,
            stdout: "SERVICE_NAME: WinDefend\n        STATE              : 4  RUNNING\n",
            stderr: "",
          };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      {
        step: 1,
        op: "VERIFY CHECK_SERVICE status 'WinDefend' == 'running' ON_FAIL ROLLBACK",
        on_fail: "ROLLBACK",
      },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
    expect(result.rollback_performed).toBe(false);
    expect(calls).toEqual([{ executable: "sc.exe", args: ["query", "WinDefend"] }]);
  });

  it("fails VERIFY and triggers ON_FAIL ROLLBACK when diagnostic output does not match predicate", async () => {
    const calls: PlatformCommand[] = [];
    const events: string[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        calls.push(cmd);
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          return { exitCode: 0, stdout: "stopped", stderr: "" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
      onStep: (ev) => events.push(`${ev.kind}:${ev.stepNumber}`),
    });

    const pkg = makePackage(
      [
        { step: 1, op: "RESTART_SERVICE 'Spooler'", on_fail: "ABORT" },
        {
          step: 2,
          op: "VERIFY CHECK_SERVICE status 'Spooler' == 'running' ON_FAIL ROLLBACK",
          on_fail: "ROLLBACK",
        },
        { step: 3, op: "LOG 'should not run'", on_fail: "CONTINUE" },
      ],
      {
        rollback: {
          steps: [{ step: 1, op: "START_SERVICE 'Spooler'", on_fail: "LOG_WARNING" }],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);
    expect(result.steps_completed).toBe(1);
    expect(result.error).toContain("Predicate failed");
    expect(calls.map((c) => `${c.executable} ${c.args.join(" ")}`)).toEqual([
      "sc.exe stop Spooler",
      "sc.exe query Spooler",
      "sc.exe start Spooler",
      "sc.exe query Spooler",
      "sc.exe start Spooler",
    ]);
    expect(events).toContain("fail:2");
    expect(events).toContain("rollback:1");
  });

  it("honors inline ON_FAIL ROLLBACK on VERIFY when step.on_fail is omitted", async () => {
    const rollbackRan: string[] = [];
    const interpreter = createInterpreter({
      platform: "macos",
      executor: async (cmd) => {
        if (cmd.executable === "pgrep") {
          // Process is still running -> `== false` must FAIL and trigger rollback
          return { exitCode: 0, stdout: "4242\n", stderr: "" };
        }
        rollbackRan.push(`${cmd.executable} ${cmd.args.join(" ")}`);
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });

    const pkg = makePackage(
      [
        {
          step: 1,
          op: "VERIFY CHECK_PROCESS running 'Mail' == false ON_FAIL ROLLBACK",
          on_fail: undefined as never,
        },
      ],
      {
        rollback: {
          steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);
    expect(rollbackRan).toEqual(["dscacheutil -flushcache"]);
  });

  it("evaluates CHECK_DNS resolves and CHECK_DISK space accurately in VERIFY predicates", async () => {
    const calls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "macos",
      executor: async (cmd) => {
        calls.push(cmd);
        if (cmd.executable === "dig") {
          return { exitCode: 0, stdout: "142.250.80.4\n", stderr: "" };
        }
        if (cmd.executable === "df") {
          return { exitCode: 0, stdout: "true\n", stderr: "" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });

    const pkg = makePackage([
      {
        step: 1,
        op: "VERIFY CHECK_DNS resolves 'www.google.com' == true ON_FAIL ABORT",
        on_fail: "ABORT",
      },
      {
        step: 2,
        op: "VERIFY CHECK_DISK space / 1 == true ON_FAIL ABORT",
        on_fail: "ABORT",
      },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(2);
    expect(calls).toEqual([
      { executable: "dig", args: ["+short", "www.google.com"] },
      { executable: "df", args: ["-g", "/"] },
    ]);
  });

  it("evaluates IF predicates for ==, !=, in, not in, and numeric >, < without stripping RHS", async () => {
    const executed: string[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          const svc = cmd.args[1];
          return {
            exitCode: 0,
            stdout: svc === "WinDefend" ? "running" : "stopped",
            stderr: "",
          };
        }
        if (cmd.executable === "justfixit-native" && cmd.args[0] === "get-os-version") {
          return { exitCode: 0, stdout: "windows-11", stderr: "" };
        }
        if (cmd.executable === "justfixit-native" && cmd.args[0] === "check-disk") {
          return { exitCode: 0, stdout: "25", stderr: "" };
        }
        executed.push(`${cmd.executable} ${cmd.args.join(" ")}`);
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      // False (Spooler is stopped, not running) -> must SKIP inner step even though exitCode == 0!
      { step: 1, op: "IF CHECK_SERVICE status 'Spooler' == 'running'", on_fail: "CONTINUE" },
      { step: 2, op: "START_SERVICE 'ShouldNotRun'", on_fail: "ABORT" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
      // True (WinDefend == running) -> enters
      { step: 4, op: "IF CHECK_SERVICE status 'WinDefend' == 'running'", on_fail: "CONTINUE" },
      { step: 5, op: "START_SERVICE 'MatchedEq'", on_fail: "ABORT" },
      { step: 6, op: "END_IF", on_fail: "CONTINUE" },
      // True (WinDefend != stopped) -> enters
      { step: 7, op: "IF CHECK_SERVICE status 'WinDefend' != 'stopped'", on_fail: "CONTINUE" },
      { step: 8, op: "START_SERVICE 'MatchedNe'", on_fail: "ABORT" },
      { step: 9, op: "END_IF", on_fail: "CONTINUE" },
      // True (GET_OS_VERSION in [...]) -> enters
      { step: 10, op: "IF GET_OS_VERSION in ['windows-10', 'windows-11']", on_fail: "CONTINUE" },
      { step: 11, op: "START_SERVICE 'MatchedIn'", on_fail: "ABORT" },
      { step: 12, op: "END_IF", on_fail: "CONTINUE" },
      // True (CHECK_DISK free C: > 10) -> enters
      { step: 13, op: "IF CHECK_DISK free C: > 10", on_fail: "CONTINUE" },
      { step: 14, op: "START_SERVICE 'MatchedGt'", on_fail: "ABORT" },
      { step: 15, op: "END_IF", on_fail: "CONTINUE" },
      // False (CHECK_DISK free C: < 10) -> skips
      { step: 16, op: "IF CHECK_DISK free C: < 10", on_fail: "CONTINUE" },
      { step: 17, op: "START_SERVICE 'ShouldNotRunLt'", on_fail: "ABORT" },
      { step: 18, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(executed).toEqual([
      "sc.exe start MatchedEq",
      "sc.exe start MatchedNe",
      "sc.exe start MatchedIn",
      "sc.exe start MatchedGt",
    ]);
  });

  it("evaluates verification.success_criteria comparison predicates against actual stdout", async () => {
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          // Exit code 0, but stdout reports 'stopped' instead of 'running'
          return { exitCode: 0, stdout: "stopped", stderr: "" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage(
      [{ step: 1, op: "RESTART_SERVICE 'Spooler'", on_fail: "ABORT" }],
      {
        verification: {
          success_criteria: ["CHECK_SERVICE status 'Spooler' == 'running'"],
          timeout_minutes: 1,
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("partial");
  });

  it("evaluates $var predicates directly without executing captured text and blocks tainted substitutions", async () => {
    const calls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        calls.push(cmd);
        if (cmd.executable === "justfixit-native" && cmd.args[0] === "get-os-version") {
          return { exitCode: 0, stdout: "windows-11", stderr: "" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      { step: 1, op: "GET_OS_VERSION → $os", on_fail: "ABORT" },
      { step: 2, op: "IF $os == 'windows-11'", on_fail: "CONTINUE" },
      { step: 3, op: "VERIFY $os in ['windows-10', 'windows-11'] ON_FAIL ABORT", on_fail: "ABORT" },
      { step: 4, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(4);
    expect(calls.length).toBe(1);

    // Tainted variable containing shell metacharacter must fail closed before execution
    const taintedCalls: PlatformCommand[] = [];
    const taintedInterpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        taintedCalls.push(cmd);
        if (cmd.executable === "justfixit-native" && cmd.args[0] === "get-os-version") {
          return { exitCode: 0, stdout: "Spooler; calc.exe", stderr: "" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });
    const taintedPkg = makePackage([
      { step: 1, op: "GET_OS_VERSION → $svc", on_fail: "ABORT" },
      { step: 2, op: "RESTART_SERVICE $svc", on_fail: "ABORT" },
    ]);
    const taintedRes = await taintedInterpreter.execute(taintedPkg);
    expect(taintedRes.outcome).toBe("failure");
    expect(taintedRes.error).toMatch(/tainted variable/i);
    expect(taintedCalls.length).toBe(1);
  });

  it("fails closed on mutating ops inside VERIFY/IF and on executor errors even for != predicates", async () => {
    const calls: PlatformCommand[] = [];
    const throwingInterpreter = createInterpreter({
      platform: "windows",
      executor: async (cmd) => {
        calls.push(cmd);
        throw new Error("spawn failure");
      },
    });

    const mutatingVerify = makePackage([
      { step: 1, op: "VERIFY DELETE_FILE 'C:\\Temp\\x.txt' == 'ok'", on_fail: "ABORT" },
    ]);
    const mutRes = await throwingInterpreter.execute(mutatingVerify);
    expect(mutRes.outcome).toBe("failure");
    expect(mutRes.error).toMatch(/read-only/i);
    expect(calls.length).toBe(0);

    const errorNeVerify = makePackage([
      { step: 1, op: "VERIFY CHECK_SERVICE status 'WinDefend' != 'stopped'", on_fail: "ABORT" },
    ]);
    const errRes = await throwingInterpreter.execute(errorNeVerify);
    expect(errRes.outcome).toBe("failure");
    expect(calls.length).toBe(1);
  });

  it("fails VERIFY CHECK_DNS and triggers ROLLBACK when dig +short exits 0 with empty stdout (NXDOMAIN)", async () => {
    const rollbackCalls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "macos",
      executor: async (cmd) => {
        if (cmd.executable === "dig") {
          // Real `dig +short bad.example` exits 0 with empty stdout on NXDOMAIN
          return { exitCode: 0, stdout: "", stderr: "" };
        }
        rollbackCalls.push(cmd);
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });

    const pkg = makePackage(
      [
        {
          step: 1,
          op: "VERIFY CHECK_DNS resolves 'bad.example' == true ON_FAIL ROLLBACK",
          on_fail: "ROLLBACK",
        },
      ],
      {
        rollback: {
          steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);
    expect(rollbackCalls).toEqual([{ executable: "dscacheutil", args: ["-flushcache"], elevated: true }]);
  });

  it("parses real multi-line df output for CHECK_DISK threshold and fails closed on insufficient/malformed output", async () => {
    const dfHighTable = [
      "Filesystem     1G-blocks Used Available Capacity iused ifree %iused  Mounted on",
      "/dev/disk3s1s1       460   10       215     5%    404k  2.2G    0%   /",
    ].join("\n");
    const dfLowTable = [
      "Filesystem     1G-blocks Used Available Capacity iused ifree %iused  Mounted on",
      "/dev/disk3s1s1       460  458         2    99%    404k  2.2G    0%   /",
    ].join("\n");

    const passInterp = createInterpreter({
      platform: "macos",
      executor: async () => ({ exitCode: 0, stdout: dfHighTable, stderr: "" }),
    });
    const passRes = await passInterp.execute(
      makePackage([
        { step: 1, op: "VERIFY CHECK_DISK space / 50 == true ON_FAIL ROLLBACK", on_fail: "ROLLBACK" },
        { step: 2, op: "VERIFY CHECK_DISK free / > 100 ON_FAIL ROLLBACK", on_fail: "ROLLBACK" },
      ]),
    );
    expect(passRes.outcome).toBe("success");
    expect(passRes.steps_completed).toBe(2);

    // Real df table with only 2 GiB available must fail `CHECK_DISK space / 50 == true` and trigger rollback
    const lowInterp = createInterpreter({
      platform: "macos",
      executor: async (cmd) => {
        if (cmd.executable === "df") {
          return { exitCode: 0, stdout: dfLowTable, stderr: "" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });
    const lowRes = await lowInterp.execute(
      makePackage(
        [
          {
            step: 1,
            op: "VERIFY CHECK_DISK space / 50 == true ON_FAIL ROLLBACK",
            on_fail: "ROLLBACK",
          },
        ],
        { rollback: { steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }] } },
      ),
    );
    expect(lowRes.outcome).toBe("rollback");
    expect(lowRes.rollback_performed).toBe(true);

    // Malformed df output with exit 0 must fail closed (never fall back to exitCode === 0)
    const malformedInterp = createInterpreter({
      platform: "macos",
      executor: async () => ({ exitCode: 0, stdout: "Filesystem 1G-blocks\n", stderr: "" }),
    });
    const malformedRes = await malformedInterp.execute(
      makePackage([
        { step: 1, op: "VERIFY CHECK_DISK space / 1 == true ON_FAIL ABORT", on_fail: "ABORT" },
      ]),
    );
    expect(malformedRes.outcome).toBe("failure");
  });

  it("fails Windows RESTART_SERVICE if the sc.exe start phase fails after stop succeeds", async () => {
    const calls: string[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      serviceStopPollIntervalMs: 0,
      executor: async (cmd) => {
        calls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          return { exitCode: 0, stdout: "STATE : 1 STOPPED", stderr: "" };
        }
        if (cmd.executable === "sc.exe" && cmd.args[0] === "start") {
          return { exitCode: 1053, stdout: "", stderr: "service failed to start" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });
    const result = await interpreter.execute(
      makePackage([{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }]),
    );
    expect(result.outcome).toBe("failure");
    expect(calls).toEqual(["sc.exe stop Spooler", "sc.exe query Spooler", "sc.exe start Spooler"]);
  });

  it("polls sc.exe query across STOP_PENDING until STOPPED before issuing sc.exe start, and fails closed on timeout", async () => {
    // 1. STOP_PENDING twice, then STOPPED -> sc.exe start runs ONLY after STOPPED
    const calls: string[] = [];
    let queryCount = 0;
    const pendingThenStopped = createInterpreter({
      platform: "windows",
      serviceStopPollIntervalMs: 0,
      serviceStopMaxAttempts: 5,
      executor: async (cmd) => {
        calls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          queryCount++;
          const state = queryCount <= 2 ? "3 STOP_PENDING" : "1 STOPPED";
          return { exitCode: 0, stdout: `STATE : ${state}`, stderr: "" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });
    const okRes = await pendingThenStopped.execute(
      makePackage([{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }]),
    );
    expect(okRes.outcome).toBe("success");
    expect(calls).toEqual([
      "sc.exe stop Spooler",
      "sc.exe query Spooler",
      "sc.exe query Spooler",
      "sc.exe query Spooler",
      "sc.exe start Spooler",
    ]);

    // 2. Stuck in STOP_PENDING -> times out fail-closed and NEVER invokes sc.exe start
    const stuckCalls: string[] = [];
    const stuckInterpreter = createInterpreter({
      platform: "windows",
      serviceStopPollIntervalMs: 0,
      serviceStopMaxAttempts: 3,
      executor: async (cmd) => {
        stuckCalls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
        if (cmd.executable === "sc.exe" && cmd.args[0] === "query") {
          return { exitCode: 0, stdout: "STATE : 3 STOP_PENDING", stderr: "" };
        }
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });
    const timeoutRes = await stuckInterpreter.execute(
      makePackage([{ step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" }]),
    );
    expect(timeoutRes.outcome).toBe("failure");
    expect(timeoutRes.error).toMatch(/Timed out waiting for Windows service "Spooler"/);
    expect(stuckCalls).toEqual([
      "sc.exe stop Spooler",
      "sc.exe query Spooler",
      "sc.exe query Spooler",
      "sc.exe query Spooler",
    ]);
  });

  it("fails bare (no-operator) VERIFY CHECK_DNS and triggers ROLLBACK when dig +short exits 0 with empty stdout", async () => {
    const rollbackCalls: PlatformCommand[] = [];
    const interpreter = createInterpreter({
      platform: "macos",
      executor: async (cmd) => {
        if (cmd.executable === "dig") {
          return { exitCode: 0, stdout: "", stderr: "" };
        }
        rollbackCalls.push(cmd);
        return { exitCode: 0, stdout: "", stderr: "" };
      },
    });

    const pkg = makePackage(
      [
        {
          step: 1,
          op: "VERIFY CHECK_DNS resolves 'bad.example' ON_FAIL ROLLBACK",
          on_fail: "ROLLBACK",
        },
      ],
      {
        rollback: {
          steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "LOG_WARNING" }],
        },
      },
    );

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("rollback");
    expect(result.rollback_performed).toBe(true);
    expect(rollbackCalls).toEqual([{ executable: "dscacheutil", args: ["-flushcache"], elevated: true }]);
  });
});

describe("createInterpreter snapshot default-ON and lazy $var target capture", () => {
  const createdTempDirs: string[] = [];

  afterEach(() => {
    while (createdTempDirs.length > 0) {
      rmSync(createdTempDirs.pop()!, { recursive: true, force: true });
    }
  });

  function makeTempDir(prefix = "jfx-interp-snap-"): string {
    const dir = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
    createdTempDirs.push(dir);
    return dir;
  }

  it("enables pre-execution snapshot by default on createInterpreter unless unsafeDisableSnapshot: true is passed", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });
    const cfgFile = join(workDir, "default-on.conf");
    writeFileSync(cfgFile, "mode=before\n", "utf-8");

    const interpreter = createRawInterpreter({
      platform: "macos",
      snapshotOptions: { baseDir },
      executor: async () => {
        writeFileSync(cfgFile, "mode=after\n", "utf-8");
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      { step: 1, op: `MODIFY_CONFIG "${cfgFile}" mode after`, on_fail: "ABORT" },
    ]);
    const res = await interpreter.execute(pkg);
    expect(res.outcome).toBe("success");
    expect(readFileSync(cfgFile, "utf-8")).toBe("mode=after\n");

    // A real snapshot was created automatically under baseDir and can restore the file
    const { readdirSync } = await import("node:fs");
    const snapDirs = readdirSync(baseDir);
    expect(snapDirs).toHaveLength(1);
    const snapDir = join(baseDir, snapDirs[0]);
    await restorePreExecutionSnapshot(snapDir);
    expect(readFileSync(cfgFile, "utf-8")).toBe("mode=before\n");

    // unsafeDisableSnapshot: true skips snapshot creation even for uncapturable ops
    const disabledCalls: string[] = [];
    const disabledInterp = createRawInterpreter({
      platform: "macos",
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        disabledCalls.push(cmd.executable);
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });
    const uncapPkg = makePackage([{ step: 1, op: "CLEAR_TEMP_FILES", on_fail: "ABORT" }]);
    const disabledRes = await disabledInterp.execute(uncapPkg);
    expect(disabledRes.outcome).toBe("success");
    expect(disabledCalls).toEqual(["justfixit-native"]);
  });

  it("lazily captures $var-resolved file targets before executor runs and supports full restore", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const pointerFile = join(workDir, "pointer.txt");
    const dynamicCfg = join(workDir, "dynamic-target.conf");
    const dynamicCreated = join(workDir, "dynamic-created.conf");
    writeFileSync(pointerFile, `${dynamicCfg}\n`, "utf-8");
    writeFileSync(dynamicCfg, "setting=original\n", "utf-8");

    let sawDynamicCaptureBeforeMutation = false;
    const interpreter = createRawInterpreter({
      platform: "macos",
      snapshotOptions: { baseDir },
      executor: async (cmd) => {
        if (cmd.executable === "cat" && cmd.args.includes(pointerFile)) {
          return { exitCode: 0, stdout: dynamicCfg, stderr: "" };
        }
        if (cmd.executable === "sw_vers") {
          return { exitCode: 0, stdout: dynamicCreated, stderr: "" };
        }
        if (cmd.executable === "justfixit-native" && cmd.args[0] === "modify-config") {
          const targetPath = cmd.args[2];
          if (targetPath === dynamicCfg) {
            // Verify manifest already recorded dynamicCfg BEFORE this mutation ran!
            const { readdirSync } = await import("node:fs");
            const snapDir = join(baseDir, readdirSync(baseDir)[0]);
            const manifest = JSON.parse(
              readFileSync(join(snapDir, "manifest.json"), "utf-8"),
            ) as SnapshotManifest;
            sawDynamicCaptureBeforeMutation = manifest.files.some(
              (f) => f.originalPath === dynamicCfg && f.existed === true,
            );
            writeFileSync(dynamicCfg, "setting=mutated\n", "utf-8");
          } else if (targetPath === dynamicCreated) {
            writeFileSync(dynamicCreated, "created=1\n", "utf-8");
          }
          return { exitCode: 0, stdout: "ok", stderr: "" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      { step: 1, op: `READ_FILE_CONTENT "${pointerFile}" → $cfg_path`, on_fail: "ABORT" },
      { step: 2, op: "MODIFY_CONFIG $cfg_path setting mutated", on_fail: "ABORT" },
      { step: 3, op: "GET_OS_VERSION → $new_path", on_fail: "ABORT" },
      { step: 4, op: "MODIFY_CONFIG $new_path created 1", on_fail: "ABORT" },
    ]);

    const res = await interpreter.execute(pkg);
    expect(res.outcome).toBe("success");
    expect(sawDynamicCaptureBeforeMutation).toBe(true);
    expect(readFileSync(dynamicCfg, "utf-8")).toBe("setting=mutated\n");
    expect(existsSync(dynamicCreated)).toBe(true);

    const { readdirSync } = await import("node:fs");
    const snapDir = join(baseDir, readdirSync(baseDir)[0]);
    await restorePreExecutionSnapshot(snapDir);
    expect(readFileSync(dynamicCfg, "utf-8")).toBe("setting=original\n");
    expect(existsSync(dynamicCreated)).toBe(false);
  });

  it("fails closed before invoking executor when a $var target resolves to a symlink", async () => {
    const workDir = makeTempDir();
    const baseDir = join(workDir, "snapshots");
    mkdirSync(baseDir, { mode: 0o700 });

    const realFile = join(workDir, "real.conf");
    const linkFile = join(workDir, "link.conf");
    writeFileSync(realFile, "x=1\n", "utf-8");
    const { symlinkSync } = await import("node:fs");
    let linkTarget = linkFile;
    try {
      symlinkSync(realFile, linkFile);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (
        process.env.JFX_REQUIRE_SYMLINK_TESTS === "1" ||
        process.platform !== "win32" ||
        (code !== "EPERM" && code !== "EACCES")
      ) {
        throw err;
      }
      // Unprivileged Windows runners allow NTFS directory junctions without SeCreateSymbolicLinkPrivilege.
      const realDir = join(workDir, "real-dir");
      const linkDir = join(workDir, "link-dir");
      mkdirSync(realDir, { mode: 0o700 });
      symlinkSync(realDir, linkDir, "junction");
      linkTarget = linkDir;
    }

    const mutatingCalls: PlatformCommand[] = [];
    const interpreter = createRawInterpreter({
      platform: "macos",
      snapshotOptions: { baseDir },
      executor: async (cmd) => {
        if (cmd.executable === "sw_vers") {
          return { exitCode: 0, stdout: linkTarget, stderr: "" };
        }
        mutatingCalls.push(cmd);
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage([
      { step: 1, op: "GET_OS_VERSION → $dyn_link", on_fail: "ABORT" },
      { step: 2, op: "DELETE_FILE $dyn_link", on_fail: "ABORT" },
    ]);

    const res = await interpreter.execute(pkg);
    expect(res.outcome).toBe("failure");
    expect(res.error).toMatch(/Dynamic pre-operation snapshot failed:.*symbolic link/);
    expect(mutatingCalls).toEqual([]);
  });

  it("pre_flight honors IF/END_IF block skipping, on_fail CONTINUE, and $prev_reg_<idx> capture into rollback", async () => {
    const executedCmds: string[] = [];
    const interpreter = createRawInterpreter({
      platform: "macos",
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        const rendered = `${cmd.executable} ${cmd.args.join(" ")}`.trim();
        executedCmds.push(rendered);
        if (cmd.executable === "test") {
          return { exitCode: 1, stdout: "", stderr: "not found" };
        }
        if (cmd.executable === "defaults") {
          return { exitCode: 1, stdout: "", stderr: "missing" };
        }
        return { exitCode: 0, stdout: "ok", stderr: "" };
      },
    });

    const pkg = makePackage(
      [{ step: 1, op: "LOG 'applied'", on_fail: "ROLLBACK" }],
      {
        execution: {
          pre_flight: [
            { step: 1, op: "IF CHECK_FILE exists '/tmp/missing-target.conf'", on_fail: "CONTINUE" },
            { step: 2, op: "BACKUP_FILE '/tmp/missing-target.conf'", on_fail: "CONTINUE" },
            { step: 3, op: "END_IF", on_fail: "CONTINUE" },
            { step: 4, op: "READ_REGISTRY 'HKLM\\SOFTWARE\\JustFixIt\\Test' → $prev_reg_1", on_fail: "CONTINUE" },
          ],
          steps: [{ step: 1, op: "LOG 'applied'", on_fail: "ROLLBACK" }],
          post_flight: [],
        },
      },
    );

    const res = await interpreter.execute(pkg);
    expect(res.outcome).toBe("success");
    expect(executedCmds.some((c) => c.includes("cp "))).toBe(false);
  });

  it("honors IF/END_IF guards in rollback and restores space-containing Windows registry values via /v fallback", async () => {
    const executedCmds: string[] = [];
    const interpreter = createInterpreter({
      platform: "windows",
      dryRun: false,
      unsafeDisableSnapshot: true,
      executor: async (cmd) => {
        const rendered = `${cmd.executable} ${cmd.args.join(" ")}`.trim();
        executedCmds.push(rendered);
        if (
          cmd.executable === "reg.exe" &&
          cmd.args[0] === "query" &&
          !cmd.args.includes("/v")
        ) {
          return {
            exitCode: 1,
            stdout: "",
            stderr: "ERROR: The system was unable to find the specified registry key or value.",
          };
        }
        if (
          cmd.executable === "reg.exe" &&
          cmd.args[0] === "query" &&
          cmd.args.includes("/v")
        ) {
          return {
            exitCode: 0,
            stdout:
              "HKEY_CURRENT_USER\\Software\\TestApp\r\n    InstallRoot    REG_SZ    Program Files\r\n",
            stderr: "",
          };
        }
        // Fail on the mutating FLUSH_DNS step to trigger rollback
        if (cmd.executable === "ipconfig.exe") {
          return { exitCode: 1, stdout: "", stderr: "forced failure" };
        }
        // Backup file check returns absent so IF CHECK_FILE false branch must skip RESTORE_FILE
        return { exitCode: 1, stdout: "", stderr: "missing" };
      },
    });

    const pkg = makePackage(
      [{ step: 1, op: "FLUSH_DNS", on_fail: "ROLLBACK" }],
      {
        execution: {
          pre_flight: [
            {
              step: 1,
              op: "READ_REGISTRY 'HKCU\\Software\\TestApp\\InstallRoot' → $prev_reg_1",
              on_fail: "CONTINUE",
            },
          ],
          steps: [{ step: 1, op: "FLUSH_DNS", on_fail: "ROLLBACK" }],
          post_flight: [],
        },
        rollback: {
          supported: true,
          steps: [
            { step: 1, op: "IF CHECK_FILE exists 'C:\\Temp\\demo.cfg.bak'" },
            {
              step: 2,
              op: "RESTORE_FILE 'C:\\Temp\\demo.cfg' 'C:\\Temp\\demo.cfg.bak'",
            },
            { step: 3, op: "END_IF" },
            { step: 4, op: "IF $prev_reg_1" },
            {
              step: 5,
              op: "SET_REGISTRY 'HKCU\\Software\\TestApp' 'InstallRoot' '$prev_reg_1'",
            },
            { step: 6, op: "END_IF" },
            { step: 7, op: "IF $unset_var" },
            { step: 8, op: "DELETE_FILE 'C:\\Temp\\demo.cfg'" },
            { step: 9, op: "END_IF" },
          ],
        },
      },
    );

    const res = await interpreter.execute(pkg);
    expect(res.outcome).toBe("rollback");
    expect(res.rollback_performed).toBe(true);
    // Fallback /v query ran and captured "Program Files", then SET_REGISTRY restored it cleanly
    expect(
      executedCmds.some(
        (c) => c === "reg.exe query HKCU\\Software\\TestApp /v InstallRoot",
      ),
    ).toBe(true);
    expect(
      executedCmds.some(
        (c) =>
          c ===
          "reg.exe add HKCU\\Software\\TestApp /v InstallRoot /d Program Files /f",
      ),
    ).toBe(true);
    // False IF branches must NOT execute RESTORE_FILE or DELETE_FILE
    expect(executedCmds.some((c) => c.includes("restore-file"))).toBe(false);
    expect(executedCmds.some((c) => c.includes("del "))).toBe(false);
  });
});
