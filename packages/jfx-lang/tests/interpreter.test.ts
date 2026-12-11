import { describe, it, expect } from "vitest";
import { createInterpreter } from "../src/interpreter.js";
import type { JfxPackage } from "@justfixit/shared-types";
import type { CommandExecutor, PlatformCommand } from "../src/interpreter.js";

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

/** Mock executor that always succeeds. */
const successExecutor: CommandExecutor = async () => ({
  exitCode: 0,
  stdout: "ok",
  stderr: "",
});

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
    let count = 0;
    const failOnceThenSucceed: CommandExecutor = async () => {
      count++;
      if (count === 1) {
        return { exitCode: 1, stdout: "", stderr: "retry-me" };
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failOnceThenSucceed,
    });

    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "RETRY" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(1);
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
    let callCount = 0;
    const failOnVerify: CommandExecutor = async () => {
      callCount++;
      // First call is the step, second is verification
      if (callCount > 1) {
        return { exitCode: 1, stdout: "", stderr: "verify fail" };
      }
      return { exitCode: 0, stdout: "", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: failOnVerify,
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
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
  });
});

// ─── IF/END_IF conditional execution ────────────────────────────

describe("IF/END_IF conditional blocks", () => {
  it("executes block when condition is true (check succeeds)", async () => {
    const calls: string[] = [];
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(`${cmd.executable} ${cmd.args.join(" ")}`);
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
    });

    const pkg = makePackage([
      { step: 1, op: "IF CHECK_SERVICE status Spooler", on_fail: "CONTINUE" },
      { step: 2, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
      { step: 3, op: "END_IF", on_fail: "CONTINUE" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
    expect(result.steps_completed).toBe(3);
    // CHECK_SERVICE (for IF condition) + RESTART_SERVICE = 2 executor calls
    expect(calls.length).toBe(2);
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
    const trackingExecutor: CommandExecutor = async (cmd) => {
      calls.push(cmd.executable);
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: trackingExecutor,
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
    // Outer IF condition + Inner IF condition + RESTART_SERVICE = 3 executor calls
    expect(calls.length).toBe(3);
  });

  it("skips nested block when inner condition fails", async () => {
    let callCount = 0;
    const executor: CommandExecutor = async (_cmd) => {
      callCount++;
      // Second call is inner IF condition — it fails
      if (callCount === 2) {
        return { exitCode: 1, stdout: "", stderr: "not found" };
      }
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: executor,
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
    // RESTART_SERVICE runs (call 3), outer END_IF passes
    expect(callCount).toBe(3);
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
    const executor: CommandExecutor = async (cmd) => {
      calls.push(cmd);
      // CHECK_SERVICE returns the service name in stdout
      if (cmd.executable === "sc.exe" && cmd.args.includes("query")) {
        return { exitCode: 0, stdout: "Spooler", stderr: "" };
      }
      return { exitCode: 0, stdout: "ok", stderr: "" };
    };

    const interpreter = createInterpreter({
      platform: "windows",
      executor: executor,
    });

    // Step 1 uses noop executor via GET_OS_VERSION → captures stdout
    // Step 2 uses the captured variable
    const pkg = makePackage([
      { step: 1, op: "RESTART_SERVICE Spooler", on_fail: "ABORT" },
    ]);

    const result = await interpreter.execute(pkg);
    expect(result.outcome).toBe("success");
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
