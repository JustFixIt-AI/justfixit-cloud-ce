/**
 * Deterministic unit tests for `src/predicate.ts` — condition and verification
 * predicate parsing, diagnostic output normalization, and fail-closed evaluation.
 */

import { describe, it, expect } from "vitest";
import {
  evaluatePredicateComparison,
  normalizeDiagnosticValue,
  parseConditionPredicate,
  parseDfAvailableGb,
} from "../src/predicate.js";

describe("parseConditionPredicate", () => {
  it("parses equality and inequality predicates with quoted and unquoted RHS", () => {
    const eqQuoted = parseConditionPredicate("CHECK_SERVICE status 'WinDefend' == 'running'");
    expect(eqQuoted.ok).toBe(true);
    if (eqQuoted.ok) {
      expect(eqQuoted.predicate).toEqual({
        lhs: "CHECK_SERVICE status 'WinDefend'",
        operator: "==",
        scalarRhs: "running",
        rhsQuoted: true,
      });
    }

    const eqUnquoted = parseConditionPredicate("CHECK_SERVICE status 'com.apple.bluetoothd' == running");
    expect(eqUnquoted.ok).toBe(true);
    if (eqUnquoted.ok) {
      expect(eqUnquoted.predicate).toEqual({
        lhs: "CHECK_SERVICE status 'com.apple.bluetoothd'",
        operator: "==",
        scalarRhs: "running",
        rhsQuoted: false,
      });
    }

    const ne = parseConditionPredicate("CHECK_SERVICE status 'Spooler' != 'stopped'");
    expect(ne.ok).toBe(true);
    if (ne.ok) {
      expect(ne.predicate.operator).toBe("!=");
      expect(ne.predicate.scalarRhs).toBe("stopped");
    }

    const compactVar = parseConditionPredicate("$status==running");
    expect(compactVar.ok).toBe(true);
    if (compactVar.ok) {
      expect(compactVar.predicate.lhs).toBe("$status");
      expect(compactVar.predicate.operator).toBe("==");
      expect(compactVar.predicate.scalarRhs).toBe("running");
    }
  });

  it("parses in and not in list predicates (case-insensitive and quote-aware)", () => {
    const inPred = parseConditionPredicate("GET_OS_VERSION in ['macos-14', 'macos-15']");
    expect(inPred.ok).toBe(true);
    if (inPred.ok) {
      expect(inPred.predicate.lhs).toBe("GET_OS_VERSION");
      expect(inPred.predicate.operator).toBe("in");
      expect(inPred.predicate.listRhs).toEqual(["macos-14", "macos-15"]);
    }

    const notInPred = parseConditionPredicate(
      "CHECK_SERVICE status 'Spooler' NOT IN ['stopped', 'failed, critical']",
    );
    expect(notInPred.ok).toBe(true);
    if (notInPred.ok) {
      expect(notInPred.predicate.operator).toBe("not in");
      expect(notInPred.predicate.listRhs).toEqual(["stopped", "failed, critical"]);
    }
  });

  it("parses numeric comparison operators strictly", () => {
    for (const [expr, op, num] of [
      ["CHECK_DISK free / > 5", ">", 5],
      ["CHECK_DISK free / >= 10.5", ">=", 10.5],
      ["$usage < 90", "<", 90],
      ["$delta <= -2.5", "<=", -2.5],
      ["$count>=10", ">=", 10],
    ] as const) {
      const res = parseConditionPredicate(expr);
      expect(res.ok, expr).toBe(true);
      if (res.ok) {
        expect(res.predicate.operator).toBe(op);
        expect(res.predicate.numericRhs).toBe(num);
      }
    }
  });

  it("rejects unsafe, chained, non-numeric, or malformed predicates fail-closed", () => {
    const invalid = [
      "",
      "   ",
      "CHECK_SERVICE status 'WinDefend' == ",
      "CHECK_SERVICE status 'WinDefend' == running THEN DELETE_FILE '/etc/passwd'",
      "CHECK_DNS example.com == $(id)",
      "CHECK_SERVICE status 'unterminated == 'running'",
      "GET_OS_VERSION in []",
      "GET_OS_VERSION in ['ok', $(whoami)]",
      "CHECK_DISK free / > /etc/passwd",
      "CHECK_DISK free / >= NaN",
      "CHECK_DISK free / < Infinity",
      "CHECK_DISK free / <= 5; rm -rf /",
      " == 'running'",
    ];
    for (const expr of invalid) {
      expect(parseConditionPredicate(expr).ok, `expected rejection for: ${expr}`).toBe(false);
    }
  });
});

describe("normalizeDiagnosticValue", () => {
  it("normalizes Windows sc.exe, Linux systemctl, and macOS launchctl service states", () => {
    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 0,
        stdout: "SERVICE_NAME: WinDefend\n        STATE              : 4  RUNNING\n",
        stderr: "",
      }),
    ).toBe("running");

    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 0,
        stdout: "STATE : 1 STOPPED",
        stderr: "",
      }),
    ).toBe("stopped");

    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 0,
        stdout: "active\n",
        stderr: "",
      }),
    ).toBe("running");

    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 3,
        stdout: "inactive\n",
        stderr: "",
      }),
    ).toBe("stopped");

    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 0,
        stdout: '{\n\t"Label" = "com.apple.bluetoothd";\n\t"PID" = 512;\n};',
        stderr: "",
      }),
    ).toBe("running");

    expect(
      normalizeDiagnosticValue("CHECK_SERVICE", {
        exitCode: 0,
        stdout: '{\n\t"Label" = "com.apple.bluetoothd";\n};',
        stderr: "",
      }),
    ).toBe("stopped");
  });

  it("normalizes empty-stdout CHECK_FILE and CHECK_NETWORK exit codes", () => {
    expect(normalizeDiagnosticValue("CHECK_FILE", { exitCode: 0, stdout: "", stderr: "" })).toBe(
      "exists",
    );
    expect(normalizeDiagnosticValue("CHECK_FILE", { exitCode: 1, stdout: "", stderr: "" })).toBe(
      "missing",
    );
    expect(normalizeDiagnosticValue("CHECK_NETWORK", { exitCode: 0, stdout: "", stderr: "" })).toBe(
      "connected",
    );
    expect(normalizeDiagnosticValue("CHECK_NETWORK", { exitCode: 1, stdout: "", stderr: "" })).toBe(
      "disconnected",
    );
  });
});

describe("evaluatePredicateComparison", () => {
  it("evaluates boolean predicates using stdout tokens, Windows tasklist text, and exit code", () => {
    const eqTrue = parseConditionPredicate("CHECK_PROCESS running 'coreaudiod' == true");
    const eqFalse = parseConditionPredicate("CHECK_PROCESS running 'Mail' == false");
    expect(eqTrue.ok && eqFalse.ok).toBe(true);
    if (!eqTrue.ok || !eqFalse.ok) return;

    expect(
      evaluatePredicateComparison(
        "CHECK_PROCESS",
        { value: "412", hasValue: true, exitCode: 0 },
        eqTrue.predicate,
      ),
    ).toBe(true);
    expect(
      evaluatePredicateComparison(
        "CHECK_PROCESS",
        { value: "INFO: No tasks are running which match the specified criteria.", hasValue: true, exitCode: 0 },
        eqTrue.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_PROCESS",
        { value: "", hasValue: true, exitCode: 1 },
        eqFalse.predicate,
      ),
    ).toBe(true);
    expect(
      evaluatePredicateComparison(
        "CHECK_PROCESS",
        { value: "9812", hasValue: true, exitCode: 0 },
        eqFalse.predicate,
      ),
    ).toBe(false);
  });

  it("fails closed on empty/missing values for !=, not in, and numeric comparisons", () => {
    const ne = parseConditionPredicate("CHECK_SERVICE status 'WinDefend' != 'stopped'");
    const notIn = parseConditionPredicate("GET_OS_VERSION not in ['windows-7']");
    const lt = parseConditionPredicate("CHECK_DISK free / < 10");
    const varNe = parseConditionPredicate("$missing != 'stopped'");
    expect(ne.ok && notIn.ok && lt.ok && varNe.ok).toBe(true);
    if (!ne.ok || !notIn.ok || !lt.ok || !varNe.ok) return;

    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "", hasValue: true, exitCode: 1 },
        ne.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "GET_OS_VERSION",
        { value: "", hasValue: true, exitCode: 1 },
        notIn.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "", hasValue: true, exitCode: 0 },
        lt.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "not-a-number", hasValue: true, exitCode: 0 },
        lt.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(null, { value: "", hasValue: false }, varNe.predicate),
    ).toBe(false);
  });

  it("normalizes CHECK_DNS fail-closed (dig +short empty stdout, NXDOMAIN, SERVFAIL, nslookup errors)", () => {
    expect(
      normalizeDiagnosticValue("CHECK_DNS", { exitCode: 0, stdout: "", stderr: "" }),
    ).toBe("unresolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", {
        exitCode: 0,
        stdout: ";; connection timed out; no servers could be reached\n",
        stderr: "",
      }),
    ).toBe("unresolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", { exitCode: 0, stdout: "NXDOMAIN\n", stderr: "" }),
    ).toBe("unresolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", { exitCode: 0, stdout: "SERVFAIL", stderr: "" }),
    ).toBe("unresolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", {
        exitCode: 0,
        stdout: "Server:  dns.google\nAddress:  8.8.8.8\n",
        stderr: "*** dns.google can't find bad.example: Non-existent domain\n",
      }),
    ).toBe("unresolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", {
        exitCode: 0,
        stdout: "142.250.80.4\n",
        stderr: "",
      }),
    ).toBe("resolved");
    expect(
      normalizeDiagnosticValue("CHECK_DNS", {
        exitCode: 0,
        stdout: "Server:  dns.google\nAddress:  8.8.8.8\n\nName:    www.google.com\nAddress:  142.250.80.4\n",
        stderr: "",
      }),
    ).toBe("resolved");

    const predTrue = parseConditionPredicate("CHECK_DNS resolves 'bad.example' == true");
    expect(predTrue.ok).toBe(true);
    if (!predTrue.ok) return;
    expect(
      evaluatePredicateComparison(
        "CHECK_DNS",
        { value: "unresolved", hasValue: true, exitCode: 0 },
        predTrue.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DNS",
        { value: "resolved", hasValue: true, exitCode: 0 },
        predTrue.predicate,
      ),
    ).toBe(true);
  });

  it("parses macOS/Linux df tables for CHECK_DISK and fails closed for non-exit-code ops with unknown stdout", () => {
    const linuxDf = [
      "Filesystem     1G-blocks  Used Available Use% Mounted on",
      "/dev/nvme0n1p2      468G  120G      324G  28% /",
    ].join("\n");
    expect(parseDfAvailableGb(linuxDf)).toBe(324);

    const wrappedDf = [
      "Filesystem     1G-blocks  Used Available Use% Mounted on",
      "/dev/mapper/vg0-root",
      "                    468G  460G        4G  99% /",
    ].join("\n");
    expect(parseDfAvailableGb(wrappedDf)).toBe(4);
    expect(parseDfAvailableGb("Filesystem 1G-blocks\n")).toBeNull();

    const diskTrue = parseConditionPredicate("CHECK_DISK space / 10 == true");
    const diskFalse = parseConditionPredicate("CHECK_DISK space / 10 == false");
    const svcTrue = parseConditionPredicate("CHECK_SERVICE status 'WinDefend' == true");
    const svcFalse = parseConditionPredicate("CHECK_SERVICE status 'WinDefend' == false");
    expect(diskTrue.ok && diskFalse.ok && svcTrue.ok && svcFalse.ok).toBe(true);
    if (!diskTrue.ok || !diskFalse.ok || !svcTrue.ok || !svcFalse.ok) return;

    // Real df available (324 >= 10) -> true; (4 >= 10) -> false
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "324", hasValue: true, exitCode: 0, diskMinGb: 10 },
        diskTrue.predicate,
      ),
    ).toBe(true);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "4", hasValue: true, exitCode: 0, diskMinGb: 10 },
        diskTrue.predicate,
      ),
    ).toBe(false);
    // Unparseable/empty CHECK_DISK stdout with exit 0 fails closed for BOTH == true and == false
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "", hasValue: true, exitCode: 0, diskMinGb: 10 },
        diskTrue.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "", hasValue: true, exitCode: 0, diskMinGb: 10 },
        diskFalse.predicate,
      ),
    ).toBe(false);
    // Non-exit-code ops (CHECK_SERVICE) with unrecognized stdout and exit 0 never fall back to true
    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "unexpected prose", hasValue: true, exitCode: 0 },
        svcTrue.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "unexpected prose", hasValue: true, exitCode: 0 },
        svcFalse.predicate,
      ),
    ).toBe(false);
  });

  it("evaluates bare (no-operator) diagnostic predicates fail-closed for non-exit-code ops", () => {
    const bareDns = parseConditionPredicate("CHECK_DNS resolves 'bad.example'");
    const bareDisk = parseConditionPredicate("CHECK_DISK space / 50");
    const bareSvc = parseConditionPredicate("CHECK_SERVICE status 'Spooler'");
    const bareFile = parseConditionPredicate("CHECK_FILE exists '/tmp/ok'");
    expect(bareDns.ok && bareDisk.ok && bareSvc.ok && bareFile.ok).toBe(true);
    if (!bareDns.ok || !bareDisk.ok || !bareSvc.ok || !bareFile.ok) return;

    // Bare CHECK_DNS with empty stdout (normalized "unresolved") and exit 0 MUST fail closed
    expect(
      evaluatePredicateComparison(
        "CHECK_DNS",
        { value: "unresolved", hasValue: true, exitCode: 0 },
        bareDns.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DNS",
        { value: "resolved", hasValue: true, exitCode: 0 },
        bareDns.predicate,
      ),
    ).toBe(true);

    // Bare CHECK_DISK with below-threshold or empty output and exit 0 MUST fail closed
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "2", hasValue: true, exitCode: 0, diskMinGb: 50 },
        bareDisk.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "", hasValue: true, exitCode: 0, diskMinGb: 50 },
        bareDisk.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_DISK",
        { value: "215", hasValue: true, exitCode: 0, diskMinGb: 50 },
        bareDisk.predicate,
      ),
    ).toBe(true);

    // Bare CHECK_SERVICE with stopped or unrecognized output and exit 0 MUST fail closed
    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "stopped", hasValue: true, exitCode: 0 },
        bareSvc.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "ok", hasValue: true, exitCode: 0 },
        bareSvc.predicate,
      ),
    ).toBe(false);
    expect(
      evaluatePredicateComparison(
        "CHECK_SERVICE",
        { value: "running", hasValue: true, exitCode: 0 },
        bareSvc.predicate,
      ),
    ).toBe(true);

    // Exit-code-contract op (CHECK_FILE) still honors exit code 0 / 1
    expect(
      evaluatePredicateComparison(
        "CHECK_FILE",
        { value: "exists", hasValue: true, exitCode: 0 },
        bareFile.predicate,
      ),
    ).toBe(true);
    expect(
      evaluatePredicateComparison(
        "CHECK_FILE",
        { value: "missing", hasValue: true, exitCode: 1 },
        bareFile.predicate,
      ),
    ).toBe(false);
  });
});
