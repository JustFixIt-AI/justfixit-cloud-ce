/**
 * Fixture Catalog — loads JFX fixture packages from disk.
 *
 * Scans a directory of JFX JSON files, filters by platform,
 * and provides summaries for AI diagnosis context.
 *
 * Loading failures (unreadable directory, unparseable JSON, malformed
 * package shape) are never silently swallowed: each is classified, logged,
 * and recorded in a package-level failure report so pipeline problems
 * surface instead of hiding. See VAL-06.
 */

import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import type { JfxPackage } from "@justfixit/shared-types";
import { assertSafeJcsJsonText } from "./jcs-guard.js";

export interface FixtureSummary {
  package_id: string;
  name: string;
  description: string;
  category: string;
  risk_level: string;
  platform: string[];
  tags: string[];
  step_count: number;
  estimated_time_minutes: number;
}

/** Why a fixture (or the directory itself) failed to load. */
export type FixtureFailureReason = "directory" | "read" | "parse" | "schema";

/** A single package-level loading failure, surfaced to the caller. */
export interface FixtureFailure {
  /** The fixture file name (or the directory path for directory-level failures). */
  file: string;
  /** The package_id, when it could be recovered from partially-parsed JSON. */
  package_id?: string;
  /** Classification of the failure for downstream handling. */
  reason: FixtureFailureReason;
  /** Human-readable error detail. */
  error: string;
}

/** Result of loading a fixture catalog with a package-level failure report. */
export interface FixtureCatalogReport {
  catalog: FixtureSummary[];
  failures: FixtureFailure[];
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function logFailure(failure: FixtureFailure): void {
  const id = failure.package_id ? ` (${failure.package_id})` : "";
  console.error(
    `[fixture-catalog] failed to load ${failure.file}${id}: [${failure.reason}] ${failure.error}`,
  );
}

/**
 * Validate the minimum shape a fixture must have to produce a summary.
 * Throws with a descriptive message when a required field is missing,
 * so the caller can classify it as a `schema` failure rather than crash.
 */
function assertSummaryShape(pkg: unknown): asserts pkg is JfxPackage {
  const p = pkg as Partial<JfxPackage> | null;
  if (p === null || typeof p !== "object") {
    throw new Error("package is not an object");
  }
  if (typeof p.package_id !== "string") {
    throw new Error("missing or invalid package_id");
  }
  const meta = p.metadata as JfxPackage["metadata"] | undefined;
  if (!meta || typeof meta !== "object") {
    throw new Error("missing metadata");
  }
  if (!Array.isArray(meta.platform)) {
    throw new Error("missing metadata.platform");
  }
  if (!Array.isArray(meta.tags)) {
    throw new Error("missing metadata.tags");
  }
  const exec = p.execution as JfxPackage["execution"] | undefined;
  if (!exec || !Array.isArray(exec.steps)) {
    throw new Error("missing execution.steps");
  }
}

/**
 * Load all fixture JSONs from a directory and return summaries plus a
 * package-level failure report, optionally filtered to only fixtures
 * supporting a given platform.
 *
 * Valid fixtures are always cataloged; one bad package never aborts the
 * whole catalog. Each failure is classified, logged, and returned.
 */
export function loadFixtureCatalogWithReport(
  fixturesDir: string,
  platform?: string,
): FixtureCatalogReport {
  const failures: FixtureFailure[] = [];

  let files: string[];
  try {
    files = readdirSync(fixturesDir).filter((f) => f.endsWith(".json"));
  } catch (err: unknown) {
    const failure: FixtureFailure = {
      file: fixturesDir,
      reason: "directory",
      error: errorMessage(err),
    };
    logFailure(failure);
    failures.push(failure);
    return { catalog: [], failures };
  }

  const catalog: FixtureSummary[] = [];

  for (const file of files) {
    let raw: string;
    try {
      raw = readFileSync(join(fixturesDir, file), "utf-8");
    } catch (err: unknown) {
      const failure: FixtureFailure = { file, reason: "read", error: errorMessage(err) };
      logFailure(failure);
      failures.push(failure);
      continue;
    }

    let parsed: unknown;
    try {
      assertSafeJcsJsonText(raw);
      parsed = JSON.parse(raw);
    } catch (err: unknown) {
      const failure: FixtureFailure = { file, reason: "parse", error: errorMessage(err) };
      logFailure(failure);
      failures.push(failure);
      continue;
    }

    try {
      assertSummaryShape(parsed);
    } catch (err: unknown) {
      const recoveredId =
        parsed &&
        typeof parsed === "object" &&
        typeof (parsed as { package_id?: unknown }).package_id === "string"
          ? (parsed as { package_id: string }).package_id
          : undefined;
      const failure: FixtureFailure = {
        file,
        package_id: recoveredId,
        reason: "schema",
        error: errorMessage(err),
      };
      logFailure(failure);
      failures.push(failure);
      continue;
    }

    const pkg = parsed;

    // Filter by platform if specified
    if (platform && !pkg.metadata.platform.includes(platform)) {
      continue;
    }

    catalog.push({
      package_id: pkg.package_id,
      name: pkg.metadata.name,
      description: pkg.metadata.description,
      category: pkg.metadata.category,
      risk_level: pkg.metadata.risk_level,
      platform: pkg.metadata.platform,
      tags: pkg.metadata.tags,
      step_count: pkg.execution.steps.length,
      estimated_time_minutes: pkg.metadata.estimated_time_minutes,
    });
  }

  return { catalog, failures };
}

/**
 * Load all fixture summaries from a directory, optionally filtered to a
 * platform. Backward-compatible thin wrapper over
 * {@link loadFixtureCatalogWithReport}: returns only the summaries while
 * still logging any package-level failures (no longer silently dropped).
 */
export function loadFixtureCatalog(
  fixturesDir: string,
  platform?: string,
): FixtureSummary[] {
  return loadFixtureCatalogWithReport(fixturesDir, platform).catalog;
}

/**
 * Load a single fixture by its package_id from the fixtures directory.
 * Returns null if not found. Loading failures for individual candidate
 * files are classified and logged rather than silently skipped.
 */
export function loadFixtureById(
  fixturesDir: string,
  packageId: string,
): JfxPackage | null {
  let files: string[];
  try {
    files = readdirSync(fixturesDir).filter((f) => f.endsWith(".json"));
  } catch (err: unknown) {
    logFailure({ file: fixturesDir, reason: "directory", error: errorMessage(err) });
    return null;
  }

  for (const file of files) {
    let raw: string;
    try {
      raw = readFileSync(join(fixturesDir, file), "utf-8");
    } catch (err: unknown) {
      logFailure({ file, reason: "read", error: errorMessage(err) });
      continue;
    }

    let pkg: JfxPackage;
    try {
      assertSafeJcsJsonText(raw);
      const parsed: unknown = JSON.parse(raw);
      if (
        parsed === null ||
        typeof parsed !== "object" ||
        typeof (parsed as { package_id?: unknown }).package_id !== "string"
      ) {
        throw new Error("missing or invalid package_id");
      }
      pkg = parsed as JfxPackage;
    } catch (err: unknown) {
      logFailure({ file, reason: "parse", error: errorMessage(err) });
      continue;
    }

    if (pkg.package_id === packageId) {
      return pkg;
    }
  }

  return null;
}
