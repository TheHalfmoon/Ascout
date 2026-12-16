import { createHash } from "node:crypto";
import { arch, platform, release } from "node:os";

export const REQUIRED_NATIVE_CELL_IDS = [
  "linux-node22",
  "linux-node24",
  "darwin-node22",
  "darwin-node24",
  "win32-node22",
  "win32-node24",
] as const;

export type NativeCellIdV1 = (typeof REQUIRED_NATIVE_CELL_IDS)[number];

export interface HistoricalTestReplayRecordV1 {
  readonly file: string;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly duration_ms: number;
}

export interface NativeControlObservationV1 {
  readonly control_id: string;
  readonly kind: "permitted" | "denied" | "skipped";
  readonly expected_exit_code: number;
  readonly actual_exit_code: number;
  readonly passed: boolean;
}

export interface NativeCellObservationInputV1 {
  readonly node_major?: 22 | 24;
  readonly os_platform?: NodeJS.Platform;
  readonly suites: readonly HistoricalTestReplayRecordV1[];
  readonly controls: readonly NativeControlObservationV1[];
  readonly install_upgrade_rollback_passed: boolean;
  readonly cli_exits_verified: boolean;
}

export interface NativeCellReportEntryV1 {
  readonly cell_id: NativeCellIdV1;
  readonly os: "linux" | "darwin" | "win32";
  readonly node_major: 22 | 24;
  readonly status: "PASS" | "FAIL" | "UNQUALIFIED_ON_THIS_HOST";
  readonly environment_digest: string | null;
  readonly suites: readonly HistoricalTestReplayRecordV1[];
  readonly skipped_controls: readonly string[];
  readonly denied_controls: readonly string[];
  readonly install_upgrade_rollback_passed: boolean;
  readonly cli_exits_verified: boolean;
  readonly timing_inference_allowed: false;
}

export interface NativeCellQualificationMatrixV1 {
  readonly schema_version: 1;
  readonly qualified_cell_count: number;
  readonly unqualified_cell_count: number;
  readonly failed_cell_count: number;
  readonly matrix_complete: boolean;
  readonly cells: readonly NativeCellReportEntryV1[];
}

export function resolveNodeMajor(versionString: string = process.versions.node): 22 | 24 {
  const major = Number.parseInt(versionString.split(".")[0]!, 10);
  if (major !== 22 && major !== 24) {
    throw new RangeError(`UNSUPPORTED_NODE_MAJOR:${versionString}`);
  }
  return major;
}

function parseCellId(cellId: NativeCellIdV1): { readonly os: "linux" | "darwin" | "win32"; readonly node_major: 22 | 24 } {
  const [osPart, nodePart] = cellId.split("-");
  return {
    os: osPart as "linux" | "darwin" | "win32",
    node_major: nodePart === "node22" ? 22 : 24,
  };
}

/**
 * Records an honest single-host native cell observation without inferring timing or pass state
 * across other OS or Node.js matrix cells.
 */
export function collectHostNativeCellRecordV1(
  input: NativeCellObservationInputV1,
): NativeCellReportEntryV1 {
  const hostPlatform = input.os_platform ?? platform();
  if (hostPlatform !== "linux" && hostPlatform !== "darwin" && hostPlatform !== "win32") {
    throw new Error(`UNSUPPORTED_HOST_PLATFORM:${hostPlatform}`);
  }
  const nodeMajor = input.node_major ?? resolveNodeMajor();
  const os: "linux" | "darwin" | "win32" = hostPlatform;
  const cellId = `${os}-node${nodeMajor}` as NativeCellIdV1;
  const environmentDigest = createHash("sha256")
    .update(`${os}|${arch()}|${release()}|node:${process.versions.node}`, "utf8")
    .digest("hex");

  const skippedControls = input.controls
    .filter((c) => c.kind === "skipped")
    .map((c) => c.control_id);
  const deniedControls = input.controls
    .filter((c) => c.kind === "denied" && c.passed)
    .map((c) => c.control_id);

  const anySuiteFailed = input.suites.some((s) => s.failed > 0 || s.passed === 0);
  const anyControlFailed = input.controls.some((c) => !c.passed);
  const passed =
    input.suites.length > 0 &&
    !anySuiteFailed &&
    !anyControlFailed &&
    input.install_upgrade_rollback_passed &&
    input.cli_exits_verified;

  return {
    cell_id: cellId,
    os,
    node_major: nodeMajor,
    status: passed ? "PASS" : "FAIL",
    environment_digest: environmentDigest,
    suites: input.suites,
    skipped_controls: skippedControls,
    denied_controls: deniedControls,
    install_upgrade_rollback_passed: input.install_upgrade_rollback_passed,
    cli_exits_verified: input.cli_exits_verified,
    timing_inference_allowed: false,
  };
}

/**
 * Assembles the full 6-cell OS × Node matrix, explicitly marking every unexecuted cell as
 * `UNQUALIFIED_ON_THIS_HOST` rather than promoting single-host passes globally.
 */
export function buildNativeCellMatrixV1(
  observed: readonly NativeCellReportEntryV1[],
): NativeCellQualificationMatrixV1 {
  const byCell = new Map<NativeCellIdV1, NativeCellReportEntryV1>();
  for (const record of observed) {
    if (byCell.has(record.cell_id)) {
      throw new Error(`DUPLICATE_NATIVE_CELL:${record.cell_id}`);
    }
    byCell.set(record.cell_id, record);
  }

  const cells: NativeCellReportEntryV1[] = [];
  let qualified = 0;
  let unqualified = 0;
  let failed = 0;

  for (const cellId of REQUIRED_NATIVE_CELL_IDS) {
    const existing = byCell.get(cellId);
    if (existing !== undefined) {
      cells.push(existing);
      if (existing.status === "PASS") {
        qualified += 1;
      } else {
        failed += 1;
      }
    } else {
      const parsed = parseCellId(cellId);
      unqualified += 1;
      cells.push({
        cell_id: cellId,
        os: parsed.os,
        node_major: parsed.node_major,
        status: "UNQUALIFIED_ON_THIS_HOST",
        environment_digest: null,
        suites: [],
        skipped_controls: [],
        denied_controls: [],
        install_upgrade_rollback_passed: false,
        cli_exits_verified: false,
        timing_inference_allowed: false,
      });
    }
  }

  return {
    schema_version: 1,
    qualified_cell_count: qualified,
    unqualified_cell_count: unqualified,
    failed_cell_count: failed,
    matrix_complete: unqualified === 0 && failed === 0 && qualified === REQUIRED_NATIVE_CELL_IDS.length,
    cells,
  };
}
