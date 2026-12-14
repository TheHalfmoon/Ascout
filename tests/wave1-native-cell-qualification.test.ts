import { describe, expect, it } from "vitest";

import {
  buildNativeCellMatrixV1,
  collectHostNativeCellRecordV1,
  REQUIRED_NATIVE_CELL_IDS,
  resolveNodeMajor,
} from "../src/quality/native-cell-qualification.js";

describe("wave1 native cell qualification (Order Q)", () => {
  it("records host cell without inferring unexecuted OS or Node cells", () => {
    expect(REQUIRED_NATIVE_CELL_IDS).toHaveLength(6);
    expect(resolveNodeMajor("22.11.0")).toBe(22);
    expect(resolveNodeMajor("24.0.0")).toBe(24);
    expect(() => resolveNodeMajor("20.0.0")).toThrow(/UNSUPPORTED_NODE_MAJOR/);
    expect(() =>
      collectHostNativeCellRecordV1({
        os_platform: "freebsd" as "win32",
        node_major: 24,
        suites: [],
        controls: [],
        install_upgrade_rollback_passed: false,
        cli_exits_verified: false,
      }),
    ).toThrow(/UNSUPPORTED_HOST_PLATFORM/);

    const hostCell = collectHostNativeCellRecordV1({
      suites: [
        { file: "tests/serve-studio.test.ts", passed: 10, failed: 0, skipped: 0, duration_ms: 200 },
      ],
      controls: [
        { control_id: "outside-root-deny", kind: "denied", expected_exit_code: 2, actual_exit_code: 2, passed: true },
        { control_id: "win-appcontainer-optional", kind: "skipped", expected_exit_code: 0, actual_exit_code: 0, passed: true },
      ],
      install_upgrade_rollback_passed: true,
      cli_exits_verified: true,
    });
    expect(hostCell.status).toBe("PASS");
    expect(hostCell.timing_inference_allowed).toBe(false);
    expect(hostCell.denied_controls).toEqual(["outside-root-deny"]);
    expect(hostCell.skipped_controls).toEqual(["win-appcontainer-optional"]);
    expect(hostCell.environment_digest).toHaveLength(64);

    const partialMatrix = buildNativeCellMatrixV1([hostCell]);
    expect(partialMatrix.qualified_cell_count).toBe(1);
    expect(partialMatrix.unqualified_cell_count).toBe(5);
    expect(partialMatrix.matrix_complete).toBe(false);
    expect(
      partialMatrix.cells.filter((c) => c.status === "UNQUALIFIED_ON_THIS_HOST"),
    ).toHaveLength(5);
  });

  it("tracks failed cells and distinguishes full 6-cell completion", () => {
    const failedWin22 = collectHostNativeCellRecordV1({
      os_platform: "win32",
      node_major: 22,
      suites: [{ file: "tests/git-config-hostile.test.ts", passed: 0, failed: 1, skipped: 0, duration_ms: 50 }],
      controls: [{ control_id: "deny-x", kind: "denied", expected_exit_code: 2, actual_exit_code: 0, passed: false }],
      install_upgrade_rollback_passed: true,
      cli_exits_verified: false,
    });
    expect(failedWin22.status).toBe("FAIL");

    const basePassInput = {
      suites: [{ file: "tests/a.test.ts", passed: 1, failed: 0, skipped: 0, duration_ms: 10 }],
      controls: [],
      install_upgrade_rollback_passed: true,
      cli_exits_verified: true,
    } as const;
    const linux22 = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "linux", node_major: 22 });
    const linux24 = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "linux", node_major: 24 });
    const darwin22 = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "darwin", node_major: 22 });
    const darwin24 = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "darwin", node_major: 24 });
    const win24 = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "win32", node_major: 24 });

    const matrixWithFail = buildNativeCellMatrixV1([failedWin22, linux22, linux24, darwin22, darwin24, win24]);
    expect(matrixWithFail.failed_cell_count).toBe(1);
    expect(matrixWithFail.matrix_complete).toBe(false);

    const win22Pass = collectHostNativeCellRecordV1({ ...basePassInput, os_platform: "win32", node_major: 22 });
    const fullPass = buildNativeCellMatrixV1([win22Pass, linux22, linux24, darwin22, darwin24, win24]);
    expect(fullPass.matrix_complete).toBe(true);
    expect(fullPass.qualified_cell_count).toBe(6);

    expect(() => buildNativeCellMatrixV1([failedWin22, win22Pass])).toThrow(/DUPLICATE_NATIVE_CELL/);
  });
});
