import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it, vi } from "vitest";

import { parseBenchmarkCliArgsV1, runBenchmarkCommandV1 } from "../src/benchmark/cli-command.js";
import {
  computeV06OverallOutcome,
  createTempBenchmarkGitRepoV06,
  renderBenchmarkV06Markdown,
  renderBenchmarkV06Terminal,
  runAscoutBenchV06,
  summarizeBenchmarkTrackV06,
} from "../src/benchmark/v06-suite.js";
import { runCli, usageText } from "../src/cli.js";

describe("Wave I: AscoutBench v0.6 Multi-Language, Adversarial Hardening & Scalability", () => {
  it("achieves 100% precision/recall with 0 false positives across all v0.6 tracks and 200-file telemetry", async () => {
    const prevGit = process.env.GIT_TEST_DUMMY_ENV;
    process.env.GIT_TEST_DUMMY_ENV = "ignored";
    try {
      const report = await runAscoutBenchV06();

      expect(report.schema_version).toBe(1);
      expect(report.corpus_version).toBe("0.6.0");
      expect(report.outcome).toBe("PASS");
      expect(report.tracks).toHaveLength(6);
      for (const track of report.tracks) {
        expect(track.status, track.track).toBe("PASS");
        expect(track.precision, track.track).toBe(1);
        expect(track.recall, track.track).toBe(1);
        expect(track.fpr, track.track).toBe(0);
        expect(track.fnr, track.track).toBe(0);
        expect(track.holdout_passed, track.track).toBe(track.holdout_total);
      }

      expect(report.aggregate.precision).toBe(1);
      expect(report.aggregate.recall).toBe(1);
      expect(report.aggregate.tpr).toBe(1);
      expect(report.aggregate.f1).toBe(1);
      expect(report.aggregate.fpr).toBe(0);
      expect(report.aggregate.fnr).toBe(0);
      expect(report.aggregate.hard_negatives_total).toBeGreaterThanOrEqual(6);
      expect(report.aggregate.hard_negatives_passed).toBe(report.aggregate.hard_negatives_total);

      expect(report.scalability.files_generated).toBe(200);
      expect(report.scalability.reparsed_cold).toBe(200);
      expect(report.scalability.reused_warm).toBe(200);
      expect(report.scalability.reparsed_delta).toBe(1);
      expect(report.scalability.reused_delta).toBe(199);
      expect(report.scalability.setup_ms).toBeGreaterThanOrEqual(1);
      expect(report.scalability.analysis_ms).toBeGreaterThanOrEqual(1);
      expect(report.scalability.files_per_sec).toBeGreaterThan(0);
      expect(report.scalability.rss_mb).toBeGreaterThan(0);
      expect(report.scalability.deterministic_digest_match).toBe(true);

      const second = await runAscoutBenchV06();
      expect(second.report_digest).toBe(report.report_digest);
      expect(renderBenchmarkV06Terminal(report)).toContain("AscoutBench v0.6.0");
      expect(renderBenchmarkV06Markdown(report)).toContain("# AscoutBench v0.6.0");
    } finally {
      if (prevGit === undefined) {
        delete process.env.GIT_TEST_DUMMY_ENV;
      } else {
        process.env.GIT_TEST_DUMMY_ENV = prevGit;
      }
    }
  }, 180_000);

  it("handles empty, zero-precision, zero-recall, and mixed failure ratios deterministically", () => {
    const empty = summarizeBenchmarkTrackV06("repo_intelligence", [], 5);
    expect(empty.status).toBe("PASS");
    expect(empty.precision).toBe(1);
    expect(empty.recall).toBe(1);
    expect(empty.f1).toBe(1);
    expect(empty.fpr).toBe(0);
    expect(empty.fnr).toBe(0);

    const allMissed = summarizeBenchmarkTrackV06(
      "cfg_taint_multilang",
      [
        { id: "fn1", expected: "positive", detected: false, passed: false, holdout: true },
        { id: "fp1", expected: "negative", detected: true, passed: false, holdout: false },
      ],
      10,
    );
    expect(allMissed.status).toBe("FAIL");
    expect(allMissed.tp).toBe(0);
    expect(allMissed.fn).toBe(1);
    expect(allMissed.fp).toBe(1);
    expect(allMissed.precision).toBe(0);
    expect(allMissed.recall).toBe(0);
    expect(allMissed.f1).toBe(0);
    expect(allMissed.fpr).toBe(1);
    expect(allMissed.fnr).toBe(1);
    expect(allMissed.holdout_total).toBe(1);
    expect(allMissed.holdout_passed).toBe(0);

    const healthyScale = {
      files_generated: 200,
      reparsed_cold: 200,
      reused_warm: 200,
      reparsed_delta: 1,
      reused_delta: 199,
      cold_index_ms: 100,
      warm_index_ms: 10,
      incremental_edit_ms: 5,
      setup_ms: 1,
      analysis_ms: 1,
      files_per_sec: 2000,
      heap_delta_kb: 0,
      rss_mb: 64,
      deterministic_digest_match: true,
    };
    expect(computeV06OverallOutcome([empty], healthyScale)).toBe("PASS");
    expect(computeV06OverallOutcome([allMissed], healthyScale)).toBe("FAIL");
    expect(computeV06OverallOutcome([empty], { ...healthyScale, reused_delta: 10 })).toBe("FAIL");

    // Clean temp dir cleanup when git init fails
    let capturedDir = "";
    expect(() =>
      createTempBenchmarkGitRepoV06("ascout-v06-fail-", (dir) => {
        capturedDir = dir;
        throw new Error("git init boom");
      }),
    ).toThrow(/git init boom/);
    expect(existsSync(capturedDir)).toBe(false);
  });

  it("wires explicit --suite v05|v06 selector defaulting cleanly to v05", async () => {
    expect(usageText()).toContain("ascout benchmark [--suite v05|v06]");
    expect(parseBenchmarkCliArgsV1([])).toEqual({ record: false, format: "terminal" });
    expect(parseBenchmarkCliArgsV1(["--suite", "v05", "--format", "json"]).suite).toBe("v05");
    expect(parseBenchmarkCliArgsV1(["--suite", "v06", "--format", "markdown"]).suite).toBe("v06");
    expect(() => parseBenchmarkCliArgsV1(["--suite", "v04"])).toThrow(/Unsupported benchmark suite/);
    expect(() => parseBenchmarkCliArgsV1(["--suite"])).toThrow(/Unsupported benchmark suite/);
    expect(() => parseBenchmarkCliArgsV1(["--suite", "v05", "--suite", "v06"])).toThrow(/Duplicate --suite/);

    const repo = createTempBenchmarkGitRepoV06("ascout-v06-cli-");
    try {
      const stdouts: string[] = [];
      const stderrs: string[] = [];
      const failReport = {
        schema_version: 1 as const,
        corpus_version: "0.6.0" as const,
        ascout_version: "0.5.0",
        outcome: "FAIL" as const,
        aggregate: {
          cases_total: 1,
          cases_passed: 0,
          precision: 0,
          recall: 0,
          tpr: 0,
          f1: 0,
          fpr: 1,
          fnr: 1,
          hard_negatives_total: 1,
          hard_negatives_passed: 0,
        },
        tracks: [],
        scalability: {
          files_generated: 200,
          reparsed_cold: 200,
          reused_warm: 200,
          reparsed_delta: 1,
          reused_delta: 199,
          setup_ms: 1,
          analysis_ms: 1,
          cold_index_ms: 1,
          warm_index_ms: 1,
          incremental_edit_ms: 1,
          files_per_sec: 1000,
          heap_delta_kb: 0,
          rss_mb: 16,
          deterministic_digest_match: true,
        },
        total_duration_ms: 2,
        report_digest: "a".repeat(64),
        limitations: [],
      };
      expect(
        await runBenchmarkCommandV1(
          repo,
          { suite: "v06", format: "terminal", record: false },
          { writeStdout: (t) => stdouts.push(t), writeStderr: (t) => stderrs.push(t) },
          { runV06Suite: async () => failReport },
        ),
      ).toBe(1);
      expect(stderrs.join("")).toContain("FAIL");

      expect(
        await runBenchmarkCommandV1(
          repo,
          { suite: "v06", format: "markdown", record: false, outPath: "bench-v06.md" },
          { writeStdout: (t) => stdouts.push(t), writeStderr: (t) => stderrs.push(t) },
          { runV06Suite: async () => ({ ...failReport, outcome: "PASS" }) },
        ),
      ).toBe(0);
      expect(readFileSync(join(repo, "bench-v06.md"), "utf8")).toContain("AscoutBench v0.6.0 (PASS)");

      // Default suite (omitted --suite) routes cleanly to v05 (requires a committed HEAD)
      writeFileSync(join(repo, "README.md"), "# bench\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, windowsHide: true });
      execFileSync(
        "git",
        ["-c", "user.name=Ascout", "-c", "user.email=a@b.c", "commit", "-q", "-m", "init"],
        { cwd: repo, windowsHide: true },
      );
      const defaultOut: string[] = [];
      expect(
        await runBenchmarkCommandV1(
          repo,
          parseBenchmarkCliArgsV1(["--format", "json"]),
          { writeStdout: (t) => defaultOut.push(t), writeStderr: () => undefined },
          { runTracks: async () => [] },
        ),
      ).toBe(0);
      expect(JSON.parse(defaultOut.join("")).corpus_version).toBe("0.5.0");

      // Live CLI route with default v05 & explicit --suite v06 json
      const origCwd = process.cwd();
      const capturedOut: string[] = [];
      vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
        capturedOut.push(String(chunk));
        return true;
      });
      process.chdir(repo);
      try {
        expect(await runCli(["benchmark", "--suite", "v06", "--format", "json"])).toBe(0);
      } finally {
        process.chdir(origCwd);
        vi.restoreAllMocks();
      }
      const parsed = JSON.parse(capturedOut.join("")) as { corpus_version: string; outcome: string };
      expect(parsed.corpus_version).toBe("0.6.0");
      expect(parsed.outcome).toBe("PASS");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 180_000);
});
