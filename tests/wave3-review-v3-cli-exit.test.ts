import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

import { describe, expect, it } from "vitest";

import { CliUsageError, parseCliArgs, runCli, usageText } from "../src/cli.js";
import { buildSidecarLineageGraphV2, type SidecarNodeV2 } from "../src/evidence/lineage-sidecar.js";
import { reduceFindingStateV2 } from "../src/assurance/review/finding-reducer-v2.js";
import {
  enforcePilotContextCapV3,
  reconcileCoordinatedReviewExitV3,
  runCoordinatedReviewCommandV3,
} from "../src/assurance/review/exit-reconciler-v3.js";

function makeReduced(state: "CONFIRMED" | "STRONGLY_SUPPORTED" | "UNCONFIRMED") {
  const obs1: SidecarNodeV2 = {
    id: `o-${state}-1`,
    entity_kind: "observation",
    object_kind: "observation",
    payload_digest: `p-${state}-1`,
    producer_family: "fam-a",
    opinion_only: false,
    head_sha: "h1",
    tree_digest: "t1",
    config_digest: "c1",
    policy_digest: "pol1",
    domain: "review",
    timestamp_ms: 1000,
  };
  const obs2: SidecarNodeV2 = { ...obs1, id: `o-${state}-2`, payload_digest: `p-${state}-2`, producer_family: "fam-b" };
  const graph = buildSidecarLineageGraphV2([obs1, obs2], []);
  const ctx = { head_sha: "h1", tree_digest: "t1", config_digest: "c1", policy_digest: "pol1", domain: "review" };
  if (state === "CONFIRMED") {
    return reduceFindingStateV2(
      { rule_id: "R1", subject_path: "src/a.ts", start_line: 1, max_line: 20, condition: "c", failure_mode: "m", required_obligation_ids: ["obl-1"] },
      [{ observation: obs1, role: "obligation_witness", obligation_id: "obl-1" }],
      graph,
      ctx,
    );
  }
  if (state === "STRONGLY_SUPPORTED") {
    return reduceFindingStateV2(
      { rule_id: "R2", subject_path: "src/a.ts", start_line: 2, max_line: 20, condition: "c2", failure_mode: "m", required_obligation_ids: ["obl-1", "obl-2"] },
      [
        { observation: obs1, role: "factual_support" },
        { observation: obs2, role: "factual_support" },
      ],
      graph,
      ctx,
    );
  }
  return reduceFindingStateV2(
    { rule_id: "R3", subject_path: "src/a.ts", start_line: 3, max_line: 20, condition: "c3", failure_mode: "m", required_obligation_ids: ["obl-1"] },
    [],
    graph,
    ctx,
  );
}

describe("wave3 Order A coordinated review V3 CLI opt-in and A07 exit reconciliation", () => {
  it("enforces 8k pilot token and byte caps and covers all PROOF.md A07 exit precedence cases", () => {
    const underCap = enforcePilotContextCapV3({
      prompt_text: "diff ok",
      excluded_paths: [".env"],
    });
    expect(underCap.truncated).toBe(false);
    expect(underCap.binding_limit).toBe("within_budget");

    const overTokens = enforcePilotContextCapV3({
      prompt_text: "x".repeat(40000),
      excluded_paths: [],
      max_tokens: 8000,
      max_bytes: 122880,
      max_output_bytes: 1048576,
      requested_output_bytes: 2 * 1024 * 1024,
    });
    expect(overTokens.truncated).toBe(true);
    expect(overTokens.binding_limit).toBe("8k_tokens");
    expect(overTokens.byte_length).toBe(32000);

    const overBytes = enforcePilotContextCapV3({
      prompt_text: "y".repeat(500),
      excluded_paths: [],
      max_tokens: 1000,
      max_bytes: 100,
    });
    expect(overBytes.binding_limit).toBe("120k_bytes");

    const utf8Boundary = enforcePilotContextCapV3({
      prompt_text: "abc\u{1F680}z",
      excluded_paths: [],
      max_tokens: 100,
      max_bytes: 5,
    });
    expect(utf8Boundary.byte_length).toBeLessThanOrEqual(5);
    expect(utf8Boundary.admitted_prompt).toBe("abc");

    const zeroCap = enforcePilotContextCapV3({
      prompt_text: "hello",
      excluded_paths: [],
      max_tokens: -5,
      max_bytes: 0,
    });
    expect(zeroCap.admitted_prompt).toBe("");
    expect(zeroCap.byte_length).toBe(0);

    const start = { head_sha: "h1", tree_digest: "t1" };
    const end = { head_sha: "h1", tree_digest: "t1" };
    const confirmed = makeReduced("CONFIRMED");
    const strongly = makeReduced("STRONGLY_SUPPORTED");

    // Case 1: required engine crashes alongside drift -> 2 with both reasons
    const c1 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: { head_sha: "h2", tree_digest: "t2" },
      engine_runs: [{ engine_id: "det", required: true, terminal_state: "timed_out", detail: "timeout" }],
      findings: [confirmed],
      scope_coverage: "complete",
    });
    expect(c1.exit_code).toBe(2);
    expect(c1.engine_error_ids).toEqual(["det:timed_out"]);
    expect(c1.drift_detected).toBe(true);

    // Case 2: stale head / missing snapshotEnd alongside actionable findings -> 3 retaining diagnostics
    const c2 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: null,
      engine_runs: [{ engine_id: "det", required: true, terminal_state: "ok", detail: "ok" }],
      findings: [confirmed],
      scope_coverage: "complete",
      out_of_scope_findings: ["outside/file.ts:1"],
    });
    expect(c2.exit_code).toBe(3);
    expect(c2.all_diagnostics_retained).toHaveLength(1);
    expect(c2.out_of_scope_disclosures).toEqual(["outside/file.ts:1"]);

    // Case 3: verified blocking finding with missing required coverage -> 1 with missing work
    const c3 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [{ engine_id: "det", required: true, terminal_state: "ok", detail: "ok" }],
      findings: [confirmed],
      scope_coverage: "missing_required_coverage",
    });
    expect(c3.exit_code).toBe(1);
    expect(c3.missing_coverage_reasons).toEqual(["MISSING_REQUIRED_COVERAGE"]);

    // Case 4: strong support alone -> 4 pending verification (never 1)
    const c4 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [{ engine_id: "det", required: true, terminal_state: "ok", detail: "ok" }],
      findings: [strongly],
      scope_coverage: "complete",
    });
    expect(c4.exit_code).toBe(4);
    expect(c4.pending_verification_ids).toHaveLength(1);

    // Case 5: required provider denied without execution error -> 4
    const c5 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [{ engine_id: "prov", required: true, terminal_state: "denied", detail: "policy denied" }],
      findings: [],
      scope_coverage: "complete",
    });
    expect(c5.exit_code).toBe(4);

    // Case 6 & 7: optional skipped does not degrade valid zero-finding complete deterministic scope -> 0
    const c6 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [
        { engine_id: "det", required: true, terminal_state: "empty", detail: "zero findings" },
        { engine_id: "ai-opt", required: false, terminal_state: "skipped", detail: "not requested" },
      ],
      findings: [],
      scope_coverage: "complete",
    });
    expect(c6.exit_code).toBe(0);
    expect(c6.verdict_label).toBe("COMPLETE");

    // Case 8: working-tree-only with zero findings -> 4
    const c8 = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [{ engine_id: "det", required: true, terminal_state: "empty", detail: "zero findings" }],
      findings: [],
      scope_coverage: "working_tree_only",
    });
    expect(c8.exit_code).toBe(4);
    expect(c8.missing_coverage_reasons).toContain("WORKING_TREE_ONLY_SCOPE_INCOMPLETE");

    // Case 9 (Must-Fix #2): actually executed optional engine failure must surface exit 2, never silent 0
    const optFail = reconcileCoordinatedReviewExitV3({
      snapshot_start: start,
      snapshot_end: end,
      engine_runs: [
        { engine_id: "det", required: true, terminal_state: "empty", detail: "zero findings" },
        { engine_id: "ai-opt", required: false, terminal_state: "failed", detail: "crash" },
      ],
      findings: [],
      scope_coverage: "complete",
    });
    expect(optFail.exit_code).toBe(2);
    expect(optFail.engine_error_ids).toEqual(["ai-opt:failed"]);
  });

  it("handles injected review reports, incomplete empty commit scope, and unsupported files under working-tree scope", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-order-a-inj-"));
    try {
      execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "t@example.com"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Tester"], { cwd: repo, stdio: "ignore" });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, "src", "clean.ts"), "export const ok = 1;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "base"], { cwd: repo, stdio: "ignore" });
      const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();

      let out = "";
      let err = "";
      const io = { writeStdout: (s: string) => { out += s; }, writeStderr: (s: string) => { err += s; } };

      const wtUnsupported = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          format: "json",
          reviewFn: async () => ({
            kind: "report",
            exit_code: 4,
            report: {
              kind: "deterministic_review",
              outcome: "INCOMPLETE",
              comparison: { kind: "working_tree_vs_head" },
              engine: { id: "engine:ascout-review-core" },
              reviewed_files: ["src/clean.ts"],
              unsupported_files: ["notes.md"],
              omitted_files: [],
              findings: [],
            } as never,
          }),
        },
        io,
      );
      expect(wtUnsupported).toBe(4);
      const wtJson = JSON.parse(out);
      expect(wtJson.missing_coverage_reasons).toContain("UNSUPPORTED_OR_OMITTED_FILES:1");
      expect(wtJson.missing_coverage_reasons).toContain("WORKING_TREE_ONLY_SCOPE_INCOMPLETE");

      out = "";
      const emptyCommitScope = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          format: "json",
          reviewFn: async () => ({
            kind: "report",
            exit_code: 4,
            report: {
              kind: "deterministic_review",
              outcome: "INCOMPLETE",
              comparison: { kind: "commit_range" },
              engine: { id: "engine:ascout-review-core" },
              reviewed_files: [],
              unsupported_files: [],
              omitted_files: [],
              findings: [],
            } as never,
          }),
        },
        io,
      );
      expect(emptyCommitScope).toBe(4);
      expect(JSON.parse(out).missing_coverage_reasons).toContain("EMPTY_OR_INCOMPLETE_REVIEW_SCOPE");
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 60_000);

  it("parses --coordinated-v3 opt-in safely and executes Git scope subcommands via runCli", async () => {
    expect(usageText()).toContain("[--coordinated-v3]");
    expect(parseCliArgs(["review", "--coordinated-v3", "--base", "HEAD~1"])).toEqual({
      command: "review",
      allowChangedCommandSurface: false,
      coordinatedV3: true,
      base: "HEAD~1",
    });
    expect(() => parseCliArgs(["test", "--coordinated-v3"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["review", "--coordinated-v3", "--coordinated-v3"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["review", "--coordinated-v3", "--local-model"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["review", "--base", "HEAD~1", "--local-model"])).toThrow(CliUsageError);

    const repo = mkdtempSync(join(tmpdir(), "ascout-order-a-"));
    try {
      execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "t@example.com"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Tester"], { cwd: repo, stdio: "ignore" });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, "src", "clean.ts"), "export const ok = 1;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "base"], { cwd: repo, stdio: "ignore" });
      const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();

      let out = "";
      const io = { writeStdout: (s: string) => { out += s; }, writeStderr: () => {} };

      const driftReportExit = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          reviewFn: async () => ({
            kind: "report",
            exit_code: 3,
            report: { kind: "drift", exit_code: 3, reason_text: "source drifted" } as never,
          }),
        },
        io,
      );
      expect(driftReportExit).toBe(3);

      const absenceReportExit = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          reviewFn: async () => ({
            kind: "report",
            exit_code: 4,
            report: { kind: "absence", exit_code: 4 } as never,
          }),
        },
        io,
      );
      expect(absenceReportExit).toBe(4);

      const emptyReasonExit = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          reviewFn: async () => ({
            kind: "report",
            exit_code: 4,
            report: { kind: "empty", exit_code: 4, reason_text: "no changed files in scope" } as never,
          }),
        },
        io,
      );
      expect(emptyReasonExit).toBe(4);

      let unverifiedOut = "";
      const unverifiedDetExit = await runCoordinatedReviewCommandV3(
        repo,
        {
          base: baseSha,
          format: "json",
          reviewFn: async () => ({
            kind: "report",
            exit_code: 0,
            report: {
              kind: "deterministic_review",
              comparison: { kind: "commit_range" },
              engine: { id: "engine:ascout-review-core" },
              reviewed_files: ["src/clean.ts"],
              unsupported_files: [],
              omitted_files: [],
              findings: [
                {
                  rule_id: "REV-UNV",
                  path: "src/clean.ts",
                  line: 1,
                  message: "needs obligation witness",
                  validation_status: "UNVERIFIED",
                },
              ],
            } as never,
          }),
        },
        { writeStdout: (s) => { unverifiedOut += s; }, writeStderr: () => {} },
      );
      expect(unverifiedDetExit).toBe(0);
      const unverifiedJson = JSON.parse(unverifiedOut);
      expect(unverifiedJson.all_diagnostics_retained).toHaveLength(1);
      expect(unverifiedJson.all_diagnostics_retained[0]?.state).toBe("UNCONFIRMED");
      expect(unverifiedJson.blocking_finding_ids).toEqual([]);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 60_000);

  it("executes live --coordinated-v3 CLI across commit, staged, and base/head scopes", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-order-a-cli-"));
    try {
      execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "t@example.com"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Tester"], { cwd: repo, stdio: "ignore" });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, "src", "clean.ts"), "export const ok = 1;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "base"], { cwd: repo, stdio: "ignore" });
      const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();

      writeFileSync(join(repo, "src", "clean.ts"), "export const ok = 2;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "clean change"], { cwd: repo, stdio: "ignore" });

      let out = "";
      const io = { writeStdout: (s: string) => { out += s; }, writeStderr: () => {} };
      const cleanExit = await runCoordinatedReviewCommandV3(repo, { base: baseSha, head: "HEAD", format: "json" }, io);
      expect(cleanExit).toBe(0);
      expect(JSON.parse(out).verdict_label).toBe("COMPLETE");

      writeFileSync(
        join(repo, "src", "buggy.ts"),
        "export function bad(x: string) { try { JSON.parse(x); } catch {} return eval(x); }\n",
        "utf8",
      );
      writeFileSync(join(repo, "notes.md"), "# doc\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "add buggy + doc"], { cwd: repo, stdio: "ignore" });

      const prevCwd = process.cwd();
      process.chdir(repo);
      try {
        expect([1, 4]).toContain(await runCli(["review", "--coordinated-v3", "--commit", "HEAD"]));
        expect(await runCli(["review", "--coordinated-v3", "--staged"])).toBe(4);
        expect([1, 4]).toContain(
          await runCli(["review", "--coordinated-v3", "--base", baseSha, "--head", "HEAD", "--format", "json"]),
        );
      } finally {
        process.chdir(prevCwd);
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 150_000);

  it("handles working-tree, staged-change, drift, engine error, and invalid-ref scopes under --coordinated-v3", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-order-a-wt-"));
    try {
      execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "t@example.com"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Tester"], { cwd: repo, stdio: "ignore" });
      mkdirSync(join(repo, "src"), { recursive: true });
      writeFileSync(join(repo, "src", "clean.ts"), "export const ok = 1;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "base"], { cwd: repo, stdio: "ignore" });
      const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();

      let out = "";
      let err = "";
      const io = { writeStdout: (s: string) => { out += s; }, writeStderr: (s: string) => { err += s; } };

      const buggyErrExit = await runCoordinatedReviewCommandV3(
        repo,
        {
          commit: "HEAD",
          optionalAiProvider: async () => ({ engine_id: "ai-opt", required: false, terminal_state: "failed", detail: "crash" }),
        },
        io,
      );
      expect(buggyErrExit).toBe(2);
      expect(err).toContain("ENGINE_ERROR");

      const driftExit = await runCoordinatedReviewCommandV3(
        repo,
        { base: baseSha, snapshotOverrideEnd: { head_sha: "drifted", tree_digest: "drifted" } },
        io,
      );
      expect(driftExit).toBe(3);

      const wtNoChange = await runCoordinatedReviewCommandV3(repo, {}, io);
      expect(wtNoChange).toBe(4);

      writeFileSync(join(repo, "src", "wt.ts"), "export const wt = 1;\n", "utf8");
      const wtChanged = await runCoordinatedReviewCommandV3(repo, {}, io);
      expect(wtChanged).toBe(4);

      execFileSync("git", ["add", "src/wt.ts"], { cwd: repo, stdio: "ignore" });
      const stagedExit = await runCoordinatedReviewCommandV3(repo, { staged: true }, io);
      expect(stagedExit).toBe(4);

      const errRefExit = await runCoordinatedReviewCommandV3(repo, { commit: "nonexistent-ref-xyz" }, io);
      expect(errRefExit).toBe(2);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 150_000);
});
