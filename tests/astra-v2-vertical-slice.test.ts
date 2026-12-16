import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { composeSourceState } from "../src/check.js";
import { reduceFindingStateV2 } from "../src/assurance/review/finding-reducer-v2.js";
import { reconcileCoordinatedReviewExitV3 } from "../src/assurance/review/exit-reconciler-v3.js";
import { verifyCausalRepairV2 } from "../src/assurance/review/causal-fix-verifier-v2.js";
import { evaluateConservativeSelectionImpactV2 } from "../src/assurance/testing/selection-impact-v2.js";
import {
  buildSidecarLineageGraphV2,
  linkFrozenReceiptsByDigestV2,
} from "../src/evidence/lineage-sidecar.js";
import { computeReviewV1 } from "../src/command-functions.js";
import { buildSharedAssuranceProjectionV2 } from "../src/mcp/shared-projection-v2.js";
import { buildReceipt } from "../src/receipt/build.js";
import { renderReceiptJson } from "../src/receipt/json.js";
import { resolveTypeScriptImportsWithCompilerV2 } from "../src/intelligence/compiler-resolver.js";

describe("Astra V2 Section 41 complete 16-step end-to-end functional vertical slice", () => {
  it("executes steps 1-16 cleanly across deterministic and AI-assisted routes while preserving frozen receipts", async () => {
    const repo = mkdtempSync(join(tmpdir(), "ascout-v2-slice-"));
    try {
      // Steps 1 & 2: Identify exact repository + establish authorized scope with known defect & regression test
      execFileSync("git", ["init"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "slice@example.com"], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["config", "user.name", "Slice Tester"], { cwd: repo, stdio: "ignore" });
      mkdirSync(join(repo, "src"), { recursive: true });
      mkdirSync(join(repo, "tests"), { recursive: true });
      writeFileSync(join(repo, "package.json"), JSON.stringify({ name: "slice-fixture", version: "1.0.0" }), "utf8");
      writeFileSync(join(repo, "tsconfig.json"), JSON.stringify({ compilerOptions: { paths: { "@app/*": ["src/*"] } } }), "utf8");
      writeFileSync(join(repo, "src", "parser.ts"), "export function parsePayload(raw: string): unknown {\n  return JSON.parse(raw);\n}\n", "utf8");
      writeFileSync(join(repo, "tests", "parser.test.ts"), "export const regression = () => true;\n", "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "clean base"], { cwd: repo, stdio: "ignore" });
      const baseSha = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).trim();

      // Introduce deliberate REV002 eval defect on candidate commit
      const brokenSrc = "import { parsePayload as _p } from '@app/parser';\nexport function parsePayload(raw: string): unknown {\n  return eval(raw);\n}\n";
      writeFileSync(join(repo, "src", "parser.ts"), brokenSrc, "utf8");
      execFileSync("git", ["add", "."], { cwd: repo, stdio: "ignore" });
      execFileSync("git", ["commit", "-m", "introduce defect"], { cwd: repo, stdio: "ignore" });

      const startState = composeSourceState(repo);

      const compilerRes = resolveTypeScriptImportsWithCompilerV2(repo, [
        { from_file: "src/parser.ts", specifier: "@app/parser" },
      ]);
      expect(compilerRes.edges[0]?.runtime_target).toBe("src/parser.ts");

      // Steps 3-5: Inspect change, detect defect, produce localized finding via computeReviewV1
      const rev = await computeReviewV1(repo, { base: baseSha, head: "HEAD" });
      expect(rev.kind).toBe("report");
      if (rev.kind !== "report" || rev.report.kind !== "deterministic_review") {
        throw new Error("Expected deterministic_review report");
      }
      const det = rev.report;
      expect(det.reviewed_files).toContain("src/parser.ts");
      const evalFinding = det.findings.find((f) => f.rule_id === "REV002");
      expect(evalFinding?.path).toBe("src/parser.ts");
      expect(evalFinding?.line).toBe(3);

      // Steps 6 & 7: Record evidence & counterevidence and resolve verification state via Order V
      const detObs = {
        id: "det-rev002",
        entity_kind: "observation" as const,
        object_kind: "evidence" as const,
        payload_digest: "d1",
        producer_family: "ascout-ast",
        opinion_only: false,
        head_sha: startState.head_sha,
        tree_digest: startState.tree_digest,
        config_digest: "c1",
        policy_digest: "p1",
        domain: "review",
        timestamp_ms: 1000,
      };
      const aiObs = { ...detObs, id: "ai-opt-1", producer_family: "local-qwen", opinion_only: true };
      const graph = buildSidecarLineageGraphV2([detObs, aiObs], []);
      const ctx = { head_sha: startState.head_sha, tree_digest: startState.tree_digest, config_digest: "c1", policy_digest: "p1", domain: "review" };
      const candSpec = {
        rule_id: "REV002",
        subject_path: "src/parser.ts",
        start_line: evalFinding!.line,
        max_line: 20,
        condition: evalFinding!.message,
        failure_mode: "code_injection",
        required_obligation_ids: ["obl-rev002"],
      };

      const detReduced = reduceFindingStateV2(
        candSpec,
        [{ observation: detObs, role: "obligation_witness", obligation_id: "obl-rev002" }],
        graph,
        ctx,
      );
      const aiAssistedReduced = reduceFindingStateV2(
        candSpec,
        [
          { observation: detObs, role: "obligation_witness", obligation_id: "obl-rev002" },
          { observation: aiObs, role: "opinion_advisory" },
        ],
        graph,
        ctx,
      );
      expect(detReduced.state).toBe("CONFIRMED");
      expect(aiAssistedReduced.state).toBe("CONFIRMED");

      // Both deterministic and AI-assisted coordinated exits produce exit 1 (blocking finding)
      const detExit = reconcileCoordinatedReviewExitV3({
        snapshot_start: { head_sha: startState.head_sha, tree_digest: startState.tree_digest },
        snapshot_end: { head_sha: startState.head_sha, tree_digest: startState.tree_digest },
        engine_runs: [{ engine_id: "ascout-core", required: true, terminal_state: "ok", detail: "1 finding" }],
        findings: [detReduced],
        scope_coverage: "complete",
      });
      const aiExit = reconcileCoordinatedReviewExitV3({
        snapshot_start: { head_sha: startState.head_sha, tree_digest: startState.tree_digest },
        snapshot_end: { head_sha: startState.head_sha, tree_digest: startState.tree_digest },
        engine_runs: [
          { engine_id: "ascout-core", required: true, terminal_state: "ok", detail: "1 finding" },
          { engine_id: "local-qwen", required: false, terminal_state: "ok", detail: "advisory" },
        ],
        findings: [aiAssistedReduced],
        scope_coverage: "complete",
      });
      expect(detExit.exit_code).toBe(1);
      expect(aiExit.exit_code).toBe(1);

      // Steps 8 & 9: Select impacted tests and compare against independent full-suite oracle
      const selImpact = evaluateConservativeSelectionImpactV2({
        candidate_head_sha: startState.head_sha,
        trigger_categories: ["direct_symbol_changed"],
        candidate_selected_tests: ["tests/parser.test.ts"],
        full_suite_discovered_tests: ["tests/parser.test.ts"],
        full_suite_discovered_via_candidate_graph: false,
        full_suite_failing_tests: ["tests/parser.test.ts"],
        candidate_failing_tests: ["tests/parser.test.ts"],
        exclusion_proofs: [],
      });
      expect(selImpact.status).toBe("VERIFIED");

      // Steps 10-13: Original fails -> candidate passes -> reverted fails with matching signature (3 receipts)
      const nonPatchHash = createHash("sha256").update(readFileSync(join(repo, "tests", "parser.test.ts"))).digest("hex");
      const repair = await verifyCausalRepairV2({
        path: "src/parser.ts",
        target_rule_id: "REV002",
        target_line: 3,
        head_sha: startState.head_sha,
        original_source: brokenSrc,
        original_snippet: "return eval(raw);",
        replacement_snippet: "return JSON.parse(raw);",
        expected_defect_signature: "EVAL_EXEC_INJECTION",
        oracle_digest: "oracle-1",
        frozen_oracle_digest_seen: "oracle-1",
        policy_digest: "pol-1",
        frozen_policy_digest_seen: "pol-1",
        expected_non_patch_digest: nonPatchHash,
        run_original_copy: () => ({
          copy_tree_digest: createHash("sha256").update(brokenSrc).digest("hex"),
          non_patch_bytes_digest: nonPatchHash,
          passed: false,
          observed_defect_signature: "EVAL_EXEC_INJECTION",
        }),
        run_candidate_copy: (patched) => ({
          copy_tree_digest: createHash("sha256").update(patched).digest("hex"),
          non_patch_bytes_digest: nonPatchHash,
          passed: !patched.includes("eval(") && patched.includes("JSON.parse(raw)"),
          observed_defect_signature: null,
        }),
        run_reverted_copy: (reverted) => ({
          copy_tree_digest: createHash("sha256").update(reverted).digest("hex"),
          non_patch_bytes_digest: nonPatchHash,
          passed: !reverted.includes("eval("),
          observed_defect_signature: "EVAL_EXEC_INJECTION",
        }),
      });
      expect(repair.verified).toBe(true);
      expect(repair.receipts.map((r) => r.phase)).toEqual(["original", "candidate", "reverted"]);

      // Step 14: Durable ReceiptV1 + Order E digest link without modifying frozen bytes
      const receipt = buildReceipt({
        run: {
          run_id: "run-slice-1",
          ascout_version: "0.5.0",
          started_at: "2026-12-14T00:00:00Z",
          finished_at: "2026-12-14T00:00:01Z",
          config_digest: "c".repeat(64),
        },
        sourceStart: startState,
        sourceEnd: startState,
        comparison: {
          kind: "working_tree_vs_head",
          base_ref: startState.head_sha,
          includes_staged: true,
          includes_unstaged: true,
          includes_untracked_nonignored: true,
          changed_files: [
            {
              path: "src/parser.ts",
              change_kind: "modified",
              line_semantics: "text",
              changed_new_line_ranges: [[3, 3]],
              is_test_file: false,
              is_snapshot: false,
              is_command_surface: false,
            },
          ],
        },
        selection: {
          mode: "native_related",
          initial_scope: { kind: "repository", path: null },
          selected_test_count: 1,
          deselected_test_count: 0,
          total_test_count: 1,
          widened: false,
          widen_triggers: [],
          passes: [],
          limitations: [],
        },
        tasks: [
          {
            task_id: "test:unit",
            task_type: "test",
            authorized_by: "discovery",
            source_path: null,
            argv: ["vitest"],
            argv_redacted: true,
            tool_name: "vitest",
            tool_version: "4.1.12",
            command_surface_changed: false,
            changed_authority_paths: [],
            execution_admission: "normal",
            status: "PASS",
            reason_code: null,
            reason_text: null,
            exit_code: 0,
            started_at: "2026-12-14T00:00:00Z",
            finished_at: "2026-12-14T00:00:01Z",
            duration_ms: 1000,
            observations: { runs: 1, failures: 0 },
            cache_state: "cold",
            evidence_ids: ["ev:cov-1"],
            artifact_refs: [],
            output_truncated: false,
          },
        ],
        exercise: {
          changed_executable_lines: 1,
          exercised_lines: 1,
          not_exercised_lines: 0,
          unresolved_lines: 0,
          changed_files_with_zero_exercised_lines: 0,
          records: [{ path: "src/parser.ts", line: 3, state: "EXERCISED", execution_count: 1, source_task_ids: ["test:unit"] }],
        },
        testChanges: [],
        findings: [],
        evidence: [
          {
            evidence_id: "ev:cov-1",
            run_id: "run-slice-1",
            task_id: "test:unit",
            sequence: 1,
            kind: "coverage",
            sha256: repair.patch_sha256,
            artifact_id: null,
            redacted: true,
            truncated: false,
          },
        ],
        artifacts: [],
      });
      const receiptJson = renderReceiptJson(receipt);
      const linked = linkFrozenReceiptsByDigestV2({
        frozen_receipt_bytes: Buffer.from(receiptJson, "utf8"),
        frozen_assessment_bytes: "{\"status\":\"VERIFIED\"}\n",
        sidecar_digest: repair.patch_sha256,
      });
      expect(linked.back_references_frozen).toBe(0);

      // Step 15: Present consistently across CLI JSON and MCP
      const projection = buildSharedAssuranceProjectionV2({
        candidate_head_sha: startState.head_sha,
        expected_head_sha: startState.head_sha,
        tree_digest: startState.tree_digest,
        source_nonce: "nonce-slice",
        is_non_assurance_plan: false,
        skipped_jobs: [],
        omissions: [],
        next_actions: ["Inspect src/parser.ts:3"],
        items: [
          {
            id: detReduced.instance_id,
            rule_id: "REV002",
            severity: "high",
            state: "CONFIRMED",
            path: "src/parser.ts",
            line: 3,
            summary: evalFinding!.message,
          },
        ],
      });
      expect(projection.cli_json_ids).toEqual([detReduced.instance_id]);
      expect(projection.mcp_page.items[0]?.id).toBe(detReduced.instance_id);

      // Step 16: Reject stale or incomplete evidence
      const staleExit = reconcileCoordinatedReviewExitV3({
        snapshot_start: { head_sha: startState.head_sha, tree_digest: startState.tree_digest },
        snapshot_end: { head_sha: baseSha, tree_digest: startState.tree_digest },
        engine_runs: [{ engine_id: "ascout-core", required: true, terminal_state: "ok", detail: "ok" }],
        findings: [detReduced],
        scope_coverage: "complete",
      });
      expect(staleExit.exit_code).toBe(3);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  }, 20_000);
});
