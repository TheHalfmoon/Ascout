import { describe, expect, it } from "vitest";

import { evaluateFiveModelArmsV2 } from "../src/assurance/review/model-arm-evaluator.js";
import {
  evaluateSupplyChainReachabilityV2,
  type PackageComponentRecordV2,
} from "../src/assurance/security/supply-chain-reachability-v2.js";
import { evaluateConservativeSelectionImpactV2 } from "../src/assurance/testing/selection-impact-v2.js";
import { evaluateMutantEffectivenessV2 } from "../src/assurance/test/mutant-discrimination-v2.js";
import { verifyCausalRepairV2 } from "../src/assurance/review/causal-fix-verifier-v2.js";
import {
  authorizeHostPublicationV2,
  buildSharedAssuranceProjectionV2,
} from "../src/mcp/shared-projection-v2.js";
import { renderStudioEvidenceDrilldownV2 } from "../src/serve/evidence-drilldown-v2.js";
import { evaluateCandidateClosureV2 } from "../src/quality/candidate-closure-v2.js";

function pkg(ver: string, overrides: Partial<PackageComponentRecordV2> = {}): PackageComponentRecordV2 {
  return {
    identity: {
      ecosystem: "npm",
      normalized_name: "minimist",
      version: ver,
      origin: "registry",
      integrity: `sha512-${ver}`,
      target: "node",
    },
    edge_class: "transitive",
    installed: "yes",
    referenced: "no",
    loaded: "no",
    observed: "no",
    potentially_reachable: "no",
    lockfile_present: true,
    artifact_present: true,
    license_id: "MIT",
    copyleft_or_exception: false,
    ...overrides,
  };
}

describe("wave3 Orders M, D, T, U, F, C, J, Z verification contracts", () => {
  it("Order M compares five model arms with pinned offline provenance and rejects egress/malformed promotions", () => {
    const detPin = { model_id: "none", runtime: "deterministic" as const, weight_sha256: "n/a", license: "Apache-2.0", quantization: "none", offline_only: true };
    const qwenPin = { model_id: "qwen-coder-7b", runtime: "ollama" as const, weight_sha256: "a".repeat(64), license: "Apache-2.0", quantization: "Q4_K_M", offline_only: true };

    const pass = evaluateFiveModelArmsV2([
      { arm: "deterministic", runtime_pin: detPin, true_positives: 5, false_positives: 1, false_negatives: 5, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 50, tokens_used: 0 },
      { arm: "prompt_only", runtime_pin: qwenPin, true_positives: 6, false_positives: 2, false_negatives: 4, malformed_responses: 1, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 1200, analysis_ms: 400, tokens_used: 900 },
      { arm: "retrieval", runtime_pin: qwenPin, true_positives: 7, false_positives: 1, false_negatives: 3, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 420, tokens_used: 1400 },
      { arm: "tool_assisted", runtime_pin: qwenPin, true_positives: 8, false_positives: 1, false_negatives: 2, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 600, tokens_used: 2100 },
      { arm: "multi_model_challenger", runtime_pin: qwenPin, true_positives: 9, false_positives: 1, false_negatives: 1, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 900, analysis_ms: 700, tokens_used: 3000 },
    ]);
    expect(pass.passed).toBe(true);
    expect(pass.arms_evaluated).toHaveLength(5);
    expect(pass.promote_second_model).toBe(true);

    expect(() =>
      evaluateFiveModelArmsV2([{ arm: "prompt_only", runtime_pin: qwenPin, true_positives: 0, false_positives: 0, false_negatives: 0, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 1, tokens_used: 1 }]),
    ).toThrow(/MISSING_DETERMINISTIC_BASELINE_ARM/);

    const bad = evaluateFiveModelArmsV2([
      { arm: "deterministic", runtime_pin: detPin, true_positives: 0, false_positives: 0, false_negatives: 0, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 1, tokens_used: 0 },
      { arm: "prompt_only", runtime_pin: { ...qwenPin, weight_sha256: "" }, true_positives: -1, false_positives: 0, false_negatives: 0, malformed_responses: 1, malformed_promoted: 1, network_egress_bytes: 128, cold_load_ms: 0, analysis_ms: 1, tokens_used: 1 },
      { arm: "prompt_only", runtime_pin: { ...qwenPin, offline_only: false }, true_positives: 0, false_positives: 0, false_negatives: 0, malformed_responses: 0, malformed_promoted: 0, network_egress_bytes: 0, cold_load_ms: 0, analysis_ms: 1, tokens_used: 1 },
    ]);
    expect(bad.passed).toBe(false);
    expect(bad.failure_reasons).toContain("DUPLICATE_MODEL_ARM:prompt_only");
    expect(bad.failure_reasons).toContain("INVALID_ARM_METRICS:prompt_only");
    expect(bad.failure_reasons).toContain("UNPINNED_MODEL_PROVENANCE:prompt_only");
    expect(bad.failure_reasons).toContain("OFFLINE_EGRESS_VIOLATION:prompt_only");
    expect(bad.failure_reasons).toContain("MALFORMED_RESPONSE_PROMOTED:prompt_only");
  });

  it("Order D separates multi-version reachability facets, stale advisories, and license exceptions", () => {
    const v1 = pkg("1.2.5", { installed: "yes", loaded: "yes", copyleft_or_exception: true, license_id: "GPL-3.0-only" });
    const v2 = pkg("1.2.8", { edge_class: "direct", lockfile_present: true, artifact_present: false });
    const k1 = "npm|minimist|1.2.5|registry|sha512-1.2.5|node";

    const clean = evaluateSupplyChainReachabilityV2(
      [pkg("1.2.8", { edge_class: "direct", potentially_reachable: "no" })],
      { source: "osv-offline", db_digest: "db1", available: true, issued_at_ms: 1000, acquired_at_ms: 1000, max_age_ms: 5000, now_ms: 2000 },
      [],
    );
    expect(clean.status).toBe("VERIFIED_CLEAN");

    const findingsRep = evaluateSupplyChainReachabilityV2(
      [v1, v2],
      { source: "osv-offline", db_digest: "db1", available: true, issued_at_ms: 1000, acquired_at_ms: 1000, max_age_ms: 5000, now_ms: 2000 },
      [{ advisory_id: "CVE-1", component_key: k1, severity: "high", detail: "token ghp_12345678901234567890123456789012" }],
    );
    expect(findingsRep.status).toBe("FINDINGS");
    expect(findingsRep.reachable_vulnerability_keys).toEqual([k1]);
    expect(findingsRep.license_exceptions).toHaveLength(1);
    expect(findingsRep.redacted_findings[0]?.detail).not.toContain("ghp_");

    const installedOnly = evaluateSupplyChainReachabilityV2(
      [pkg("1.0.0", { installed: "yes", loaded: "no", observed: "no", potentially_reachable: "unknown" })],
      { source: "osv-offline", db_digest: "", available: false, issued_at_ms: 1000, acquired_at_ms: 1000, max_age_ms: 5000, now_ms: 2000 },
      [
        { advisory_id: "CVE-2", component_key: "npm|minimist|1.0.0|registry|sha512-1.0.0|node", severity: "low", detail: "unreached" },
        { advisory_id: "CVE-MISSING", component_key: "npm|other|1|reg|x|node", severity: "low", detail: "none" },
      ],
    );
    expect(installedOnly.status).toBe("INCOMPLETE");
    expect(installedOnly.advisory_db_status).toBe("MISSING");
    expect(installedOnly.installed_only_risk_keys).toHaveLength(1);

    const staleDb = evaluateSupplyChainReachabilityV2(
      [],
      { source: "osv", db_digest: "d", available: true, issued_at_ms: 1000, acquired_at_ms: 1000, max_age_ms: 100, now_ms: 9999 },
      [],
    );
    expect(staleDb.advisory_db_status).toBe("STALE");

    const nanOrUnknown = evaluateSupplyChainReachabilityV2(
      [pkg("2.0.0", { referenced: "unknown" })],
      { source: "osv", db_digest: "d", available: true, issued_at_ms: 1000, acquired_at_ms: 900, max_age_ms: Number.NaN, now_ms: 2000 },
      [],
    );
    expect(nanOrUnknown.status).toBe("INCOMPLETE");
    expect(nanOrUnknown.advisory_db_status).toBe("STALE");
    expect(nanOrUnknown.blocking_reasons.some((r) => r.startsWith("UNKNOWN_REACHABILITY_FACET:"))).toBe(true);

    expect(() => evaluateSupplyChainReachabilityV2([v1, v1], { source: "o", db_digest: "d", available: true, issued_at_ms: 1, acquired_at_ms: 1, max_age_ms: 10, now_ms: 2 }, [])).toThrow(/DUPLICATE_PACKAGE_TUPLE/);
  });

  it("Order T suspends narrowing on any missed failure and enforces independent full-suite oracle", () => {
    const ok = evaluateConservativeSelectionImpactV2({
      candidate_head_sha: "h1",
      trigger_categories: ["alias_target_changed", "conditional_export_or_lock_changed"],
      candidate_selected_tests: ["t1"],
      full_suite_discovered_tests: ["t1", "t2"],
      full_suite_discovered_via_candidate_graph: false,
      full_suite_failing_tests: ["t1"],
      candidate_failing_tests: ["t1"],
      exclusion_proofs: [{ test_id: "t2", reason: "disjoint workspace", independent_check: "package.json" }],
    });
    expect(ok.status).toBe("VERIFIED");
    expect(ok.statistical_miss_upper_bound_95).toBeCloseTo(0.95, 5);

    const missed = evaluateConservativeSelectionImpactV2({
      candidate_head_sha: "h1",
      trigger_categories: [],
      candidate_selected_tests: ["t1"],
      full_suite_discovered_tests: ["t1", "t2"],
      full_suite_discovered_via_candidate_graph: true,
      full_suite_failing_tests: ["t1", "t2"],
      candidate_failing_tests: ["t1"],
      exclusion_proofs: [],
      budget_exhausted: true,
      unknown_remote_consumer: true,
    });
    expect(missed.status).toBe("SUSPENDED");
    expect(missed.narrowing_suspended).toBe(true);
    expect(missed.invalidates_cached_exclusions).toBe(true);
    expect(missed.statistical_miss_upper_bound_95).toBeNull();

    const zeroTriggersIncomplete = evaluateConservativeSelectionImpactV2({
      candidate_head_sha: "h1",
      trigger_categories: [],
      candidate_selected_tests: ["t1"],
      full_suite_discovered_tests: ["t1", "t2"],
      full_suite_discovered_via_candidate_graph: false,
      full_suite_failing_tests: [],
      candidate_failing_tests: [],
      exclusion_proofs: [{ test_id: "t2", reason: "   ", independent_check: "" }],
    });
    expect(zeroTriggersIncomplete.status).toBe("INCOMPLETE");
    expect(zeroTriggersIncomplete.omission_reasons).toContain("UNPROVEN_EXCLUSION:t2");
  });

  it("Order U separates mutant buckets strictly without counting timeouts/invalid as kills", () => {
    const mixed = evaluateMutantEffectivenessV2(
      [
        { mutant_id: "m1", seed: 1, boundary_category: "boundary", bucket: "killed" },
        { mutant_id: "m2", seed: 2, boundary_category: "authorization", bucket: "survived" },
        { mutant_id: "m3", seed: 3, boundary_category: "error_recovery", bucket: "equivalent", equivalence_rationale: "dead branch" },
        { mutant_id: "m4", seed: 4, boundary_category: "concurrency", bucket: "equivalent" },
        { mutant_id: "m5", seed: 5, boundary_category: "boundary", bucket: "invalid" },
        { mutant_id: "m6", seed: 6, boundary_category: "boundary", bucket: "timed_out" },
      ],
      8,
      [{ generator: "fast-check", generator_version: "3.0.0", seed: 42, shrink_steps: 3, minimized_input_digest: "abc" }],
      5,
    );
    expect(mixed.bucket_counts).toEqual({ killed: 1, survived: 1, equivalent: 1, invalid: 1, timed_out: 0, unresolved: 1 });
    expect(mixed.budget_loss_count).toBe(1);
    expect(mixed.planned_unexecuted).toBe(3);
    expect(mixed.mutation_score).toBe(0.5);
    expect(mixed.status).toBe("WEAK_SURVIVORS");

    const zeroDenom = evaluateMutantEffectivenessV2(
      [{ mutant_id: "m1", seed: 1, boundary_category: "boundary", bucket: "timed_out" }],
      1,
    );
    expect(zeroDenom.mutation_score).toBeNull();
    expect(zeroDenom.status).toBe("UNKNOWN");

    const allKilled = evaluateMutantEffectivenessV2(
      [{ mutant_id: "m1", seed: 1, boundary_category: "boundary", bucket: "killed" }],
      1,
    );
    expect(allKilled.status).toBe("DISCRIMINATING");
    expect(() =>
      evaluateMutantEffectivenessV2(
        [
          { mutant_id: "m1", seed: 1, boundary_category: "boundary", bucket: "killed" },
          { mutant_id: "m1", seed: 2, boundary_category: "boundary", bucket: "killed" },
        ],
        2,
      ),
    ).toThrow(/DUPLICATE_MUTANT_ID/);
  });

  it("Order F proves causal original -> candidate -> reverted across 3 disposable copies with receipts", async () => {
    const baseInput = {
      path: "src/p.ts",
      target_rule_id: "REV002",
      target_line: 1,
      head_sha: "e".repeat(40),
      original_source: "export function bad(x: string) { return eval(x); }\n",
      original_snippet: "return eval(x);",
      replacement_snippet: "return JSON.parse(x);",
      expected_defect_signature: "EVAL_EXEC",
      oracle_digest: "ora-1",
      frozen_oracle_digest_seen: "ora-1",
      policy_digest: "pol-1",
      frozen_policy_digest_seen: "pol-1",
      expected_non_patch_digest: "np-1",
      run_original_copy: () => ({ copy_tree_digest: "c1", non_patch_bytes_digest: "np-1", passed: false, observed_defect_signature: "EVAL_EXEC" }),
      run_candidate_copy: () => ({ copy_tree_digest: "c2", non_patch_bytes_digest: "np-1", passed: true, observed_defect_signature: null }),
      run_reverted_copy: () => ({ copy_tree_digest: "c3", non_patch_bytes_digest: "np-1", passed: false, observed_defect_signature: "EVAL_EXEC" }),
    };

    const ok = await verifyCausalRepairV2(baseInput);
    expect(ok.verified).toBe(true);
    expect(ok.verdict).toBe("CAUSALLY_VERIFIED_PROPOSAL");
    expect(ok.advisory_only).toBe(true);
    expect(ok.auto_apply_blocked).toBe(true);
    expect(ok.receipts).toHaveLength(3);
    expect(ok.inverse_patch_sha256).toHaveLength(64);

    const oracleTampered = await verifyCausalRepairV2({
      ...baseInput,
      frozen_oracle_digest_seen: "tampered",
      frozen_policy_digest_seen: "tampered",
      altered_tests_or_assertions: true,
      out_of_scope_edits: ["src/other.ts"],
    });
    expect(oracleTampered.verdict).toBe("REJECTED_REPAIR");
    expect(oracleTampered.failure_reasons).toHaveLength(4);

    const badMech = await verifyCausalRepairV2({ ...baseInput, original_snippet: "not-found" });
    expect(badMech.failure_reasons).toEqual(["MECHANICAL_GATES_FAILED"]);

    const origMut = await verifyCausalRepairV2({
      ...baseInput,
      run_original_copy: () => ({ copy_tree_digest: "c1", non_patch_bytes_digest: "tampered", passed: false, observed_defect_signature: "EVAL_EXEC" }),
    });
    expect(origMut.verdict).toBe("MISSING_CONTROL_STOPPED");

    const origPass = await verifyCausalRepairV2({
      ...baseInput,
      run_original_copy: () => ({ copy_tree_digest: "c1", non_patch_bytes_digest: "np-1", passed: true, observed_defect_signature: null }),
    });
    expect(origPass.verdict).toBe("MISSING_CONTROL_STOPPED");

    // Must-Fix #4: exact-offset revert preserves earlier identical replacement snippets and '$&' strings
    let capturedRevert = "";
    const exactOffsetRevert = await verifyCausalRepairV2({
      ...baseInput,
      original_source: "const ok = JSON.parse(y);\nexport function bad(x: string) { return eval(x); }\n",
      original_snippet: "return eval(x);",
      replacement_snippet: "return JSON.parse(y);",
      target_line: 2,
      run_reverted_copy: (rev) => {
        capturedRevert = rev;
        return { copy_tree_digest: "c3", non_patch_bytes_digest: "np-1", passed: false, observed_defect_signature: "EVAL_EXEC" };
      },
    });
    expect(exactOffsetRevert.verified).toBe(true);
    expect(capturedRevert).toBe("const ok = JSON.parse(y);\nexport function bad(x: string) { return eval(x); }\n");

    const dollarPatternRevert = await verifyCausalRepairV2({
      ...baseInput,
      original_source: "export function bad() { return '$&'; }\n",
      original_snippet: "return '$&';",
      replacement_snippet: "return 'safe';",
      target_line: 1,
      run_reverted_copy: (rev) => ({
        copy_tree_digest: "c3",
        non_patch_bytes_digest: "np-1",
        passed: rev !== "export function bad() { return '$&'; }\n",
        observed_defect_signature: "EVAL_EXEC",
      }),
    });
    expect(dollarPatternRevert.verified).toBe(true);

    const candMut = await verifyCausalRepairV2({
      ...baseInput,
      run_candidate_copy: () => ({ copy_tree_digest: "c2", non_patch_bytes_digest: "drifted", passed: true, observed_defect_signature: null }),
    });
    expect(candMut.failure_reasons).toEqual(["NON_PATCH_INPUTS_MUTATED"]);

    const candFail = await verifyCausalRepairV2({
      ...baseInput,
      run_candidate_copy: () => ({ copy_tree_digest: "c2", non_patch_bytes_digest: "np-1", passed: false, observed_defect_signature: "EVAL_EXEC" }),
    });
    expect(candFail.failure_reasons).toEqual(["CANDIDATE_FAILED_FROZEN_ORACLE"]);

    const revPass = await verifyCausalRepairV2({
      ...baseInput,
      run_reverted_copy: () => ({ copy_tree_digest: "c3", non_patch_bytes_digest: "np-1", passed: true, observed_defect_signature: null }),
    });
    expect(revPass.failure_reasons).toEqual(["REVERT_CONTROL_MISMATCH"]);
  });

  it("Orders C, J, Z preserve CLI/MCP/SARIF parity, RTL drilldown, and founder-reserved closure", () => {
    const items = [
      { id: "id-1", rule_id: "SEC001", severity: "critical" as const, state: "CONFIRMED" as const, path: "src/a.ts", line: 10, summary: "bad" },
      { id: "id-2", rule_id: "REV001", severity: "low" as const, state: "DISPUTED" as const, path: "src/b.ts", line: 20, summary: "warn" },
    ];
    const projFail = buildSharedAssuranceProjectionV2({
      candidate_head_sha: "h1",
      expected_head_sha: "h1",
      tree_digest: "t1",
      source_nonce: "n1",
      is_non_assurance_plan: false,
      skipped_jobs: [],
      omissions: ["docs/a.md"],
      next_actions: ["ascout security"],
      items,
      page_size: 1,
    });
    expect(projFail.status).toBe("FAIL");
    expect(projFail.cli_json_ids).toEqual(projFail.sarif_rule_results.map((r) => r.id));
    expect(projFail.mcp_page.items.map((i) => i.id)).toEqual(["id-1"]);
    expect(projFail.mcp_page.has_more).toBe(true);

    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "old",
        expected_head_sha: "new",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: ["macos"],
        omissions: [],
        next_actions: [],
        items: [],
      }).status,
    ).toBe("STALE_HEAD");
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: true,
        skipped_jobs: [],
        omissions: [],
        next_actions: [],
        items: [],
      }).status,
    ).toBe("NON_ASSURANCE_PLAN");
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: [],
        omissions: [],
        next_actions: [],
        items: [items[1]!],
      }).status,
    ).toBe("INCOMPLETE");
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: ["linux"],
        omissions: [],
        next_actions: [],
        items: [],
      }).status,
    ).toBe("INCOMPLETE");
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: [],
        omissions: [],
        next_actions: [],
        items: [
          { ...items[1]!, state: "STRONGLY_SUPPORTED" },
          { ...items[1]!, id: "id-3", state: "EXTERNALLY_UNTESTABLE" },
        ],
        page: Number.NaN,
        page_size: Number.NaN,
      }).status,
    ).toBe("INCOMPLETE");
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: [],
        omissions: [],
        next_actions: [],
        items: [
          { ...items[1]!, state: "STRONGLY_SUPPORTED" },
          { ...items[1]!, id: "id-3", state: "EXTERNALLY_UNTESTABLE" },
        ],
        page: 2,
        page_size: 1,
      }).mcp_page.items.map((i) => i.id),
    ).toEqual(["id-3"]);
    expect(
      buildSharedAssuranceProjectionV2({
        candidate_head_sha: "h1",
        expected_head_sha: "h1",
        tree_digest: "t1",
        source_nonce: "n1",
        is_non_assurance_plan: false,
        skipped_jobs: [],
        omissions: [],
        next_actions: [],
        items: [],
      }).status,
    ).toBe("PASS");

    const blankAuth = authorizeHostPublicationV2({
      expected_repository: "",
      actual_repository: "",
      expected_event: "merge_group",
      actual_event: "merge_group",
      expected_candidate_sha: "h1",
      actual_candidate_sha: "h1",
      expected_artifact_digest: "d1",
      actual_artifact_digest: "d1",
      expected_nonce: "n1",
      actual_nonce: "n1",
      collector_from_fork: false,
      publisher_has_auth_token: true,
      triggered_by_repo_comment_or_instruction: false,
    });
    expect(blankAuth.authorized).toBe(false);
    expect(blankAuth.rejection_reasons).toContain("MISSING_REQUIRED_AUTH_FIELDS");

    const hostDeny = authorizeHostPublicationV2({
      expected_repository: "TheHalfMoon/Ascout",
      actual_repository: "evil/fork",
      expected_event: "merge_group",
      actual_event: "pull_request",
      expected_candidate_sha: "h1",
      actual_candidate_sha: "h0",
      expected_artifact_digest: "d1",
      actual_artifact_digest: "d0",
      expected_nonce: "n1",
      actual_nonce: "n0",
      collector_from_fork: true,
      publisher_has_auth_token: true,
      triggered_by_repo_comment_or_instruction: true,
    });
    expect(hostDeny.authorized).toBe(false);
    expect(hostDeny.rejection_reasons).toHaveLength(7);

    const arRtl = renderStudioEvidenceDrilldownV2({
      candidate_sha: "abc1234",
      base_sha: "0001111",
      locale: "ar",
      coverage_label: "كامل",
      items: [
        {
          obligation_id: "obl-1",
          obligation_title: "تحقق",
          status: "BLOCKED",
          source_path: "src/app.ts",
          source_sha: "a".repeat(40),
          diff_line: "+return JSON.parse(raw);",
          supporting_witness: "test pass",
          contrary_witness: null,
          artifact_ref: "cas://sha256:1234",
          next_cli_command: "ascout review --coordinated-v3",
        },
      ],
    });
    expect(arRtl.direction).toBe("rtl");
    expect(arRtl.isolates_ltr_tokens_in_rtl).toBe(true);
    expect(arRtl.honors_reduced_motion_and_contrast).toBe(true);
    expect(arRtl.max_keyboard_actions_to_next_cmd).toBe(3);
    expect(arRtl.html).not.toContain("<style>");
    expect(arRtl.html).not.toContain('style="');

    const enLtr = renderStudioEvidenceDrilldownV2({
      candidate_sha: "abc1234",
      base_sha: "0001111",
      locale: "en",
      coverage_label: "complete",
      items: [
        {
          obligation_id: "obl-1",
          obligation_title: "Check",
          status: "DISPUTED",
          source_path: "src/app.ts",
          source_sha: "a".repeat(40),
          diff_line: "-eval(raw)",
          supporting_witness: "s1",
          contrary_witness: "c1",
          artifact_ref: "cas://1",
          next_cli_command: "ascout check",
        },
      ],
    });
    expect(enLtr.direction).toBe("ltr");

    const closurePass = evaluateCandidateClosureV2({
      candidate_sha: "h1",
      tree_digest: "t1",
      tarball_sha256: "a".repeat(64),
      sbom_sha256: "b".repeat(64),
      clean_install_verified: true,
      rollback_verified: true,
      a09_review_head_sha: "h1",
      a09_review_verdict: "ACCEPTABLE",
      frozen_promised_order_ids: ["I", "Q", "E"],
      orders: [
        { order_id: "G", promised: false, status: "PASS", depends_on: [] },
        { order_id: "H", promised: false, status: "PASS", depends_on: ["G"] },
        { order_id: "I", promised: true, status: "PASS", depends_on: ["H"] },
        { order_id: "Q", promised: true, status: "PASS", depends_on: [] },
        { order_id: "E", promised: true, status: "PASS", depends_on: [] },
        { order_id: "M", promised: false, status: "ABSENT_OPTIONAL", depends_on: [] },
      ],
    });
    expect(closurePass.eligible).toBe(true);
    expect(closurePass.excluded_optional_orders).toEqual(["M"]);
    expect(closurePass.founder_reserved.signing).toBe("HOLD");
    expect(closurePass.founder_reserved.release_gates_nogo).toBe(true);

    const closureFail = evaluateCandidateClosureV2({
      candidate_sha: "",
      tree_digest: "",
      tarball_sha256: "z".repeat(64),
      sbom_sha256: "bad",
      clean_install_verified: false,
      rollback_verified: false,
      a09_review_head_sha: "old",
      a09_review_verdict: "CHANGES_REQUIRED",
      frozen_promised_order_ids: ["Z", "F"],
      downgrade_attempt_order_ids: ["F"],
      orders: [
        { order_id: "F", promised: true, status: "PASS", depends_on: ["U", "R"] },
        { order_id: "F", promised: true, status: "PASS", depends_on: ["U", "R"] },
        { order_id: "R", promised: false, status: "PASS", depends_on: ["R", "MISSING_TRANSITIVE"] },
      ],
    });
    expect(closureFail.eligible).toBe(false);
    expect(closureFail.blocker_reasons).toContain("MISSING_CANDIDATE_IDENTITY");
    expect(closureFail.blocker_reasons).toContain("DUPLICATE_ORDER_RECORD:F");
    expect(closureFail.blocker_reasons).toContain("PROMISED_DEPENDENCY_NOT_PASSED:F->MISSING_TRANSITIVE");

    const emptyScopeClosure = evaluateCandidateClosureV2({
      candidate_sha: "h1",
      tree_digest: "t1",
      tarball_sha256: "a".repeat(64),
      sbom_sha256: "b".repeat(64),
      clean_install_verified: true,
      rollback_verified: true,
      a09_review_head_sha: "h1",
      a09_review_verdict: "ACCEPTABLE",
      frozen_promised_order_ids: [],
      orders: [],
    });
    expect(emptyScopeClosure.eligible).toBe(false);
    expect(emptyScopeClosure.blocker_reasons).toContain("EMPTY_FROZEN_PROMISED_SCOPE");
  });
});
