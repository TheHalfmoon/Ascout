import { createHash } from "node:crypto";

import { validateAdvisoryFixProposalV1, type ValidatedFixProposalV1 } from "./fix-validator.js";

export interface CausalExecutionReceiptV2 {
  readonly phase: "original" | "candidate" | "reverted";
  readonly copy_tree_digest: string;
  readonly oracle_digest: string;
  readonly policy_digest: string;
  readonly passed: boolean;
  readonly observed_defect_signature: string | null;
}

export interface CausalCopyRunOutcomeV2 {
  readonly copy_tree_digest: string;
  readonly non_patch_bytes_digest: string;
  readonly passed: boolean;
  readonly observed_defect_signature: string | null;
}

export interface CausalRepairVerificationInputV2 {
  readonly path: string;
  readonly target_rule_id: string;
  readonly target_line: number;
  readonly head_sha: string;
  readonly original_source: string;
  readonly original_snippet: string;
  readonly replacement_snippet: string;
  readonly expected_defect_signature: string;
  readonly oracle_digest: string;
  readonly frozen_oracle_digest_seen: string;
  readonly policy_digest: string;
  readonly frozen_policy_digest_seen: string;
  readonly altered_tests_or_assertions?: boolean;
  readonly out_of_scope_edits?: readonly string[];
  readonly expected_non_patch_digest: string;
  readonly run_original_copy: () => CausalCopyRunOutcomeV2;
  readonly run_candidate_copy: (patchedSource: string) => CausalCopyRunOutcomeV2;
  readonly run_reverted_copy: (revertedSource: string) => CausalCopyRunOutcomeV2;
}

export interface CausalRepairVerificationResultV2 {
  readonly advisory_only: true;
  readonly auto_apply_blocked: true;
  readonly requires_owner_approval: true;
  readonly verified: boolean;
  readonly verdict: "CAUSALLY_VERIFIED_PROPOSAL" | "REJECTED_REPAIR" | "MISSING_CONTROL_STOPPED";
  readonly mechanical_validation: ValidatedFixProposalV1;
  readonly patch_sha256: string;
  readonly inverse_patch_sha256: string;
  readonly receipts: readonly CausalExecutionReceiptV2[];
  readonly failure_reasons: readonly string[];
}

function sha256Text(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Verifies causal repair across 3 sequential disposable copies under a frozen regression oracle
 * and immutable policy bytes (original fails -> candidate passes -> reverted fails with matching
 * signature), emitting bounded execution receipts and inverse-patch digest without auto-applying.
 */
export async function verifyCausalRepairV2(
  input: CausalRepairVerificationInputV2,
): Promise<CausalRepairVerificationResultV2> {
  const failures: string[] = [];
  if (input.frozen_oracle_digest_seen !== input.oracle_digest) {
    failures.push("ORACLE_MUTATION_DETECTED");
  }
  if (input.frozen_policy_digest_seen !== input.policy_digest) {
    failures.push("POLICY_MUTATION_DETECTED");
  }
  if (input.altered_tests_or_assertions === true) {
    failures.push("ASSERTION_OR_TEST_WEAKENED");
  }
  if ((input.out_of_scope_edits ?? []).length > 0) {
    failures.push(`OUT_OF_SCOPE_EDITS:${input.out_of_scope_edits!.join(",")}`);
  }

  const mechanical = await validateAdvisoryFixProposalV1({
    path: input.path,
    target_rule_id: input.target_rule_id,
    target_line: input.target_line,
    head_sha: input.head_sha,
    source: input.original_source,
    original_snippet: input.original_snippet,
    replacement_snippet: input.replacement_snippet,
  });

  const patchSha = sha256Text(mechanical.unified_diff ?? "");
  const patchedSource =
    mechanical.patched_source ?? input.original_source;
  const inverseDiff = `-${input.replacement_snippet}\n+${input.original_snippet}\n`;
  const inversePatchSha = sha256Text(inverseDiff);
  const receipts: CausalExecutionReceiptV2[] = [];

  if (failures.length > 0 || mechanical.gates[0]?.status !== "PASSED" || mechanical.gates[1]?.status !== "PASSED") {
    return {
      advisory_only: true,
      auto_apply_blocked: true,
      requires_owner_approval: true,
      verified: false,
      verdict: "REJECTED_REPAIR",
      mechanical_validation: mechanical,
      patch_sha256: patchSha,
      inverse_patch_sha256: inversePatchSha,
      receipts,
      failure_reasons: failures.length > 0 ? failures : ["MECHANICAL_GATES_FAILED"],
    };
  }

  // Copy 1: Original must reproduce expected defect failure
  const orig = input.run_original_copy();
  receipts.push({
    phase: "original",
    copy_tree_digest: orig.copy_tree_digest,
    oracle_digest: input.oracle_digest,
    policy_digest: input.policy_digest,
    passed: orig.passed,
    observed_defect_signature: orig.observed_defect_signature,
  });
  if (
    orig.passed ||
    orig.observed_defect_signature !== input.expected_defect_signature ||
    orig.non_patch_bytes_digest !== input.expected_non_patch_digest
  ) {
    return {
      advisory_only: true,
      auto_apply_blocked: true,
      requires_owner_approval: true,
      verified: false,
      verdict: "MISSING_CONTROL_STOPPED",
      mechanical_validation: mechanical,
      patch_sha256: patchSha,
      inverse_patch_sha256: inversePatchSha,
      receipts,
      failure_reasons: ["ORIGINAL_DID_NOT_FAIL_FOR_INTENDED_SIGNATURE"],
    };
  }

  // Copy 2: Candidate patch must pass cleanly without altering non-patch inputs
  const cand = input.run_candidate_copy(patchedSource);
  receipts.push({
    phase: "candidate",
    copy_tree_digest: cand.copy_tree_digest,
    oracle_digest: input.oracle_digest,
    policy_digest: input.policy_digest,
    passed: cand.passed,
    observed_defect_signature: cand.observed_defect_signature,
  });
  if (!cand.passed || cand.non_patch_bytes_digest !== input.expected_non_patch_digest) {
    return {
      advisory_only: true,
      auto_apply_blocked: true,
      requires_owner_approval: true,
      verified: false,
      verdict: "REJECTED_REPAIR",
      mechanical_validation: mechanical,
      patch_sha256: patchSha,
      inverse_patch_sha256: inversePatchSha,
      receipts,
      failure_reasons: [
        cand.non_patch_bytes_digest !== input.expected_non_patch_digest
          ? "NON_PATCH_INPUTS_MUTATED"
          : "CANDIDATE_FAILED_FROZEN_ORACLE",
      ],
    };
  }

  // Copy 3: Reverted product hunk keeping regression overlay must fail again with matching signature
  const matchIdx = input.original_source.indexOf(input.original_snippet);
  const revertedSource =
    patchedSource.slice(0, matchIdx) +
    input.original_snippet +
    patchedSource.slice(matchIdx + input.replacement_snippet.length);
  const rev = input.run_reverted_copy(revertedSource);
  receipts.push({
    phase: "reverted",
    copy_tree_digest: rev.copy_tree_digest,
    oracle_digest: input.oracle_digest,
    policy_digest: input.policy_digest,
    passed: rev.passed,
    observed_defect_signature: rev.observed_defect_signature,
  });
  if (
    rev.passed ||
    rev.observed_defect_signature !== input.expected_defect_signature ||
    rev.non_patch_bytes_digest !== input.expected_non_patch_digest
  ) {
    return {
      advisory_only: true,
      auto_apply_blocked: true,
      requires_owner_approval: true,
      verified: false,
      verdict: "REJECTED_REPAIR",
      mechanical_validation: mechanical,
      patch_sha256: patchSha,
      inverse_patch_sha256: inversePatchSha,
      receipts,
      failure_reasons: ["REVERT_CONTROL_MISMATCH"],
    };
  }

  return {
    advisory_only: true,
    auto_apply_blocked: true,
    requires_owner_approval: true,
    verified: true,
    verdict: "CAUSALLY_VERIFIED_PROPOSAL",
    mechanical_validation: mechanical,
    patch_sha256: patchSha,
    inverse_patch_sha256: inversePatchSha,
    receipts,
    failure_reasons: [],
  };
}
