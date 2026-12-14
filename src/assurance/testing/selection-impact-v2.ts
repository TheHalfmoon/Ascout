export type ImpactTriggerCategoryV2 =
  | "alias_target_changed"
  | "file_moved_or_removed"
  | "reexport_deleted"
  | "client_or_schema_regenerated"
  | "conditional_export_or_lock_changed"
  | "migration_or_shared_api_changed"
  | "direct_symbol_changed";

export interface ExclusionProofRecordV2 {
  readonly test_id: string;
  readonly reason: string;
  readonly independent_check: string;
}

export interface SelectionImpactInputV2 {
  readonly candidate_head_sha: string;
  readonly trigger_categories: readonly ImpactTriggerCategoryV2[];
  readonly candidate_selected_tests: readonly string[];
  readonly full_suite_discovered_tests: readonly string[];
  readonly full_suite_discovered_via_candidate_graph: boolean;
  readonly full_suite_failing_tests: readonly string[];
  readonly candidate_failing_tests: readonly string[];
  readonly exclusion_proofs: readonly ExclusionProofRecordV2[];
  readonly budget_exhausted?: boolean;
  readonly unknown_remote_consumer?: boolean;
}

export interface SelectionImpactReportV2 {
  readonly status: "VERIFIED" | "SUSPENDED" | "INCOMPLETE";
  readonly selected_test_count: number;
  readonly full_suite_count: number;
  readonly missed_failing_tests: readonly string[];
  readonly narrowing_suspended: boolean;
  readonly invalidates_cached_exclusions: boolean;
  readonly oracle_independent: boolean;
  readonly statistical_miss_upper_bound_95: number | null;
  readonly omission_reasons: readonly string[];
}

/**
 * Evaluates conservative test-impact selection against an independently discovered full-suite
 * oracle across alias, rename, re-export, generator, conditional export, and migration changes,
 * suspending narrowing whenever a targeted run misses a full-suite failure.
 */
export function evaluateConservativeSelectionImpactV2(
  input: SelectionImpactInputV2,
): SelectionImpactReportV2 {
  const omissionReasons: string[] = [];
  if (input.budget_exhausted === true) {
    omissionReasons.push("SELECTION_BUDGET_EXHAUSTED");
  }
  if (input.unknown_remote_consumer === true) {
    omissionReasons.push("UNKNOWN_REMOTE_CONSUMER_REVISION");
  }

  const oracleIndependent = !input.full_suite_discovered_via_candidate_graph;
  if (!oracleIndependent) {
    omissionReasons.push("CIRCULAR_FULL_SUITE_ORACLE");
  }

  const candidateSelectedSet = new Set(input.candidate_selected_tests);
  const candidateFailSet = new Set(input.candidate_failing_tests);
  const fullDiscoveredSet = new Set(input.full_suite_discovered_tests);
  const proofMap = new Map(
    input.exclusion_proofs
      .filter((p) => p.reason.trim().length > 0 && p.independent_check.trim().length > 0)
      .map((p) => [p.test_id, p]),
  );

  for (const testId of fullDiscoveredSet) {
    if (!candidateSelectedSet.has(testId) && !proofMap.has(testId)) {
      omissionReasons.push(`UNPROVEN_EXCLUSION:${testId}`);
    }
  }

  const uniqueFullFails = Array.from(new Set(input.full_suite_failing_tests));
  const missedFailures = uniqueFullFails
    .filter((t) => !candidateFailSet.has(t))
    .sort();

  const narrowingSuspended = missedFailures.length > 0;
  const nFails = uniqueFullFails.length;
  const upperBound95 =
    nFails > 0 && missedFailures.length === 0
      ? Number((1 - Math.pow(0.05, 1 / nFails)).toFixed(6))
      : null;

  let status: "VERIFIED" | "SUSPENDED" | "INCOMPLETE" = "VERIFIED";
  if (narrowingSuspended) {
    status = "SUSPENDED";
    omissionReasons.push(`NARROWING_SUSPENDED_MISSED_FAILURES:${missedFailures.join(",")}`);
  } else if (omissionReasons.length > 0 || input.trigger_categories.length === 0 || fullDiscoveredSet.size === 0) {
    status = "INCOMPLETE";
  }

  return {
    status,
    selected_test_count: candidateSelectedSet.size,
    full_suite_count: fullDiscoveredSet.size,
    missed_failing_tests: missedFailures,
    narrowing_suspended: narrowingSuspended,
    invalidates_cached_exclusions: narrowingSuspended,
    oracle_independent: oracleIndependent,
    statistical_miss_upper_bound_95: upperBound95,
    omission_reasons: omissionReasons,
  };
}
