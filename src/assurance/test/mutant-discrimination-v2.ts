export type MutantBucketV2 =
  | "killed"
  | "survived"
  | "equivalent"
  | "invalid"
  | "timed_out"
  | "unresolved";

export interface MutantOutcomeRecordV2 {
  readonly mutant_id: string;
  readonly seed: number;
  readonly boundary_category: "boundary" | "error_recovery" | "authorization" | "concurrency";
  readonly bucket: MutantBucketV2;
  readonly equivalence_rationale?: string;
}

export interface PropertyTraceEvidenceV2 {
  readonly generator: "fast-check" | "hypothesis" | "proptest" | "schemathesis" | "pact";
  readonly generator_version: string;
  readonly seed: number;
  readonly shrink_steps: number;
  readonly minimized_input_digest: string;
}

export interface MutantEffectivenessSummaryV2 {
  readonly user_tests_unmodified: true;
  readonly variant_cap: number;
  readonly budget_loss_count: number;
  readonly bucket_counts: Readonly<Record<MutantBucketV2, number>>;
  readonly planned_unexecuted: number;
  readonly decisive_denominator: number;
  readonly mutation_score: number | null;
  readonly status: "DISCRIMINATING" | "WEAK_SURVIVORS" | "UNKNOWN";
  readonly property_traces: readonly PropertyTraceEvidenceV2[];
  readonly surviving_mutant_ids: readonly string[];
}

export const DEFAULT_MUTANT_VARIANT_CAP_V2 = 20 as const;

/**
 * Evaluates mutation and property/contract effectiveness strictly separating killed, survived,
 * documented equivalent, invalid, timed_out, and unresolved buckets so timeouts or invalid builds
 * can never inflate mutation scores.
 */
export function evaluateMutantEffectivenessV2(
  mutants: readonly MutantOutcomeRecordV2[],
  plannedTotal: number,
  propertyTraces: readonly PropertyTraceEvidenceV2[] = [],
  variantCap: number = DEFAULT_MUTANT_VARIANT_CAP_V2,
): MutantEffectivenessSummaryV2 {
  const cap = Math.max(1, variantCap);
  const executed = mutants.slice(0, cap);
  const budgetLoss = Math.max(0, mutants.length - executed.length);
  const seenIds = new Set<string>();

  const counts: Record<MutantBucketV2, number> = {
    killed: 0,
    survived: 0,
    equivalent: 0,
    invalid: 0,
    timed_out: 0,
    unresolved: 0,
  };
  const survivors: string[] = [];

  for (const mutant of executed) {
    if (seenIds.has(mutant.mutant_id)) {
      throw new Error(`DUPLICATE_MUTANT_ID:${mutant.mutant_id}`);
    }
    seenIds.add(mutant.mutant_id);

    if (mutant.bucket === "equivalent") {
      if (mutant.equivalence_rationale === undefined || mutant.equivalence_rationale.trim().length === 0) {
        counts.unresolved += 1;
        continue;
      }
      counts.equivalent += 1;
      continue;
    }

    counts[mutant.bucket] += 1;
    if (mutant.bucket === "survived") {
      survivors.push(mutant.mutant_id);
    }
  }

  const denominator = counts.killed + counts.survived;
  const score = denominator === 0 ? null : counts.killed / denominator;
  let status: "DISCRIMINATING" | "WEAK_SURVIVORS" | "UNKNOWN" = "UNKNOWN";
  if (score !== null) {
    status = counts.survived > 0 ? "WEAK_SURVIVORS" : "DISCRIMINATING";
  }

  return {
    user_tests_unmodified: true,
    variant_cap: cap,
    budget_loss_count: budgetLoss,
    bucket_counts: counts,
    planned_unexecuted: Math.max(0, plannedTotal - executed.length),
    decisive_denominator: denominator,
    mutation_score: score,
    status,
    property_traces: propertyTraces,
    surviving_mutant_ids: survivors.sort(),
  };
}
