import { createHash } from "node:crypto";

import {
  classifyObservationApplicabilityV2,
  evaluateRootIndependenceV2,
  type ExpectedApplicabilityContextV2,
  type SidecarNodeV2,
  type ValidatedSidecarGraphV2,
} from "../../evidence/lineage-sidecar.js";
import type { FindingVerificationStateV3 } from "./verification-engine.js";

export type ObservationRoleV2 =
  | "opinion_advisory"
  | "factual_support"
  | "deterministic_disproof"
  | "counterevidence"
  | "obligation_witness";

export interface FindingEvidenceRecordV2 {
  readonly observation: SidecarNodeV2;
  readonly role: ObservationRoleV2;
  readonly obligation_id?: string;
  readonly verified_hint?: boolean;
}

export interface FindingCandidateSpecV2 {
  readonly rule_id: string;
  readonly subject_path: string;
  readonly start_line: number;
  readonly max_line: number;
  readonly symbol?: string;
  readonly condition: string;
  readonly failure_mode: string;
  readonly required_obligation_ids: readonly string[];
  readonly external_prerequisite_untestable?: string;
  readonly prior_revision_state?: FindingVerificationStateV3;
}

export interface ReducedFindingLossEntryV2 {
  readonly kind: "candidate_rejected" | "observation_excluded" | "observation_unresolved";
  readonly id: string;
  readonly reason: string;
}

export interface ReducedFindingResultV2 {
  readonly instance_id: string;
  readonly continuity_key: string;
  readonly state: FindingVerificationStateV3;
  readonly state_reason: string;
  readonly transition_from_prior: string | null;
  readonly display_confidence_suppressed: true;
  readonly probability: null;
  readonly independent_non_opinion_roots: readonly string[];
  readonly satisfied_obligation_ids: readonly string[];
  readonly missing_obligation_ids: readonly string[];
  readonly conflict_observation_ids: readonly string[];
  readonly missing_external_prerequisite: string | null;
  readonly loss_accounting: readonly ReducedFindingLossEntryV2[];
}

function stableDigest(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex").slice(0, 16);
}

/**
 * Reduces candidate evidence records strictly through the 7-step Astra V2 priority table over
 * Order E applicability and failure-mode root independence, without sticky cross-revision state
 * or uncalibrated probability displays.
 */
export function reduceFindingStateV2(
  candidate: FindingCandidateSpecV2,
  records: readonly FindingEvidenceRecordV2[],
  graph: ValidatedSidecarGraphV2,
  context: ExpectedApplicabilityContextV2,
): ReducedFindingResultV2 {
  const cleanPath = candidate.subject_path.replace(/\\/gu, "/");
  const symbolPart = candidate.symbol ?? "";
  const instanceId = `inst:${stableDigest(`${candidate.rule_id}|${cleanPath}|${symbolPart}|${candidate.condition}|${candidate.start_line}`)}`;
  const continuityKey = `cont:${stableDigest(`${candidate.rule_id}|${cleanPath}|${symbolPart}|${candidate.condition}`)}`;
  const transition =
    candidate.prior_revision_state !== undefined
      ? `recomputed_from:${candidate.prior_revision_state}`
      : null;

  if (
    candidate.rule_id.trim().length === 0 ||
    candidate.condition.trim().length === 0 ||
    cleanPath.length === 0 ||
    cleanPath.startsWith("/") ||
    /^[A-Za-z]:/u.test(cleanPath) ||
    cleanPath.split("/").includes("..") ||
    !Number.isInteger(candidate.start_line) ||
    !Number.isInteger(candidate.max_line) ||
    candidate.start_line < 1 ||
    candidate.max_line < 1 ||
    candidate.start_line > candidate.max_line
  ) {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "REJECTED",
      state_reason: "INVALID_SUBJECT_OR_IMPOSSIBLE_LOCATION",
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: [],
      satisfied_obligation_ids: [],
      missing_obligation_ids: [...candidate.required_obligation_ids],
      conflict_observation_ids: [],
      missing_external_prerequisite: null,
      loss_accounting: [
        {
          kind: "candidate_rejected",
          id: instanceId,
          reason: "Invalid subject path or out-of-bounds line range",
        },
      ],
    };
  }

  const loss: ReducedFindingLossEntryV2[] = [];
  const applicable: FindingEvidenceRecordV2[] = [];
  let unresolvedCount = 0;

  for (const rec of records) {
    const verdict = classifyObservationApplicabilityV2(rec.observation, context);
    if (verdict.status === "applicable") {
      applicable.push(rec);
    } else if (verdict.status === "unresolved") {
      unresolvedCount += 1;
      loss.push({ kind: "observation_unresolved", id: rec.observation.id, reason: verdict.reason });
    } else {
      loss.push({ kind: "observation_excluded", id: rec.observation.id, reason: verdict.reason });
    }
  }

  const supportIds = applicable
    .filter((r) => r.role === "factual_support" || r.role === "obligation_witness" || r.role === "opinion_advisory")
    .map((r) => r.observation.id);
  const factualSupportIds = applicable
    .filter((r) => r.role === "factual_support" || r.role === "obligation_witness")
    .map((r) => r.observation.id);
  const conflictIds = applicable
    .filter((r) => r.role === "counterevidence")
    .map((r) => r.observation.id);
  const disproofIds = applicable
    .filter((r) => r.role === "deterministic_disproof")
    .map((r) => r.observation.id);

  // Step 2: applicable conflict (including counterevidence OR disproof competing against support)
  if (
    (conflictIds.length > 0 && supportIds.length > 0) ||
    (disproofIds.length > 0 && factualSupportIds.length > 0)
  ) {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "DISPUTED",
      state_reason: "APPLICABLE_EVIDENCE_CONFLICT",
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: [],
      satisfied_obligation_ids: [],
      missing_obligation_ids: [...candidate.required_obligation_ids],
      conflict_observation_ids: Array.from(new Set([...conflictIds, ...disproofIds])).sort(),
      missing_external_prerequisite: null,
      loss_accounting: loss,
    };
  }

  // Step 3: deterministic disproof without competing admissible factual support
  if (disproofIds.length > 0 && factualSupportIds.length === 0) {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "REJECTED",
      state_reason: `DETERMINISTIC_DISPROOF:${Array.from(new Set(disproofIds)).sort().join(",")}`,
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: [],
      satisfied_obligation_ids: [],
      missing_obligation_ids: [...candidate.required_obligation_ids],
      conflict_observation_ids: Array.from(new Set(disproofIds)).sort(),
      missing_external_prerequisite: null,
      loss_accounting: loss,
    };
  }

  const satisfiedObligations = new Set<string>();
  for (const rec of applicable) {
    if (rec.role === "obligation_witness" && rec.obligation_id !== undefined) {
      satisfiedObligations.add(rec.obligation_id);
    }
  }
  const missingObligations = candidate.required_obligation_ids.filter((id) => !satisfiedObligations.has(id));
  const indep = evaluateRootIndependenceV2(graph, factualSupportIds, candidate.failure_mode);

  // Step 4: CONFIRMED requires all obligations, zero conflicts, complete lineage, zero unresolved items
  if (
    candidate.required_obligation_ids.length > 0 &&
    missingObligations.length === 0 &&
    conflictIds.length === 0 &&
    unresolvedCount === 0 &&
    !graph.truncated &&
    indep.unknown_lineage_ids.length === 0
  ) {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "CONFIRMED",
      state_reason: "ALL_OBLIGATIONS_SATISFIED",
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: indep.independent_non_opinion_roots,
      satisfied_obligation_ids: Array.from(satisfiedObligations).sort(),
      missing_obligation_ids: [],
      conflict_observation_ids: [],
      missing_external_prerequisite: null,
      loss_accounting: loss,
    };
  }

  // Step 5: EXTERNALLY_UNTESTABLE
  if (candidate.external_prerequisite_untestable !== undefined) {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "EXTERNALLY_UNTESTABLE",
      state_reason: "MISSING_EXTERNAL_PREREQUISITE",
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: indep.independent_non_opinion_roots,
      satisfied_obligation_ids: Array.from(satisfiedObligations).sort(),
      missing_obligation_ids: missingObligations,
      conflict_observation_ids: [],
      missing_external_prerequisite: candidate.external_prerequisite_untestable,
      loss_accounting: loss,
    };
  }

  // Step 6: STRONGLY_SUPPORTED requires >= 2 independent non-opinion roots
  if (indep.classification === "independent_for_predicate") {
    return {
      instance_id: instanceId,
      continuity_key: continuityKey,
      state: "STRONGLY_SUPPORTED",
      state_reason: "INDEPENDENT_NON_OPINION_SUPPORT",
      transition_from_prior: transition,
      display_confidence_suppressed: true,
      probability: null,
      independent_non_opinion_roots: indep.independent_non_opinion_roots,
      satisfied_obligation_ids: Array.from(satisfiedObligations).sort(),
      missing_obligation_ids: missingObligations,
      conflict_observation_ids: [],
      missing_external_prerequisite: null,
      loss_accounting: loss,
    };
  }

  // Step 7: UNCONFIRMED (including repeated model opinions / external VERIFIED hints alone)
  return {
    instance_id: instanceId,
    continuity_key: continuityKey,
    state: "UNCONFIRMED",
    state_reason: unresolvedCount > 0 ? "UNRESOLVED_APPLICABILITY_OR_OPINION_ONLY" : "INSUFFICIENT_INDEPENDENT_EVIDENCE",
    transition_from_prior: transition,
    display_confidence_suppressed: true,
    probability: null,
    independent_non_opinion_roots: indep.independent_non_opinion_roots,
    satisfied_obligation_ids: Array.from(satisfiedObligations).sort(),
    missing_obligation_ids: missingObligations,
    conflict_observation_ids: [],
    missing_external_prerequisite: null,
    loss_accounting: loss,
  };
}
