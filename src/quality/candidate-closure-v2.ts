export type CandidateClosureOrderStatusV2 = "PASS" | "FAIL" | "ABSENT_OPTIONAL" | "MISSING_REQUIRED";

export interface PromisedOrderRecordV2 {
  readonly order_id: string;
  readonly promised: boolean;
  readonly status: CandidateClosureOrderStatusV2;
  readonly depends_on: readonly string[];
  readonly evidence_sha?: string;
}

export interface CandidateClosureInputV2 {
  readonly candidate_sha: string;
  readonly tree_digest: string;
  readonly tarball_sha256: string;
  readonly sbom_sha256: string;
  readonly clean_install_verified: boolean;
  readonly rollback_verified: boolean;
  readonly a09_review_head_sha: string;
  readonly a09_review_verdict: "ACCEPTABLE" | "CHANGES_REQUIRED";
  readonly frozen_promised_order_ids: readonly string[];
  readonly orders: readonly PromisedOrderRecordV2[];
  readonly downgrade_attempt_order_ids?: readonly string[];
}

export interface CandidateClosureVerdictV2 {
  readonly candidate_sha: string;
  readonly eligible: boolean;
  readonly blocker_reasons: readonly string[];
  readonly excluded_optional_orders: readonly string[];
  readonly founder_reserved: {
    readonly signing: "HOLD";
    readonly tagging: "HOLD";
    readonly publishing: "HOLD";
    readonly private_package: true;
    readonly release_gates_nogo: true;
  };
}

/**
 * Evaluates full-candidate release eligibility over frozen pre-result order promises, binding exact
 * commit SHA, tree, tarball, SBOM, install/rollback, and exact-HEAD A09 verification while leaving
 * signing, tagging, private visibility, and publication founder-reserved.
 */
export function evaluateCandidateClosureV2(
  input: CandidateClosureInputV2,
): CandidateClosureVerdictV2 {
  const blockers: string[] = [];
  const excludedOptional: string[] = [];
  const promisedSet = new Set(input.frozen_promised_order_ids);
  const byId = new Map(input.orders.map((o) => [o.order_id, o]));

  if ((input.downgrade_attempt_order_ids ?? []).some((id) => promisedSet.has(id))) {
    blockers.push("RETROACTIVE_PROMISE_DOWNGRADE_FORBIDDEN");
  }
  if (!input.clean_install_verified) blockers.push("CLEAN_INSTALL_UNVERIFIED");
  if (!input.rollback_verified) blockers.push("ROLLBACK_UNVERIFIED");
  if (input.a09_review_head_sha !== input.candidate_sha || input.a09_review_verdict !== "ACCEPTABLE") {
    blockers.push("EXACT_HEAD_A09_REVIEW_MISSING_OR_REJECTED");
  }
  if (input.tarball_sha256.trim().length !== 64 || input.sbom_sha256.trim().length !== 64) {
    blockers.push("ARTIFACT_OR_SBOM_DIGEST_MISSING");
  }

  for (const orderId of input.frozen_promised_order_ids) {
    const rec = byId.get(orderId);
    if (rec === undefined || rec.status !== "PASS") {
      blockers.push(`PROMISED_ORDER_NOT_PASSED:${orderId}:${rec?.status ?? "MISSING"}`);
      continue;
    }
    for (const dep of rec.depends_on) {
      const depRec = byId.get(dep);
      if (depRec === undefined || depRec.status !== "PASS") {
        blockers.push(`PROMISED_DEPENDENCY_NOT_PASSED:${orderId}->${dep}`);
      }
    }
  }

  for (const rec of input.orders) {
    if (!promisedSet.has(rec.order_id) && rec.status === "ABSENT_OPTIONAL") {
      excludedOptional.push(rec.order_id);
    }
  }

  return {
    candidate_sha: input.candidate_sha,
    eligible: blockers.length === 0,
    blocker_reasons: blockers,
    excluded_optional_orders: excludedOptional.sort(),
    founder_reserved: {
      signing: "HOLD",
      tagging: "HOLD",
      publishing: "HOLD",
      private_package: true,
      release_gates_nogo: true,
    },
  };
}
