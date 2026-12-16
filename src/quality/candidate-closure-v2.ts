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
  const byId = new Map<string, PromisedOrderRecordV2>();
  for (const ord of input.orders) {
    if (byId.has(ord.order_id)) {
      blockers.push(`DUPLICATE_ORDER_RECORD:${ord.order_id}`);
    }
    byId.set(ord.order_id, ord);
  }

  if (input.candidate_sha.trim().length === 0 || input.tree_digest.trim().length === 0) {
    blockers.push("MISSING_CANDIDATE_IDENTITY");
  }
  if (input.frozen_promised_order_ids.length === 0) {
    blockers.push("EMPTY_FROZEN_PROMISED_SCOPE");
  }
  if ((input.downgrade_attempt_order_ids ?? []).some((id) => promisedSet.has(id))) {
    blockers.push("RETROACTIVE_PROMISE_DOWNGRADE_FORBIDDEN");
  }
  if (!input.clean_install_verified) blockers.push("CLEAN_INSTALL_UNVERIFIED");
  if (!input.rollback_verified) blockers.push("ROLLBACK_UNVERIFIED");
  if (input.a09_review_head_sha !== input.candidate_sha || input.a09_review_verdict !== "ACCEPTABLE") {
    blockers.push("EXACT_HEAD_A09_REVIEW_MISSING_OR_REJECTED");
  }
  const sha256Re = /^[0-9a-f]{64}$/iu;
  if (!sha256Re.test(input.tarball_sha256.trim()) || !sha256Re.test(input.sbom_sha256.trim())) {
    blockers.push("ARTIFACT_OR_SBOM_DIGEST_MISSING");
  }

  const visitedDeps = new Set<string>();
  function verifyDepChain(rootId: string, depId: string): void {
    const depKey = `${rootId}->${depId}`;
    if (visitedDeps.has(depKey)) return;
    visitedDeps.add(depKey);
    const depRec = byId.get(depId);
    if (depRec === undefined || depRec.status !== "PASS") {
      blockers.push(`PROMISED_DEPENDENCY_NOT_PASSED:${depKey}`);
      return;
    }
    for (const nextDep of depRec.depends_on) {
      verifyDepChain(rootId, nextDep);
    }
  }

  for (const orderId of input.frozen_promised_order_ids) {
    const rec = byId.get(orderId);
    if (rec === undefined || rec.status !== "PASS") {
      blockers.push(`PROMISED_ORDER_NOT_PASSED:${orderId}:${rec?.status ?? "MISSING"}`);
      continue;
    }
    for (const dep of rec.depends_on) {
      verifyDepChain(orderId, dep);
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
