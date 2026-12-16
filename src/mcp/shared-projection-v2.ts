export interface SharedProjectionItemV2 {
  readonly id: string;
  readonly rule_id: string;
  readonly severity: "critical" | "high" | "medium" | "low";
  readonly state: "CONFIRMED" | "STRONGLY_SUPPORTED" | "DISPUTED" | "UNCONFIRMED" | "EXTERNALLY_UNTESTABLE";
  readonly path: string;
  readonly line: number;
  readonly summary: string;
}

export interface SharedProjectionInputV2 {
  readonly candidate_head_sha: string;
  readonly expected_head_sha: string;
  readonly tree_digest: string;
  readonly source_nonce: string;
  readonly is_non_assurance_plan: boolean;
  readonly skipped_jobs: readonly string[];
  readonly omissions: readonly string[];
  readonly next_actions: readonly string[];
  readonly items: readonly SharedProjectionItemV2[];
  readonly page?: number;
  readonly page_size?: number;
}

export interface SharedAssuranceProjectionV2 {
  readonly status: "PASS" | "FAIL" | "INCOMPLETE" | "STALE_HEAD" | "NON_ASSURANCE_PLAN";
  readonly source_nonce: string;
  readonly candidate_head_sha: string;
  readonly omissions_first: readonly string[];
  readonly next_actions: readonly string[];
  readonly total_items: number;
  readonly page: number;
  readonly page_size: number;
  readonly cli_json_ids: readonly string[];
  readonly mcp_page: {
    readonly omissions: readonly string[];
    readonly items: readonly SharedProjectionItemV2[];
    readonly has_more: boolean;
  };
  readonly sarif_rule_results: readonly { readonly id: string; readonly ruleId: string; readonly level: string; readonly line: number }[];
  readonly host_check: {
    readonly conclusion: "success" | "failure" | "neutral" | "action_required";
    readonly non_pass_reasons: readonly string[];
  };
}

export interface HostPublicationAuthRequestV2 {
  readonly expected_repository: string;
  readonly actual_repository: string;
  readonly expected_event: "pull_request" | "merge_group";
  readonly actual_event: "pull_request" | "merge_group";
  readonly expected_candidate_sha: string;
  readonly actual_candidate_sha: string;
  readonly expected_artifact_digest: string;
  readonly actual_artifact_digest: string;
  readonly expected_nonce: string;
  readonly actual_nonce: string;
  readonly collector_from_fork: boolean;
  readonly publisher_has_auth_token: boolean;
  readonly triggered_by_repo_comment_or_instruction: boolean;
}

/**
 * Generates one canonical parity-checked projection across CLI JSON, read-only paginated MCP
 * (50 items/page cap, omissions streamed first), SARIF, and GitHub check summaries.
 */
export function buildSharedAssuranceProjectionV2(
  input: SharedProjectionInputV2,
): SharedAssuranceProjectionV2 {
  const rawPageSize = input.page_size !== undefined && Number.isFinite(input.page_size) ? Math.trunc(input.page_size) : 50;
  const pageSize = Math.min(50, Math.max(1, rawPageSize));
  const rawPage = input.page !== undefined && Number.isFinite(input.page) ? Math.trunc(input.page) : 1;
  const page = Math.max(1, rawPage);
  const start = (page - 1) * pageSize;
  const pageItems = input.items.slice(start, start + pageSize);
  const stale = input.candidate_head_sha !== input.expected_head_sha;

  const nonPassReasons: string[] = [];
  if (stale) nonPassReasons.push("STALE_HEAD");
  if (input.skipped_jobs.length > 0) nonPassReasons.push(`SKIPPED_JOBS:${input.skipped_jobs.join(",")}`);
  if (input.omissions.length > 0) nonPassReasons.push(`OMISSIONS:${input.omissions.length}`);
  if (input.is_non_assurance_plan) nonPassReasons.push("NON_ASSURANCE_PLAN_ONLY");

  const pendingItems = input.items.filter(
    (i) => i.state === "DISPUTED" || i.state === "STRONGLY_SUPPORTED" || i.state === "EXTERNALLY_UNTESTABLE",
  );
  if (pendingItems.length > 0) {
    nonPassReasons.push(`PENDING_VERIFICATION_ITEMS:${pendingItems.length}`);
  }

  const hasConfirmedBlocking = input.items.some((i) => i.state === "CONFIRMED");
  let status: SharedAssuranceProjectionV2["status"] = "PASS";
  let conclusion: SharedAssuranceProjectionV2["host_check"]["conclusion"] = "success";

  if (input.is_non_assurance_plan) {
    status = "NON_ASSURANCE_PLAN";
    conclusion = "neutral";
  } else if (stale) {
    status = "STALE_HEAD";
    conclusion = "action_required";
  } else if (hasConfirmedBlocking) {
    status = "FAIL";
    conclusion = "failure";
  } else if (nonPassReasons.length > 0) {
    status = "INCOMPLETE";
    conclusion = "action_required";
  }

  return {
    status,
    source_nonce: input.source_nonce,
    candidate_head_sha: input.candidate_head_sha,
    omissions_first: [...input.omissions],
    next_actions: [...input.next_actions],
    total_items: input.items.length,
    page,
    page_size: pageSize,
    cli_json_ids: input.items.map((i) => i.id),
    mcp_page: {
      omissions: [...input.omissions],
      items: pageItems,
      has_more: start + pageSize < input.items.length,
    },
    sarif_rule_results: input.items.map((i) => ({
      id: i.id,
      ruleId: i.rule_id,
      level: i.severity === "critical" || i.severity === "high" ? "error" : "warning",
      line: i.line,
    })),
    host_check: {
      conclusion,
      non_pass_reasons: nonPassReasons,
    },
  };
}

/**
 * Separates unprivileged fork collection from authenticated GitHub host publication, blocking
 * cross-event (PR vs merge-group), stale-candidate, nonce mismatch, or instruction-triggered posts.
 */
export function authorizeHostPublicationV2(req: HostPublicationAuthRequestV2): {
  readonly authorized: boolean;
  readonly collector_isolated_from_publisher: boolean;
  readonly rejection_reasons: readonly string[];
} {
  const reasons: string[] = [];
  if (
    req.expected_repository.trim().length === 0 ||
    req.expected_candidate_sha.trim().length === 0 ||
    req.expected_artifact_digest.trim().length === 0 ||
    req.expected_nonce.trim().length === 0
  ) {
    reasons.push("MISSING_REQUIRED_AUTH_FIELDS");
  }
  if (req.triggered_by_repo_comment_or_instruction) reasons.push("UNTRUSTED_COMMENT_OR_INSTRUCTION_TRIGGER");
  if (req.actual_repository !== req.expected_repository) reasons.push("REPOSITORY_MISMATCH");
  if (req.actual_event !== req.expected_event) reasons.push("EVENT_MISMATCH_PR_VS_MERGE_GROUP");
  if (req.actual_candidate_sha !== req.expected_candidate_sha) reasons.push("CANDIDATE_SHA_MISMATCH");
  if (req.actual_artifact_digest !== req.expected_artifact_digest) reasons.push("ARTIFACT_DIGEST_MISMATCH");
  if (req.actual_nonce !== req.expected_nonce) reasons.push("NONCE_REPLAY_OR_MISMATCH");
  if (req.collector_from_fork && req.publisher_has_auth_token) reasons.push("FORK_COLLECTOR_PRIVILEGED_TOKEN_FORBIDDEN");

  return {
    authorized: reasons.length === 0,
    collector_isolated_from_publisher: !(req.collector_from_fork && req.publisher_has_auth_token),
    rejection_reasons: reasons,
  };
}
