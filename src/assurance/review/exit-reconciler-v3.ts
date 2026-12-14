import { composeSourceState } from "../../check.js";
import { computeReviewV1 } from "../../command-functions.js";
import { refuseUnsupportedRepository } from "../../git.js";
import { buildSidecarLineageGraphV2, type SidecarNodeV2 } from "../../evidence/lineage-sidecar.js";
import { reduceFindingStateV2, type ReducedFindingResultV2 } from "./finding-reducer-v2.js";
import type { SourceSnapshotRefV3 } from "./pipeline.js";

export type EngineRunTerminalStateV3 =
  | "ok"
  | "empty"
  | "skipped"
  | "denied"
  | "rejected"
  | "failed"
  | "timed_out";

export interface EngineRunAttemptV3 {
  readonly engine_id: string;
  readonly required: boolean;
  readonly terminal_state: EngineRunTerminalStateV3;
  readonly detail: string;
}

export type ScopedCoverageCompletenessV3 =
  | "complete"
  | "working_tree_only"
  | "missing_required_coverage";

export interface PilotContextBudgetInputV3 {
  readonly prompt_text: string;
  readonly excluded_paths: readonly string[];
  readonly max_tokens?: number;
  readonly max_bytes?: number;
  readonly max_output_bytes?: number;
  readonly requested_output_bytes?: number;
}

export interface PilotContextBudgetResultV3 {
  readonly admitted_prompt: string;
  readonly estimated_tokens: number;
  readonly byte_length: number;
  readonly truncated: boolean;
  readonly binding_limit: "8k_tokens" | "120k_bytes" | "1m_output" | "within_budget";
  readonly exclusions: readonly string[];
}

export const PILOT_MAX_TOKENS_V3 = 8000 as const;
export const PILOT_MAX_PROMPT_BYTES_V3 = 122880 as const; // 120 KiB
export const PILOT_MAX_OUTPUT_BYTES_V3 = 1048576 as const; // 1 MiB

/**
 * Enforces the tighter of the 8k pilot token limit and existing 120 KiB prompt / 1 MiB output caps,
 * preserving exclusions and truncation disclosures explicitly.
 */
export function enforcePilotContextCapV3(
  input: PilotContextBudgetInputV3,
): PilotContextBudgetResultV3 {
  const maxTokens = Number.isFinite(input.max_tokens) ? Math.max(0, Math.trunc(input.max_tokens!)) : PILOT_MAX_TOKENS_V3;
  const maxBytes = Number.isFinite(input.max_bytes) ? Math.max(0, Math.trunc(input.max_bytes!)) : PILOT_MAX_PROMPT_BYTES_V3;
  const maxOutput = Number.isFinite(input.max_output_bytes) ? Math.max(0, Math.trunc(input.max_output_bytes!)) : PILOT_MAX_OUTPUT_BYTES_V3;
  const effectiveByteCap = Math.min(maxBytes, maxTokens * 4);
  const rawBytes = Buffer.byteLength(input.prompt_text, "utf8");

  let bindingLimit: PilotContextBudgetResultV3["binding_limit"] = "within_budget";
  let truncated = false;
  let admitted = input.prompt_text;

  if ((input.requested_output_bytes ?? 0) > maxOutput) {
    bindingLimit = "1m_output";
    truncated = true;
  }
  if (rawBytes > effectiveByteCap) {
    truncated = true;
    bindingLimit = maxTokens * 4 <= maxBytes ? "8k_tokens" : "120k_bytes";
    admitted = Buffer.from(input.prompt_text, "utf8").subarray(0, effectiveByteCap).toString("utf8");
    while (admitted.endsWith("\uFFFD") && Buffer.byteLength(admitted, "utf8") > effectiveByteCap) {
      admitted = admitted.slice(0, -1);
    }
  }

  return {
    admitted_prompt: admitted,
    estimated_tokens: Math.ceil(Buffer.byteLength(admitted, "utf8") / 4),
    byte_length: Buffer.byteLength(admitted, "utf8"),
    truncated,
    binding_limit: bindingLimit,
    exclusions: [...input.excluded_paths],
  };
}

export interface CoordinatedReviewReconcileInputV3 {
  readonly snapshot_start: SourceSnapshotRefV3;
  readonly snapshot_end: SourceSnapshotRefV3 | null;
  readonly policy_drifted?: boolean;
  readonly graph_drifted?: boolean;
  readonly engine_runs: readonly EngineRunAttemptV3[];
  readonly findings: readonly ReducedFindingResultV2[];
  readonly scope_coverage: ScopedCoverageCompletenessV3;
  readonly missing_coverage_reasons?: readonly string[];
  readonly out_of_scope_findings?: readonly string[];
}

export interface ReconciledCoordinatedExitV3 {
  readonly exit_code: 0 | 1 | 2 | 3 | 4;
  readonly verdict_label: "COMPLETE" | "FINDINGS" | "ENGINE_ERROR" | "SOURCE_DRIFT" | "INCOMPLETE";
  readonly engine_error_ids: readonly string[];
  readonly drift_detected: boolean;
  readonly blocking_finding_ids: readonly string[];
  readonly pending_verification_ids: readonly string[];
  readonly missing_coverage_reasons: readonly string[];
  readonly out_of_scope_disclosures: readonly string[];
  readonly all_diagnostics_retained: readonly ReducedFindingResultV2[];
  readonly reasons: readonly string[];
}

/**
 * Reconciles coordinated V3 execution attempts, Order V reduced findings, source/policy/graph
 * snapshots, and coverage obligations under strict A07 exit priority `2 -> 3 -> 1 -> 4 -> 0`.
 */
export function reconcileCoordinatedReviewExitV3(
  input: CoordinatedReviewReconcileInputV3,
): ReconciledCoordinatedExitV3 {
  const reasons: string[] = [];
  const engineErrors = input.engine_runs
    .filter((r) => r.terminal_state === "failed" || r.terminal_state === "timed_out")
    .map((r) => `${r.engine_id}:${r.terminal_state}`);

  const driftDetected =
    input.snapshot_end === null ||
    input.snapshot_end.head_sha !== input.snapshot_start.head_sha ||
    input.snapshot_end.tree_digest !== input.snapshot_start.tree_digest ||
    input.policy_drifted === true ||
    input.graph_drifted === true;

  const blockingFindings = input.findings
    .filter((f) => f.state === "CONFIRMED")
    .map((f) => f.instance_id);

  const pendingFindings = input.findings
    .filter(
      (f) =>
        f.state === "STRONGLY_SUPPORTED" ||
        f.state === "DISPUTED" ||
        f.state === "EXTERNALLY_UNTESTABLE",
    )
    .map((f) => f.instance_id);

  const absentRequiredEngines = input.engine_runs
    .filter(
      (r) =>
        r.required &&
        (r.terminal_state === "skipped" || r.terminal_state === "denied" || r.terminal_state === "rejected"),
    )
    .map((r) => `${r.engine_id}:${r.terminal_state}`);

  const coverageReasons = [...(input.missing_coverage_reasons ?? [])];
  if (input.scope_coverage === "working_tree_only") {
    coverageReasons.push("WORKING_TREE_ONLY_SCOPE_INCOMPLETE");
  } else if (input.scope_coverage === "missing_required_coverage" && coverageReasons.length === 0) {
    coverageReasons.push("MISSING_REQUIRED_COVERAGE");
  }
  for (const absent of absentRequiredEngines) {
    coverageReasons.push(`REQUIRED_ENGINE_INCOMPLETE:${absent}`);
  }
  if (pendingFindings.length > 0) {
    coverageReasons.push(`PENDING_VERIFICATION_FINDINGS:${pendingFindings.join(",")}`);
  }

  for (const err of engineErrors) reasons.push(`ENGINE_ERROR:${err}`);
  if (driftDetected) reasons.push("SOURCE_OR_GRAPH_DRIFT_DETECTED");
  if (blockingFindings.length > 0) reasons.push(`CONFIRMED_BLOCKING_FINDINGS:${blockingFindings.length}`);
  reasons.push(...coverageReasons);

  // Strict A07 precedence: 2 -> 3 -> 1 -> 4 -> 0
  let exitCode: 0 | 1 | 2 | 3 | 4 = 0;
  let label: ReconciledCoordinatedExitV3["verdict_label"] = "COMPLETE";
  if (engineErrors.length > 0) {
    exitCode = 2;
    label = "ENGINE_ERROR";
  } else if (driftDetected) {
    exitCode = 3;
    label = "SOURCE_DRIFT";
  } else if (blockingFindings.length > 0) {
    exitCode = 1;
    label = "FINDINGS";
  } else if (coverageReasons.length > 0) {
    exitCode = 4;
    label = "INCOMPLETE";
  }

  return {
    exit_code: exitCode,
    verdict_label: label,
    engine_error_ids: engineErrors,
    drift_detected: driftDetected,
    blocking_finding_ids: blockingFindings,
    pending_verification_ids: pendingFindings,
    missing_coverage_reasons: coverageReasons,
    out_of_scope_disclosures: [...(input.out_of_scope_findings ?? [])],
    all_diagnostics_retained: input.findings,
    reasons,
  };
}

export interface CoordinatedReviewCliRunOptionsV3 {
  readonly format?: "json" | "terminal";
  readonly staged?: boolean;
  readonly commit?: string;
  readonly base?: string;
  readonly head?: string;
  readonly snapshotOverrideEnd?: SourceSnapshotRefV3 | null;
  readonly optionalAiProvider?: () => Promise<EngineRunAttemptV3>;
  readonly reviewFn?: typeof computeReviewV1;
}

export interface CoordinatedReviewCliIoV3 {
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

/**
 * Executes `ascout review --coordinated-v3` behind an explicit opt-in boundary: captures immutable
 * start and post-collection end snapshots, reconciles deterministic findings through Order V's
 * reducer, accounts for every required/optional engine attempt, and returns strict A07 exit codes.
 */
export async function runCoordinatedReviewCommandV3(
  repositoryRoot: string,
  options: CoordinatedReviewCliRunOptionsV3,
  io: CoordinatedReviewCliIoV3,
): Promise<0 | 1 | 2 | 3 | 4> {
  refuseUnsupportedRepository(repositoryRoot);
  const startState = composeSourceState(repositoryRoot);
  const snapshotStart: SourceSnapshotRefV3 = {
    head_sha: startState.head_sha,
    tree_digest: startState.tree_digest,
  };

  const runReviewFn = options.reviewFn ?? computeReviewV1;
  const reviewResult = await runReviewFn(repositoryRoot, {
    ...(options.staged === true ? { staged: true } : {}),
    ...(options.commit === undefined ? {} : { commit: options.commit }),
    ...(options.base === undefined ? {} : { base: options.base }),
    ...(options.head === undefined ? {} : { head: options.head }),
  });

  if (reviewResult.kind === "error") {
    io.writeStderr(`${reviewResult.message}\n`);
    return reviewResult.exit_code as 2 | 4;
  }

  const engineRuns: EngineRunAttemptV3[] = [];
  const reducedFindings: ReducedFindingResultV2[] = [];
  const missingCoverageReasons: string[] = [];
  let scopeCoverage: ScopedCoverageCompletenessV3 = "complete";

  if (reviewResult.report.kind === "drift") {
    engineRuns.push({
      engine_id: "engine:ascout-review-core",
      required: true,
      terminal_state: "ok",
      detail: reviewResult.report.reason_text,
    });
  } else if (reviewResult.report.kind === "deterministic_review") {
    const det = reviewResult.report;
    const rawCount = det.findings.length;
    engineRuns.push({
      engine_id: det.engine.id,
      required: true,
      terminal_state: rawCount === 0 ? "empty" : "ok",
      detail: `${det.reviewed_files.length} reviewed, ${det.unsupported_files.length} unsupported`,
    });
    const missingCount = det.unsupported_files.length + det.omitted_files.length;
    if (missingCount > 0) {
      missingCoverageReasons.push(`UNSUPPORTED_OR_OMITTED_FILES:${missingCount}`);
    }
    if (det.comparison.kind === "working_tree_vs_head" || det.comparison.kind === "staged_vs_head") {
      scopeCoverage = "working_tree_only";
    } else if (missingCount > 0 || det.outcome === "INCOMPLETE" || det.reviewed_files.length === 0) {
      scopeCoverage = "missing_required_coverage";
      if (missingCoverageReasons.length === 0) {
        missingCoverageReasons.push("EMPTY_OR_INCOMPLETE_REVIEW_SCOPE");
      }
    }

    const nodes: SidecarNodeV2[] = [];
    for (let i = 0; i < det.findings.length; i += 1) {
      const f = det.findings[i]!;
      const obsId = `det-obs-${i}`;
      const isVerified = f.validation_status === "VERIFIED";
      nodes.push({
        id: obsId,
        entity_kind: "observation",
        object_kind: "observation",
        payload_digest: `${f.rule_id}:${f.path}:${f.line}`,
        producer_family: det.engine.id,
        opinion_only: !isVerified,
        head_sha: snapshotStart.head_sha,
        tree_digest: snapshotStart.tree_digest,
        config_digest: "cfg-v3",
        policy_digest: "pol-v3",
        domain: "review",
        timestamp_ms: 1000,
      });
    }
    const graph = buildSidecarLineageGraphV2(nodes, []);
    const ctx = {
      head_sha: snapshotStart.head_sha,
      tree_digest: snapshotStart.tree_digest,
      config_digest: "cfg-v3",
      policy_digest: "pol-v3",
      domain: "review",
    };

    for (let i = 0; i < det.findings.length; i += 1) {
      const f = det.findings[i]!;
      const obs = nodes[i]!;
      const isVerified = f.validation_status === "VERIFIED";
      reducedFindings.push(
        reduceFindingStateV2(
          {
            rule_id: f.rule_id,
            subject_path: f.path,
            start_line: f.line,
            max_line: f.line + 1000,
            condition: f.message,
            failure_mode: "deterministic_rule",
            required_obligation_ids: isVerified ? ["det-rule-check"] : ["needs-verification"],
          },
          [
            {
              observation: obs,
              role: isVerified ? "obligation_witness" : "factual_support",
              ...(isVerified ? { obligation_id: "det-rule-check" } : {}),
            },
          ],
          graph,
          ctx,
        ),
      );
    }
  } else {
    scopeCoverage = "missing_required_coverage";
    missingCoverageReasons.push(`REVIEW_SCOPE_INCOMPLETE:${reviewResult.report.kind}`);
    const maybeReason = (reviewResult.report as { readonly reason_text?: unknown }).reason_text;
    const repDetail = typeof maybeReason === "string" ? maybeReason : reviewResult.report.kind;
    engineRuns.push({
      engine_id: "engine:ascout-review-core",
      required: true,
      terminal_state: reviewResult.report.kind === "empty" ? "empty" : "skipped",
      detail: repDetail,
    });
  }

  if (options.optionalAiProvider !== undefined) {
    engineRuns.push(await options.optionalAiProvider());
  }

  let snapshotEnd: SourceSnapshotRefV3 | null = options.snapshotOverrideEnd ?? null;
  if (options.snapshotOverrideEnd === undefined) {
    const endState = composeSourceState(repositoryRoot);
    snapshotEnd =
      reviewResult.report.kind === "drift"
        ? { head_sha: `${endState.head_sha}-drifted`, tree_digest: `${endState.tree_digest}-drifted` }
        : { head_sha: endState.head_sha, tree_digest: endState.tree_digest };
  }

  const reconciled = reconcileCoordinatedReviewExitV3({
    snapshot_start: snapshotStart,
    snapshot_end: snapshotEnd,
    engine_runs: engineRuns,
    findings: reducedFindings,
    scope_coverage: scopeCoverage,
    missing_coverage_reasons: missingCoverageReasons,
  });

  if (options.format === "json") {
    io.writeStdout(
      `${JSON.stringify({ schema_version: 3, kind: "coordinated_review_v3", engine_runs: engineRuns, ...reconciled }, null, 2)}\n`,
    );
  } else {
    io.writeStderr(
      `ascout review --coordinated-v3: ${reconciled.verdict_label} (exit ${reconciled.exit_code}, findings=${reconciled.all_diagnostics_retained.length})\n`,
    );
  }
  return reconciled.exit_code;
}
