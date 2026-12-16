import { createHash } from "node:crypto";
import { basename, extname } from "node:path";

import {
  analyzeChangeImpactV1,
  retrieveReviewContextV1,
  type RepoIntelligenceGraphV1,
} from "../../intelligence/graph-engine.js";
import type {
  ArchitecturalBoundaryRuleV1,
  BlastRadiusReportV1,
  GitHistoryIntelV1,
  ReviewContextSliceV1,
} from "../../intelligence/types.js";
import { analyzeCfgAndTaintV1, type TaintStepV1 } from "../ast/cfg-taint.js";
import type { NormalizedExternalFindingV1 } from "../security/external-adapters.js";
import type { SupplyChainDeltaV1 } from "../security/supply-chain.js";
import {
  ASCOUT_REVIEW_ENGINE_ID,
  runDeterministicReviewV2,
  stripJsCommentsAndStringsV2,
  stripPythonCommentsAndStringsV2,
  type DeterministicReviewInputV2,
} from "./deterministic-review.js";

const KNOWN_LOCKFILE_BASENAMES = new Set<string>([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "Cargo.lock",
  "requirements.txt",
  "poetry.lock",
  "uv.lock",
  "go.sum",
  "go.mod",
  "pom.xml",
]);
import { classifyDiffScopeV1, type DiffClassificationResultV1 } from "./diff-classifier.js";
import {
  verifyAndClusterFindingsV3,
  type CandidateFindingV3,
  type FindingTaxonomyV1,
  type FindingVerificationStateV3,
  type LossAccountingEntryV3,
  type StructuredReviewFindingV3,
} from "./verification-engine.js";

export interface SourceSnapshotRefV3 {
  readonly head_sha: string;
  readonly tree_digest: string;
}

export interface CoordinatedReviewStageV3 {
  readonly stage: number;
  readonly name: string;
  readonly outcome: "ok" | "skipped" | "drift_detected";
  readonly detail: string;
}

export interface CoordinatedReviewInputV3 {
  readonly reviewInput: DeterministicReviewInputV2;
  readonly snapshotStart: SourceSnapshotRefV3;
  readonly snapshotEnd?: SourceSnapshotRefV3;
  readonly additionalFileContents?: ReadonlyMap<string, string>;
  readonly repoGraph?: RepoIntelligenceGraphV1;
  readonly gitHistory?: GitHistoryIntelV1;
  readonly boundaryRules?: readonly ArchitecturalBoundaryRuleV1[];
  readonly externalFindings?: readonly NormalizedExternalFindingV1[];
  readonly supplyChainDelta?: SupplyChainDeltaV1;
  readonly aiCandidates?: readonly CandidateFindingV3[];
}

export interface CoordinatedReviewReportV3 {
  readonly schema_version: 3;
  readonly kind: "coordinated_review";
  readonly target_id: string;
  readonly head_sha: string;
  readonly tree_digest: string;
  readonly drift_detected: boolean;
  readonly classification: DiffClassificationResultV1;
  readonly blast_radius: BlastRadiusReportV1 | null;
  readonly context_slice: ReviewContextSliceV1 | null;
  readonly stages: readonly CoordinatedReviewStageV3[];
  readonly findings: readonly StructuredReviewFindingV3[];
  readonly blocking_finding_ids?: readonly string[];
  readonly non_blocking_observation_ids?: readonly string[];
  readonly loss_accounting: readonly LossAccountingEntryV3[];
  readonly state_counts: Readonly<Record<FindingVerificationStateV3, number>>;
  readonly taxonomy_counts?: Readonly<Record<FindingTaxonomyV1, number>>;
  readonly outcome: "FINDINGS" | "COMPLETE" | "INCOMPLETE" | "SOURCE_DRIFT";
  readonly exit_code: 0 | 1 | 3 | 4;
  readonly limitations: readonly string[];
}

/**
 * Executes the Wave E Stages 0–8 coordinated review pipeline combining diff classification,
 * repository intelligence context, deterministic rules, external SARIF/supply-chain deltas,
 * optional AI candidates, 6-state evidence verification, and drift detection.
 */
export function runCoordinatedReviewPipelineV3(input: CoordinatedReviewInputV3): CoordinatedReviewReportV3 {
  if (input.reviewInput.head_sha !== input.snapshotStart.head_sha) {
    throw new TypeError("reviewInput.head_sha must match snapshotStart.head_sha.");
  }

  const stages: CoordinatedReviewStageV3[] = [];
  const limitations: string[] = [];

  const fileContents = new Map<string, string>();
  const verifiedLockfilePaths = new Set<string>();
  for (const f of input.reviewInput.files) {
    const normPath = f.path.replace(/\\/gu, "/");
    if (f.content !== null) {
      fileContents.set(normPath, f.content);
    } else if (f.line_semantics === "text" && KNOWN_LOCKFILE_BASENAMES.has(basename(normPath))) {
      verifiedLockfilePaths.add(normPath);
    }
  }
  for (const [k, v] of input.additionalFileContents ?? []) {
    fileContents.set(k.replace(/\\/gu, "/"), v);
  }

  // Stage 0: Source-start snapshot
  stages.push({
    stage: 0,
    name: "snapshot_start",
    outcome: "ok",
    detail: `Anchored at ${input.snapshotStart.head_sha.slice(0, 12)}.`,
  });

  // Stage 1: Diff classification
  const classification = classifyDiffScopeV1(input.reviewInput.files);
  stages.push({
    stage: 1,
    name: "diff_classification",
    outcome: "ok",
    detail: `primary=${classification.primary_category}, risk=${classification.risk_level}, depth=${classification.recommended_depth}.`,
  });

  // Stage 2: Repo-intel graph & context slice
  const changedPaths = input.reviewInput.files.map((f) => f.path);
  let blastRadius: BlastRadiusReportV1 | undefined;
  let contextSlice: ReviewContextSliceV1 | null = null;
  if (input.repoGraph !== undefined) {
    const intelOpts = {
      ...(input.gitHistory === undefined ? {} : { gitHistory: input.gitHistory }),
      ...(input.boundaryRules === undefined ? {} : { boundaryRules: input.boundaryRules }),
    };
    blastRadius = analyzeChangeImpactV1(input.repoGraph, changedPaths, intelOpts);
    contextSlice = retrieveReviewContextV1(input.repoGraph, changedPaths, intelOpts);
    stages.push({
      stage: 2,
      name: "repo_intelligence",
      outcome: "ok",
      detail: `blast_radius=${blastRadius.blast_radius}, impacted=${blastRadius.impacted_files.length}.`,
    });
  } else {
    stages.push({
      stage: 2,
      name: "repo_intelligence",
      outcome: "skipped",
      detail: "No repository intelligence graph provided.",
    });
  }

  // Stage 3: Deterministic AST / taint / multi-lang review
  const detReport = runDeterministicReviewV2(input.reviewInput);
  for (const lim of detReport.limitations) limitations.push(lim);
  const taintCache = new Map<string, readonly { readonly rule_id: string; readonly line: number; readonly steps: readonly TaintStepV1[] }[]>();
  const candidates: CandidateFindingV3[] = detReport.findings.map((f) => {
    const isTaint = f.rule_id.startsWith("TAINT");
    let hasDownstreamCallers = false;
    let validationHint = f.validation_status;
    let severity = f.severity;
    if (f.rule_id === "REV006") {
      const sym = /Previously exported symbol '([^']+)' was removed/u.exec(f.message)?.[1];
      const normPath = f.path.replace(/\\/gu, "/");
      if (sym !== undefined) {
        const revDeps = input.repoGraph?.reverseDeps.get(normPath) ?? [];
        for (const depPath of revDeps) {
          const rec = input.repoGraph?.recordByPath.get(depPath);
          if (rec?.imports.some((imp) => imp.names.includes(sym))) {
            hasDownstreamCallers = true;
            break;
          }
        }
        if (!hasDownstreamCallers) {
          const symEsc = sym.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
          const refRe = new RegExp(`\\b${symEsc}\\b`, "u");
          for (const [otherPath, otherText] of fileContents.entries()) {
            if (otherPath !== normPath && /import\b/u.test(otherText) && refRe.test(otherText)) {
              hasDownstreamCallers = true;
              break;
            }
          }
        }
      }
      if (hasDownstreamCallers) {
        validationHint = "VERIFIED";
        severity = "high";
      }
    }
    let taintSteps: readonly TaintStepV1[] | undefined;
    if (isTaint) {
      const normPath = f.path.replace(/\\/gu, "/");
      let flows = taintCache.get(normPath);
      if (flows === undefined) {
        const src = fileContents.get(normPath)!;
        const stripped =
          extname(normPath).toLowerCase() === ".py"
            ? stripPythonCommentsAndStringsV2(src)
            : stripJsCommentsAndStringsV2(src);
        flows = analyzeCfgAndTaintV1(normPath, src, stripped).taint_flows;
        taintCache.set(normPath, flows);
      }
      taintSteps = flows.find((t) => t.rule_id === f.rule_id && t.line === f.line)?.steps;
    }
    return {
      source_kind: isTaint ? "taint" : "deterministic",
      engine_id: ASCOUT_REVIEW_ENGINE_ID,
      rule_id: f.rule_id,
      severity,
      validation_hint: validationHint,
      path: f.path,
      line: f.line,
      message: f.message,
      remediation: f.remediation,
      evidence_excerpt: f.evidence_excerpt,
      ...(hasDownstreamCallers ? { has_downstream_callers: true } : {}),
      ...(taintSteps === undefined ? {} : { taint_steps: taintSteps }),
    };
  });
  stages.push({
    stage: 3,
    name: "deterministic_analysis",
    outcome: "ok",
    detail: `reviewed=${detReport.reviewed_files.length}, findings=${detReport.findings.length}.`,
  });

  // Stage 4: External SARIF & supply-chain delta candidates
  let stage4Count = 0;
  for (const extF of input.externalFindings ?? []) {
    stage4Count += 1;
    candidates.push({
      source_kind: "external_sarif",
      engine_id: `adapter:${extF.tool_id}`,
      rule_id: extF.rule_id,
      severity: extF.severity,
      validation_hint: "LIKELY",
      path: extF.path,
      line: extF.line,
      message: extF.message,
      remediation: `Address ${extF.tool_id} diagnostic '${extF.rule_id}'.`,
    });
  }
  for (const advMatch of input.supplyChainDelta?.newly_introduced_advisories ?? []) {
    stage4Count += 1;
    candidates.push({
      source_kind: "deterministic",
      engine_id: "engine:ascout-supply-chain",
      rule_id: advMatch.advisory.id,
      severity: advMatch.advisory.severity,
      validation_hint: "VERIFIED",
      path: advMatch.package.path,
      line: advMatch.package.line,
      message: `${advMatch.package.name}@${advMatch.package.version} matches ${advMatch.advisory.id}: ${advMatch.advisory.summary}`,
      remediation: `Upgrade ${advMatch.package.name} to >= ${advMatch.advisory.fixed}.`,
    });
  }
  stages.push({
    stage: 4,
    name: "security_and_adapters",
    outcome: stage4Count > 0 ? "ok" : "skipped",
    detail: `ingested=${stage4Count}.`,
  });

  // Stage 5: Optional AI advisory candidates (strictly non-authoritative, shared-prompt lineage bound)
  const aiCount = input.aiCandidates?.length ?? 0;
  const runPromptLineageId = `prompt:run:${createHash("sha256").update(`${input.snapshotStart.head_sha}\0${input.snapshotStart.tree_digest}`, "utf8").digest("hex").slice(0, 16)}`;
  for (const ai of input.aiCandidates ?? []) {
    candidates.push({
      ...ai,
      source_kind: "ai_advisory",
      validation_hint: "ADVISORY",
      prompt_lineage_id: ai.prompt_lineage_id ?? runPromptLineageId,
    });
  }
  stages.push({
    stage: 5,
    name: "ai_advisory_candidates",
    outcome: aiCount > 0 ? "ok" : "skipped",
    detail: `candidates=${aiCount}.`,
  });

  // Stages 6–7: Verification state machine (with Order V lineage reducer), clustering & calibration
  const verified = verifyAndClusterFindingsV3(candidates, {
    fileContents,
    verifiedLockfilePaths,
    enforceLineageOrderV: true,
    lineageContext: {
      head_sha: input.snapshotStart.head_sha,
      tree_digest: input.snapshotStart.tree_digest,
    },
    ...(blastRadius === undefined ? {} : { blastRadius }),
    ...(input.gitHistory === undefined ? {} : { gitHistory: input.gitHistory }),
  });
  stages.push({
    stage: 6,
    name: "verification_state_machine",
    outcome: "ok",
    detail: `clusters=${verified.findings.length}, rejected=${verified.state_counts.REJECTED}.`,
  });
  stages.push({
    stage: 7,
    name: "calibration_and_fingerprinting",
    outcome: "ok",
    detail: `calibrated=${verified.findings.length}, loss_entries=${verified.loss_accounting.length}.`,
  });

  // Stage 8: Drift end-check
  const snapshotEndVerified = input.snapshotEnd !== undefined;
  let driftDetected = false;
  if (!snapshotEndVerified) {
    limitations.push("End-of-review snapshot was omitted; mid-review source drift could not be ruled out.");
    stages.push({
      stage: 8,
      name: "drift_end_check",
      outcome: "skipped",
      detail: "No end-of-review snapshot provided; drift check skipped.",
    });
  } else {
    driftDetected =
      input.snapshotEnd.head_sha !== input.snapshotStart.head_sha ||
      input.snapshotEnd.tree_digest !== input.snapshotStart.tree_digest;
    if (driftDetected) {
      limitations.push("Repository state changed between review start snapshot and completion snapshot.");
    }
    stages.push({
      stage: 8,
      name: "drift_end_check",
      outcome: driftDetected ? "drift_detected" : "ok",
      detail: driftDetected ? "HEAD or working-tree digest changed mid-review." : "Source snapshot unchanged.",
    });
  }

  const actionableCount = verified.blocking_count;
  const blockingFindingIds = verified.findings.filter((f) => f.blocking).map((f) => f.finding_id);
  const nonBlockingObservationIds = verified.findings.filter((f) => !f.blocking).map((f) => f.finding_id);
  const completeScopeCoverage =
    (input.reviewInput.scope_kind === "commit" || input.reviewInput.scope_kind === "range") &&
    detReport.unsupported_files.length === 0 &&
    detReport.omitted_files.length === 0 &&
    detReport.reviewed_files.length > 0;
  let outcome: CoordinatedReviewReportV3["outcome"];
  let exitCode: CoordinatedReviewReportV3["exit_code"];
  if (driftDetected) {
    outcome = "SOURCE_DRIFT";
    exitCode = 3;
  } else if (actionableCount > 0) {
    outcome = "FINDINGS";
    exitCode = 1;
  } else if (snapshotEndVerified && (detReport.outcome === "COMPLETE" || completeScopeCoverage)) {
    outcome = "COMPLETE";
    exitCode = 0;
  } else {
    outcome = "INCOMPLETE";
    exitCode = 4;
  }

  return {
    schema_version: 3,
    kind: "coordinated_review",
    target_id: input.reviewInput.target_id,
    head_sha: input.snapshotStart.head_sha,
    tree_digest: input.snapshotStart.tree_digest,
    drift_detected: driftDetected,
    classification,
    blast_radius: blastRadius ?? null,
    context_slice: contextSlice,
    stages,
    findings: verified.findings,
    blocking_finding_ids: blockingFindingIds,
    non_blocking_observation_ids: nonBlockingObservationIds,
    loss_accounting: verified.loss_accounting,
    state_counts: verified.state_counts,
    taxonomy_counts: verified.taxonomy_counts,
    outcome,
    exit_code: exitCode,
    limitations,
  };
}
