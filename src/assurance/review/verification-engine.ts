import { createHash } from "node:crypto";

import {
  buildSidecarLineageGraphV2,
  type SidecarEdgeV2,
  type SidecarNodeV2,
} from "../../evidence/lineage-sidecar.js";
import type { BlastRadiusReportV1, BlastRadiusTierV1, GitHistoryIntelV1 } from "../../intelligence/types.js";
import { escapeTerminalText } from "../../terminal-text.js";
import type { TaintStepV1 } from "../ast/cfg-taint.js";
import { findHiddenBidiAndPromptInjectionIssuesV1 } from "../ast/structural-parser.js";
import { reduceFindingStateV2, type FindingEvidenceRecordV2 } from "./finding-reducer-v2.js";
import { isCleanInjectionScreenV1, screenObservationInjectionV1 } from "./injection-boundary.js";
import { MAX_OBSERVATION_BODY_CHARS, RAW_OBSERVATION_SCHEMA_VERSION } from "./raw-observation.js";

export type FindingVerificationStateV3 =
  | "CONFIRMED"
  | "STRONGLY_SUPPORTED"
  | "UNCONFIRMED"
  | "DISPUTED"
  | "REJECTED"
  | "EXTERNALLY_UNTESTABLE";

export type FindingSourceKindV3 = "deterministic" | "taint" | "external_sarif" | "ai_advisory";
export type CalibratedSeverityV3 = "critical" | "high" | "medium" | "low";

export const FINDING_TAXONOMY_VALUES_V1 = [
  "confirmed_security_vulnerability",
  "confirmed_software_defect",
  "strongly_supported_risk",
  "unverified_hypothesis",
  "test_coverage_observation",
  "maintainability_suggestion",
  "policy_violation",
  "informational_observation",
] as const;

export type FindingTaxonomyV1 = (typeof FINDING_TAXONOMY_VALUES_V1)[number];

const SECURITY_RULE_PREFIX_OR_ID_RE =
  /^(?:TAINT\d+|SEC\d+|SUP\d+|GO00[12]|JAVA00[12]|SQL003|IAC\d+|RS00[1-3]|CPP00[1-3]|CS\d+|REV002|REV003|REV009|REV010|REV022|AI-?SEC|EXT-?SEC)/iu;
const SOFTWARE_DEFECT_RULE_ID_RE =
  /^(?:REV001|REV005|REV007|REV008|REV011|REV012|REV014|REV015|REV017|REV018|REV019|REV020|REV021|REV023|GO00[34]|JAVA00[34]|SQL00[12]|RS004|CPP004)/iu;

/**
 * Classifies any review/security diagnostic into the 8-class Ascout taxonomy and determines
 * whether it is release-blocking (`blocking: true`) vs advisory/non-blocking (`blocking: false`).
 */
export function classifyFindingTaxonomyV1(input: {
  readonly rule_id: string;
  readonly severity: CalibratedSeverityV3;
  readonly source_kind: FindingSourceKindV3;
  readonly verification_state: Exclude<FindingVerificationStateV3, "REJECTED">;
  readonly has_downstream_callers?: boolean;
  readonly message?: string;
}): { readonly taxonomy: FindingTaxonomyV1; readonly blocking: boolean } {
  const rule = input.rule_id.toUpperCase();
  const state = input.verification_state;
  const msg = input.message ?? "";

  if (rule === "REV006") {
    if (input.has_downstream_callers === true && (state === "CONFIRMED" || state === "STRONGLY_SUPPORTED")) {
      return { taxonomy: "confirmed_software_defect", blocking: true };
    }
    return { taxonomy: "policy_violation", blocking: false };
  }
  if (rule === "REV013") {
    return { taxonomy: "test_coverage_observation", blocking: false };
  }
  if (rule === "REV016") {
    const blocking = state === "CONFIRMED" && (input.severity === "high" || input.severity === "critical");
    return { taxonomy: "policy_violation", blocking };
  }
  if (rule === "REV004" && /fail-open|auth|verify|security/iu.test(msg)) {
    if (state === "CONFIRMED") return { taxonomy: "confirmed_security_vulnerability", blocking: true };
    if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
    return { taxonomy: "unverified_hypothesis", blocking: false };
  }
  if (rule === "REV004") {
    if (state === "CONFIRMED") return { taxonomy: "confirmed_software_defect", blocking: true };
    if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
    return { taxonomy: "unverified_hypothesis", blocking: false };
  }
  if (/^(?:AI-?(?:STYLE|MAINTAINABILITY)|STYLE|REFACTOR)/iu.test(rule)) {
    return { taxonomy: "maintainability_suggestion", blocking: false };
  }
  if (/^(?:AI-?INFO|INFO\d*)$/iu.test(rule)) {
    return { taxonomy: "informational_observation", blocking: false };
  }
  if (SECURITY_RULE_PREFIX_OR_ID_RE.test(rule)) {
    if (state === "CONFIRMED") return { taxonomy: "confirmed_security_vulnerability", blocking: true };
    if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
    return { taxonomy: "unverified_hypothesis", blocking: false };
  }
  if (SOFTWARE_DEFECT_RULE_ID_RE.test(rule)) {
    if (state === "CONFIRMED") return { taxonomy: "confirmed_software_defect", blocking: true };
    if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
    return { taxonomy: "unverified_hypothesis", blocking: false };
  }
  if (input.source_kind === "ai_advisory") {
    if (state === "CONFIRMED") return { taxonomy: "confirmed_software_defect", blocking: true };
    if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
    if (input.severity === "low" && state === "UNCONFIRMED") {
      return { taxonomy: "informational_observation", blocking: false };
    }
    return { taxonomy: "unverified_hypothesis", blocking: false };
  }
  if (state === "CONFIRMED") return { taxonomy: "confirmed_software_defect", blocking: true };
  if (state === "STRONGLY_SUPPORTED") return { taxonomy: "strongly_supported_risk", blocking: true };
  return { taxonomy: "unverified_hypothesis", blocking: false };
}

export interface CandidateFindingV3 {
  readonly source_kind: FindingSourceKindV3;
  readonly engine_id: string;
  readonly rule_id: string;
  readonly severity: CalibratedSeverityV3;
  readonly validation_hint: "VERIFIED" | "LIKELY" | "ADVISORY";
  readonly path: string;
  readonly line: number;
  readonly symbol?: string;
  readonly message: string;
  readonly remediation: string;
  readonly evidence_excerpt?: string;
  readonly taint_steps?: readonly TaintStepV1[];
  readonly requires_external_runtime?: boolean;
  readonly contradicted_by_evidence?: boolean;
  readonly has_downstream_callers?: boolean;
  readonly prompt_lineage_id?: string;
}

export interface StructuredReviewFindingV3 {
  readonly finding_id: string;
  readonly semantic_fingerprint: string;
  readonly rule_id: string;
  readonly severity: CalibratedSeverityV3;
  readonly calibrated_severity: CalibratedSeverityV3;
  readonly confidence: number;
  readonly verification_state: Exclude<FindingVerificationStateV3, "REJECTED">;
  readonly taxonomy: FindingTaxonomyV1;
  readonly blocking: boolean;
  readonly blast_radius_tier: BlastRadiusTierV1;
  readonly path: string;
  readonly line: number;
  readonly symbol?: string;
  readonly message: string;
  readonly evidence_excerpt: string;
  readonly remediation: string;
  readonly corroborating_engines: readonly string[];
  readonly independent_non_opinion_roots?: readonly string[];
  readonly lineage_state_reason?: string;
  readonly taint_steps?: readonly TaintStepV1[];
}

export interface LossAccountingEntryV3 {
  readonly rule_id: string;
  readonly engine_id: string;
  readonly path: string;
  readonly line: number;
  readonly reason_code:
    | "OUT_OF_BOUNDS_LINE"
    | "MISSING_FILE"
    | "PROMPT_INJECTION_CONTAMINATED"
    | "DUPLICATE_CLUSTERED"
    | "AI_FACTUALLY_CONTRADICTED";
  readonly detail: string;
}

export interface VerificationSummaryV3 {
  readonly findings: readonly StructuredReviewFindingV3[];
  readonly loss_accounting: readonly LossAccountingEntryV3[];
  readonly state_counts: Readonly<Record<FindingVerificationStateV3, number>>;
  readonly taxonomy_counts: Readonly<Record<FindingTaxonomyV1, number>>;
  readonly blocking_count: number;
  readonly non_blocking_count: number;
}

const SOURCE_RANK: Readonly<Record<FindingSourceKindV3, number>> = {
  deterministic: 0,
  taint: 1,
  external_sarif: 2,
  ai_advisory: 3,
};

const ELEVATED_SEVERITY: Readonly<Record<CalibratedSeverityV3, CalibratedSeverityV3>> = {
  low: "medium",
  medium: "high",
  high: "critical",
  critical: "critical",
};

/**
 * Computes a line-number-independent semantic SHA-256 fingerprint for cross-revision finding
 * continuity using normalized file path, rule ID, enclosing symbol, and trimmed code content.
 */
export function computeSemanticFingerprintV3(input: {
  readonly rule_id: string;
  readonly path: string;
  readonly symbol?: string;
  readonly code_line: string;
}): string {
  const normPath = input.path.replace(/\\/gu, "/");
  const normCode = input.code_line.replace(/\s+/gu, " ").trim();
  return createHash("sha256")
    .update(`${input.rule_id}\0${normPath}\0${input.symbol ?? ""}\0${normCode}`, "utf8")
    .digest("hex");
}

const CONFIDENCE_BY_ORDER_V_STATE: Readonly<Record<Exclude<FindingVerificationStateV3, "REJECTED">, number>> = {
  CONFIRMED: 0.92,
  STRONGLY_SUPPORTED: 0.85,
  EXTERNALLY_UNTESTABLE: 0.4,
  UNCONFIRMED: 0.5,
  DISPUTED: 0.25,
};

function reduceClusterWithOrderVLineage(
  cluster: readonly CandidateFindingV3[],
  primary: CandidateFindingV3,
  maxLine: number,
  corroboratingEngines: readonly string[],
  lineageCtx: { readonly head_sha: string; readonly tree_digest: string },
): {
  readonly state: Exclude<FindingVerificationStateV3, "REJECTED">;
  readonly baseConfidence: number;
  readonly independentNonOpinionRoots: readonly string[];
  readonly lineageStateReason: string;
} {
  const configDigest = "cfg:ascout-v3";
  const policyDigest = "pol:ascout-v3";
  const domain = "code-review";
  const hasDetVerified = cluster.some(
    (c) => (c.source_kind === "deterministic" || c.source_kind === "taint") && c.validation_hint === "VERIFIED" && c.contradicted_by_evidence !== true,
  );

  const nodes: SidecarNodeV2[] = [];
  const edges: SidecarEdgeV2[] = [];
  const promptNodesAdded = new Set<string>();
  const toolNodesAdded = new Set<string>();
  const records: FindingEvidenceRecordV2[] = [];

  for (let i = 0; i < cluster.length; i += 1) {
    const member = cluster[i]!;
    const obsId = `obs:${primary.path}:${primary.rule_id}:${i}`;
    const isAi = member.source_kind === "ai_advisory";
    const obsNode: SidecarNodeV2 = {
      id: obsId,
      entity_kind: "observation",
      object_kind: "observation",
      payload_digest: createHash("sha256").update(`${member.engine_id}\0${member.rule_id}\0${member.line}\0${member.message}`, "utf8").digest("hex"),
      producer_family: isAi ? `ai:${member.engine_id}` : `non-ai:${member.engine_id}`,
      opinion_only: isAi,
      head_sha: lineageCtx.head_sha,
      tree_digest: lineageCtx.tree_digest,
      config_digest: configDigest,
      policy_digest: policyDigest,
      domain,
    };
    nodes.push(obsNode);

    if (isAi && member.prompt_lineage_id !== undefined) {
      const promptNodeId = member.prompt_lineage_id.startsWith("prompt:") ? member.prompt_lineage_id : `prompt:${member.prompt_lineage_id}`;
      if (!promptNodesAdded.has(promptNodeId)) {
        promptNodesAdded.add(promptNodeId);
        nodes.push({
          id: promptNodeId,
          entity_kind: "artifact",
          object_kind: "observation",
          payload_digest: createHash("sha256").update(promptNodeId, "utf8").digest("hex"),
          producer_family: "ascout-prompt",
          opinion_only: true,
          head_sha: lineageCtx.head_sha,
          tree_digest: lineageCtx.tree_digest,
          config_digest: configDigest,
          policy_digest: policyDigest,
          domain,
        });
      }
      edges.push({ from: obsId, to: promptNodeId, relation: "computed-from", failure_mode: primary.rule_id });
    }

    if (member.contradicted_by_evidence === true && (!isAi || !hasDetVerified)) {
      records.push({ observation: obsNode, role: "counterevidence" });
    } else if (!isAi && (member.source_kind === "deterministic" || member.source_kind === "taint") && member.validation_hint === "VERIFIED") {
      records.push({ observation: obsNode, role: "obligation_witness", obligation_id: "obl:deterministic-witness", verified_hint: true });
    } else if (!isAi) {
      // Tie non-verified heuristic/external findings from the same engine to a shared engine root
      // so repeated heuristics within one tool cannot spoof independent multi-root promotion.
      const toolNodeId = `tool:${member.engine_id}`;
      if (!toolNodesAdded.has(toolNodeId)) {
        toolNodesAdded.add(toolNodeId);
        nodes.push({
          id: toolNodeId,
          entity_kind: "artifact",
          object_kind: "observation",
          payload_digest: createHash("sha256").update(toolNodeId, "utf8").digest("hex"),
          producer_family: `tool:${member.engine_id}`,
          opinion_only: false,
          head_sha: lineageCtx.head_sha,
          tree_digest: lineageCtx.tree_digest,
          config_digest: configDigest,
          policy_digest: policyDigest,
          domain,
        });
      }
      edges.push({ from: obsId, to: toolNodeId, relation: "computed-from", failure_mode: primary.rule_id });
      records.push({ observation: obsNode, role: "factual_support" });
    } else {
      records.push({ observation: obsNode, role: "opinion_advisory" });
    }
  }

  const graph = buildSidecarLineageGraphV2(nodes, edges);
  const externalUntestable =
    cluster.some((c) => c.requires_external_runtime === true && c.source_kind !== "ai_advisory") ||
    (cluster.every((c) => c.source_kind === "ai_advisory") && cluster.some((c) => c.requires_external_runtime === true));

  const reduced = reduceFindingStateV2(
    {
      rule_id: primary.rule_id,
      subject_path: primary.path,
      start_line: primary.line,
      max_line: maxLine,
      ...(primary.symbol === undefined ? {} : { symbol: primary.symbol }),
      condition: primary.rule_id,
      failure_mode: primary.rule_id,
      required_obligation_ids: ["obl:deterministic-witness"],
      ...(externalUntestable ? { external_prerequisite_untestable: "external_runtime" } : {}),
    },
    records,
    graph,
    {
      head_sha: lineageCtx.head_sha,
      tree_digest: lineageCtx.tree_digest,
      config_digest: configDigest,
      policy_digest: policyDigest,
      domain,
    },
  );

  const reducedState: Exclude<FindingVerificationStateV3, "REJECTED"> =
    reduced.state === "REJECTED" ? "UNCONFIRMED" : reduced.state;
  const baseConfidence =
    reducedState === "CONFIRMED" && corroboratingEngines.length >= 2
      ? 0.97
      : CONFIDENCE_BY_ORDER_V_STATE[reducedState];

  return {
    state: reducedState,
    baseConfidence,
    independentNonOpinionRoots: reduced.independent_non_opinion_roots,
    lineageStateReason: reduced.state_reason,
  };
}

function classifyClusterState(
  cluster: readonly CandidateFindingV3[],
  corroboratingEngines: readonly string[],
): { readonly state: Exclude<FindingVerificationStateV3, "REJECTED">; readonly baseConfidence: number } {
  const hasDetVerified = cluster.some(
    (c) => (c.source_kind === "deterministic" || c.source_kind === "taint") && c.validation_hint === "VERIFIED",
  );
  if (hasDetVerified) {
    return { state: "CONFIRMED", baseConfidence: corroboratingEngines.length >= 2 ? 0.97 : 0.92 };
  }
  const hasTrustedContradiction = cluster.some(
    (c) => c.contradicted_by_evidence === true && c.source_kind !== "ai_advisory",
  );
  const allAiClusterContradicted =
    cluster.every((c) => c.source_kind === "ai_advisory") &&
    cluster.some((c) => c.contradicted_by_evidence === true);
  if (hasTrustedContradiction || allAiClusterContradicted) {
    return { state: "DISPUTED", baseConfidence: 0.25 };
  }
  const hasTrustedExternalRuntime = cluster.some(
    (c) => c.requires_external_runtime === true && c.source_kind !== "ai_advisory",
  );
  const allAiExternalRuntime =
    cluster.every((c) => c.source_kind === "ai_advisory") &&
    cluster.some((c) => c.requires_external_runtime === true);
  if (hasTrustedExternalRuntime || allAiExternalRuntime) {
    return { state: "EXTERNALLY_UNTESTABLE", baseConfidence: 0.4 };
  }
  if (
    corroboratingEngines.length >= 2 ||
    cluster.some(
      (c) =>
        c.source_kind !== "ai_advisory" &&
        (c.validation_hint === "LIKELY" || c.source_kind === "external_sarif"),
    )
  ) {
    return { state: "STRONGLY_SUPPORTED", baseConfidence: corroboratingEngines.length >= 2 ? 0.85 : 0.75 };
  }
  return { state: "UNCONFIRMED", baseConfidence: 0.5 };
}

const ZERO_WIDTH_CONTROL_RE = /[\u200B-\u200D\uFEFF\u2060\u00AD]/u;
const DUMMY_HEAD_SHA = "0".repeat(40);
const SCREEN_CHUNK_OVERLAP = 128;
const SCREEN_CHUNK_STEP = MAX_OBSERVATION_BODY_CHARS - SCREEN_CHUNK_OVERLAP;

function isChunkInjectionDetected(chunk: string): boolean {
  if (chunk.trim().length === 0) {
    return false;
  }
  const screen = screenObservationInjectionV1({
    schema_version: RAW_OBSERVATION_SCHEMA_VERSION,
    authority: "NONE_UNTRUSTED",
    observation_id: "candidate-screen",
    producer_class: "MODEL",
    severity_hint: "unknown",
    category_hint: "finding",
    body: chunk,
    location_hint: null,
    rule_id: null,
    confidence: null,
    execution_binding: {
      engine_id: "verification-engine",
      binary_name: "ascout",
      observed_version: "0.6.0",
      profile_id: "strict",
      capsule_id: "cap-0",
      head_sha: DUMMY_HEAD_SHA,
    },
  });
  return !isCleanInjectionScreenV1(screen);
}

function hasPromptInjectionOrObfuscation(candidate: CandidateFindingV3): boolean {
  const screenedTexts: string[] = [
    candidate.message,
    candidate.remediation,
    candidate.rule_id,
    candidate.engine_id,
  ];
  if (candidate.symbol !== undefined) {
    screenedTexts.push(candidate.symbol);
  }
  if (candidate.source_kind === "ai_advisory") {
    if (candidate.evidence_excerpt !== undefined) {
      screenedTexts.push(candidate.evidence_excerpt);
    }
    for (const step of candidate.taint_steps ?? []) {
      if (step.symbol !== undefined) {
        screenedTexts.push(step.symbol);
      }
      screenedTexts.push(step.snippet);
    }
  }
  if (findHiddenBidiAndPromptInjectionIssuesV1(screenedTexts).length > 0) {
    return true;
  }
  if (screenedTexts.some((t) => ZERO_WIDTH_CONTROL_RE.test(t))) {
    return true;
  }
  for (const rawText of screenedTexts) {
    for (let offset = 0; offset < rawText.length; offset += SCREEN_CHUNK_STEP) {
      const chunk = rawText.slice(offset, offset + MAX_OBSERVATION_BODY_CHARS);
      if (isChunkInjectionDetected(chunk)) {
        return true;
      }
      if (offset + MAX_OBSERVATION_BODY_CHARS >= rawText.length) {
        break;
      }
    }
  }
  return false;
}

function isAiCandidateFactuallyContradicted(
  candidate: CandidateFindingV3,
  lines: readonly string[],
): string | null {
  if (candidate.source_kind !== "ai_advisory") return null;
  const lineText = lines[candidate.line - 1] ?? "";
  const trimmed = lineText.trim();
  if (trimmed.length === 0 || /^(?:\/\/|#|\/\*|\*\/|\*(?:\s|$))/u.test(trimmed)) {
    return "AI advisory targets a blank or comment-only line rather than executable code.";
  }
  const fnWindow = lines.slice(Math.max(0, candidate.line - 12), Math.min(lines.length, candidate.line + 12)).join("\n");
  const msg = candidate.message.toLowerCase();
  // Contradict AI hallucinations alleging SQL injection/concat when function uses parameterized query bindings without concatenation.
  if (
    /\bsql\s+injection|unsanitized.*query|does not validate.*(?:tenant|user|id)/iu.test(msg) &&
    /\.\s*(?:query|execute)\s*\(\s*["'`][^"'`\n]*\$\d+\b/u.test(fnWindow) &&
    !/\+\s*[A-Za-z_$]|\$\{/u.test(fnWindow)
  ) {
    return "AI SQL/parameter complaint is directly contradicted by parameterized query placeholders in the cited function.";
  }
  // Contradict AI path-traversal hallucinations when function verifies path containment via relative + .. / isAbsolute.
  if (
    /\bpath\s+traversal|escapes?\s+(?:the\s+)?root/iu.test(msg) &&
    /\brelative\s*\(/u.test(fnWindow) &&
    /startsWith\s*\(\s*["']\.\.["']\s*\)|isAbsolute\s*\(/u.test(fnWindow)
  ) {
    return "AI path-traversal complaint is directly contradicted by canonical root containment checks in the cited function.";
  }
  // Contradict AI resource-leak/error-handling claims on clean try/finally descriptor close.
  if (
    /\bnot\s+closed|resource\s+leak|does not close/iu.test(msg) &&
    /\bfinally\b[\s\S]{0,160}\bclose(?:Sync)?\s*\(/u.test(fnWindow)
  ) {
    return "AI resource-leak claim is directly contradicted by deterministic finally-block cleanup.";
  }
  // Contradict AI hallucinations claiming a required parameter is unchecked when an explicit throw guard is visible.
  if (
    /\bdoes not (?:handle|check|validate)\b[\s\S]{0,80}\b(?:not set|missing|empty|null|undefined)\b/iu.test(msg) &&
    /\bif\s*\(\s*!?\s*[A-Za-z_$][\w$.]*(?:\s*(?:===|==)\s*(?:null|undefined)|(?:\s*\|\|\s*!\s*[A-Za-z_$][\w$.]*)*)\s*\)\s*(?:\{\s*)?throw\s+new\s+\w*Error\b/u.test(fnWindow)
  ) {
    return "AI missing-validation complaint is directly contradicted by an explicit throw guard in the cited function.";
  }
  return null;
}

/**
 * Validates candidate locations and injection safety, clusters overlapping detections within
 * `clusterLineWindow`, assigns the 6-state verification verdict, tracks loss accounting, and
 * calibrates severity/confidence using repository blast radius and git churn.
 */
export function verifyAndClusterFindingsV3(
  candidates: readonly CandidateFindingV3[],
  options: {
    readonly fileContents: ReadonlyMap<string, string>;
    readonly verifiedLockfilePaths?: ReadonlySet<string>;
    readonly blastRadius?: BlastRadiusReportV1;
    readonly gitHistory?: GitHistoryIntelV1;
    readonly clusterLineWindow?: number;
    readonly enforceLineageOrderV?: boolean;
    readonly lineageContext?: { readonly head_sha: string; readonly tree_digest: string };
  },
): VerificationSummaryV3 {
  const clusterWindow = options.clusterLineWindow ?? 5;
  const normalizedContents = new Map<string, string>();
  for (const [k, v] of options.fileContents.entries()) {
    normalizedContents.set(k.replace(/\\/gu, "/"), v);
  }
  const normalizedLockfiles = new Set<string>();
  for (const p of options.verifiedLockfilePaths ?? []) {
    normalizedLockfiles.add(p.replace(/\\/gu, "/"));
  }
  const normalizedGitHistoryFiles = new Map<
    string,
    GitHistoryIntelV1["files"][string]
  >();
  if (options.gitHistory !== undefined) {
    for (const [k, v] of Object.entries(options.gitHistory.files)) {
      normalizedGitHistoryFiles.set(k.replace(/\\/gu, "/"), v);
    }
  }
  const linesCache = new Map<string, readonly string[]>();
  const getLines = (path: string): readonly string[] | null => {
    const cached = linesCache.get(path);
    if (cached !== undefined) return cached;
    const content = normalizedContents.get(path);
    if (content === undefined) return null;
    const split = content.split("\n");
    linesCache.set(path, split);
    return split;
  };

  const stateCounts: Record<FindingVerificationStateV3, number> = {
    CONFIRMED: 0,
    STRONGLY_SUPPORTED: 0,
    UNCONFIRMED: 0,
    DISPUTED: 0,
    REJECTED: 0,
    EXTERNALLY_UNTESTABLE: 0,
  };
  const taxonomyCounts: Record<FindingTaxonomyV1, number> = {
    confirmed_security_vulnerability: 0,
    confirmed_software_defect: 0,
    strongly_supported_risk: 0,
    unverified_hypothesis: 0,
    test_coverage_observation: 0,
    maintainability_suggestion: 0,
    policy_violation: 0,
    informational_observation: 0,
  };
  let blockingCount = 0;
  let nonBlockingCount = 0;
  const lossAccounting: LossAccountingEntryV3[] = [];
  const validated: CandidateFindingV3[] = [];

  for (const rawCandidate of candidates) {
    const normPath = rawCandidate.path.replace(/\\/gu, "/");
    const isVerifiedOversizedLockfile =
      rawCandidate.engine_id === "engine:ascout-supply-chain" &&
      rawCandidate.source_kind === "deterministic" &&
      normalizedLockfiles.has(normPath);
    const lines = getLines(normPath);
    if (lines === null && !isVerifiedOversizedLockfile) {
      stateCounts.REJECTED += 1;
      lossAccounting.push({
        rule_id: escapeTerminalText(rawCandidate.rule_id),
        engine_id: escapeTerminalText(rawCandidate.engine_id),
        path: escapeTerminalText(normPath),
        line: rawCandidate.line,
        reason_code: "MISSING_FILE",
        detail: escapeTerminalText(`Candidate path '${normPath}' is not present in verified file contents.`),
      });
      continue;
    }
    const isOutOfBounds =
      !Number.isInteger(rawCandidate.line) ||
      rawCandidate.line < 1 ||
      (lines !== null && rawCandidate.line > lines.length);
    if (isOutOfBounds) {
      const boundsLabel = lines === null ? "[1, inf)" : `[1, ${lines.length}]`;
      stateCounts.REJECTED += 1;
      lossAccounting.push({
        rule_id: escapeTerminalText(rawCandidate.rule_id),
        engine_id: escapeTerminalText(rawCandidate.engine_id),
        path: escapeTerminalText(normPath),
        line: rawCandidate.line,
        reason_code: "OUT_OF_BOUNDS_LINE",
        detail: `Line ${rawCandidate.line} is outside valid file bounds ${boundsLabel}.`,
      });
      continue;
    }
    if (hasPromptInjectionOrObfuscation(rawCandidate)) {
      stateCounts.REJECTED += 1;
      lossAccounting.push({
        rule_id: escapeTerminalText(rawCandidate.rule_id),
        engine_id: escapeTerminalText(rawCandidate.engine_id),
        path: escapeTerminalText(normPath),
        line: rawCandidate.line,
        reason_code: "PROMPT_INJECTION_CONTAMINATED",
        detail: "Candidate diagnostic text failed prompt-injection/BiDi control screening.",
      });
      continue;
    }
    const aiContradiction = lines === null ? null : isAiCandidateFactuallyContradicted(rawCandidate, lines);
    if (aiContradiction !== null) {
      stateCounts.REJECTED += 1;
      lossAccounting.push({
        rule_id: escapeTerminalText(rawCandidate.rule_id),
        engine_id: escapeTerminalText(rawCandidate.engine_id),
        path: escapeTerminalText(normPath),
        line: rawCandidate.line,
        reason_code: "AI_FACTUALLY_CONTRADICTED",
        detail: escapeTerminalText(aiContradiction),
      });
      continue;
    }
    validated.push({ ...rawCandidate, path: normPath });
  }

  validated.sort((a, b) => {
    const keyA = `${a.path}\0${a.rule_id}\0${String(a.line).padStart(8, "0")}\0${SOURCE_RANK[a.source_kind]}\0${a.engine_id}`;
    const keyB = `${b.path}\0${b.rule_id}\0${String(b.line).padStart(8, "0")}\0${SOURCE_RANK[b.source_kind]}\0${b.engine_id}`;
    return Buffer.compare(Buffer.from(keyA, "utf8"), Buffer.from(keyB, "utf8"));
  });

  const clusters: { primary: CandidateFindingV3; members: CandidateFindingV3[] }[] = [];
  for (const item of validated) {
    const match = clusters.find(
      (c) =>
        c.primary.path === item.path &&
        c.primary.rule_id === item.rule_id &&
        Math.abs(c.primary.line - item.line) <= clusterWindow,
    );
    if (match !== undefined) {
      match.members.push(item);
      let clustered = item;
      if (SOURCE_RANK[item.source_kind] < SOURCE_RANK[match.primary.source_kind]) {
        clustered = match.primary;
        match.primary = item;
      }
      lossAccounting.push({
        rule_id: escapeTerminalText(clustered.rule_id),
        engine_id: escapeTerminalText(clustered.engine_id),
        path: escapeTerminalText(clustered.path),
        line: clustered.line,
        reason_code: "DUPLICATE_CLUSTERED",
        detail: escapeTerminalText(`Merged into cluster anchored at ${match.primary.path}:${match.primary.line}.`),
      });
    } else {
      clusters.push({ primary: item, members: [item] });
    }
  }

  const blastAffected = new Set<string>([
    ...(options.blastRadius?.changed_files ?? []).map((p) => p.replace(/\\/gu, "/")),
    ...(options.blastRadius?.impacted_files ?? []).map((p) => p.replace(/\\/gu, "/")),
  ]);

  const findings: StructuredReviewFindingV3[] = [];
  for (const cluster of clusters) {
    const primary = cluster.primary;
    const engines = [...new Set(cluster.members.map((m) => escapeTerminalText(m.engine_id)))].sort((a, b) =>
      Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")),
    );
    const linesForPrimary = getLines(primary.path);
    const useOrderV =
      options.enforceLineageOrderV === true || cluster.members.some((m) => m.prompt_lineage_id !== undefined);
    const lineageCtx = options.lineageContext ?? { head_sha: DUMMY_HEAD_SHA, tree_digest: "tree:default" };
    const orderVResult = useOrderV
      ? reduceClusterWithOrderVLineage(
          cluster.members,
          primary,
          linesForPrimary === null ? primary.line : Math.max(primary.line, linesForPrimary.length),
          engines,
          lineageCtx,
        )
      : null;
    const { state, baseConfidence } =
      orderVResult !== null
        ? { state: orderVResult.state, baseConfidence: orderVResult.baseConfidence }
        : classifyClusterState(cluster.members, engines);
    stateCounts[state] += 1;

    const codeLine = linesForPrimary === null ? "" : linesForPrimary[primary.line - 1]!;
    const excerpt = escapeTerminalText(primary.evidence_excerpt ?? codeLine.trim()).slice(0, 240);
    const semanticFingerprint = computeSemanticFingerprintV3({
      rule_id: primary.rule_id,
      path: primary.path,
      ...(primary.symbol === undefined ? {} : { symbol: primary.symbol }),
      code_line: codeLine,
    });

    const blastTier: BlastRadiusTierV1 =
      options.blastRadius !== undefined && blastAffected.has(primary.path) ? options.blastRadius.blast_radius : "LOW";
    const fileHist = normalizedGitHistoryFiles.get(primary.path);
    const isHighRiskHotspot = fileHist !== undefined && fileHist.commit_count >= 3 && fileHist.fix_ratio >= 0.5;
    const elevate = blastTier === "HIGH" || blastTier === "CRITICAL" || isHighRiskHotspot;
    const calibratedSeverity = elevate ? ELEVATED_SEVERITY[primary.severity] : primary.severity;
    const confidence = Number(Math.min(0.99, elevate ? baseConfidence + 0.03 : baseConfidence).toFixed(2));
    const rawTaintSteps = cluster.members.find((m) => m.taint_steps !== undefined)?.taint_steps;
    let taintSteps: readonly TaintStepV1[] | undefined;
    if (rawTaintSteps !== undefined) {
      taintSteps = rawTaintSteps.map((s) => ({
        kind: s.kind,
        line: s.line,
        ...(s.symbol === undefined ? {} : { symbol: escapeTerminalText(s.symbol) }),
        snippet: escapeTerminalText(s.snippet),
      }));
    }
    const findingId = createHash("sha256")
      .update(`${semanticFingerprint}\0${primary.line}\0${state}`, "utf8")
      .digest("hex")
      .slice(0, 24);

    const hasDownstreamCallers = cluster.members.some((m) => m.has_downstream_callers === true);
    const { taxonomy, blocking } = classifyFindingTaxonomyV1({
      rule_id: primary.rule_id,
      severity: calibratedSeverity,
      source_kind: primary.source_kind,
      verification_state: state,
      has_downstream_callers: hasDownstreamCallers,
      message: primary.message,
    });
    taxonomyCounts[taxonomy] += 1;
    if (blocking) blockingCount += 1;
    else nonBlockingCount += 1;

    findings.push({
      finding_id: findingId,
      semantic_fingerprint: semanticFingerprint,
      rule_id: escapeTerminalText(primary.rule_id),
      severity: primary.severity,
      calibrated_severity: calibratedSeverity,
      confidence,
      verification_state: state,
      taxonomy,
      blocking,
      blast_radius_tier: blastTier,
      path: escapeTerminalText(primary.path),
      line: primary.line,
      ...(primary.symbol === undefined ? {} : { symbol: escapeTerminalText(primary.symbol) }),
      message: escapeTerminalText(primary.message),
      evidence_excerpt: excerpt,
      remediation: escapeTerminalText(primary.remediation),
      corroborating_engines: engines,
      ...(orderVResult === null
        ? {}
        : {
            independent_non_opinion_roots: orderVResult.independentNonOpinionRoots,
            lineage_state_reason: orderVResult.lineageStateReason,
          }),
      ...(taintSteps === undefined ? {} : { taint_steps: taintSteps }),
    });
  }

  lossAccounting.sort((left, right) => {
    const aKey = `${left.path}\0${String(left.line).padStart(8, "0")}\0${left.reason_code}\0${left.rule_id}\0${left.engine_id}`;
    const bKey = `${right.path}\0${String(right.line).padStart(8, "0")}\0${right.reason_code}\0${right.rule_id}\0${right.engine_id}`;
    return Buffer.compare(Buffer.from(aKey, "utf8"), Buffer.from(bKey, "utf8"));
  });

  findings.sort((left, right) => {
    const aKey = `${left.path}\0${String(left.line).padStart(8, "0")}\0${left.rule_id}\0${left.finding_id}`;
    const bKey = `${right.path}\0${String(right.line).padStart(8, "0")}\0${right.rule_id}\0${right.finding_id}`;
    return Buffer.compare(Buffer.from(aKey, "utf8"), Buffer.from(bKey, "utf8"));
  });

  return {
    findings,
    loss_accounting: lossAccounting,
    state_counts: stateCounts,
    taxonomy_counts: taxonomyCounts,
    blocking_count: blockingCount,
    non_blocking_count: nonBlockingCount,
  };
}
