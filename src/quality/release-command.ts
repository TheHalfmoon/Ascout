import {
  hasSourceDriftedV1,
  manifestMatchesSourceV1,
  sanitizeAssuranceErrorV1,
  sanitizeAssuranceTextV1,
} from "../assurance/verify/claim-verifier.js";
import { composeDriftCheckSourceState, composeSourceState } from "../check.js";
import { canonicalRepositoryRoot } from "../discovery.js";
import {
  listEvidenceManifestsV1,
  recordEvidenceV1,
  verifyEvidenceV1,
  type EvidenceSourceIdentityV1,
} from "../evidence/manifest.js";
import { refuseUnsupportedRepository } from "../git.js";
import type { SourceStateV1 } from "../receipt/model.js";
import { escapeTerminalText } from "../terminal-text.js";
import { ASCOUT_PACKAGE_VERSION } from "../version.js";
import type { ObligationGap } from "./gap.js";
import {
  decideRelease,
  renderResidualRisk,
  type ReleaseDecision,
  type ResidualRiskReport,
} from "./residual.js";
import type { StabilityReport } from "./stability.js";

export const RELEASE_REPORT_SCHEMA_VERSION = 1 as const;
export const CORE_RELEASE_DOMAINS = ["check", "review", "security"] as const;
export const OPTIONAL_RELEASE_DOMAINS = ["test", "browser", "runtime", "verify"] as const;
export type ReleaseDomainV1 = (typeof CORE_RELEASE_DOMAINS)[number] | (typeof OPTIONAL_RELEASE_DOMAINS)[number];
export type ReleaseOutputFormatV1 = "json" | "terminal";
export type ReleaseVerdictV1 = "READY" | "BLOCKED" | "INCOMPLETE" | "SOURCE_DRIFT";

export interface ReleaseDomainStatusV1 {
  readonly domain: ReleaseDomainV1;
  readonly required: boolean;
  readonly state: "VERIFIED" | "FAILED" | "UNCERTAIN" | "NOT_EXECUTED";
  readonly evidence_id: string | null;
  readonly detail: string;
}

export interface ReleaseReadinessReportV1 {
  readonly schema_version: typeof RELEASE_REPORT_SCHEMA_VERSION;
  readonly kind: "release";
  readonly ascout_version: string;
  readonly source_identity: string;
  readonly source_drifted: boolean;
  readonly verdict: ReleaseVerdictV1;
  readonly exit_code: 0 | 1 | 3 | 4;
  readonly reason_code: string;
  readonly reason_text: string;
  readonly verified: readonly string[];
  readonly failed: readonly string[];
  readonly uncertain: readonly string[];
  readonly not_executed: readonly string[];
  readonly domains: readonly ReleaseDomainStatusV1[];
  readonly residual: ResidualRiskReport;
  readonly decision: ReleaseDecision;
  readonly evidence_id?: string;
}

export interface ReleaseCommandOptionsV1 {
  readonly requireDomains: readonly ReleaseDomainV1[];
  readonly record: boolean;
  readonly format: ReleaseOutputFormatV1;
}

export interface EvaluateReleaseOptionsV1 {
  readonly requireDomains?: readonly ReleaseDomainV1[];
  readonly record?: boolean;
  readonly readSourceState?: (repoRoot: string) => SourceStateV1;
}

export class ReleaseCliUsageError extends Error {
  override readonly name = "ReleaseCliUsageError";
}

export function parseReleaseCliArgsV1(args: readonly string[]): ReleaseCommandOptionsV1 {
  const requireDomains: ReleaseDomainV1[] = [];
  let record = false;
  let format: ReleaseOutputFormatV1 | undefined;
  const allowedOptional: readonly string[] = [...CORE_RELEASE_DOMAINS, ...OPTIONAL_RELEASE_DOMAINS];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--require") {
      const next = args[i + 1];
      if (next === undefined || !allowedOptional.includes(next)) {
        throw new ReleaseCliUsageError(
          `--require expects one of: ${allowedOptional.join(", ")} (received ${sanitizeAssuranceTextV1(String(next), process.cwd())}).`,
        );
      }
      if (!requireDomains.includes(next as ReleaseDomainV1)) {
        requireDomains.push(next as ReleaseDomainV1);
      }
      i += 1;
      continue;
    }
    if (arg === "--record") {
      if (record) throw new ReleaseCliUsageError("Duplicate --record flag for ascout release.");
      record = true;
      continue;
    }
    if (arg === "--format") {
      if (format !== undefined) throw new ReleaseCliUsageError("Duplicate --format flag for ascout release.");
      const next = args[i + 1];
      if (next !== "json" && next !== "terminal") {
        throw new ReleaseCliUsageError(
          `Unsupported release format: ${sanitizeAssuranceTextV1(String(next), process.cwd())}. Use json or terminal.`,
        );
      }
      format = next;
      i += 1;
      continue;
    }
    throw new ReleaseCliUsageError(`Unexpected option for ascout release: ${sanitizeAssuranceTextV1(arg, process.cwd())}`);
  }

  return {
    requireDomains,
    record,
    format: format ?? "terminal",
  };
}

function makeStabilityEntry(
  sourceId: string,
  domain: ReleaseDomainV1,
  verdict: "insufficient-evidence" | "not-run",
): StabilityReport {
  return {
    verdict,
    source_id: sourceId,
    candidate_id: `domain:${domain}`,
    test_id: null,
    runs: verdict === "not-run" ? 0 : 1,
    passes: 0,
    failures: 0,
    unavailable: verdict === "not-run" ? 0 : 1,
    environments: [],
    required_runs: 1,
    max_runs: 1,
  };
}

/**
 * Evaluates source-bound Ascout evidence manifests across all verification domains through the
 * scoreless `renderResidualRisk` + `decideRelease` gate (`READY` 0, `BLOCKED` 1, `SOURCE_DRIFT` 3,
 * `INCOMPLETE` 4).
 */
export async function evaluateReleaseReadinessV1(
  repoRoot: string,
  options: EvaluateReleaseOptionsV1 = {},
): Promise<ReleaseReadinessReportV1> {
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  refuseUnsupportedRepository(canonicalRoot);

  const readSource = options.readSourceState ?? composeDriftCheckSourceState;
  const readEndSource = options.readSourceState ?? composeDriftCheckSourceState;
  const startSource = readSource(canonicalRoot);
  const startEvidenceSource: EvidenceSourceIdentityV1 = {
    head_sha: startSource.head_sha,
    detached: startSource.detached,
    worktree_tree_digest: startSource.tree_digest,
    dirty: startSource.unstaged_changed_count > 0 || startSource.included_untracked_count > 0,
  };
  const sourceIdentity = `${startSource.head_sha}:${startSource.tree_digest}`;

  const listed = listEvidenceManifestsV1(canonicalRoot);
  const storeVerify = verifyEvidenceV1(canonicalRoot, "all", { listed });
  const statusById = new Map<string, string>(storeVerify.items.map((item) => [item.evidence_id, item.status]));
  const storeTampered = storeVerify.status === "TAMPERED";

  const allowedDomainSet = new Set<string>([...CORE_RELEASE_DOMAINS, ...OPTIONAL_RELEASE_DOMAINS]);
  for (const reqDomain of options.requireDomains ?? []) {
    if (!allowedDomainSet.has(reqDomain)) {
      throw new Error(`Unsupported required release domain: ${sanitizeAssuranceTextV1(String(reqDomain), canonicalRoot)}`);
    }
  }
  const requiredSet = new Set<ReleaseDomainV1>([...CORE_RELEASE_DOMAINS, ...(options.requireDomains ?? [])]);
  const allDomains: readonly ReleaseDomainV1[] = [...CORE_RELEASE_DOMAINS, ...OPTIONAL_RELEASE_DOMAINS];

  const verified: string[] = [];
  const failed: string[] = [];
  const uncertain: string[] = [];
  const notExecuted: string[] = [];
  const domainStatuses: ReleaseDomainStatusV1[] = [];
  const gaps: ObligationGap[] = [];
  const stability: StabilityReport[] = [];

  if (storeTampered) {
    const tamperedRef = storeVerify.items.find((item) => item.status === "TAMPERED")!.evidence_id;
    failed.push("evidence-store");
    gaps.push({
      obligation_id: "domain:evidence-store",
      reason: "blocked-by-conflict",
      covering_test_ids: [sanitizeAssuranceTextV1(tamperedRef, canonicalRoot)],
    });
  }

  for (const domain of allDomains) {
    const required = requiredSet.has(domain);
    const manifestsForDomain = listed.manifests.filter((m) => m.kind === domain);
    if (manifestsForDomain.length === 0) {
      notExecuted.push(domain);
      domainStatuses.push({
        domain,
        required,
        state: "NOT_EXECUTED",
        evidence_id: null,
        detail: required ? `Required ${domain} evidence missing.` : `Optional ${domain} evidence not recorded.`,
      });
      if (required) {
        stability.push(makeStabilityEntry(sourceIdentity, domain, "not-run"));
      }
      continue;
    }

    const boundList = manifestsForDomain.filter((m) => manifestMatchesSourceV1(m, startSource));
    if (boundList.length === 0) {
      uncertain.push(domain);
      domainStatuses.push({
        domain,
        required,
        state: "UNCERTAIN",
        evidence_id: manifestsForDomain[0]!.evidence_id,
        detail: `Recorded ${domain} evidence binds to an older source tree.`,
      });
      stability.push(makeStabilityEntry(sourceIdentity, domain, "insufficient-evidence"));
      continue;
    }

    const untrusted = boundList.find((m) => statusById.get(m.evidence_id) !== "CONTENT_INTEGRITY_VERIFIED");
    if (untrusted !== undefined || storeTampered) {
      const flagged = untrusted ?? boundList[0]!;
      failed.push(domain);
      domainStatuses.push({
        domain,
        required,
        state: "FAILED",
        evidence_id: flagged.evidence_id,
        detail: `${domain} evidence ${flagged.evidence_id} failed CAS integrity verification.`,
      });
      gaps.push({
        obligation_id: `domain:${domain}`,
        reason: "blocked-by-conflict",
        covering_test_ids: [flagged.evidence_id],
      });
      continue;
    }

    const failedList = boundList.filter((m) => m.exit_code === 1);
    if (failedList.length > 0) {
      const primaryFail = failedList[0]!;
      failed.push(domain);
      domainStatuses.push({
        domain,
        required,
        state: "FAILED",
        evidence_id: primaryFail.evidence_id,
        detail: `Source-bound ${domain} evidence ${primaryFail.evidence_id} recorded findings/failures.`,
      });
      gaps.push({
        obligation_id: `domain:${domain}`,
        reason: "blocked-by-conflict",
        covering_test_ids: failedList.map((m) => m.evidence_id),
      });
      continue;
    }

    const bound = boundList[0]!;
    if (bound.exit_code === 0) {
      verified.push(domain);
      domainStatuses.push({
        domain,
        required,
        state: "VERIFIED",
        evidence_id: bound.evidence_id,
        detail: `Source-bound ${domain} evidence ${bound.evidence_id} passed.`,
      });
      continue;
    }

    uncertain.push(domain);
    domainStatuses.push({
      domain,
      required,
      state: "UNCERTAIN",
      evidence_id: bound.evidence_id,
      detail: `Source-bound ${domain} evidence ${bound.evidence_id} ended incomplete/drifted (exit ${bound.exit_code}).`,
    });
    stability.push(makeStabilityEntry(sourceIdentity, domain, "insufficient-evidence"));
  }

  const endSource =
    options.readSourceState === undefined
      ? composeDriftCheckSourceState(canonicalRoot, startSource)
      : readEndSource(canonicalRoot);
  if (hasSourceDriftedV1(startSource, endSource)) {
    const driftResidual = renderResidualRisk({
      source_id: sourceIdentity,
      conflicts: [],
      gaps: [],
      stability: [
        {
          verdict: "insufficient-evidence",
          source_id: sourceIdentity,
          candidate_id: "source-drift",
          test_id: null,
          runs: 1,
          passes: 0,
          failures: 0,
          unavailable: 1,
          environments: [],
          required_runs: 1,
          max_runs: 1,
        },
      ],
      discrimination: [],
      admission: [],
      defects: [],
    });
    const driftDecision = decideRelease(driftResidual);
    return {
      schema_version: RELEASE_REPORT_SCHEMA_VERSION,
      kind: "release",
      ascout_version: ASCOUT_PACKAGE_VERSION,
      source_identity: sourceIdentity,
      source_drifted: true,
      verdict: "SOURCE_DRIFT",
      exit_code: 3,
      reason_code: "SOURCE_DRIFT",
      reason_text: "Repository changed while evaluating release readiness; decision discarded.",
      verified: [],
      failed: [],
      uncertain: [],
      not_executed: [],
      domains: [],
      residual: driftResidual,
      decision: driftDecision,
    };
  }

  const residual = renderResidualRisk({
    source_id: sourceIdentity,
    conflicts: [],
    gaps,
    stability,
    discrimination: [],
    admission: [],
    defects: [],
  });
  const decision = decideRelease(residual);

  let verdict: ReleaseVerdictV1;
  let exitCode: 0 | 1 | 4;
  let reasonCode: string;
  let reasonText: string;

  if (failed.length > 0) {
    verdict = "BLOCKED";
    exitCode = 1;
    reasonCode = "RELEASE_BLOCKED";
    reasonText = `Release blocked by failing/tampered domain(s): ${failed.join(", ")}.`;
  } else if (decision.decision === "blocked") {
    verdict = "INCOMPLETE";
    exitCode = 4;
    reasonCode = "RELEASE_INCOMPLETE";
    reasonText = `Release incomplete; unresolved residual blockers: ${decision.blockers.join(", ")}.`;
  } else {
    verdict = "READY";
    exitCode = 0;
    reasonCode = "RELEASE_READY";
    reasonText = `All required verification domains (${[...requiredSet].sort().join(", ")}) verified cleanly.`;
  }

  let report: ReleaseReadinessReportV1 = {
    schema_version: RELEASE_REPORT_SCHEMA_VERSION,
    kind: "release",
    ascout_version: ASCOUT_PACKAGE_VERSION,
    source_identity: sourceIdentity,
    source_drifted: false,
    verdict,
    exit_code: exitCode,
    reason_code: reasonCode,
    reason_text: reasonText,
    verified,
    failed,
    uncertain,
    not_executed: notExecuted,
    domains: domainStatuses,
    residual,
    decision,
  };

  if (options.record === true) {
    const rec = await recordEvidenceV1(canonicalRoot, {
      kind: "release",
      verdict: report.verdict,
      exit_code: report.exit_code,
      summary: report.reason_text,
      payload: report,
      source: startEvidenceSource,
    });
    report = { ...report, evidence_id: rec.evidence_id };
  }

  return report;
}

export function renderReleaseTerminalV1(report: ReleaseReadinessReportV1): string {
  const lines = [
    `ascout release: ${report.verdict} (${escapeTerminalText(report.reason_code)})`,
    `  source: ${escapeTerminalText(report.source_identity)}`,
    `  verified: ${report.verified.join(", ") || "none"}`,
    `  failed: ${report.failed.join(", ") || "none"}`,
    `  uncertain: ${report.uncertain.join(", ") || "none"}`,
    `  not_executed: ${report.not_executed.join(", ") || "none"}`,
    `  detail: ${escapeTerminalText(report.reason_text)}`,
  ];
  if (report.evidence_id !== undefined) {
    lines.push(`  evidence: ${escapeTerminalText(report.evidence_id)}`);
  }
  return lines.join("\n");
}

export interface ReleaseCliStreamsV1 {
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

/** Executes `ascout release` and emits structured residual-risk / four-part readiness output. */
export async function runReleaseCommandV1(
  repoRoot: string,
  options: ReleaseCommandOptionsV1,
  streams: ReleaseCliStreamsV1,
  evalOptions: EvaluateReleaseOptionsV1 = {},
): Promise<number> {
  try {
    const report = await evaluateReleaseReadinessV1(repoRoot, {
      ...evalOptions,
      requireDomains: options.requireDomains,
      record: options.record,
    });
    if (options.format === "json") {
      streams.writeStdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      streams.writeStderr(`${renderReleaseTerminalV1(report)}\n`);
    }
    return report.exit_code;
  } catch (error) {
    streams.writeStderr(`ascout release: ${sanitizeAssuranceErrorV1(error, repoRoot)}\n`);
    return 2;
  }
}
