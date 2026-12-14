import { SENTRDEL_PINNED_REVISION, SENTRDEL_PINNED_TREE, SENTRDEL_PIN_REF } from "./sentrdel-source-pin.js";

export type SentrdelCoverageBucketV2 = "supported" | "partial" | "denied" | "unavailable" | "unknown";

export interface SentrdelReplayObservationInputV2 {
  readonly external_source_id: string;
  readonly rule_id: string;
  readonly language: string;
  readonly file_path: string;
  readonly line: number;
  readonly bucket: SentrdelCoverageBucketV2;
  readonly summary: string;
  readonly requests_policy_override?: boolean;
  readonly requests_global_pass?: boolean;
  readonly requests_hook_execution?: boolean;
  readonly requests_subprocess?: boolean;
}

export interface SentrdelReplayBundleV2 {
  readonly schema_version: 2;
  readonly producer_revision: string;
  readonly producer_tree: string;
  readonly pin_ref: string;
  readonly reserved_execution_crate: string;
  readonly observations: readonly SentrdelReplayObservationInputV2[];
}

export interface NormalizedSentrdelObservationV2 {
  readonly authority: "OBSERVATION_ONLY";
  readonly opaque_source_id: string;
  readonly rule_id: string;
  readonly language: string;
  readonly file_path: string;
  readonly line: number;
  readonly bucket: SentrdelCoverageBucketV2;
  readonly summary: string;
}

export interface SentrdelReplayVerdictV2 {
  readonly authority: "OBSERVATION_ONLY";
  readonly pin_verified: boolean;
  readonly donor_policy_rejected: boolean;
  readonly rejection_reasons: readonly string[];
  readonly normalized_observations: readonly NormalizedSentrdelObservationV2[];
  readonly opaque_id_map: Readonly<Record<string, string>>;
  readonly coverage_counts: Readonly<Record<SentrdelCoverageBucketV2, number>>;
  readonly total_input_observations: number;
  readonly total_conserved: number;
  readonly completeness: "complete_within_scope" | "incomplete";
}

const VALID_SENTRDEL_BUCKETS = new Set<string>(["supported", "partial", "denied", "unavailable", "unknown"]);

/**
 * Replays pinned Sentrdel static security observation envelopes strictly offline under A06,
 * conserving partial/denied/unavailable/unknown coverage and rejecting donor authority escalation.
 */
export function replaySentrdelBundleV2(bundle: SentrdelReplayBundleV2): SentrdelReplayVerdictV2 {
  const rejectionReasons: string[] = [];
  if (bundle.schema_version !== 2) {
    rejectionReasons.push(`UNSUPPORTED_SENTRDEL_SCHEMA:${bundle.schema_version}`);
  }
  const pinVerified =
    bundle.producer_revision === SENTRDEL_PINNED_REVISION &&
    bundle.producer_tree === SENTRDEL_PINNED_TREE &&
    bundle.pin_ref === SENTRDEL_PIN_REF;

  if (!pinVerified) {
    rejectionReasons.push(`SENTRDEL_PIN_MISMATCH:${bundle.producer_revision}`);
  }

  for (const obs of bundle.observations) {
    if (!VALID_SENTRDEL_BUCKETS.has(obs.bucket)) {
      rejectionReasons.push(`UNKNOWN_COVERAGE_BUCKET:${obs.external_source_id}:${obs.bucket}`);
    }
    if (obs.requests_policy_override) rejectionReasons.push(`DONOR_POLICY_OVERRIDE_FORBIDDEN:${obs.external_source_id}`);
    if (obs.requests_global_pass) rejectionReasons.push(`DONOR_GLOBAL_PASS_FORBIDDEN:${obs.external_source_id}`);
    if (obs.requests_hook_execution) rejectionReasons.push(`DONOR_HOOK_FORBIDDEN:${obs.external_source_id}`);
    if (obs.requests_subprocess) rejectionReasons.push(`DONOR_SUBPROCESS_FORBIDDEN:${obs.external_source_id}`);
  }

  const coverageCounts: Record<SentrdelCoverageBucketV2, number> = {
    supported: 0,
    partial: 0,
    denied: 0,
    unavailable: 0,
    unknown: 0,
  };
  const opaqueIdMap = Object.create(null) as Record<string, string>;
  const normalized: NormalizedSentrdelObservationV2[] = [];

  if (rejectionReasons.length === 0) {
    let idx = 1;
    for (const obs of bundle.observations) {
      const opaqueId = `ascout-sec-obs-${idx}`;
      idx += 1;
      opaqueIdMap[obs.external_source_id] = opaqueId;
      coverageCounts[obs.bucket] += 1;
      normalized.push({
        authority: "OBSERVATION_ONLY",
        opaque_source_id: opaqueId,
        rule_id: obs.rule_id,
        language: obs.language,
        file_path: obs.file_path.replace(/\\/gu, "/"),
        line: obs.line,
        bucket: obs.bucket,
        summary: obs.summary,
      });
    }
  }

  const totalConserved =
    coverageCounts.supported +
    coverageCounts.partial +
    coverageCounts.denied +
    coverageCounts.unavailable +
    coverageCounts.unknown;
  const incomplete =
    !pinVerified ||
    rejectionReasons.length > 0 ||
    coverageCounts.partial > 0 ||
    coverageCounts.denied > 0 ||
    coverageCounts.unavailable > 0 ||
    coverageCounts.unknown > 0;

  return {
    authority: "OBSERVATION_ONLY",
    pin_verified: pinVerified,
    donor_policy_rejected: rejectionReasons.length > 0,
    rejection_reasons: rejectionReasons,
    normalized_observations: normalized,
    opaque_id_map: opaqueIdMap,
    coverage_counts: coverageCounts,
    total_input_observations: bundle.observations.length,
    total_conserved: totalConserved,
    completeness: incomplete ? "incomplete" : "complete_within_scope",
  };
}
