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

/** Canonical Sentrdel coverage state values (SCREAMING_SNAKE_CASE serialization). */
export const SENTRDEL_DONOR_COVERAGE_STATES_V2 = [
  "COVERED",
  "PARTIAL",
  "UNSUPPORTED",
  "UNAVAILABLE",
  "FAILED",
  "TIMED_OUT",
  "SKIPPED_BY_POLICY",
] as const;

export type SentrdelDonorCoverageStateV2 = (typeof SENTRDEL_DONOR_COVERAGE_STATES_V2)[number];

/** Canonical Sentrdel provider coverage dimensions. */
export const SENTRDEL_PROVIDER_DIMENSIONS_V2 = [
  "DETECTION",
  "STATIC_POSTURE",
  "CREDENTIALED_LIVE_POSTURE",
  "CROSS_LAYER_BUSINESS_LOGIC",
] as const;

export type SentrdelProviderDimensionV2 = (typeof SENTRDEL_PROVIDER_DIMENSIONS_V2)[number];

export const SENTRDEL_PRODUCER_NOT_REPORTED_REASON_V2 = "PRODUCER_NOT_REPORTED" as const;

export interface SentrdelDonorCoverageRecordV2 {
  readonly coverage_id: string;
  readonly capability: string;
  readonly scope: string;
  readonly producer?: string;
  readonly provider_dimension?: SentrdelProviderDimensionV2;
  readonly state: SentrdelDonorCoverageStateV2;
  readonly reason?: string;
}

export interface SentrdelReviewCoverageKeyV2 {
  readonly capability: string;
  readonly scope: string;
  readonly producer?: string;
}

export type SentrdelReviewCoverageSourceV2 =
  | "OBSERVED_EXPECTED"
  | "OBSERVED_UNEXPECTED"
  | "MISSING_EXPECTED";

export interface SentrdelAggregatedCoverageEntryV2 {
  readonly key: SentrdelReviewCoverageKeyV2;
  readonly source: SentrdelReviewCoverageSourceV2;
  readonly record: SentrdelDonorCoverageRecordV2;
}

export interface SentrdelReviewCoverageSummaryV2 {
  readonly authority: "OBSERVATION_ONLY";
  readonly entries: readonly SentrdelAggregatedCoverageEntryV2[];
  readonly covered_count: number;
  readonly gap_count: number;
  readonly complete: boolean;
}

/** Returns true iff the donor coverage record is strictly COVERED. */
export function isSentrdelCoverageCompleteV2(record: Pick<SentrdelDonorCoverageRecordV2, "state">): boolean {
  return record.state === "COVERED";
}

/**
 * Returns true iff a coverage record supports a provider security posture claim
 * (static, credentialed live, or cross-layer business logic posture AND strictly COVERED).
 */
export function canSupportProviderSecurityPostureV2(
  record: Pick<SentrdelDonorCoverageRecordV2, "provider_dimension" | "state">,
): boolean {
  return (
    record.state === "COVERED" &&
    (record.provider_dimension === "STATIC_POSTURE" ||
      record.provider_dimension === "CREDENTIALED_LIVE_POSTURE" ||
      record.provider_dimension === "CROSS_LAYER_BUSINESS_LOGIC")
  );
}

function normalizeRequiredKeyPart(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`Sentrdel coverage ${fieldName} must be non-empty.`);
  }
  return trimmed;
}

function normalizeOptionalProducer(producer: string | undefined): string | undefined {
  if (producer === undefined) return undefined;
  return normalizeRequiredKeyPart(producer, "producer");
}

function coverageKeyTuple(key: SentrdelReviewCoverageKeyV2): SentrdelReviewCoverageKeyV2 {
  const capability = normalizeRequiredKeyPart(key.capability, "capability");
  const scope = normalizeRequiredKeyPart(key.scope, "scope");
  const producer = normalizeOptionalProducer(key.producer);
  return producer === undefined ? { capability, scope } : { capability, scope, producer };
}

function serializedCoverageKey(key: SentrdelReviewCoverageKeyV2): string {
  return JSON.stringify([key.capability, key.scope, key.producer ?? null]);
}

function compareLex(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareReviewCoverageKeys(a: SentrdelReviewCoverageKeyV2, b: SentrdelReviewCoverageKeyV2): number {
  return (
    compareLex(a.capability, b.capability) ||
    compareLex(a.scope, b.scope) ||
    compareLex(a.producer ?? "", b.producer ?? "")
  );
}

/**
 * Aggregates expected vs observed Sentrdel coverage records deterministically:
 * rejects blank keys/coverage IDs and duplicates, preserves unexpected observations,
 * emits UNAVAILABLE + PRODUCER_NOT_REPORTED for missing expected entries, and counts gaps.
 */
export function aggregateSentrdelReviewCoverageV2(
  expected: readonly SentrdelReviewCoverageKeyV2[],
  observed: readonly SentrdelDonorCoverageRecordV2[],
): SentrdelReviewCoverageSummaryV2 {
  const expectedMap = new Map<string, SentrdelReviewCoverageKeyV2>();
  for (const rawKey of expected) {
    const key = coverageKeyTuple(rawKey);
    const id = serializedCoverageKey(key);
    if (expectedMap.has(id)) {
      throw new Error(`Duplicate expected Sentrdel coverage key: ${key.capability}:${key.scope}`);
    }
    expectedMap.set(id, key);
  }

  const observedMap = new Map<string, { readonly key: SentrdelReviewCoverageKeyV2; readonly record: SentrdelDonorCoverageRecordV2 }>();
  for (const rawRecord of observed) {
    const coverageId = normalizeRequiredKeyPart(rawRecord.coverage_id, "coverage_id");
    const key = coverageKeyTuple({
      capability: rawRecord.capability,
      scope: rawRecord.scope,
      ...(rawRecord.producer === undefined ? {} : { producer: rawRecord.producer }),
    });
    const id = serializedCoverageKey(key);
    if (observedMap.has(id)) {
      throw new Error(`Duplicate observed Sentrdel coverage key: ${key.capability}:${key.scope}`);
    }
    if (!SENTRDEL_DONOR_COVERAGE_STATES_V2.includes(rawRecord.state)) {
      throw new Error(`Unsupported Sentrdel coverage state: ${String(rawRecord.state)}`);
    }
    observedMap.set(id, {
      key,
      record: {
        ...rawRecord,
        coverage_id: coverageId,
        capability: key.capability,
        scope: key.scope,
        ...(key.producer === undefined ? {} : { producer: key.producer }),
      },
    });
  }

  const entries: SentrdelAggregatedCoverageEntryV2[] = [];
  for (const [id, expectedKey] of expectedMap) {
    const obs = observedMap.get(id);
    if (obs !== undefined) {
      entries.push({ key: obs.key, source: "OBSERVED_EXPECTED", record: obs.record });
    } else {
      const producerSuffix = expectedKey.producer ?? "none";
      entries.push({
        key: expectedKey,
        source: "MISSING_EXPECTED",
        record: {
          coverage_id: `missing:${expectedKey.capability}:${expectedKey.scope}:${producerSuffix}`,
          capability: expectedKey.capability,
          scope: expectedKey.scope,
          ...(expectedKey.producer === undefined ? {} : { producer: expectedKey.producer }),
          state: "UNAVAILABLE",
          reason: SENTRDEL_PRODUCER_NOT_REPORTED_REASON_V2,
        },
      });
    }
  }

  for (const [id, obs] of observedMap) {
    if (!expectedMap.has(id)) {
      entries.push({ key: obs.key, source: "OBSERVED_UNEXPECTED", record: obs.record });
    }
  }

  entries.sort((left, right) => compareReviewCoverageKeys(left.key, right.key));
  const coveredCount = entries.filter((entry) => isSentrdelCoverageCompleteV2(entry.record)).length;
  const gapCount = entries.length - coveredCount;

  return {
    authority: "OBSERVATION_ONLY",
    entries,
    covered_count: coveredCount,
    gap_count: gapCount,
    complete: gapCount === 0,
  };
}
