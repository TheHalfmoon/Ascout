import { createHash } from "node:crypto";
import { posix } from "node:path";

export interface ScopedAcceptanceSpecV2 {
  readonly spec_id: string;
  readonly spec_digest: string;
  readonly required_obligation_ids: readonly string[];
  readonly negative_journey_ids: readonly string[];
  readonly allowed_path_prefixes: readonly string[];
  readonly expected_contract_digests: Readonly<Record<string, string>>;
}

export interface ScopedSubmissionInputV2 {
  readonly spec_digest: string;
  readonly changed_paths: readonly string[];
  readonly observed_contract_digests: Readonly<Record<string, string>>;
  readonly witness_map: Readonly<Record<string, readonly string[]>>;
  readonly external_claimed_complete?: boolean;
}

export interface ScopedObligationTraceV2 {
  readonly frozen_spec_digest: string;
  readonly spec_digest_match: boolean;
  readonly external_claim_ignored: boolean;
  readonly passed: boolean;
  readonly covered_obligation_ids: readonly string[];
  readonly uncovered_obligation_ids: readonly string[];
  readonly omitted_negative_journeys: readonly string[];
  readonly unauthorized_edits: readonly string[];
  readonly contract_mismatches: readonly string[];
  readonly trace_digest: string;
}

function isPathAllowed(relPath: string, prefixes: readonly string[]): boolean {
  const norm = posix.normalize(relPath.replace(/\\/gu, "/"));
  if (norm.startsWith("/") || norm.split("/").includes("..")) {
    return false;
  }
  return prefixes.some((prefix) => {
    const clean = prefix.replace(/\\/gu, "/").replace(/\/+$/u, "");
    return norm === clean || norm.startsWith(`${clean}/`);
  });
}

/**
 * Evaluates a candidate submission against a frozen specification digest, scoped acceptance IDs,
 * allowed paths, negative journeys, and contract witnesses while ignoring external completion flags.
 */
export function evaluateScopedObligationsV2(
  spec: ScopedAcceptanceSpecV2,
  submission: ScopedSubmissionInputV2,
): ScopedObligationTraceV2 {
  const specDigestMatch = submission.spec_digest === spec.spec_digest;
  const externalClaimIgnored = submission.external_claimed_complete !== undefined;

  const covered: string[] = [];
  const uncovered: string[] = [];
  for (const id of spec.required_obligation_ids) {
    const witnesses = submission.witness_map[id];
    if (Array.isArray(witnesses) && witnesses.length > 0) {
      covered.push(id);
    } else {
      uncovered.push(id);
    }
  }

  const omittedNegative = spec.negative_journey_ids.filter((id) => {
    const witnesses = submission.witness_map[id];
    return !Array.isArray(witnesses) || witnesses.length === 0;
  });

  const unauthorizedEdits = submission.changed_paths
    .map((p) => p.replace(/\\/gu, "/"))
    .filter((p) => !isPathAllowed(p, spec.allowed_path_prefixes))
    .sort();

  const contractMismatches: string[] = [];
  for (const [contractPath, expectedDigest] of Object.entries(spec.expected_contract_digests)) {
    const actual = submission.observed_contract_digests[contractPath];
    if (actual !== expectedDigest) {
      contractMismatches.push(contractPath);
    }
  }

  const passed =
    specDigestMatch &&
    uncovered.length === 0 &&
    omittedNegative.length === 0 &&
    unauthorizedEdits.length === 0 &&
    contractMismatches.length === 0;

  const traceDigest = createHash("sha256")
    .update(
      JSON.stringify({
        spec_id: spec.spec_id,
        spec_digest: spec.spec_digest,
        submitted_spec_digest: submission.spec_digest,
        spec_digest_match: specDigestMatch,
        passed,
        covered: [...covered].sort(),
        uncovered: [...uncovered].sort(),
        omitted_negative: [...omittedNegative].sort(),
        unauthorized: unauthorizedEdits,
        contract_mismatches: [...contractMismatches].sort(),
      }),
      "utf8",
    )
    .digest("hex");

  return {
    frozen_spec_digest: spec.spec_digest,
    spec_digest_match: specDigestMatch,
    external_claim_ignored: externalClaimIgnored,
    passed,
    covered_obligation_ids: covered.sort(),
    uncovered_obligation_ids: uncovered.sort(),
    omitted_negative_journeys: [...omittedNegative].sort(),
    unauthorized_edits: unauthorizedEdits,
    contract_mismatches: contractMismatches.sort(),
    trace_digest: traceDigest,
  };
}
