import { describe, expect, it } from "vitest";
import {
  aggregateSentrdelReviewCoverageV2,
  canSupportProviderSecurityPostureV2,
  isSentrdelCoverageCompleteV2,
  replaySentrdelBundleV2,
  SENTRDEL_DONOR_COVERAGE_STATES_V2,
  SENTRDEL_PRODUCER_NOT_REPORTED_REASON_V2,
  SENTRDEL_PROVIDER_DIMENSIONS_V2,
} from "../src/assurance/security/sentrdel-replay-v2.js";
import { SENTRDEL_PINNED_REVISION, SENTRDEL_PINNED_TREE, SENTRDEL_PIN_REF } from "../src/assurance/security/sentrdel-source-pin.js";

describe("Order S Sentrdel canonical schema and coverage-aggregation parity", () => {
  it("matches canonical CoverageState and ProviderCoverageDimension enums", () => {
    expect(SENTRDEL_DONOR_COVERAGE_STATES_V2).toEqual([
      "COVERED",
      "PARTIAL",
      "UNSUPPORTED",
      "UNAVAILABLE",
      "FAILED",
      "TIMED_OUT",
      "SKIPPED_BY_POLICY",
    ]);
    expect(SENTRDEL_PROVIDER_DIMENSIONS_V2).toEqual([
      "DETECTION",
      "STATIC_POSTURE",
      "CREDENTIALED_LIVE_POSTURE",
      "CROSS_LAYER_BUSINESS_LOGIC",
    ]);
  });

  it("evaluates completeness and provider security posture support strictly", () => {
    expect(isSentrdelCoverageCompleteV2({ state: "COVERED" })).toBe(true);
    expect(isSentrdelCoverageCompleteV2({ state: "PARTIAL" })).toBe(false);

    expect(
      canSupportProviderSecurityPostureV2({ provider_dimension: "STATIC_POSTURE", state: "COVERED" }),
    ).toBe(true);
    expect(
      canSupportProviderSecurityPostureV2({ provider_dimension: "CREDENTIALED_LIVE_POSTURE", state: "COVERED" }),
    ).toBe(true);
    expect(
      canSupportProviderSecurityPostureV2({ provider_dimension: "CROSS_LAYER_BUSINESS_LOGIC", state: "COVERED" }),
    ).toBe(true);
    expect(
      canSupportProviderSecurityPostureV2({ provider_dimension: "DETECTION", state: "COVERED" }),
    ).toBe(false);
    expect(
      canSupportProviderSecurityPostureV2({ provider_dimension: "STATIC_POSTURE", state: "PARTIAL" }),
    ).toBe(false);
    expect(
      canSupportProviderSecurityPostureV2({ state: "COVERED" }),
    ).toBe(false);
  });

  it("aggregates expected and observed coverage deterministically and emits PRODUCER_NOT_REPORTED for missing producers", () => {
    const summary = aggregateSentrdelReviewCoverageV2(
      [
        { capability: "secret_scan", scope: "repo", producer: "gitleaks" },
        { capability: "iac_posture", scope: "repo" },
      ],
      [
        {
          coverage_id: "cov-2",
          capability: "extra_audit",
          scope: "deps",
          producer: "osv",
          state: "PARTIAL",
          reason: "LOCKFILE_PARTIAL",
        },
        {
          coverage_id: "cov-1",
          capability: "secret_scan",
          scope: "repo",
          producer: "gitleaks",
          provider_dimension: "STATIC_POSTURE",
          state: "COVERED",
        },
      ],
    );

    expect(summary.authority).toBe("OBSERVATION_ONLY");
    expect(summary.covered_count).toBe(1);
    expect(summary.gap_count).toBe(2);
    expect(summary.complete).toBe(false);
    expect(summary.entries.map((e) => `${e.key.capability}:${e.source}:${e.record.state}`)).toEqual([
      "extra_audit:OBSERVED_UNEXPECTED:PARTIAL",
      "iac_posture:MISSING_EXPECTED:UNAVAILABLE",
      "secret_scan:OBSERVED_EXPECTED:COVERED",
    ]);
    const missing = summary.entries.find((e) => e.source === "MISSING_EXPECTED")!;
    expect(missing.record.reason).toBe(SENTRDEL_PRODUCER_NOT_REPORTED_REASON_V2);
  });

  it("rejects blank keys, blank coverage_ids, and duplicate expected or observed entries", () => {
    expect(() =>
      aggregateSentrdelReviewCoverageV2([{ capability: "   ", scope: "repo" }], []),
    ).toThrow(/capability/u);

    expect(() =>
      aggregateSentrdelReviewCoverageV2([{ capability: "cap", scope: "repo", producer: " " }], []),
    ).toThrow(/producer/u);

    expect(() =>
      aggregateSentrdelReviewCoverageV2(
        [
          { capability: "cap", scope: "repo", producer: "p" },
          { capability: "cap", scope: "repo", producer: "p" },
        ],
        [],
      ),
    ).toThrow(/Duplicate expected/u);

    expect(() =>
      aggregateSentrdelReviewCoverageV2([], [
        { coverage_id: "   ", capability: "cap", scope: "repo", state: "COVERED" },
      ]),
    ).toThrow(/coverage_id/u);

    expect(() =>
      aggregateSentrdelReviewCoverageV2([], [
        { coverage_id: "1", capability: "cap", scope: "repo", state: "COVERED" },
        { coverage_id: "2", capability: "cap", scope: "repo", state: "PARTIAL" },
      ]),
    ).toThrow(/Duplicate observed/u);
  });

  it("reports complete_within_scope offline replay when pin matches and no partial/denied/unavailable buckets exist", () => {
    const verdict = replaySentrdelBundleV2({
      schema_version: 2,
      producer_revision: SENTRDEL_PINNED_REVISION,
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "sentrdel-review",
      observations: [
        {
          external_source_id: "ext-1",
          rule_id: "SEC001",
          language: "typescript",
          file_path: "src/app.ts",
          line: 12,
          bucket: "supported",
          summary: "Clean verified observation",
        },
      ],
    });
    expect(verdict.pin_verified).toBe(true);
    expect(verdict.donor_policy_rejected).toBe(false);
    expect(verdict.completeness).toBe("complete_within_scope");
  });

  it("rejects invalid coverage states, schema/pin mismatches, escalation flags, and preserves incomplete buckets", () => {
    expect(() =>
      aggregateSentrdelReviewCoverageV2([], [
        {
          coverage_id: "bad-state",
          capability: "cap",
          scope: "repo",
          state: "BOGUS" as never,
        },
      ]),
    ).toThrow(/Unsupported Sentrdel coverage state/u);

    const badReplay = replaySentrdelBundleV2({
      schema_version: 99 as 2,
      producer_revision: "0".repeat(40),
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "sentrdel-review",
      observations: [
        {
          external_source_id: "ext-escalate",
          rule_id: "SEC001",
          language: "rust",
          file_path: "src/lib.rs",
          line: 1,
          bucket: "invalid_bucket" as never,
          summary: "Tampered",
          requests_policy_override: true,
          requests_global_pass: true,
          requests_hook_execution: true,
          requests_subprocess: true,
        },
      ],
    });
    expect(badReplay.pin_verified).toBe(false);
    expect(badReplay.donor_policy_rejected).toBe(true);
    expect(badReplay.completeness).toBe("incomplete");
    expect(badReplay.rejection_reasons.length).toBeGreaterThanOrEqual(7);

    const partialReplay = replaySentrdelBundleV2({
      schema_version: 2,
      producer_revision: SENTRDEL_PINNED_REVISION,
      producer_tree: SENTRDEL_PINNED_TREE,
      pin_ref: SENTRDEL_PIN_REF,
      reserved_execution_crate: "sentrdel-review",
      observations: [
        {
          external_source_id: "ext-part",
          rule_id: "SEC002",
          language: "ts",
          file_path: "src/a.ts",
          line: 4,
          bucket: "partial",
          summary: "Partial coverage preserved",
        },
      ],
    });
    expect(partialReplay.completeness).toBe("incomplete");
    expect(partialReplay.coverage_counts.partial).toBe(1);
    expect(partialReplay.total_conserved).toBe(1);
  });
});
