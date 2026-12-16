import { describe, expect, it } from "vitest";

import {
  evaluateBlindedRubricV2,
  registerBenchmarkCorpusV2,
  V1_COMPAT_HISTORICAL_TRACKS,
  V2_HEADLINE_TRACKS,
  type CaseTelemetrySampleV2,
  type GovernedBenchmarkCaseV2,
} from "../src/benchmark/v2-governance.js";

function build60CaseCorpus(): GovernedBenchmarkCaseV2[] {
  const cases: GovernedBenchmarkCaseV2[] = [];
  for (let i = 0; i < 60; i += 1) {
    const isPos = i < 30;
    const split = i % 3 === 0 ? "development" : i % 3 === 1 ? "validation" : "sealed_holdout";
    cases.push({
      case_id: `case-${i}`,
      split,
      family_group: `fam-${split}-${i}`,
      track: isPos ? "defect detection" : "false positives",
      license: "Apache-2.0",
      mandatory_negative: !isPos,
      annotator_a_label: isPos ? "positive" : "negative",
      annotator_b_label: isPos ? "positive" : "negative",
    });
  }
  return cases;
}

describe("wave1 benchmark governance (Order B)", () => {
  it("tracks all 22 V2 headline tracks and 20 historical tracks and blocks split leaks", () => {
    expect(V2_HEADLINE_TRACKS).toHaveLength(22);
    expect(V1_COMPAT_HISTORICAL_TRACKS).toHaveLength(20);

    const corpus = registerBenchmarkCorpusV2(build60CaseCorpus());
    expect(corpus.positive_count).toBe(30);
    expect(corpus.negative_count).toBe(30);
    expect(corpus.split_counts).toEqual({ development: 20, validation: 20, sealed_holdout: 20 });
    expect(corpus.disagreement_ids).toEqual([]);

    const samples: CaseTelemetrySampleV2[] = Array.from(corpus.cases_by_id.values()).map((c, idx) => ({
      case_id: c.case_id,
      predicted_label: idx < 29 ? "positive" : "negative",
      cpu_ms: 12,
      peak_rss_mb: 96,
      setup_ms: 4,
      analysis_ms: 8,
      tokens_used: 0,
    }));
    const score = evaluateBlindedRubricV2(corpus, samples);
    expect(score.scored).toBe(true);
    expect(score.promotion_allowed).toBe(true);
    expect(score.tp).toBe(29);
    expect(score.fn).toBe(1);
    expect(score.tn).toBe(30);
    expect(score.fp).toBe(0);
    expect(score.total_setup_ms).toBe(240);
    expect(score.total_analysis_ms).toBe(480);
  });

  it("blocks scoring on unresolved disagreements and blocks promotion on mandatory negative false pass", () => {
    expect(() =>
      registerBenchmarkCorpusV2([
        {
          case_id: "bad-track",
          split: "development",
          family_group: "fam-bad",
          track: "made-up track",
          license: "Apache-2.0",
          mandatory_negative: false,
          annotator_a_label: "positive",
          annotator_b_label: "positive",
        },
      ]),
    ).toThrow(/UNKNOWN_BENCHMARK_TRACK/);

    expect(() =>
      registerBenchmarkCorpusV2([
        {
          case_id: "c1",
          split: "development",
          family_group: "fam-shared",
          track: "security accuracy",
          license: "",
          mandatory_negative: false,
          annotator_a_label: "positive",
          annotator_b_label: "positive",
        },
      ]),
    ).toThrow(/MISSING_CASE_LICENSE/);

    expect(() =>
      registerBenchmarkCorpusV2([
        {
          case_id: "c1",
          split: "development",
          family_group: "fam-a",
          track: "security accuracy",
          license: "Apache-2.0",
          mandatory_negative: false,
          annotator_a_label: "positive",
          annotator_b_label: "positive",
        },
        {
          case_id: "c1",
          split: "development",
          family_group: "fam-a",
          track: "security accuracy",
          license: "Apache-2.0",
          mandatory_negative: false,
          annotator_a_label: "positive",
          annotator_b_label: "positive",
        },
      ]),
    ).toThrow(/DUPLICATE_BENCHMARK_CASE/);

    expect(() =>
      registerBenchmarkCorpusV2([
        {
          case_id: "c1",
          split: "development",
          family_group: "fam-shared",
          track: "security accuracy",
          license: "Apache-2.0",
          mandatory_negative: false,
          annotator_a_label: "positive",
          annotator_b_label: "positive",
        },
        {
          case_id: "c2",
          split: "sealed_holdout",
          family_group: "fam-shared",
          track: "security accuracy",
          license: "Apache-2.0",
          mandatory_negative: true,
          annotator_a_label: "negative",
          annotator_b_label: "negative",
        },
      ]),
    ).toThrow(/FAMILY_SPLIT_LEAK/);

    const conflictedCorpus = registerBenchmarkCorpusV2([
      {
        case_id: "conflict-1",
        split: "validation",
        family_group: "fam-1",
        track: "contradictions",
        license: "Apache-2.0",
        mandatory_negative: true,
        annotator_a_label: "positive",
        annotator_b_label: "negative",
      },
    ]);
    expect(conflictedCorpus.disagreement_ids).toEqual(["conflict-1"]);
    const blockedScore = evaluateBlindedRubricV2(conflictedCorpus, []);
    expect(blockedScore.scored).toBe(false);
    expect(blockedScore.promotion_allowed).toBe(false);
    expect(blockedScore.stop_reasons[0]).toContain("UNRESOLVED_LABEL_CONFLICT");

    const adjudicatedCorpus = registerBenchmarkCorpusV2([
      {
        case_id: "adj-neg",
        split: "sealed_holdout",
        family_group: "fam-adj",
        track: "independence",
        license: "Apache-2.0",
        mandatory_negative: true,
        annotator_a_label: "positive",
        annotator_b_label: "negative",
        adjudicated_label: "negative",
      },
    ]);
    expect(() =>
      evaluateBlindedRubricV2(adjudicatedCorpus, [
        {
          case_id: "missing-sample",
          predicted_label: "negative",
          cpu_ms: 1,
          peak_rss_mb: 1,
          setup_ms: 1,
          analysis_ms: 1,
          tokens_used: 0,
        },
      ]),
    ).toThrow(/UNKNOWN_BENCHMARK_SAMPLE/);

    const emptyScore = evaluateBlindedRubricV2(adjudicatedCorpus, []);
    expect(emptyScore.precision).toBe(0);
    expect(emptyScore.f1).toBe(0);
    expect(emptyScore.promotion_allowed).toBe(false);
    expect(emptyScore.stop_reasons).toEqual(["INCOMPLETE_CORPUS_EVALUATION:0/1"]);

    const negSample = {
      case_id: "adj-neg",
      predicted_label: "negative" as const,
      cpu_ms: 5,
      peak_rss_mb: 32,
      setup_ms: 2,
      analysis_ms: 3,
      tokens_used: 100,
    };
    expect(() => evaluateBlindedRubricV2(adjudicatedCorpus, [negSample, negSample])).toThrow(
      /DUPLICATE_BENCHMARK_SAMPLE/,
    );

    const falsePassScore = evaluateBlindedRubricV2(adjudicatedCorpus, [
      {
        case_id: "adj-neg",
        predicted_label: "positive",
        cpu_ms: 5,
        peak_rss_mb: 32,
        setup_ms: 2,
        analysis_ms: 3,
        tokens_used: 100,
      },
    ]);
    expect(falsePassScore.mandatory_negative_false_passes).toEqual(["adj-neg"]);
    expect(falsePassScore.promotion_allowed).toBe(false);
  });
});
