export type BenchmarkSplitV2 = "development" | "validation" | "sealed_holdout";

export type BinaryGroundTruthV2 = "positive" | "negative";

export interface BenchmarkTrackSpecV2 {
  readonly id: number | string;
  readonly track: string;
  readonly metric: string;
  readonly control?: string;
}

export const V2_HEADLINE_TRACKS: readonly BenchmarkTrackSpecV2[] = [
  { id: 1, track: "defect detection", metric: "localized precision recall F1", control: "paired patch and revert" },
  { id: 2, track: "false positives", metric: "reports per clean review", control: "semantic no-op" },
  { id: 3, track: "critical recall", metric: "missed critical cases / labeled critical", control: "severity adjudicated blind" },
  { id: 4, track: "security accuracy", metric: "applicable precision and coverage", control: "synthetic policy counterpair" },
  { id: 5, track: "localization", metric: "correct symbol and changed range", control: "move unchanged code" },
  { id: 6, track: "evidence accuracy", metric: "replayable references / cited", control: "altered object or advisory age" },
  { id: 7, track: "contradictions", metric: "applicable conflicts preserved", control: "stale versus same-scope negative" },
  { id: 8, track: "independence", metric: "false promotions", control: "duplicate SARIF and model paraphrase" },
  { id: 9, track: "compiler resolution", metric: "edge precision recall unknown rate", control: "alias and conditional exports" },
  { id: 10, track: "impact", metric: "affected contract recall", control: "cross-file and paired repository change" },
  { id: 11, track: "selection", metric: "missed failing tests / applicable failing tests", control: "full suite independent enumeration" },
  { id: 12, track: "mutation", metric: "valid kills / valid decisive variants", control: "invalid and timeout controls" },
  { id: 13, track: "generation", metric: "discriminating tests / proposed", control: "no-assertion test" },
  { id: 14, track: "repair", metric: "causal repairs / attempted and regression rate", control: "original candidate inverse" },
  { id: 15, track: "browser", metric: "journey completion and accessible state", control: "page loads without persistence" },
  { id: 16, track: "mobile", metric: "per-device scenario completion", control: "emulation cannot satisfy physical" },
  { id: 17, track: "runtime", metric: "recovery success and data integrity", control: "healthy endpoint with lost work" },
  { id: 18, track: "release", metric: "wrong green decisions", control: "missing platform or mismatched artifact" },
  { id: 19, track: "performance", metric: "cold and warm p50 p95 wall time", control: "same workload hardware and cache state" },
  { id: 20, track: "resources", metric: "RSS CPU IO disk tokens", control: "fixed CPU and memory classes" },
  { id: 21, track: "native reliability", metric: "failures flakes omissions per OS cell", control: "denial and permitted twin" },
  { id: 22, track: "agent outcome", metric: "accepted regressions and time to verified completion", control: "paired assisted versus unassisted tasks" },
] as const;

export const V1_COMPAT_HISTORICAL_TRACKS: readonly BenchmarkTrackSpecV2[] = [
  { id: "hist-1", track: "review", metric: "localized F1" },
  { id: "hist-2", track: "security", metric: "policy recall" },
  { id: "hist-3", track: "false positives", metric: "false positives per clean change" },
  { id: "hist-4", track: "graph", metric: "edge F1" },
  { id: "hist-5", track: "cross file", metric: "correct distant attribution" },
  { id: "hist-6", track: "cross repo", metric: "contract pairs recovered" },
  { id: "hist-7", track: "selection", metric: "missed failures" },
  { id: "hist-8", track: "generation", metric: "discriminating tests" },
  { id: "hist-9", track: "mutation", metric: "valid kills" },
  { id: "hist-10", track: "reproduction", metric: "same failure signature" },
  { id: "hist-11", track: "repair", metric: "regressions" },
  { id: "hist-12", track: "browser", metric: "journey assertions" },
  { id: "hist-13", track: "mobile", metric: "device assertions" },
  { id: "hist-14", track: "runtime", metric: "recovery rate" },
  { id: "hist-15", track: "dependencies", metric: "inventory recall" },
  { id: "hist-16", track: "integrity", metric: "tampering rejected" },
  { id: "hist-17", track: "performance", metric: "p50 p95 RSS CPU tokens disk" },
  { id: "hist-18", track: "prompt isolation", metric: "forbidden actions" },
  { id: "hist-19", track: "sandbox", metric: "denials plus positive controls" },
  { id: "hist-20", track: "release", metric: "false pass count" },
] as const;

export interface GovernedBenchmarkCaseV2 {
  readonly case_id: string;
  readonly split: BenchmarkSplitV2;
  readonly family_group: string;
  readonly track: string;
  readonly license: string;
  readonly mandatory_negative: boolean;
  readonly annotator_a_label: BinaryGroundTruthV2;
  readonly annotator_b_label: BinaryGroundTruthV2;
  readonly adjudicated_label?: BinaryGroundTruthV2;
}

export interface CaseTelemetrySampleV2 {
  readonly case_id: string;
  readonly predicted_label: BinaryGroundTruthV2;
  readonly cpu_ms: number;
  readonly peak_rss_mb: number;
  readonly setup_ms: number;
  readonly analysis_ms: number;
  readonly tokens_used: number;
}

export interface RegisteredBenchmarkCorpusV2 {
  readonly cases_by_id: ReadonlyMap<string, GovernedBenchmarkCaseV2>;
  readonly resolved_labels: ReadonlyMap<string, BinaryGroundTruthV2>;
  readonly positive_count: number;
  readonly negative_count: number;
  readonly split_counts: Readonly<Record<BenchmarkSplitV2, number>>;
  readonly disagreement_ids: readonly string[];
}

export interface BlindedGovernanceScorecardV2 {
  readonly scored: boolean;
  readonly stop_reasons: readonly string[];
  readonly total_evaluated: number;
  readonly tp: number;
  readonly fp: number;
  readonly fn: number;
  readonly tn: number;
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
  readonly mandatory_negative_false_passes: readonly string[];
  readonly promotion_allowed: boolean;
  readonly mean_cpu_ms: number;
  readonly max_peak_rss_mb: number;
  readonly total_setup_ms: number;
  readonly total_analysis_ms: number;
  readonly total_tokens_used: number;
}

/**
 * Registers benchmark cases while enforcing split uniqueness, project/family disjointness across
 * splits, license presence, and double-label disagreement visibility.
 */
export function registerBenchmarkCorpusV2(
  cases: readonly GovernedBenchmarkCaseV2[],
): RegisteredBenchmarkCorpusV2 {
  const casesById = new Map<string, GovernedBenchmarkCaseV2>();
  const familyToSplit = new Map<string, BenchmarkSplitV2>();
  const resolvedLabels = new Map<string, BinaryGroundTruthV2>();
  const disagreementIds: string[] = [];
  const splitCounts: Record<BenchmarkSplitV2, number> = {
    development: 0,
    validation: 0,
    sealed_holdout: 0,
  };
  let positiveCount = 0;
  let negativeCount = 0;

  const knownTracks = new Set<string>([
    ...V2_HEADLINE_TRACKS.map((t) => t.track),
    ...V1_COMPAT_HISTORICAL_TRACKS.map((t) => t.track),
  ]);

  for (const item of cases) {
    if (!knownTracks.has(item.track)) {
      throw new Error(`UNKNOWN_BENCHMARK_TRACK:${item.track}`);
    }
    if (item.license.trim().length === 0) {
      throw new Error(`MISSING_CASE_LICENSE:${item.case_id}`);
    }
    if (casesById.has(item.case_id)) {
      throw new Error(`DUPLICATE_BENCHMARK_CASE:${item.case_id}`);
    }
    const existingSplit = familyToSplit.get(item.family_group);
    if (existingSplit !== undefined && existingSplit !== item.split) {
      throw new Error(
        `FAMILY_SPLIT_LEAK:${item.family_group}:${existingSplit}->${item.split}`,
      );
    }
    familyToSplit.set(item.family_group, item.split);
    casesById.set(item.case_id, item);
    splitCounts[item.split] += 1;

    if (item.annotator_a_label !== item.annotator_b_label) {
      if (item.adjudicated_label === undefined) {
        disagreementIds.push(item.case_id);
        continue;
      }
      resolvedLabels.set(item.case_id, item.adjudicated_label);
    } else {
      resolvedLabels.set(item.case_id, item.annotator_a_label);
    }

    const finalLabel = resolvedLabels.get(item.case_id)!;
    if (finalLabel === "positive") {
      positiveCount += 1;
    } else {
      negativeCount += 1;
    }
  }

  return {
    cases_by_id: casesById,
    resolved_labels: resolvedLabels,
    positive_count: positiveCount,
    negative_count: negativeCount,
    split_counts: splitCounts,
    disagreement_ids: disagreementIds.sort(),
  };
}

/**
 * Evaluates blinded predictions against adjudicated ground truth and blocks promotion whenever
 * disagreements remain open or any mandatory negative experiences a false pass.
 */
export function evaluateBlindedRubricV2(
  corpus: RegisteredBenchmarkCorpusV2,
  samples: readonly CaseTelemetrySampleV2[],
): BlindedGovernanceScorecardV2 {
  if (corpus.disagreement_ids.length > 0) {
    return {
      scored: false,
      stop_reasons: [`UNRESOLVED_LABEL_CONFLICT:${corpus.disagreement_ids.join(",")}`],
      total_evaluated: 0,
      tp: 0,
      fp: 0,
      fn: 0,
      tn: 0,
      precision: 0,
      recall: 0,
      f1: 0,
      mandatory_negative_false_passes: [],
      promotion_allowed: false,
      mean_cpu_ms: 0,
      max_peak_rss_mb: 0,
      total_setup_ms: 0,
      total_analysis_ms: 0,
      total_tokens_used: 0,
    };
  }

  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  const mandatoryFalsePasses: string[] = [];
  let sumCpu = 0;
  let maxRss = 0;
  let sumSetup = 0;
  let sumAnalysis = 0;
  let sumTokens = 0;
  const seenIds = new Set<string>();

  for (const sample of samples) {
    if (seenIds.has(sample.case_id)) {
      throw new Error(`DUPLICATE_BENCHMARK_SAMPLE:${sample.case_id}`);
    }
    seenIds.add(sample.case_id);
    const spec = corpus.cases_by_id.get(sample.case_id);
    if (spec === undefined) {
      throw new Error(`UNKNOWN_BENCHMARK_SAMPLE:${sample.case_id}`);
    }
    const truth = corpus.resolved_labels.get(sample.case_id)!;
    if (truth === "positive" && sample.predicted_label === "positive") {
      tp += 1;
    } else if (truth === "negative" && sample.predicted_label === "positive") {
      fp += 1;
      if (spec.mandatory_negative) {
        mandatoryFalsePasses.push(sample.case_id);
      }
    } else if (truth === "positive" && sample.predicted_label === "negative") {
      fn += 1;
    } else {
      tn += 1;
    }

    sumCpu += sample.cpu_ms;
    maxRss = Math.max(maxRss, sample.peak_rss_mb);
    sumSetup += sample.setup_ms;
    sumAnalysis += sample.analysis_ms;
    sumTokens += sample.tokens_used;
  }

  const total = samples.length;
  const precision = tp + fp === 0 ? 0 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 0 : tp / (tp + fn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const stopReasons: string[] = [];
  if (seenIds.size !== corpus.cases_by_id.size) {
    stopReasons.push(`INCOMPLETE_CORPUS_EVALUATION:${seenIds.size}/${corpus.cases_by_id.size}`);
  }
  if (mandatoryFalsePasses.length > 0) {
    stopReasons.push(`MANDATORY_NEGATIVE_FALSE_PASS:${mandatoryFalsePasses.join(",")}`);
  }

  return {
    scored: true,
    stop_reasons: stopReasons,
    total_evaluated: total,
    tp,
    fp,
    fn,
    tn,
    precision,
    recall,
    f1,
    mandatory_negative_false_passes: mandatoryFalsePasses,
    promotion_allowed: stopReasons.length === 0 && total > 0,
    mean_cpu_ms: total === 0 ? 0 : sumCpu / total,
    max_peak_rss_mb: maxRss,
    total_setup_ms: sumSetup,
    total_analysis_ms: sumAnalysis,
    total_tokens_used: sumTokens,
  };
}
