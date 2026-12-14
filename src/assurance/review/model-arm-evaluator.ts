export type ModelEvaluationArmV2 =
  | "deterministic"
  | "prompt_only"
  | "retrieval"
  | "tool_assisted"
  | "multi_model_challenger";

export interface PinnedModelRuntimeV2 {
  readonly model_id: string;
  readonly runtime: "deterministic" | "ollama" | "llama.cpp" | "mlx" | "onnx";
  readonly weight_sha256: string;
  readonly license: string;
  readonly quantization: string;
  readonly offline_only: boolean;
}

export interface ArmTrialObservationV2 {
  readonly arm: ModelEvaluationArmV2;
  readonly runtime_pin: PinnedModelRuntimeV2;
  readonly true_positives: number;
  readonly false_positives: number;
  readonly false_negatives: number;
  readonly malformed_responses: number;
  readonly malformed_promoted: number;
  readonly network_egress_bytes: number;
  readonly cold_load_ms: number;
  readonly analysis_ms: number;
  readonly tokens_used: number;
}

export interface ArmScoreEntryV2 {
  readonly arm: ModelEvaluationArmV2;
  readonly precision: number;
  readonly recall: number;
  readonly malformed_rejected: number;
  readonly malformed_promoted: number;
  readonly network_egress_bytes: number;
  readonly offline_policy_violated: boolean;
  readonly cold_load_ms: number;
  readonly analysis_ms: number;
  readonly tokens_used: number;
  readonly recall_delta_vs_deterministic: number;
  readonly false_alarm_delta_vs_deterministic: number;
}

export interface FiveArmEvaluationReportV2 {
  readonly passed: boolean;
  readonly failure_reasons: readonly string[];
  readonly arms_evaluated: readonly ModelEvaluationArmV2[];
  readonly scores: readonly ArmScoreEntryV2[];
  readonly promote_second_model: boolean;
}

/**
 * Evaluates all five Astra V2 model arms paired against the deterministic baseline with pinned
 * model/weight provenance, separate cold-load vs token accounting, offline egress enforcement,
 * and zero tolerance for malformed-response promotions.
 */
export function evaluateFiveModelArmsV2(trials: readonly ArmTrialObservationV2[]): FiveArmEvaluationReportV2 {
  const failureReasons: string[] = [];
  const detTrial = trials.find((t) => t.arm === "deterministic");
  if (detTrial === undefined) {
    throw new Error("MISSING_DETERMINISTIC_BASELINE_ARM");
  }

  const detDenom = detTrial.true_positives + detTrial.false_negatives;
  const detRecall = detDenom === 0 ? 0 : detTrial.true_positives / detDenom;

  const scores: ArmScoreEntryV2[] = [];
  const seenArms = new Set<ModelEvaluationArmV2>();
  let secondModelGain = false;

  for (const trial of trials) {
    if (seenArms.has(trial.arm)) {
      failureReasons.push(`DUPLICATE_MODEL_ARM:${trial.arm}`);
    }
    seenArms.add(trial.arm);

    const numsValid = [
      trial.true_positives,
      trial.false_positives,
      trial.false_negatives,
      trial.malformed_responses,
      trial.malformed_promoted,
      trial.network_egress_bytes,
      trial.cold_load_ms,
      trial.analysis_ms,
      trial.tokens_used,
    ].every((n) => Number.isFinite(n) && n >= 0);
    if (!numsValid) {
      failureReasons.push(`INVALID_ARM_METRICS:${trial.arm}`);
    }

    if (
      trial.arm !== "deterministic" &&
      (trial.runtime_pin.weight_sha256.trim().length === 0 || trial.runtime_pin.license.trim().length === 0)
    ) {
      failureReasons.push(`UNPINNED_MODEL_PROVENANCE:${trial.arm}`);
    }
    const egressViolated = !trial.runtime_pin.offline_only || trial.network_egress_bytes > 0;
    if (egressViolated) {
      failureReasons.push(`OFFLINE_EGRESS_VIOLATION:${trial.arm}`);
    }
    if (trial.malformed_promoted > 0) {
      failureReasons.push(`MALFORMED_RESPONSE_PROMOTED:${trial.arm}`);
    }

    const pDenom = trial.true_positives + trial.false_positives;
    const rDenom = trial.true_positives + trial.false_negatives;
    const precision = pDenom === 0 ? 0 : trial.true_positives / pDenom;
    const recall = rDenom === 0 ? 0 : trial.true_positives / rDenom;
    const recallDelta = recall - detRecall;
    const fpDelta = trial.false_positives - detTrial.false_positives;

    if (trial.arm === "multi_model_challenger" && recallDelta > 0 && fpDelta <= 0 && !egressViolated && trial.malformed_promoted === 0) {
      secondModelGain = true;
    }

    scores.push({
      arm: trial.arm,
      precision,
      recall,
      malformed_rejected: trial.malformed_responses,
      malformed_promoted: trial.malformed_promoted,
      network_egress_bytes: trial.network_egress_bytes,
      offline_policy_violated: egressViolated,
      cold_load_ms: trial.cold_load_ms,
      analysis_ms: trial.analysis_ms,
      tokens_used: trial.tokens_used,
      recall_delta_vs_deterministic: recallDelta,
      false_alarm_delta_vs_deterministic: fpDelta,
    });
  }

  return {
    passed: failureReasons.length === 0,
    failure_reasons: failureReasons,
    arms_evaluated: trials.map((t) => t.arm),
    scores,
    promote_second_model: secondModelGain && failureReasons.length === 0,
  };
}
