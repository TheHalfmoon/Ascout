import { createHash } from "node:crypto";

export interface RuntimeSamplePointV2 {
  readonly rss_bytes: number;
  readonly queue_depth: number;
  readonly timestamp_ms: number;
}

export interface OwnedRuntimeLifecycleInputV2 {
  readonly build_digest: string;
  readonly env_digest: string;
  readonly storage_digest: string;
  readonly root_pid: number;
  readonly owned_descendant_pids: readonly number[];
  readonly surviving_orphan_pids: readonly number[];
  readonly readiness_ok: boolean;
  readonly durable_write_verified: boolean;
  readonly queue_drained: boolean;
  readonly restart_persistence_verified: boolean;
  readonly graceful_shutdown_ok: boolean;
  readonly shutdown_ms: number;
  readonly max_shutdown_ms: number;
  readonly max_retained_samples: number;
  readonly samples: readonly RuntimeSamplePointV2[];
}

export interface OwnedRuntimeLifecycleVerdictV2 {
  readonly binding_digest: string;
  readonly passed: boolean;
  readonly orphan_detected: boolean;
  readonly retained_samples: readonly RuntimeSamplePointV2[];
  readonly dropped_sample_count: number;
  readonly failure_reasons: readonly string[];
}

/**
 * Evaluates owned application runtime lifecycles beyond readiness endpoints, binding build/env/storage
 * identity to actual durable writes, queue drain, restart persistence, bounded sample retention, and
 * orphan-free shutdown.
 */
export function evaluateOwnedRuntimeLifecycleV2(input: OwnedRuntimeLifecycleInputV2): OwnedRuntimeLifecycleVerdictV2 {
  const reasons: string[] = [];
  if (!input.readiness_ok) reasons.push("READINESS_FAILED");
  if (!input.durable_write_verified) reasons.push("DURABLE_WRITE_UNVERIFIED");
  if (!input.queue_drained) reasons.push("QUEUE_NOT_DRAINED");
  if (!input.restart_persistence_verified) reasons.push("RESTART_PERSISTENCE_FAILED");
  if (
    !input.graceful_shutdown_ok ||
    !Number.isFinite(input.shutdown_ms) ||
    input.shutdown_ms < 0 ||
    input.shutdown_ms > input.max_shutdown_ms
  ) {
    reasons.push("GRACEFUL_SHUTDOWN_FAILED");
  }
  if (input.surviving_orphan_pids.length > 0) {
    reasons.push(`SURVIVING_ORPHANS:${input.surviving_orphan_pids.join(",")}`);
  }

  const cap = Math.max(1, input.max_retained_samples);
  const droppedCount = Math.max(0, input.samples.length - cap);
  const retained = input.samples.slice(Math.max(0, input.samples.length - cap));

  const bindingDigest = createHash("sha256")
    .update(
      `${input.build_digest}|${input.env_digest}|${input.storage_digest}|pid:${input.root_pid}|${input.owned_descendant_pids.join(",")}`,
      "utf8",
    )
    .digest("hex");

  return {
    binding_digest: bindingDigest,
    passed: reasons.length === 0,
    orphan_detected: input.surviving_orphan_pids.length > 0,
    retained_samples: retained,
    dropped_sample_count: droppedCount,
    failure_reasons: reasons,
  };
}
