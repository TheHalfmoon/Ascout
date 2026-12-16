import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { join, posix } from "node:path";

import { canonicalRepositoryRoot } from "../discovery.js";
import { readBoundedRegularFileV1 } from "../evidence/cas-store.js";
import { buildOrUpdateRepoIndexV1 } from "./index-store.js";
import type { FileIndexRecordV1 } from "./types.js";

export type HardwareMemoryProfileV2 = "4-8GB" | "16GB" | "32GB";

export interface HardwareBudgetEnvelopeV2 {
  readonly profile: HardwareMemoryProfileV2;
  readonly max_workers: number;
  readonly analysis_target_mib: number;
  readonly resident_model_allowed: boolean;
}

const HARDWARE_BUDGETS: Readonly<Record<HardwareMemoryProfileV2, HardwareBudgetEnvelopeV2>> = {
  "4-8GB": { profile: "4-8GB", max_workers: 1, analysis_target_mib: 512, resident_model_allowed: false },
  "16GB": { profile: "16GB", max_workers: 2, analysis_target_mib: 1536, resident_model_allowed: true },
  "32GB": { profile: "32GB", max_workers: 4, analysis_target_mib: 3072, resident_model_allowed: true },
};

export function getHardwareBudgetEnvelopeV2(profile: HardwareMemoryProfileV2): HardwareBudgetEnvelopeV2 {
  return HARDWARE_BUDGETS[profile];
}

export interface CachePartitionKeyInputV2 {
  readonly repository_identity: string;
  readonly trust_partition: string;
  readonly policy_digest: string;
  readonly compiler_config_digest: string;
  readonly environment_digest: string;
  readonly provider_version: string;
}

export function computePartitionedCacheKeyV2(input: CachePartitionKeyInputV2): string {
  const fields = [
    input.repository_identity,
    input.trust_partition,
    input.policy_digest,
    input.compiler_config_digest,
    input.environment_digest,
    input.provider_version,
  ];
  for (const field of fields) {
    if (typeof field !== "string" || field.trim().length === 0) {
      throw new Error("EMPTY_CACHE_PARTITION_FIELD");
    }
  }
  const encoded = fields.map((f) => `${Buffer.byteLength(f, "utf8")}:${f}`).join("|");
  return createHash("sha256").update(`ascout:cache:v2|${encoded}`, "utf8").digest("hex");
}

export interface NegativeLookupWitnessV2 {
  readonly from_file: string;
  readonly specifier: string;
  readonly probed_paths: readonly string[];
}

export interface CacheWitnessSnapshotV2 {
  readonly partition_key: string;
  readonly config_digests: Readonly<Record<string, string>>;
  readonly negative_lookups: readonly NegativeLookupWitnessV2[];
  readonly file_digests: Readonly<Record<string, string>>;
}

const DEFAULT_WITNESS_FILES = [
  "tsconfig.json",
  "tsconfig.base.json",
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
] as const;

export function collectConfigWitnessDigestsV2(
  repoRoot: string,
  extraWitnessFiles: readonly string[] = [],
  maxWitnessBytes = 4 * 1024 * 1024,
): Readonly<Record<string, string>> {
  const root = canonicalRepositoryRoot(repoRoot);
  const candidates = Array.from(new Set([...DEFAULT_WITNESS_FILES, ...extraWitnessFiles])).sort();
  const out: Record<string, string> = {};
  for (const rel of candidates) {
    const cleanRel = rel.replace(/\\/gu, "/");
    if (
      cleanRel.length === 0 ||
      cleanRel.startsWith("/") ||
      /^[A-Za-z]:/u.test(cleanRel) ||
      cleanRel.split("/").includes("..")
    ) {
      throw new Error(`INVALID_WITNESS_PATH:${rel}`);
    }
    const parts = cleanRel.split("/");
    let cur = root;
    let blockedNonRegular = false;
    let absent = false;
    for (let i = 0; i < parts.length; i += 1) {
      cur = join(cur, parts[i]!);
      const st = lstatSync(cur, { throwIfNoEntry: false });
      if (st === undefined) {
        absent = true;
        break;
      }
      if (st.isSymbolicLink() || (i < parts.length - 1 && !st.isDirectory()) || (i === parts.length - 1 && !st.isFile())) {
        blockedNonRegular = true;
        break;
      }
    }
    if (blockedNonRegular) {
      out[cleanRel] = "NON_REGULAR";
      continue;
    }
    if (absent) {
      out[cleanRel] = "ABSENT";
      continue;
    }
    const read = readBoundedRegularFileV1(cur, maxWitnessBytes);
    out[cleanRel] = read.kind === "ok"
      ? createHash("sha256").update(read.bytes).digest("hex")
      : "NON_REGULAR";
  }
  return out;
}

export type InvalidationReasonV2 =
  | "partition_mismatch"
  | "config_or_lock_changed"
  | "missing_file_created"
  | "file_modified"
  | "file_removed";

export interface CacheInvalidationPlanV2 {
  readonly full_rebuild_required: boolean;
  readonly reasons: readonly InvalidationReasonV2[];
  readonly changed_config_files: readonly string[];
  readonly resolved_negative_lookups: readonly NegativeLookupWitnessV2[];
  readonly dirty_files: readonly string[];
}

/**
 * Evaluates content-addressed cache validity against partition keys, non-file configuration/lock
 * witnesses, and previously recorded negative resolver lookups (missed paths).
 */
export function planIncrementalInvalidationV2(
  previous: CacheWitnessSnapshotV2,
  currentPartitionKey: string,
  currentConfigDigests: Readonly<Record<string, string>>,
  currentFileDigests: Readonly<Record<string, string>>,
): CacheInvalidationPlanV2 {
  if (previous.partition_key !== currentPartitionKey) {
    return {
      full_rebuild_required: true,
      reasons: ["partition_mismatch"],
      changed_config_files: [],
      resolved_negative_lookups: [],
      dirty_files: Object.keys(currentFileDigests).sort(),
    };
  }

  const changedConfigFiles: string[] = [];
  const allConfigKeys = new Set([
    ...Object.keys(previous.config_digests),
    ...Object.keys(currentConfigDigests),
  ]);
  for (const key of allConfigKeys) {
    if (previous.config_digests[key] !== currentConfigDigests[key]) {
      changedConfigFiles.push(key);
    }
  }

  const resolvedNegativeLookups: NegativeLookupWitnessV2[] = [];
  const dirtySet = new Set<string>();
  for (const neg of previous.negative_lookups) {
    const anyCreated = neg.probed_paths.some((probe) => Object.hasOwn(currentFileDigests, posix.normalize(probe)));
    if (anyCreated) {
      resolvedNegativeLookups.push(neg);
      dirtySet.add(neg.from_file);
    }
  }

  const reasons = new Set<InvalidationReasonV2>();
  if (changedConfigFiles.length > 0) {
    reasons.add("config_or_lock_changed");
  }
  if (resolvedNegativeLookups.length > 0) {
    reasons.add("missing_file_created");
  }

  for (const [pathKey, digest] of Object.entries(currentFileDigests)) {
    if (previous.file_digests[pathKey] !== digest) {
      dirtySet.add(pathKey);
      reasons.add("file_modified");
    }
  }
  for (const oldPath of Object.keys(previous.file_digests)) {
    if (!Object.hasOwn(currentFileDigests, oldPath)) {
      dirtySet.add(oldPath);
      reasons.add("file_removed");
    }
  }

  return {
    full_rebuild_required: changedConfigFiles.length > 0,
    reasons: Array.from(reasons).sort(),
    changed_config_files: changedConfigFiles.sort(),
    resolved_negative_lookups: resolvedNegativeLookups,
    dirty_files: Array.from(dirtySet).sort(),
  };
}

export function canonicalSortedFactsDigestV2(records: readonly FileIndexRecordV1[]): {
  readonly canonical_json: string;
  readonly sha256: string;
} {
  const projected = [...records]
    .sort((a, b) => a.path.localeCompare(b.path))
    .map((r) => ({
      path: r.path,
      language: r.language,
      sha256: r.sha256,
      byte_size: r.byte_size,
      is_test: r.is_test,
      exports: [...r.exports].sort(),
      imports: [...r.imports].sort((x, y) => x.line - y.line || x.specifier.localeCompare(y.specifier)),
      symbols: [...r.symbols].sort((x, y) => x.line - y.line || x.name.localeCompare(y.name)),
      calls: [...r.calls].sort((x, y) => x.line - y.line || x.callee.localeCompare(y.callee)),
      type_relations: [...r.type_relations].sort((x, y) => x.line - y.line || x.target.localeCompare(y.target)),
      env_refs: [...r.env_refs].sort((x, y) => x.line - y.line || x.name.localeCompare(y.name)),
      routes: [...r.routes].sort((x, y) => x.line - y.line || x.path.localeCompare(y.path)),
      schemas: [...r.schemas].sort((x, y) => x.line - y.line || x.name.localeCompare(y.name)),
    }));
  const canonicalJson = JSON.stringify(projected);
  return {
    canonical_json: canonicalJson,
    sha256: createHash("sha256").update(canonicalJson, "utf8").digest("hex"),
  };
}

export interface ColdVsIncrementalParityResultV2 {
  readonly byte_equivalent_facts: boolean;
  readonly incremental_facts_sha256: string;
  readonly cold_facts_sha256: string;
  readonly incremental_ms: number;
  readonly cold_ms: number;
  readonly reused_count: number;
  readonly reparsed_count: number;
  readonly witness_digests_count: number;
}

/**
 * Verifies that an incremental index update after non-file config, generator, rename, or lockfile
 * edits matches a genuine clean cold build (with cache disabled) byte-for-byte on sorted facts.
 */
export function compareIncrementalVsCleanFactsV2(
  repoRoot: string,
  extraWitnessFiles: readonly string[] = [],
): ColdVsIncrementalParityResultV2 {
  const tIncStart = Date.now();
  const witnesses = collectConfigWitnessDigestsV2(repoRoot, extraWitnessFiles);
  const incResult = buildOrUpdateRepoIndexV1(repoRoot, { persist: true, useCache: true });
  const incMs = Math.max(0, Date.now() - tIncStart);
  const incFacts = canonicalSortedFactsDigestV2(incResult.records);

  const tColdStart = Date.now();
  const coldResult = buildOrUpdateRepoIndexV1(repoRoot, { persist: false, useCache: false });
  const coldMs = Math.max(0, Date.now() - tColdStart);
  const coldFacts = canonicalSortedFactsDigestV2(coldResult.records);

  return {
    byte_equivalent_facts: incFacts.sha256 === coldFacts.sha256 && incFacts.canonical_json === coldFacts.canonical_json,
    incremental_facts_sha256: incFacts.sha256,
    cold_facts_sha256: coldFacts.sha256,
    incremental_ms: incMs,
    cold_ms: coldMs,
    reused_count: incResult.stats.reused_count,
    reparsed_count: incResult.stats.reparsed_count,
    witness_digests_count: Object.keys(witnesses).length,
  };
}
