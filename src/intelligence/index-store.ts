import { lstatSync, readdirSync, unlinkSync } from "node:fs";
import { join } from "node:path";

import { canonicalRepositoryRoot } from "../discovery.js";
import {
  EVIDENCE_DIR_NAME,
  ensureContainedPhysicalDirV1,
  isValidSha256HexV1,
  readBoundedRegularFileV1,
  sha256HexV1,
  writeAtomicSafeRegularFileV1,
} from "../evidence/cas-store.js";
import { refuseUnsupportedRepository, runHardenedGitReadOnlyV1 } from "../git.js";
import { detectIntelLanguageV1, parseFileIntelV1, type ParseFileIntelOptionsV1 } from "./parsers.js";
import type { FileIndexRecordV1, RepoIndexManifestV1, RepoIndexResultV1, ShardPointerV1 } from "./types.js";

export const INTEL_PARSER_VERSION = "1.0.0" as const;
export const INTEL_INDEX_SUBDIR = "index" as const;
export const INTEL_MAX_FILES = 15_000;
export const INTEL_MAX_FILE_BYTES = 512 * 1024;
export const INTEL_MAX_INDEX_SHARD_BYTES = 8 * 1024 * 1024;

const INTEL_EXCLUDED_DIRS = new Set([
  ".git",
  ".ascout",
  "node_modules",
  "dist",
  "build",
  "coverage",
  "target",
  "vendor",
  ".next",
  ".turbo",
]);

const HEX_SHARD = /^[0-9a-f]{2}$/u;

export interface BuildRepoIndexOptionsV1 {
  readonly persist?: boolean;
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly headSha?: string | null;
  readonly useCache?: boolean;
  readonly parseOptions?: ParseFileIntelOptionsV1;
}

export function readOptionalHeadShaV1(canonicalRoot: string): string | null {
  const out = runHardenedGitReadOnlyV1(canonicalRoot, ["rev-parse", "--verify", "HEAD^{commit}"]);
  if (out.status === 0) {
    const sha = out.stdout.trim();
    if (/^[0-9a-f]{40,64}$/iu.test(sha)) return sha;
  }
  return null;
}

const VALID_INTEL_LANGUAGES = new Set<string>([
  "typescript",
  "javascript",
  "python",
  "rust",
  "go",
  "java",
  "sql",
  "yaml",
  "json",
]);

function isValidFileIndexRecordV1(rec: unknown): rec is FileIndexRecordV1 {
  if (typeof rec !== "object" || rec === null) return false;
  const r = rec as Partial<FileIndexRecordV1>;
  return (
    typeof r.path === "string" &&
    typeof r.language === "string" &&
    VALID_INTEL_LANGUAGES.has(r.language) &&
    typeof r.sha256 === "string" &&
    isValidSha256HexV1(r.sha256) &&
    typeof r.byte_size === "number" &&
    typeof r.is_test === "boolean" &&
    [r.exports, r.symbols, r.imports, r.calls, r.type_relations, r.env_refs, r.routes, r.schemas].every(Array.isArray)
  );
}

function collectCandidateFilesV1(
  canonicalRoot: string,
  maxFiles: number,
  maxFileBytes: number,
): { readonly files: readonly { readonly relPath: string; readonly absPath: string }[]; readonly skippedCount: number } {
  const files: { readonly relPath: string; readonly absPath: string }[] = [];
  let skippedCount = 0;

  const walk = (dirAbs: string, relPrefix: string): void => {
    if (files.length >= maxFiles) return;
    const entries = readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= maxFiles) {
        skippedCount += 1;
        continue;
      }
      if (entry.isSymbolicLink()) {
        skippedCount += 1;
        continue;
      }
      const rel = relPrefix === "" ? entry.name : `${relPrefix}/${entry.name}`;
      const abs = join(dirAbs, entry.name);
      if (entry.isDirectory()) {
        if (INTEL_EXCLUDED_DIRS.has(entry.name)) continue;
        walk(abs, rel);
        continue;
      }
      if (!entry.isFile() || detectIntelLanguageV1(rel) === null) continue;
      const st = lstatSync(abs, { bigint: true, throwIfNoEntry: false });
      if (st === undefined || !st.isFile() || st.isSymbolicLink() || st.size > BigInt(maxFileBytes)) {
        skippedCount += 1;
        continue;
      }
      files.push({ relPath: rel, absPath: abs });
    }
  };

  walk(canonicalRoot, "");
  return { files, skippedCount };
}

interface CachedLoadResult {
  readonly recordsByPath: Map<string, FileIndexRecordV1>;
  readonly poisonedResets: number;
}

function loadVerifiedCachedIndexV1(canonicalRoot: string): CachedLoadResult {
  let indexDir: string | null;
  try {
    indexDir = ensureContainedPhysicalDirV1(canonicalRoot, [EVIDENCE_DIR_NAME, INTEL_INDEX_SUBDIR], false);
  } catch {
    return { recordsByPath: new Map(), poisonedResets: 1 };
  }
  if (indexDir === null) return { recordsByPath: new Map(), poisonedResets: 0 };

  const manifestRead = readBoundedRegularFileV1(join(indexDir, "manifest.json"), INTEL_MAX_INDEX_SHARD_BYTES);
  if (manifestRead.kind === "missing") return { recordsByPath: new Map(), poisonedResets: 0 };
  if (manifestRead.kind === "unsafe") return { recordsByPath: new Map(), poisonedResets: 1 };

  let manifest: Partial<RepoIndexManifestV1>;
  try {
    manifest = JSON.parse(manifestRead.bytes.toString("utf8")) as Partial<RepoIndexManifestV1>;
  } catch {
    return { recordsByPath: new Map(), poisonedResets: 1 };
  }
  if (
    manifest.schema_version !== 1 ||
    manifest.parser_version !== INTEL_PARSER_VERSION ||
    typeof manifest.shards !== "object" ||
    manifest.shards === null ||
    Array.isArray(manifest.shards) ||
    typeof manifest.shard_digests !== "object" ||
    manifest.shard_digests === null ||
    Array.isArray(manifest.shard_digests)
  ) {
    return { recordsByPath: new Map(), poisonedResets: 1 };
  }

  const shardIds = new Set<string>();
  const expectedByPath = new Map<string, ShardPointerV1>();
  for (const [relPath, ptr] of Object.entries(manifest.shards)) {
    if (
      typeof ptr !== "object" ||
      ptr === null ||
      typeof ptr.shard_id !== "string" ||
      !HEX_SHARD.test(ptr.shard_id) ||
      typeof ptr.sha256 !== "string" ||
      !isValidSha256HexV1(ptr.sha256) ||
      typeof ptr.byte_size !== "number"
    ) {
      return { recordsByPath: new Map(), poisonedResets: 1 };
    }
    shardIds.add(ptr.shard_id);
    expectedByPath.set(relPath, ptr);
  }

  const parsedShardRecords = new Map<string, FileIndexRecordV1>();
  let resets = 0;
  for (const shardId of shardIds) {
    const expectedShardDigest = Object.hasOwn(manifest.shard_digests, shardId)
      ? manifest.shard_digests[shardId]
      : undefined;
    const shardRead = readBoundedRegularFileV1(join(indexDir, `${shardId}.json`), INTEL_MAX_INDEX_SHARD_BYTES);
    if (
      shardRead.kind !== "ok" ||
      typeof expectedShardDigest !== "string" ||
      sha256HexV1(shardRead.bytes) !== expectedShardDigest
    ) {
      resets += 1;
      continue;
    }
    try {
      const payload = JSON.parse(shardRead.bytes.toString("utf8")) as { readonly records?: unknown };
      if (!Array.isArray(payload.records)) {
        resets += 1;
        continue;
      }
      for (const rec of payload.records) {
        if (isValidFileIndexRecordV1(rec)) {
          const ptr = expectedByPath.get(rec.path);
          if (ptr !== undefined && ptr.sha256 === rec.sha256 && ptr.byte_size === rec.byte_size) {
            parsedShardRecords.set(rec.path, rec);
          } else {
            resets += 1;
          }
        } else {
          resets += 1;
        }
      }
    } catch {
      resets += 1;
    }
  }

  return { recordsByPath: parsedShardRecords, poisonedResets: resets };
}

/**
 * Builds or incrementally updates Ascout's local-first content-verified repository index under
 * `.ascout/index/`, discarding any tampered, corrupt, or hash-mismatched cache entries cleanly.
 */
export function buildOrUpdateRepoIndexV1(
  repoRoot: string,
  options: BuildRepoIndexOptionsV1 = {},
): RepoIndexResultV1 {
  const started = Date.now();
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  refuseUnsupportedRepository(canonicalRoot);

  const maxFiles = options.maxFiles ?? INTEL_MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? INTEL_MAX_FILE_BYTES;
  const persist = options.persist ?? true;
  const headSha = options.headSha !== undefined ? options.headSha : readOptionalHeadShaV1(canonicalRoot);

  const { files, skippedCount: discoverySkipped } = collectCandidateFilesV1(canonicalRoot, maxFiles, maxFileBytes);
  const { recordsByPath: cached, poisonedResets } =
    options.useCache === false
      ? { recordsByPath: new Map(), poisonedResets: 0 }
      : loadVerifiedCachedIndexV1(canonicalRoot);

  let reusedCount = 0;
  let reparsedCount = 0;
  let skippedCount = discoverySkipped;
  const nextRecords: FileIndexRecordV1[] = [];
  const nextShards: Record<string, ShardPointerV1> = {};
  const shardBuckets = new Map<string, FileIndexRecordV1[]>();

  for (const file of files) {
    const read = readBoundedRegularFileV1(file.absPath, maxFileBytes);
    if (read.kind !== "ok") {
      skippedCount += 1;
      continue;
    }
    const liveSha = sha256HexV1(read.bytes);
    const liveSize = read.bytes.byteLength;
    const prev = cached.get(file.relPath);
    let record: FileIndexRecordV1;
    if (prev !== undefined && prev.sha256 === liveSha && prev.byte_size === liveSize) {
      record = prev;
      reusedCount += 1;
    } else {
      record = parseFileIntelV1(file.relPath, read.bytes.toString("utf8"), options.parseOptions)!;
      reparsedCount += 1;
    }
    const shardId = sha256HexV1(file.relPath).slice(0, 2);
    nextRecords.push(record);
    nextShards[file.relPath] = { sha256: liveSha, byte_size: liveSize, shard_id: shardId };
    const bucket = shardBuckets.get(shardId);
    if (bucket !== undefined) {
      bucket.push(record);
    } else {
      shardBuckets.set(shardId, [record]);
    }
  }

  let removedCount = 0;
  for (const prevPath of cached.keys()) {
    if (!Object.hasOwn(nextShards, prevPath)) removedCount += 1;
  }

  const serializedShards: { readonly id: string; readonly payload: string }[] = [];
  const shardDigests: Record<string, string> = {};
  for (const [shardId, bucket] of shardBuckets) {
    const payload = `${JSON.stringify({ records: bucket })}\n`;
    serializedShards.push({ id: shardId, payload });
    shardDigests[shardId] = sha256HexV1(payload);
  }

  const manifest: RepoIndexManifestV1 = {
    schema_version: 1,
    parser_version: INTEL_PARSER_VERSION,
    head_sha: headSha,
    indexed_files: nextRecords.length,
    skipped_files: skippedCount,
    shards: nextShards,
    shard_digests: shardDigests,
  };

  if (persist) {
    const indexDir = ensureContainedPhysicalDirV1(canonicalRoot, [EVIDENCE_DIR_NAME, INTEL_INDEX_SUBDIR], true)!;
    for (const shard of serializedShards) {
      writeAtomicSafeRegularFileV1(join(indexDir, `${shard.id}.json`), shard.payload);
    }
    writeAtomicSafeRegularFileV1(join(indexDir, "manifest.json"), `${JSON.stringify(manifest)}\n`);
    for (const existing of readdirSync(indexDir)) {
      if (existing === "manifest.json" || !existing.endsWith(".json")) continue;
      const shardId = existing.slice(0, -5);
      const entryPath = join(indexDir, existing);
      if (HEX_SHARD.test(shardId) && !shardBuckets.has(shardId) && lstatSync(entryPath).isFile()) {
        unlinkSync(entryPath);
      }
    }
  }

  return {
    manifest,
    records: nextRecords,
    stats: {
      total_files: nextRecords.length,
      reused_count: reusedCount,
      reparsed_count: reparsedCount,
      removed_count: removedCount,
      poisoned_or_invalid_resets: poisonedResets,
      skipped_count: skippedCount,
      duration_ms: Date.now() - started,
    },
  };
}
