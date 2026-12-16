import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, posix, relative, resolve } from "node:path";

import { readBoundedRegularFileV1 } from "../evidence/cas-store.js";
import type { NegativeLookupWitnessV2 } from "./cache-invalidation.js";

export type EdgeProviderKindV2 =
  | "compiler_ts"
  | "scip_official"
  | "syag_projection"
  | "syntax_heuristic"
  | "unresolved";

export type ResolutionStatusV2 = "resolved" | "declaration_only" | "unresolved";

export interface ProvenanceGraphEdgeV2 {
  readonly from_file: string;
  readonly specifier: string;
  readonly declaration_target: string | null;
  readonly runtime_target: string | null;
  readonly status: ResolutionStatusV2;
  readonly is_type_only: boolean;
  readonly is_dynamic: boolean;
  readonly provider: EdgeProviderKindV2;
  readonly provider_revision: string;
  readonly language: string;
  readonly config_witness_digest: string;
  readonly source_snapshot: string;
}

export interface CompilerResolutionReportV2 {
  readonly available: boolean;
  readonly compiler_version: string | null;
  readonly module_resolution_mode: string;
  readonly plugins_blocked: boolean;
  readonly config_witness_digest: string;
  readonly source_snapshot: string;
  readonly edges: readonly ProvenanceGraphEdgeV2[];
  readonly unresolved_specifiers: readonly { readonly from_file: string; readonly specifier: string; readonly reason: string }[];
  readonly negative_lookups: readonly NegativeLookupWitnessV2[];
}

export interface TypeScriptResolutionInputV2 {
  readonly from_file: string;
  readonly specifier: string;
  readonly is_type_only?: boolean;
  readonly is_dynamic?: boolean;
}

const defaultRequire = createRequire(import.meta.url);

interface MinimalTsResolutionHost {
  readonly version: string;
  readonly ModuleResolutionKind: {
    readonly Bundler: number;
    readonly NodeNext: number;
    readonly Node16: number;
  };
  readonly sys: {
    readonly fileExists: (fileName: string) => boolean;
    readonly readFile: (fileName: string, encoding?: string) => string | undefined;
    readonly directoryExists?: (directoryName: string) => boolean;
    readonly realpath?: (path: string) => string;
  };
  parseConfigFileTextToJson(fileName: string, jsonText: string): { readonly config?: Record<string, unknown>; readonly error?: unknown };
  convertCompilerOptionsFromJson(
    json: unknown,
    basePath: string,
  ): { readonly options: Record<string, unknown>; readonly errors: readonly unknown[] };
  resolveModuleName(
    moduleName: string,
    containingFile: string,
    compilerOptions: Record<string, unknown>,
    host: {
      fileExists: (fileName: string) => boolean;
      readFile: (fileName: string) => string | undefined;
      directoryExists?: (directoryName: string) => boolean;
      getCurrentDirectory?: () => string;
    },
  ): {
    readonly resolvedModule?: {
      readonly resolvedFileName: string;
      readonly isExternalLibraryImport?: boolean;
    };
    readonly failedLookupLocations?: readonly string[];
  };
}

function normalizeContainedRelPath(rootAbs: string, targetAbs: string): string | null {
  const rel = relative(rootAbs, targetAbs).replace(/\\/gu, "/");
  if (rel.length === 0 || rel.startsWith("..") || isAbsolute(rel) || /^[A-Za-z]:/u.test(rel)) {
    return null;
  }
  return posix.normalize(rel);
}

const MAX_TS_READ_BYTES = 4 * 1024 * 1024;

function walkPhysicalSegmentsV2(
  canonicalRoot: string,
  rel: string,
  expectDir: boolean,
): string | null {
  const parts = rel.split("/").filter((p) => p.length > 0);
  if (parts.length === 0 || parts[0] === ".git") {
    return null;
  }
  let cur = canonicalRoot;
  for (let i = 0; i < parts.length; i += 1) {
    cur = join(cur, parts[i]!);
    const st = lstatSync(cur, { throwIfNoEntry: false });
    if (st === undefined || st.isSymbolicLink()) {
      return null;
    }
    if (i < parts.length - 1 || expectDir) {
      if (!st.isDirectory()) return null;
    } else if (!st.isFile()) {
      return null;
    }
  }
  return cur;
}

function loadOptionalTsCompiler(
  loadModule: (id: string) => unknown,
): MinimalTsResolutionHost | null {
  try {
    const loaded = loadModule("typescript") as Partial<MinimalTsResolutionHost> | null;
    if (
      loaded !== null &&
      typeof loaded === "object" &&
      typeof loaded.resolveModuleName === "function" &&
      typeof loaded.parseConfigFileTextToJson === "function" &&
      typeof loaded.convertCompilerOptionsFromJson === "function" &&
      loaded.ModuleResolutionKind !== undefined &&
      loaded.sys !== undefined
    ) {
      return loaded as MinimalTsResolutionHost;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Resolves TypeScript imports using an optional read-only TypeScript compiler host with plugin
 * execution disabled, recording declaration vs runtime destinations, negative probes, and edge provenance.
 */
export function resolveTypeScriptImportsWithCompilerV2(
  repoRoot: string,
  queries: readonly TypeScriptResolutionInputV2[],
  options: {
    readonly sourceSnapshot?: string;
    readonly tsconfigPath?: string;
    readonly maxReadBytes?: number;
    readonly loadModule?: (id: string) => unknown;
  } = {},
): CompilerResolutionReportV2 {
  const maxReadBytes = options.maxReadBytes ?? MAX_TS_READ_BYTES;
  const rawRootAbs = resolve(repoRoot);
  const rootAbs = realpathSync.native(rawRootAbs);
  const resolveSafeRel = (candidatePath: string): string | null => {
    const resolved = resolve(candidatePath);
    const direct = normalizeContainedRelPath(rootAbs, resolved);
    if (direct !== null) return direct;
    if (rawRootAbs !== rootAbs) {
      return normalizeContainedRelPath(rawRootAbs, resolved);
    }
    return null;
  };
  const sourceSnapshot = options.sourceSnapshot ?? "working-tree";
  const tsMod = loadOptionalTsCompiler(options.loadModule ?? defaultRequire);
  const rawTsconfigInput = (options.tsconfigPath ?? "tsconfig.json").replace(/\\/gu, "/");
  const safeTsconfigRel = normalizeContainedRelPath(rootAbs, resolve(rootAbs, rawTsconfigInput));
  const safeTsconfigAbs = safeTsconfigRel !== null ? walkPhysicalSegmentsV2(rootAbs, safeTsconfigRel, false) : null;
  const tsconfigRead = safeTsconfigAbs !== null ? readBoundedRegularFileV1(safeTsconfigAbs, maxReadBytes) : null;
  const rawTsconfig = tsconfigRead !== null && tsconfigRead.kind === "ok" ? tsconfigRead.bytes.toString("utf8") : "{}";
  const tsconfigAbs = safeTsconfigAbs ?? join(rootAbs, "tsconfig.json");
  const configDigest = createHash("sha256").update(rawTsconfig, "utf8").digest("hex");

  if (tsMod === null) {
    return {
      available: false,
      compiler_version: null,
      module_resolution_mode: "unavailable",
      plugins_blocked: true,
      config_witness_digest: configDigest,
      source_snapshot: sourceSnapshot,
      edges: queries.map((q) => ({
        from_file: q.from_file.replace(/\\/gu, "/"),
        specifier: q.specifier,
        declaration_target: null,
        runtime_target: null,
        status: "unresolved",
        is_type_only: Boolean(q.is_type_only),
        is_dynamic: Boolean(q.is_dynamic),
        provider: "unresolved",
        provider_revision: "unavailable",
        language: "typescript",
        config_witness_digest: configDigest,
        source_snapshot: sourceSnapshot,
      })),
      unresolved_specifiers: queries.map((q) => ({
        from_file: q.from_file.replace(/\\/gu, "/"),
        specifier: q.specifier,
        reason: "compiler_unavailable",
      })),
      negative_lookups: [],
    };
  }

  const parsedJson = tsMod.parseConfigFileTextToJson(tsconfigAbs, rawTsconfig);
  const rawCompilerOptions =
    parsedJson.config !== undefined &&
    parsedJson.config !== null &&
    typeof parsedJson.config.compilerOptions === "object" &&
    parsedJson.config.compilerOptions !== null
      ? { ...(parsedJson.config.compilerOptions as Record<string, unknown>), plugins: [], noEmit: true }
      : { moduleResolution: "bundler", plugins: [], noEmit: true };

  const converted = tsMod.convertCompilerOptionsFromJson(rawCompilerOptions, rootAbs);
  const compilerOptions: Record<string, unknown> = {
    ...converted.options,
    plugins: [],
    noEmit: true,
  };
  if (compilerOptions.moduleResolution === undefined) {
    compilerOptions.moduleResolution = tsMod.ModuleResolutionKind.Bundler;
  }

  const safeHost = {
    fileExists: (fileName: string): boolean => {
      const rel = resolveSafeRel(fileName);
      return rel !== null && walkPhysicalSegmentsV2(rootAbs, rel, false) !== null;
    },
    readFile: (fileName: string): string | undefined => {
      const rel = resolveSafeRel(fileName);
      const full = rel !== null ? walkPhysicalSegmentsV2(rootAbs, rel, false) : null;
      if (full === null) return undefined;
      const res = readBoundedRegularFileV1(full, maxReadBytes);
      return res.kind === "ok" ? res.bytes.toString("utf8") : undefined;
    },
    directoryExists: (dirName: string): boolean => {
      const resolved = resolve(dirName);
      if (resolved === rootAbs || resolved === rawRootAbs) return true;
      const rel = resolveSafeRel(dirName);
      return rel !== null && walkPhysicalSegmentsV2(rootAbs, rel, true) !== null;
    },
    getCurrentDirectory: (): string => rootAbs,
  };

  const edges: ProvenanceGraphEdgeV2[] = [];
  const unresolved: { readonly from_file: string; readonly specifier: string; readonly reason: string }[] = [];
  const negativeLookups: NegativeLookupWitnessV2[] = [];

  for (const query of queries) {
    const cleanFrom = normalizeContainedRelPath(rootAbs, resolve(rootAbs, query.from_file.replace(/\\/gu, "/")));
    if (cleanFrom === null) {
      throw new Error(`INVALID_QUERY_FROM_FILE:${query.from_file}`);
    }
    const isDynamic = Boolean(query.is_dynamic);
    const isTypeOnly = Boolean(query.is_type_only);
    if (isDynamic) {
      edges.push({
        from_file: cleanFrom,
        specifier: query.specifier,
        declaration_target: null,
        runtime_target: null,
        status: "unresolved",
        is_type_only: isTypeOnly,
        is_dynamic: true,
        provider: "unresolved",
        provider_revision: tsMod.version,
        language: "typescript",
        config_witness_digest: configDigest,
        source_snapshot: sourceSnapshot,
      });
      unresolved.push({ from_file: cleanFrom, specifier: query.specifier, reason: "dynamic_import_unresolved" });
      continue;
    }

    const containingAbs = resolve(rootAbs, ...cleanFrom.split("/"));
    const resolved = tsMod.resolveModuleName(query.specifier, containingAbs, compilerOptions, safeHost);
    const probes = (resolved.failedLookupLocations ?? [])
      .map((loc) => normalizeContainedRelPath(rootAbs, resolve(loc)))
      .filter((loc): loc is string => loc !== null);
    if (probes.length > 0) {
      negativeLookups.push({
        from_file: cleanFrom,
        specifier: query.specifier,
        probed_paths: Array.from(new Set(probes)).sort(),
      });
    }

    const targetRel =
      resolved.resolvedModule !== undefined
        ? normalizeContainedRelPath(rootAbs, resolve(resolved.resolvedModule.resolvedFileName))
        : null;

    if (targetRel === null) {
      edges.push({
        from_file: cleanFrom,
        specifier: query.specifier,
        declaration_target: null,
        runtime_target: null,
        status: "unresolved",
        is_type_only: isTypeOnly,
        is_dynamic: false,
        provider: "unresolved",
        provider_revision: tsMod.version,
        language: "typescript",
        config_witness_digest: configDigest,
        source_snapshot: sourceSnapshot,
      });
      unresolved.push({ from_file: cleanFrom, specifier: query.specifier, reason: "module_not_resolved" });
      continue;
    }

    const isDts = targetRel.endsWith(".d.ts") || targetRel.endsWith(".d.mts") || targetRel.endsWith(".d.cts");
    const status: ResolutionStatusV2 = isDts || isTypeOnly ? "declaration_only" : "resolved";
    edges.push({
      from_file: cleanFrom,
      specifier: query.specifier,
      declaration_target: targetRel,
      runtime_target: isDts || isTypeOnly ? null : targetRel,
      status,
      is_type_only: isTypeOnly,
      is_dynamic: false,
      provider: "compiler_ts",
      provider_revision: tsMod.version,
      language: "typescript",
      config_witness_digest: configDigest,
      source_snapshot: sourceSnapshot,
    });
  }

  return {
    available: true,
    compiler_version: tsMod.version,
    module_resolution_mode: String(compilerOptions.moduleResolution),
    plugins_blocked: true,
    config_witness_digest: configDigest,
    source_snapshot: sourceSnapshot,
    edges,
    unresolved_specifiers: unresolved,
    negative_lookups: negativeLookups,
  };
}

export interface SyagProjectionInputV1 {
  readonly schema_version: number;
  readonly generation_id: string;
  readonly head_sha: string;
  readonly tree_digest: string;
  readonly edges: readonly { readonly from_file: string; readonly to_file: string; readonly symbol?: string }[];
}

export interface ValidatedSyagProjectionV1 {
  readonly provider: "syag_projection";
  readonly generation_id: string;
  readonly head_sha: string;
  readonly tree_digest: string;
  readonly edges: readonly ProvenanceGraphEdgeV2[];
  readonly cannot_certify_own_exclusions: true;
}

/**
 * Validates and imports a versioned Syag repository projection at matching revision identity,
 * while explicitly withholding self-certification authority for test-exclusion proofs.
 */
export function ingestSyagProjectionV1(
  projection: SyagProjectionInputV1,
  expectedHeadSha: string,
  expectedTreeDigest: string,
  maxEdges = 10000,
): ValidatedSyagProjectionV1 {
  if (projection.schema_version !== 1) {
    throw new Error(`UNSUPPORTED_SYAG_SCHEMA_VERSION:${projection.schema_version}`);
  }
  if (projection.generation_id.trim().length === 0) {
    throw new Error("EMPTY_SYAG_GENERATION_ID");
  }
  if (projection.head_sha !== expectedHeadSha || projection.tree_digest !== expectedTreeDigest) {
    throw new Error(`SYAG_REVISION_MISMATCH:${projection.head_sha}!=${expectedHeadSha}`);
  }
  if (projection.edges.length > maxEdges) {
    throw new Error(`SYAG_EDGE_CAP_EXCEEDED:${projection.edges.length}>${maxEdges}`);
  }
  return {
    provider: "syag_projection",
    generation_id: projection.generation_id,
    head_sha: projection.head_sha,
    tree_digest: projection.tree_digest,
    edges: projection.edges.map((e) => {
      const cleanFrom = e.from_file.replace(/\\/gu, "/");
      const cleanTo = e.to_file.replace(/\\/gu, "/");
      if (
        cleanFrom.trim().length === 0 ||
        cleanTo.trim().length === 0 ||
        cleanFrom.startsWith("/") ||
        cleanTo.startsWith("/") ||
        /^[A-Za-z]:/u.test(cleanFrom) ||
        /^[A-Za-z]:/u.test(cleanTo) ||
        cleanFrom.split("/").includes("..") ||
        cleanTo.split("/").includes("..")
      ) {
        throw new Error(`INVALID_SYAG_EDGE_PATH:${cleanFrom}->${cleanTo}`);
      }
      return {
        from_file: posix.normalize(cleanFrom),
        specifier: e.symbol ?? cleanTo,
        declaration_target: posix.normalize(cleanTo),
        runtime_target: posix.normalize(cleanTo),
        status: "resolved",
        is_type_only: false,
        is_dynamic: false,
        provider: "syag_projection",
        provider_revision: projection.generation_id,
        language: "mixed",
        config_witness_digest: projection.tree_digest,
        source_snapshot: projection.head_sha,
      };
    }),
    cannot_certify_own_exclusions: true,
  };
}
