import { join, posix } from "node:path";

import { canonicalRepositoryRoot } from "../discovery.js";
import { EVIDENCE_DIR_NAME, ensureContainedPhysicalDirV1, readBoundedRegularFileV1 } from "../evidence/cas-store.js";
import { refuseUnsupportedRepository, runHardenedGitReadOnlyV1 } from "../git.js";
import type {
  ArchitecturalBoundaryRuleV1,
  BlastRadiusReportV1,
  BlastRadiusTierV1,
  Bm25RankedFileV1,
  BoundaryViolationV1,
  CoChangePairV1,
  FileGitHistoryV1,
  FileIndexRecordV1,
  GitHistoryIntelV1,
  GraphEdgeV1,
  ModuleClusterV1,
  ReviewContextSliceV1,
  SymbolNodeV1,
  UnmodifiedCoChangeWarningV1,
} from "./types.js";

const DEFAULT_MAX_COMMITS = 300;
const DEFAULT_MAX_FILES_PER_COMMIT = 20;
const DEFAULT_CONTEXT_BUDGET_BYTES = 64 * 1024;
const BOUNDARIES_MAX_BYTES = 256 * 1024;

export interface ModuleResolutionIndexV1 {
  readonly goByDirTail: ReadonlyMap<string, string>;
  readonly javaBySuffix: ReadonlyMap<string, string>;
}

export interface RepoIntelligenceGraphV1 {
  readonly recordByPath: ReadonlyMap<string, FileIndexRecordV1>;
  readonly edges: readonly GraphEdgeV1[];
  readonly importsByFrom: ReadonlyMap<string, readonly GraphEdgeV1[]>;
  readonly reverseDeps: ReadonlyMap<string, readonly string[]>;
  readonly callersByTargetFile: ReadonlyMap<string, readonly GraphEdgeV1[]>;
  readonly calleesBySourceFile: ReadonlyMap<string, readonly GraphEdgeV1[]>;
  readonly testsBySourceFile: ReadonlyMap<string, readonly string[]>;
}

const JS_TS_SUFFIXES = ["", ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.js"] as const;

function testStemMatchesSource(testPath: string, prodPath: string): boolean {
  const testBase = testPath.split("/").pop()!.replace(/\.(?:test|spec)\.[a-z0-9]+$|_test\.[a-z0-9]+$|Test\.java$/iu, "").replace(/^test_/u, "");
  const prodBase = prodPath.split("/").pop()!.replace(/\.[a-z0-9]+$/iu, "");
  return testBase.length > 0 && testBase === prodBase;
}

/**
 * Pre-indexes Go package directory tails and Java dotted class suffixes once for $O(1)$
 * non-relative import resolution inside large graphs.
 */
export function buildModuleResolutionIndexV1(records: readonly FileIndexRecordV1[]): ModuleResolutionIndexV1 {
  const goByDirTail = new Map<string, string>();
  const javaBySuffix = new Map<string, string>();
  for (const rec of records) {
    if (rec.path.endsWith(".go")) {
      const tail = posix.dirname(rec.path).split("/").pop()!;
      if (!goByDirTail.has(tail)) goByDirTail.set(tail, rec.path);
    } else if (rec.path.endsWith(".java")) {
      const parts = rec.path.slice(0, -5).replace(/\//gu, ".").split(".");
      for (let i = 0; i < parts.length; i += 1) {
        const suffix = parts.slice(i).join(".");
        if (!javaBySuffix.has(suffix)) javaBySuffix.set(suffix, rec.path);
      }
    }
  }
  return { goByDirTail, javaBySuffix };
}

/**
 * Resolves a static import specifier against the repository's indexed files across JS/TS,
 * Python, Rust, Go, and Java without invoking external compilers.
 */
export function resolveModulePathV1(
  fromFile: string,
  specifier: string,
  recordByPath: ReadonlyMap<string, FileIndexRecordV1>,
  resolutionIndex?: ModuleResolutionIndexV1,
  compilerTargets?: ReadonlyMap<string, string>,
): string | null {
  if (compilerTargets !== undefined) {
    const compilerTarget = compilerTargets.get(`${fromFile}\0${specifier}`);
    if (compilerTarget !== undefined && recordByPath.has(compilerTarget)) {
      return compilerTarget;
    }
  }
  const fromDir = posix.dirname(fromFile);
  if (specifier.startsWith(".")) {
    const candidatesRaw: string[] = [];
    const joined = posix.normalize(fromDir === "." ? specifier : posix.join(fromDir, specifier));
    const tsMapped = joined.replace(/\.js$/iu, ".ts").replace(/\.jsx$/iu, ".tsx");
    for (const base of joined === tsMapped ? [joined] : [tsMapped, joined]) {
      for (const suffix of JS_TS_SUFFIXES) candidatesRaw.push(`${base}${suffix}`);
    }
    candidatesRaw.push(`${joined}.rs`, `${joined}/mod.rs`, `${joined}.py`, `${joined}/__init__.py`);
    for (const candidate of candidatesRaw) {
      if (recordByPath.has(candidate)) return candidate;
    }
    return null;
  }

  // Non-relative specifiers: Rust crate::, Python dot-module, Go suffix, Java dot-class
  const rustBase = specifier.startsWith("crate::")
    ? `src/${specifier.slice(7).split("::")[0]!}.rs`
    : null;
  if (rustBase !== null && recordByPath.has(rustBase)) return rustBase;

  const pyMod = `${specifier.replace(/\./gu, "/")}.py`;
  if (recordByPath.has(pyMod)) return pyMod;
  const pyInit = `${specifier.replace(/\./gu, "/")}/__init__.py`;
  if (recordByPath.has(pyInit)) return pyInit;

  const goTail = specifier.split("/").pop()!;
  if (resolutionIndex !== undefined) {
    return resolutionIndex.goByDirTail.get(goTail) ?? resolutionIndex.javaBySuffix.get(specifier) ?? null;
  }
  for (const path of recordByPath.keys()) {
    if (path.endsWith(".go") && (posix.dirname(path).endsWith(`/${goTail}`) || posix.dirname(path) === goTail)) {
      return path;
    }
    if (path.endsWith(".java")) {
      const dotted = path.slice(0, -5).replace(/\//gu, ".");
      if (dotted === specifier || dotted.endsWith(`.${specifier}`)) return path;
    }
  }
  return null;
}

function addToArrayMap<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list !== undefined) list.push(value);
  else map.set(key, [value]);
}

/**
 * Constructs all 6 typed repository intelligence graphs (`import`, `call`, `type`, `test`,
 * `config`, and `api_schema`) and reverse-dependency adjacency maps from indexed files.
 */
export function buildRepoIntelligenceGraphV1(
  records: readonly FileIndexRecordV1[],
  options: { readonly compilerTargets?: ReadonlyMap<string, string> } = {},
): RepoIntelligenceGraphV1 {
  const recordByPath = new Map<string, FileIndexRecordV1>();
  const exportOwners = new Map<string, string[]>();
  const envOwners = new Map<string, { readonly file: string; readonly name: string }[]>();
  const schemaOwners = new Map<string, { readonly file: string; readonly label: string }[]>();

  for (const rec of records) {
    recordByPath.set(rec.path, rec);
    for (const exp of rec.exports) addToArrayMap(exportOwners, exp, rec.path);
    for (const env of rec.env_refs) addToArrayMap(envOwners, env.name, { file: rec.path, name: env.name });
    for (const sch of rec.schemas) addToArrayMap(schemaOwners, sch.name, { file: rec.path, label: sch.name });
    for (const rt of rec.routes) addToArrayMap(schemaOwners, rt.path, { file: rec.path, label: `${rt.method} ${rt.path}` });
  }

  const edges: GraphEdgeV1[] = [];
  const importsByFrom = new Map<string, GraphEdgeV1[]>();
  const reverseDepsSet = new Map<string, Set<string>>();
  const callersByTarget = new Map<string, GraphEdgeV1[]>();
  const calleesBySource = new Map<string, GraphEdgeV1[]>();
  const testsBySourceSet = new Map<string, Set<string>>();

  const addReverseDep = (target: string, from: string): void => {
    let set = reverseDepsSet.get(target);
    if (set === undefined) {
      set = new Set<string>();
      reverseDepsSet.set(target, set);
    }
    set.add(from);
  };

  const resolutionIndex = buildModuleResolutionIndexV1(records);

  for (const rec of records) {
    const resolvedImportTargets = new Map<string, string>();
    for (const imp of rec.imports) {
      const target = resolveModulePathV1(
        rec.path,
        imp.specifier,
        recordByPath,
        resolutionIndex,
        options.compilerTargets,
      );
      if (target === null || target === rec.path) continue;
      const edge: GraphEdgeV1 = {
        kind: "import",
        from_file: rec.path,
        to_file: target,
        detail: imp.specifier,
        confidence: "RESOLVED_IMPORT",
      };
      edges.push(edge);
      addToArrayMap(importsByFrom, rec.path, edge);
      addReverseDep(target, rec.path);
      for (const name of imp.names) resolvedImportTargets.set(name, target);
      if (rec.is_test) {
        edges.push({ kind: "test", from_file: rec.path, to_file: target, confidence: "RESOLVED_IMPORT" });
        let testSet = testsBySourceSet.get(target);
        if (testSet === undefined) {
          testSet = new Set<string>();
          testsBySourceSet.set(target, testSet);
        }
        testSet.add(rec.path);
      }
    }

    for (const call of rec.calls) {
      const baseCallee = call.callee.split(".")[0]!;
      const explicitTarget = resolvedImportTargets.get(baseCallee) ?? resolvedImportTargets.get(call.callee);
      const heuristicOwners = explicitTarget === undefined ? exportOwners.get(baseCallee) : undefined;
      const targetFile =
        explicitTarget ?? (heuristicOwners !== undefined && heuristicOwners.length === 1 ? heuristicOwners[0]! : undefined);
      if (targetFile !== undefined && targetFile !== rec.path) {
        const edge: GraphEdgeV1 = {
          kind: "call",
          from_file: rec.path,
          to_file: targetFile,
          ...(call.caller === undefined ? {} : { from_symbol: call.caller }),
          to_symbol: baseCallee,
          confidence: explicitTarget !== undefined ? "RESOLVED_IMPORT" : "HEURISTIC",
        };
        edges.push(edge);
        addToArrayMap(callersByTarget, targetFile, edge);
        addToArrayMap(calleesBySource, rec.path, edge);
        addReverseDep(targetFile, rec.path);
      }
    }

    for (const rel of rec.type_relations) {
      const targetFile = resolvedImportTargets.get(rel.target) ?? exportOwners.get(rel.target)?.[0];
      if (targetFile !== undefined && targetFile !== rec.path) {
        edges.push({
          kind: "type",
          from_file: rec.path,
          to_file: targetFile,
          from_symbol: rel.subtype,
          to_symbol: rel.target,
          detail: rel.relation,
          confidence: resolvedImportTargets.has(rel.target) ? "RESOLVED_IMPORT" : "HEURISTIC",
        });
        addReverseDep(targetFile, rec.path);
      }
    }

    if (rec.is_test) {
      for (const prod of records) {
        if (!prod.is_test && testStemMatchesSource(rec.path, prod.path)) {
          let testSet = testsBySourceSet.get(prod.path);
          if (testSet === undefined) {
            testSet = new Set<string>();
            testsBySourceSet.set(prod.path, testSet);
          }
          if (!testSet.has(rec.path)) {
            testSet.add(rec.path);
            edges.push({ kind: "test", from_file: rec.path, to_file: prod.path, confidence: "HEURISTIC" });
          }
        }
      }
    }
  }

  for (const [envName, refs] of envOwners) {
    if (refs.length < 2) continue;
    for (let i = 1; i < refs.length; i += 1) {
      if (refs[i]!.file !== refs[0]!.file) {
        edges.push({ kind: "config", from_file: refs[0]!.file, to_file: refs[i]!.file, detail: envName, confidence: "EXACT" });
      }
    }
  }

  for (const [label, refs] of schemaOwners) {
    if (refs.length < 2) continue;
    for (let i = 1; i < refs.length; i += 1) {
      if (refs[i]!.file !== refs[0]!.file) {
        edges.push({ kind: "api_schema", from_file: refs[0]!.file, to_file: refs[i]!.file, detail: label, confidence: "EXACT" });
      }
    }
  }

  const reverseDeps = new Map<string, readonly string[]>();
  for (const [k, v] of reverseDepsSet) reverseDeps.set(k, [...v].sort());

  const testsBySourceFile = new Map<string, readonly string[]>();
  for (const [k, v] of testsBySourceSet) testsBySourceFile.set(k, [...v].sort());

  return {
    recordByPath,
    edges,
    importsByFrom,
    reverseDeps,
    callersByTargetFile: callersByTarget,
    calleesBySourceFile: calleesBySource,
    testsBySourceFile,
  };
}

/**
 * Collects bounded single-pass Git commit churn, author diversity, fix-commit density, and
 * conditional co-change coupling pairs via hardened Git invocation without per-file spawns.
 */
export function collectGitHistoryIntelV1(
  repoRoot: string,
  options: {
    readonly maxCommits?: number;
    readonly maxFilesPerCommit?: number;
    readonly minCochange?: number;
    readonly minProbability?: number;
    readonly runGitLog?: (
      root: string,
      maxCommits: number,
    ) => { readonly status: number | null; readonly stdout: string; readonly truncated?: boolean };
  } = {},
): GitHistoryIntelV1 {
  const maxCommits = options.maxCommits ?? DEFAULT_MAX_COMMITS;
  const maxFilesPerCommit = options.maxFilesPerCommit ?? DEFAULT_MAX_FILES_PER_COMMIT;
  const minCochange = options.minCochange ?? 3;
  const minProb = options.minProbability ?? 0.4;
  const canonicalRoot = canonicalRepositoryRoot(repoRoot);
  refuseUnsupportedRepository(canonicalRoot);

  const runLog =
    options.runGitLog ??
    ((root, limit) =>
      runHardenedGitReadOnlyV1(
        root,
        [
          "-c",
          "core.quotepath=false",
          "log",
          "--no-renames",
          "-z",
          "--name-only",
          "--format=%x1e%H%x00%ae%x00%s%x00",
          `--max-count=${limit}`,
        ],
        { maxBuffer: 4 * 1024 * 1024 },
      ));

  const out = runLog(canonicalRoot, maxCommits);
  const streamTruncated = out.truncated === true;
  if ((out.status !== 0 && !streamTruncated) || out.stdout === "") {
    return { commits_scanned: 0, truncated: streamTruncated, files: {}, cochange_pairs: [] };
  }

  const fileStats = new Map<string, { commits: number; authors: Set<string>; fixes: number }>();
  const pairCounts = new Map<string, number>();
  let commitsScanned = 0;

  const blocks = out.stdout.split(/\x1e(?=(?:[0-9a-f]{40}|[0-9a-f]{64})\x00)/iu);
  for (const block of blocks) {
    const parts = block.split("\0");
    const sha = parts[0]!;
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/iu.test(sha) || parts.length < 3) continue;
    const author = parts[1]!;
    const subject = parts[2]!;
    commitsScanned += 1;
    const isFix = /\b(?:fix|bug|hotfix|revert|cve|patch)\b/iu.test(subject);
    const rawPaths = parts
      .slice(3)
      .map((p) => p.replace(/^[\r\n]+|[\r\n]+$/gu, "").replace(/\\/gu, "/"))
      .filter(Boolean);
    const touched = [...new Set(rawPaths)];
    for (const file of touched) {
      let cur = fileStats.get(file);
      if (cur === undefined) {
        cur = { commits: 0, authors: new Set<string>(), fixes: 0 };
        fileStats.set(file, cur);
      }
      cur.commits += 1;
      cur.authors.add(author);
      if (isFix) cur.fixes += 1;
    }
    if (touched.length >= 2 && touched.length <= maxFilesPerCommit) {
      touched.sort();
      for (let i = 0; i < touched.length; i += 1) {
        for (let j = i + 1; j < touched.length; j += 1) {
          const key = `${touched[i]!}\0${touched[j]!}`;
          pairCounts.set(key, (pairCounts.get(key) ?? 0) + 1);
        }
      }
    }
  }

  const files: Record<string, FileGitHistoryV1> = {};
  for (const [path, st] of fileStats) {
    files[path] = {
      path,
      commit_count: st.commits,
      author_count: st.authors.size,
      fix_commit_count: st.fixes,
      fix_ratio: Number((st.fixes / st.commits).toFixed(3)),
    };
  }

  const cochangePairs: CoChangePairV1[] = [];
  for (const [key, count] of pairCounts) {
    if (count < minCochange) continue;
    const [fileA, fileB] = key.split("\0") as [string, string];
    const pBgivenA = Number((count / fileStats.get(fileA)!.commits).toFixed(3));
    const pAgivenB = Number((count / fileStats.get(fileB)!.commits).toFixed(3));
    if (Math.max(pBgivenA, pAgivenB) >= minProb) {
      cochangePairs.push({
        file_a: fileA,
        file_b: fileB,
        cochange_count: count,
        prob_b_given_a: pBgivenA,
        prob_a_given_b: pAgivenB,
      });
    }
  }
  cochangePairs.sort((a, b) => b.cochange_count - a.cochange_count || a.file_a.localeCompare(b.file_a));

  return {
    commits_scanned: commitsScanned,
    truncated: streamTruncated || commitsScanned >= maxCommits,
    files,
    cochange_pairs: cochangePairs,
  };
}

/**
 * Safely reads optional declarative architecture layer boundaries from `.ascout/boundaries.json`
 * without executing repository code or following symlinks.
 */
export function loadBoundaryRulesV1(repoRoot: string): readonly ArchitecturalBoundaryRuleV1[] {
  let ascDir: string | null;
  try {
    ascDir = ensureContainedPhysicalDirV1(canonicalRepositoryRoot(repoRoot), [EVIDENCE_DIR_NAME], false);
  } catch {
    return [];
  }
  if (ascDir === null) return [];
  const res = readBoundedRegularFileV1(join(ascDir, "boundaries.json"), BOUNDARIES_MAX_BYTES);
  if (res.kind !== "ok") return [];
  try {
    const parsed = JSON.parse(res.bytes.toString("utf8")) as { readonly rules?: unknown };
    if (!Array.isArray(parsed.rules)) return [];
    const rules: ArchitecturalBoundaryRuleV1[] = [];
    for (const item of parsed.rules) {
      if (
        typeof item === "object" &&
        item !== null &&
        typeof (item as ArchitecturalBoundaryRuleV1).id === "string" &&
        typeof (item as ArchitecturalBoundaryRuleV1).from_prefix === "string" &&
        typeof (item as ArchitecturalBoundaryRuleV1).deny_to_prefix === "string"
      ) {
        const typed = item as ArchitecturalBoundaryRuleV1;
        rules.push({
          id: typed.id,
          from_prefix: typed.from_prefix,
          deny_to_prefix: typed.deny_to_prefix,
          ...(typeof typed.reason === "string" ? { reason: typed.reason } : {}),
        });
      }
    }
    return rules;
  } catch {
    return [];
  }
}

export function evaluateArchitecturalBoundariesV1(
  graph: RepoIntelligenceGraphV1,
  rules: readonly ArchitecturalBoundaryRuleV1[],
  onlyFromFiles?: ReadonlySet<string>,
): readonly BoundaryViolationV1[] {
  const violations: BoundaryViolationV1[] = [];
  for (const rule of rules) {
    for (const edge of graph.edges) {
      if (edge.kind !== "import") continue;
      if (onlyFromFiles !== undefined && !onlyFromFiles.has(edge.from_file)) continue;
      if (edge.from_file.startsWith(rule.from_prefix) && edge.to_file.startsWith(rule.deny_to_prefix)) {
        violations.push({
          rule_id: rule.id,
          from_file: edge.from_file,
          to_file: edge.to_file,
          specifier: edge.detail!,
          reason: rule.reason ?? `${rule.from_prefix} must not import ${rule.deny_to_prefix}`,
        });
      }
    }
  }
  return violations;
}

function computeBlastRadiusLevelV1(score: number): BlastRadiusTierV1 {
  if (score > 25) return "CRITICAL";
  if (score > 8) return "HIGH";
  if (score > 2) return "MEDIUM";
  return "LOW";
}

/**
 * Computes transitive reverse-dependency blast radius, impacted tests, public exports,
 * co-change omission warnings, and architectural boundary violations for changed files.
 */
export function analyzeChangeImpactV1(
  graph: RepoIntelligenceGraphV1,
  changedFiles: readonly string[],
  options: {
    readonly maxDepth?: number;
    readonly maxImpacted?: number;
    readonly gitHistory?: GitHistoryIntelV1;
    readonly boundaryRules?: readonly ArchitecturalBoundaryRuleV1[];
  } = {},
): BlastRadiusReportV1 {
  const maxDepth = options.maxDepth ?? 4;
  const maxImpacted = options.maxImpacted ?? 200;
  const normalizedChanged = [...new Set(changedFiles.map((p) => p.replace(/\\/gu, "/")))].sort();
  const changedSet = new Set(normalizedChanged);

  const visited = new Set<string>(normalizedChanged);
  const queue: { readonly path: string; readonly depth: number }[] = normalizedChanged.map((path) => ({ path, depth: 0 }));
  const impactedFiles: string[] = [];

  while (queue.length > 0 && impactedFiles.length < maxImpacted) {
    const cur = queue.shift()!;
    if (cur.depth >= maxDepth) continue;
    for (const dep of graph.reverseDeps.get(cur.path) ?? []) {
      if (visited.has(dep)) continue;
      visited.add(dep);
      impactedFiles.push(dep);
      if (impactedFiles.length >= maxImpacted) break;
      queue.push({ path: dep, depth: cur.depth + 1 });
    }
  }
  impactedFiles.sort();

  const impactedTestsSet = new Set<string>();
  const publicExportsSet = new Set<string>();
  for (const file of [...normalizedChanged, ...impactedFiles]) {
    for (const t of graph.testsBySourceFile.get(file) ?? []) impactedTestsSet.add(t);
    const rec = graph.recordByPath.get(file);
    if (rec !== undefined && changedSet.has(file)) {
      for (const exp of rec.exports) publicExportsSet.add(`${file}#${exp}`);
    }
  }

  const cochangeWarnings: UnmodifiedCoChangeWarningV1[] = [];
  if (options.gitHistory !== undefined) {
    for (const pair of options.gitHistory.cochange_pairs) {
      if (changedSet.has(pair.file_a) && !changedSet.has(pair.file_b)) {
        cochangeWarnings.push({
          changed_file: pair.file_a,
          coupled_file: pair.file_b,
          cochange_count: pair.cochange_count,
          conditional_probability: pair.prob_b_given_a,
        });
      } else if (changedSet.has(pair.file_b) && !changedSet.has(pair.file_a)) {
        cochangeWarnings.push({
          changed_file: pair.file_b,
          coupled_file: pair.file_a,
          cochange_count: pair.cochange_count,
          conditional_probability: pair.prob_a_given_b,
        });
      }
    }
  }

  const boundaryViolations = evaluateArchitecturalBoundariesV1(graph, options.boundaryRules ?? [], changedSet);
  const blastRadius = computeBlastRadiusLevelV1(impactedFiles.length + boundaryViolations.length * 5);

  return {
    changed_files: normalizedChanged,
    blast_radius: blastRadius,
    impacted_files: impactedFiles,
    impacted_tests: [...impactedTestsSet].sort(),
    impacted_public_exports: [...publicExportsSet].sort(),
    unmodified_cochange_warnings: cochangeWarnings,
    boundary_violations: boundaryViolations,
  };
}

function tokenizeIntelTextV1(text: string): string[] {
  const splitCamel = text.replace(/([a-z0-9])([A-Z])/gu, "$1 $2");
  return splitCamel
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((tok) => tok.length >= 2);
}

/**
 * Deterministic local Okapi BM25 lexical/symbol ranking across indexed repository files (zero
 * external vector database required; inspired by Orcel retrieval scoring).
 */
export function scoreFileRelevanceBm25V1(
  graph: RepoIntelligenceGraphV1,
  queryTerms: readonly string[],
  options: { readonly excludeFiles?: ReadonlySet<string>; readonly limit?: number } = {},
): readonly Bm25RankedFileV1[] {
  const limit = Math.max(1, options.limit ?? 10);
  const terms = [...new Set(queryTerms.flatMap((t) => tokenizeIntelTextV1(t)))].sort();
  if (terms.length === 0 || graph.recordByPath.size === 0) return [];

  const docs: { readonly path: string; readonly tf: ReadonlyMap<string, number>; readonly len: number }[] = [];
  const df = new Map<string, number>();
  let totalLen = 0;

  for (const [path, rec] of [...graph.recordByPath.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (options.excludeFiles?.has(path) === true) continue;
    const bag = [
      path,
      ...rec.exports,
      ...rec.symbols.map((s) => s.name),
      ...rec.imports.flatMap((i) => [i.specifier, ...i.names]),
      ...rec.routes.map((r) => `${r.method} ${r.path}`),
      ...rec.schemas.map((s) => `${s.operation} ${s.name}`),
    ];
    const docTokens = bag.flatMap((part) => tokenizeIntelTextV1(part));
    const tf = new Map<string, number>();
    for (const tok of docTokens) tf.set(tok, (tf.get(tok) ?? 0) + 1);
    for (const uniqueTok of tf.keys()) df.set(uniqueTok, (df.get(uniqueTok) ?? 0) + 1);
    docs.push({ path, tf, len: Math.max(1, docTokens.length) });
    totalLen += Math.max(1, docTokens.length);
  }
  if (docs.length === 0) return [];

  const avgdl = totalLen / docs.length;
  const k1 = 1.5;
  const b = 0.75;
  const nDocs = docs.length;
  const scored: Bm25RankedFileV1[] = [];

  for (const doc of docs) {
    let score = 0;
    const matched: string[] = [];
    for (const term of terms) {
      const f = doc.tf.get(term) ?? 0;
      if (f === 0) continue;
      matched.push(term);
      const docFreq = df.get(term) ?? 0;
      const idf = Math.log(1 + (nDocs - docFreq + 0.5) / (docFreq + 0.5));
      const num = f * (k1 + 1);
      const den = f + k1 * (1 - b + (b * doc.len) / avgdl);
      score += idf * (num / den);
    }
    if (score > 0) {
      scored.push({ path: doc.path, score: Number(score.toFixed(4)), matched_terms: matched });
    }
  }

  scored.sort((a, bScore) =>
    bScore.score !== a.score ? bScore.score - a.score : a.path < bScore.path ? -1 : a.path > bScore.path ? 1 : 0,
  );
  return scored.slice(0, limit);
}

/**
 * Computes deterministic topological module clusters across graph dependency edges (connected
 * components refined by directory prefix, inspired by Syag graph clustering).
 */
export function computeModuleClustersV1(graph: RepoIntelligenceGraphV1): readonly ModuleClusterV1[] {
  const allFiles = [...graph.recordByPath.keys()].sort();
  if (allFiles.length === 0) return [];

  const adj = new Map<string, Set<string>>();
  for (const f of allFiles) adj.set(f, new Set<string>());
  for (const edge of graph.edges) {
    if (!adj.has(edge.from_file) || !adj.has(edge.to_file) || edge.from_file === edge.to_file) continue;
    adj.get(edge.from_file)!.add(edge.to_file);
    adj.get(edge.to_file)!.add(edge.from_file);
  }

  const visited = new Set<string>();
  const clusters: ModuleClusterV1[] = [];
  for (const start of allFiles) {
    if (visited.has(start)) continue;
    const component: string[] = [];
    const queue = [start];
    visited.add(start);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      component.push(cur);
      for (const nxt of [...(adj.get(cur) ?? [])].sort()) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    component.sort();
    const memberSet = new Set(component);
    let internalEdges = 0;
    for (const edge of graph.edges) {
      if (memberSet.has(edge.from_file) && memberSet.has(edge.to_file)) internalEdges += 1;
    }
    const dirCounts = new Map<string, number>();
    for (const f of component) {
      const prefix = f.includes("/") ? f.split("/").slice(0, 2).join("/") : ".";
      dirCounts.set(prefix, (dirCounts.get(prefix) ?? 0) + 1);
    }
    const rootPrefix =
      [...dirCounts.entries()].sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] < b[0] ? -1 : 1))[0]?.[0] ?? ".";
    clusters.push({
      cluster_id: `cluster:${clusters.length + 1}`,
      root_prefix: rootPrefix,
      files: component,
      internal_edges: internalEdges,
    });
  }
  return clusters;
}

/**
 * Extracts a bounded, deterministic context slice for changed files containing symbol definitions,
 * callers/callees, environment/config bindings, API/schema touchpoints, BM25 context matches,
 * module clusters, and git hotspot metrics.
 */
export function retrieveReviewContextV1(
  graph: RepoIntelligenceGraphV1,
  changedFiles: readonly string[],
  options: {
    readonly maxBytes?: number;
    readonly gitHistory?: GitHistoryIntelV1;
    readonly boundaryRules?: readonly ArchitecturalBoundaryRuleV1[];
  } = {},
): ReviewContextSliceV1 {
  const maxBytes = options.maxBytes ?? DEFAULT_CONTEXT_BUDGET_BYTES;
  const impact = analyzeChangeImpactV1(graph, changedFiles, {
    ...(options.gitHistory === undefined ? {} : { gitHistory: options.gitHistory }),
    ...(options.boundaryRules === undefined ? {} : { boundaryRules: options.boundaryRules }),
  });

  const defs: { readonly file: string; readonly name: string; readonly kind: SymbolNodeV1["kind"]; readonly line: number; readonly exported: boolean }[] = [];
  const callers: GraphEdgeV1[] = [];
  const callees: GraphEdgeV1[] = [];
  const envBindings: { readonly file: string; readonly env_name: string; readonly line: number }[] = [];
  const apiSchemas: { readonly file: string; readonly kind: "route" | "schema"; readonly label: string; readonly line: number }[] = [];
  const hotspots: FileGitHistoryV1[] = [];

  for (const file of impact.changed_files) {
    const rec = graph.recordByPath.get(file);
    if (rec !== undefined) {
      for (const s of rec.symbols) defs.push({ file, name: s.name, kind: s.kind, line: s.line, exported: s.exported });
      for (const e of rec.env_refs) envBindings.push({ file, env_name: e.name, line: e.line });
      for (const rt of rec.routes) apiSchemas.push({ file, kind: "route", label: `${rt.method} ${rt.path}`, line: rt.line });
      for (const sc of rec.schemas) apiSchemas.push({ file, kind: "schema", label: `${sc.operation}:${sc.name}`, line: sc.line });
    }
    for (const c of graph.callersByTargetFile.get(file) ?? []) callers.push(c);
    for (const c of graph.calleesBySourceFile.get(file) ?? []) callees.push(c);
    const hist = options.gitHistory?.files[file];
    if (hist !== undefined) hotspots.push(hist);
  }

  const changedSet = new Set(impact.changed_files);
  const queryTerms = [
    ...impact.changed_files,
    ...defs.map((d) => d.name),
    ...envBindings.map((e) => e.env_name),
  ];
  const bm25Related = scoreFileRelevanceBm25V1(graph, queryTerms, { excludeFiles: changedSet, limit: 8 });
  const moduleClusters = computeModuleClustersV1(graph).filter((c) => c.files.some((f) => changedSet.has(f)));

  const mutableImpact: Record<string, unknown> = {
    ...impact,
  };
  const mutableSlice: Record<string, unknown> = {
    changed_files: impact.changed_files,
    blast_radius: mutableImpact,
    symbol_definitions: defs,
    callers,
    callees,
    env_and_config_bindings: envBindings,
    api_and_schema_touchpoints: apiSchemas,
    git_hotspots: hotspots,
    bm25_related_files: bm25Related,
    module_clusters: moduleClusters,
    estimated_bytes: 0,
    truncated: false,
  };

  let serializedBytes = Buffer.byteLength(JSON.stringify(mutableSlice), "utf8");
  const truncated = serializedBytes > maxBytes;
  if (truncated) {
    mutableSlice.truncated = true;
    const shrinkArrays = (target: Record<string, unknown>, keys: readonly string[]): void => {
      for (const key of keys) {
        while (serializedBytes > maxBytes && (target[key] as readonly unknown[]).length > 0) {
          const arr = target[key] as readonly unknown[];
          target[key] = arr.slice(0, arr.length === 1 ? 0 : Math.floor(arr.length / 2));
          serializedBytes = Buffer.byteLength(JSON.stringify(mutableSlice), "utf8");
        }
      }
    };
    shrinkArrays(mutableSlice, [
      "bm25_related_files",
      "module_clusters",
      "symbol_definitions",
      "callers",
      "callees",
      "env_and_config_bindings",
      "api_and_schema_touchpoints",
      "git_hotspots",
    ]);
    shrinkArrays(mutableImpact, [
      "impacted_public_exports",
      "impacted_tests",
      "unmodified_cochange_warnings",
      "boundary_violations",
      "impacted_files",
      "changed_files",
    ]);
    shrinkArrays(mutableSlice, ["changed_files"]);
  }

  return {
    ...(mutableSlice as unknown as ReviewContextSliceV1),
    estimated_bytes: serializedBytes,
    truncated,
  };
}
