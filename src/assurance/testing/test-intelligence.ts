import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, extname, isAbsolute, join } from "node:path";

import { analyzeChangeImpactV1, type RepoIntelligenceGraphV1 } from "../../intelligence/graph-engine.js";
import { isTestFilePathV1 } from "../../intelligence/parsers.js";
import { runProcess } from "../../process.js";
import { escapeTerminalText } from "../../terminal-text.js";
import type { DeterministicReviewFindingV2, ReviewChangedLineRangeV2 } from "../review/deterministic-review.js";

export interface ImpactedTestSelectionV1 {
  readonly impacted_tests: readonly string[];
  readonly changed_test_files: readonly string[];
  readonly untested_changed_files: readonly string[];
  readonly findings: readonly DeterministicReviewFindingV2[];
}

export type MutationOperatorKindV1 =
  | "return_bool"
  | "strict_equality"
  | "logical_op"
  | "relational_bound";

export interface DiffMutantSpecV1 {
  readonly mutant_id: string;
  readonly path: string;
  readonly line: number;
  readonly operator: MutationOperatorKindV1;
  readonly original_line: string;
  readonly mutated_line: string;
  readonly mutated_source: string;
}

export type MutantStatusV1 = "KILLED" | "SURVIVED" | "TIMED_OUT" | "ERROR";

export interface DiffMutantOutcomeV1 {
  readonly mutant_id: string;
  readonly path: string;
  readonly line: number;
  readonly operator: MutationOperatorKindV1;
  readonly status: MutantStatusV1;
  readonly detail: string;
}

export interface MutationExecRequestV1 {
  readonly tempRoot: string;
  readonly mutant: DiffMutantSpecV1;
  readonly command: string;
  readonly args: readonly string[];
  readonly timeoutMs: number;
}

export interface MutationExecResultV1 {
  readonly exitCode: number | null;
  readonly timedOut?: boolean;
  readonly detail?: string;
}

export interface DiffMutationProbeInputV1 {
  readonly repositoryRoot?: string;
  readonly files?: ReadonlyMap<string, string>;
  readonly mutants: readonly DiffMutantSpecV1[];
  readonly testCommand?: string;
  readonly testArgs?: readonly string[];
  readonly timeoutMs?: number;
  readonly maxOutputBytes?: number;
  readonly maxCopyFiles?: number;
  readonly maxCopyBytes?: number;
  readonly testRunner?: (req: MutationExecRequestV1) => Promise<MutationExecResultV1> | MutationExecResultV1;
}

export interface DiffMutationProbeReportV1 {
  readonly schema_version: 1;
  readonly kind: "diff_mutation_probe";
  readonly results: readonly DiffMutantOutcomeV1[];
  readonly killed: number;
  readonly survived: number;
  readonly timed_out: number;
  readonly errors: number;
  readonly mutation_score: number;
}

const CODE_FILE_EXT_RE = /\.(?:[cm]?[jt]sx?|py|rs|go|java)$/iu;
const SKIP_WALK_DIRS = new Set([".git", ".ascout", "node_modules", "dist", "coverage", "vendor"]);
const MAX_COPY_FILES = 2000;
const MAX_COPY_BYTES = 8 * 1024 * 1024;
const DEFAULT_MUTATION_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_OUTPUT_BYTES = 512 * 1024;

function compareUtf8(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function isSafeRepoRelativePath(relPath: string): boolean {
  const norm = relPath.replace(/\\/gu, "/");
  if (norm.length === 0 || norm.includes("\0")) return false;
  if (norm.startsWith("/") || isAbsolute(norm) || /^[A-Za-z]:/u.test(norm)) return false;
  const segments = norm.split("/");
  return segments.every((s) => s.length > 0 && s !== "." && s !== "..");
}

function assertSafeTempTarget(root: string, relPath: string): string {
  if (!isSafeRepoRelativePath(relPath)) {
    throw new TypeError(`Unsafe relative mutant path rejected: '${escapeTerminalText(relPath)}'`);
  }
  return join(root, ...relPath.replace(/\\/gu, "/").split("/"));
}

/**
 * Selects impacted tests from the Wave B repository intelligence graph for changed files and
 * emits deterministic `REV019` (`untested_changed_logic`) findings when changed source files lack
 * corresponding changed or graph-linked test coverage.
 */
export function selectImpactedTestsV1(
  graph: RepoIntelligenceGraphV1,
  changedFiles: readonly string[],
): ImpactedTestSelectionV1 {
  const normalizedChanged = [...new Set(changedFiles.map((p) => p.replace(/\\/gu, "/")))].sort(compareUtf8);
  const impact = analyzeChangeImpactV1(graph, normalizedChanged);
  const changedTests = normalizedChanged.filter((p) => isTestFilePathV1(p));
  const changedCode = normalizedChanged.filter((p) => !isTestFilePathV1(p) && CODE_FILE_EXT_RE.test(extname(p)));

  const linkedTargets = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.kind === "test") {
      linkedTargets.add(edge.to_file.replace(/\\/gu, "/"));
    }
  }

  const untestedChanged: string[] = [];
  const findings: DeterministicReviewFindingV2[] = [];
  for (const codeFile of changedCode) {
    if (changedTests.length === 0 && !linkedTargets.has(codeFile)) {
      untestedChanged.push(codeFile);
      const id = `rev_${createHash("sha256").update(`REV019\0${codeFile}\x001`, "utf8").digest("hex").slice(0, 12)}`;
      findings.push({
        finding_id: id,
        rule_id: "REV019",
        severity: "medium",
        validation_status: "LIKELY",
        path: codeFile,
        line: 1,
        message: "Changed logic file has no updated test file and no test-graph dependents.",
        evidence_excerpt: codeFile,
        remediation: `Add or update targeted tests covering changes in '${codeFile}'.`,
      });
    }
  }

  return {
    impacted_tests: [...impact.impacted_tests].sort(compareUtf8),
    changed_test_files: changedTests,
    untested_changed_files: untestedChanged,
    findings,
  };
}

interface MutationRuleSpec {
  readonly operator: MutationOperatorKindV1;
  readonly re: RegExp;
  readonly replace: (match: string) => string;
}

const MUTATION_RULES: readonly MutationRuleSpec[] = [
  {
    operator: "return_bool",
    re: /\breturn\s+(true|false)\b/u,
    replace: (m) => (m.endsWith("true") ? "return false" : "return true"),
  },
  {
    operator: "strict_equality",
    re: /(===|!==)/u,
    replace: (m) => (m === "===" ? "!==" : "==="),
  },
  {
    operator: "logical_op",
    re: /(&&|\|\|)/u,
    replace: (m) => (m === "&&" ? "||" : "&&"),
  },
  {
    operator: "relational_bound",
    re: /(<=|>=|(?<!=)<(?!>)|(?<![=-])>)/u,
    replace: (m) => {
      if (m === "<=") return "<";
      if (m === ">=") return ">";
      if (m === "<") return "<=";
      return ">=";
    },
  },
];

/**
 * Generates deterministic syntactic mutations strictly scoped to changed non-comment lines within
 * a single source file, bounded by `maxMutants`.
 */
export function generateDiffMutationsV1(
  filePath: string,
  source: string,
  changedLineRanges: readonly ReviewChangedLineRangeV2[],
  maxMutants = 12,
): readonly DiffMutantSpecV1[] {
  const normPath = filePath.replace(/\\/gu, "/");
  const lines = source.split("\n");
  const changedLines = new Set<number>();
  if (changedLineRanges.length === 0) {
    for (let i = 1; i <= lines.length; i += 1) {
      changedLines.add(i);
    }
  } else {
    for (const r of changedLineRanges) {
      const start = Math.max(1, r.start_line);
      const end = Math.min(lines.length, r.end_line);
      for (let i = start; i <= end; i += 1) {
        changedLines.add(i);
      }
    }
  }

  const out: DiffMutantSpecV1[] = [];
  const lineNumbers = [...changedLines].sort((a, b) => a - b);
  for (const lineNo of lineNumbers) {
    if (out.length >= maxMutants) break;
    const rawLine = lines[lineNo - 1]!;
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*") || trimmed.startsWith("*")) {
      continue;
    }
    for (const rule of MUTATION_RULES) {
      if (out.length >= maxMutants) break;
      const match = rule.re.exec(rawLine);
      if (match === null) continue;
      const mutatedLine = rawLine.replace(rule.re, (m) => rule.replace(m));
      const nextLines = [...lines];
      nextLines[lineNo - 1] = mutatedLine;
      const mutantId = createHash("sha256")
        .update(`${normPath}\0${lineNo}\0${rule.operator}\0${mutatedLine}`, "utf8")
        .digest("hex")
        .slice(0, 16);
      out.push({
        mutant_id: `mut_${mutantId}`,
        path: normPath,
        line: lineNo,
        operator: rule.operator,
        original_line: rawLine,
        mutated_line: mutatedLine,
        mutated_source: nextLines.join("\n"),
      });
    }
  }

  return out;
}

function copySafeTreeToTemp(srcRoot: string, dstRoot: string, maxFiles: number, maxBytes: number): void {
  const stats = { files: 0, bytes: 0 };
  const walk = (srcDir: string, dstDir: string): void => {
    const entries = readdirSync(srcDir).sort(compareUtf8);
    for (const name of entries) {
      if (SKIP_WALK_DIRS.has(name)) continue;
      if (stats.files >= maxFiles) return;
      const srcPath = join(srcDir, name);
      const st = lstatSync(srcPath);
      if (st.isSymbolicLink()) continue;
      const dstPath = join(dstDir, name);
      if (st.isDirectory()) {
        mkdirSync(dstPath, { recursive: true });
        walk(srcPath, dstPath);
      } else if (st.isFile()) {
        if (stats.bytes + st.size > maxBytes) continue;
        stats.files += 1;
        stats.bytes += st.size;
        writeFileSync(dstPath, readFileSync(srcPath));
      }
    }
  };
  walk(srcRoot, dstRoot);
}

async function defaultMutationRunner(
  req: MutationExecRequestV1,
  maxOutputBytes: number,
): Promise<MutationExecResultV1> {
  const res = await runProcess({
    file: req.command,
    argv: req.args,
    cwd: req.tempRoot,
    timeout_ms: req.timeoutMs,
    termination_grace_ms: 1000,
    capture_cap_bytes: maxOutputBytes,
    stop_on_capture_limit: true,
    resolve_bare_file_outside: req.tempRoot,
  });
  return {
    exitCode: res.exit_code,
    timedOut: res.timed_out || res.outcome === "timed_out",
    ...(res.error === undefined ? {} : { detail: res.error.message }),
  };
}

/**
 * Executes generated diff-scoped mutations strictly inside an isolated temporary directory copy,
 * leaving `repositoryRoot` unmodified and cleaning up the temporary directory in `finally`.
 */
export async function runIsolatedDiffMutationProbeV1(
  input: DiffMutationProbeInputV1,
): Promise<DiffMutationProbeReportV1> {
  const tempRoot = mkdtempSync(join(tmpdir(), "ascout-mutate-"));
  const timeoutMs = input.timeoutMs ?? DEFAULT_MUTATION_TIMEOUT_MS;
  const maxOutputBytes = input.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
  const testCommand = input.testCommand ?? "npm";
  const testArgs = input.testArgs ?? ["test"];
  const runner = input.testRunner ?? ((req: MutationExecRequestV1) => defaultMutationRunner(req, maxOutputBytes));

  try {
    if (input.files !== undefined) {
      const sortedEntries = [...input.files.entries()].sort((a, b) => compareUtf8(a[0], b[0]));
      for (const [relPath, content] of sortedEntries) {
        const dest = assertSafeTempTarget(tempRoot, relPath);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, content, "utf8");
      }
    } else if (input.repositoryRoot !== undefined) {
      copySafeTreeToTemp(
        input.repositoryRoot,
        tempRoot,
        input.maxCopyFiles ?? MAX_COPY_FILES,
        input.maxCopyBytes ?? MAX_COPY_BYTES,
      );
    }

    const results: DiffMutantOutcomeV1[] = [];
    let killed = 0;
    let survived = 0;
    let timedOut = 0;
    let errors = 0;

    for (const mutant of input.mutants) {
      const targetFile = assertSafeTempTarget(tempRoot, mutant.path);
      let priorContent: Buffer | null = null;
      try {
        priorContent = readFileSync(targetFile);
      } catch {
        results.push({
          mutant_id: mutant.mutant_id,
          path: mutant.path,
          line: mutant.line,
          operator: mutant.operator,
          status: "ERROR",
          detail: "Mutant target file was not present in isolated temp workspace.",
        });
        errors += 1;
        continue;
      }

      mkdirSync(dirname(targetFile), { recursive: true });
      writeFileSync(targetFile, mutant.mutated_source, "utf8");
      try {
        const execRes = await runner({
          tempRoot,
          mutant,
          command: testCommand,
          args: testArgs,
          timeoutMs,
        });
        if (execRes.timedOut === true) {
          timedOut += 1;
          results.push({
            mutant_id: mutant.mutant_id,
            path: mutant.path,
            line: mutant.line,
            operator: mutant.operator,
            status: "TIMED_OUT",
            detail: execRes.detail ?? "Mutation test run timed out.",
          });
        } else if (execRes.exitCode === 0) {
          survived += 1;
          results.push({
            mutant_id: mutant.mutant_id,
            path: mutant.path,
            line: mutant.line,
            operator: mutant.operator,
            status: "SURVIVED",
            detail: execRes.detail ?? "Tests passed under mutant (mutant survived).",
          });
        } else if (execRes.exitCode !== null) {
          killed += 1;
          results.push({
            mutant_id: mutant.mutant_id,
            path: mutant.path,
            line: mutant.line,
            operator: mutant.operator,
            status: "KILLED",
            detail: execRes.detail ?? `Tests exited with code ${execRes.exitCode} (mutant killed).`,
          });
        } else {
          errors += 1;
          results.push({
            mutant_id: mutant.mutant_id,
            path: mutant.path,
            line: mutant.line,
            operator: mutant.operator,
            status: "ERROR",
            detail: execRes.detail ?? "Mutation test runner returned null exit code.",
          });
        }
      } finally {
        writeFileSync(targetFile, priorContent);
      }
    }

    const totalScoreDenom = killed + survived + timedOut;
    let mutationScore = 1;
    if (totalScoreDenom > 0) {
      mutationScore = Number(((killed + timedOut) / totalScoreDenom).toFixed(4));
    } else if (errors > 0) {
      mutationScore = 0;
    }

    return {
      schema_version: 1,
      kind: "diff_mutation_probe",
      results,
      killed,
      survived,
      timed_out: timedOut,
      errors,
      mutation_score: mutationScore,
    };
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}
