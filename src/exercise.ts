import type { LcovBranchPoint, LcovLinePoint } from "./coverage/lcov.js";
import type { GitChangedFile } from "./git.js";
import type { ExerciseRecordV1, ExerciseV1 } from "./receipt/model.js";

const JS_TS_SOURCE = /\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx)$/u;
const TYPESCRIPT_SOURCE = /\.(?:ts|mts|cts|tsx)$/iu;
const TYPESCRIPT_DECLARATION_SOURCE = /\.d\.(?:ts|mts|cts)$/u;
const DOCS_SURFACE = /(?:^|\/)docs\//u;
const DEFAULT_JS_TEST_SURFACE =
  /(?:^|\/)(?:__tests__\/.*\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx)|[^/]+\.(?:test|spec)\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx))$/u;
const VITEST_CONFIG_NAME = /^vitest\.config\.(?:js|mjs|cjs|ts|mts|cts)$/u;
const JEST_CONFIG_NAME = /^jest\.config\.(?:js|mjs|cjs|ts|json)$/u;
const COVERAGE_SOURCE_MAPPING_UNRESOLVED = "coverage_source_mapping_unresolved" as const;
const COVERAGE_IGNORE_HINT_IN_FILE = "coverage_ignore_hint_in_file" as const;
const CHANGED_SOURCE_UNREADABLE = "changed_source_unreadable" as const;
/** Comments that make V8, c8, Istanbul, or Node's runner leave lines out of coverage. */
const COVERAGE_IGNORE_HINT = /\b(?:v8|c8|istanbul)\s+ignore\b|\bnode:coverage\s+(?:ignore|disable)\b/u;

export function hasCoverageIgnoreHint(text: string): boolean {
  return COVERAGE_IGNORE_HINT.test(text);
}

/** Reads a changed file's current text, or null when it can't be read. */
export type ChangedSourceReader = (path: string) => string | null;
const BRANCH_EVIDENCE_UNRESOLVED = "changed branch evidence is unresolved" as const;

function compareStrings(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function basename(path: string): string {
  const index = path.lastIndexOf("/");
  return index < 0 ? path : path.slice(index + 1);
}

function isRunnerConfig(path: string): boolean {
  const name = basename(path);
  return VITEST_CONFIG_NAME.test(name) || JEST_CONFIG_NAME.test(name);
}

function stripTsCommentsAndStrings(source: string): { code: string; hasRuntimeLiteralOrSyntax: boolean } | null {
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1] ?? "";
    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += "\n";
      }
      i += 1;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        out += " ";
        i += 2;
      } else {
        if (ch === "\n") out += "\n";
        i += 1;
      }
      continue;
    }
    if (inSingle || inDouble || inTemplate) {
      out += ch;
      if (ch === "\\") {
        out += next;
        i += 2;
        continue;
      }
      if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      else if (inTemplate && ch === "`") inTemplate = false;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 2;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    else if (ch === "`") inTemplate = true;
    out += ch;
    i += 1;
  }
  if (inSingle || inDouble || inTemplate || inBlockComment) return null;
  return { code: out, hasRuntimeLiteralOrSyntax: false };
}

function skipBalancedBlock(code: string, startIndex: number, openChar: string, closeChar: string): number {
  let depth = 0;
  let i = startIndex;
  let quote: string | null = null;
  while (i < code.length) {
    const ch = code[i]!;
    if (quote !== null) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
    i += 1;
  }
  return -1;
}

function skipTypeStatementTail(code: string, startIndex: number): number {
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let angleDepth = 0;
  let i = startIndex;
  let quote: string | null = null;
  while (i < code.length) {
    const ch = code[i]!;
    if (quote !== null) {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      i += 1;
      continue;
    }
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") {
      braceDepth -= 1;
      if (braceDepth < 0) return -1;
      if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && angleDepth === 0) {
        const rest = code.slice(i + 1).trimStart();
        if (rest.startsWith(";")) return code.indexOf(";", i + 1) + 1;
      }
    } else if (ch === "(") parenDepth += 1;
    else if (ch === ")") parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === "[") bracketDepth += 1;
    else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === "<") angleDepth += 1;
    else if (ch === ">" && code[i - 1] !== "=") angleDepth = Math.max(0, angleDepth - 1);
    else if (ch === ";" && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && angleDepth === 0) {
      return i + 1;
    } else if (ch === "\n" && braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && angleDepth === 0) {
      const lookahead = code.slice(i + 1).replace(/^[ \t]+/u, "");
      if (/^(?:export|import|interface|type|declare|const|let|var|function|async|class|enum|namespace)\b/u.test(lookahead)) {
        return i + 1;
      }
    }
    i += 1;
  }
  return braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 ? code.length : -1;
}

export function isTypeOnlyTypeScriptSource(path: string, text: string): boolean {
  if (!TYPESCRIPT_SOURCE.test(path)) return false;
  const stripped = stripTsCommentsAndStrings(text);
  if (stripped === null) return false;
  const code = stripped.code;
  let i = 0;
  while (i < code.length) {
    while (i < code.length && /[\s;]/u.test(code[i]!)) i += 1;
    if (i >= code.length) return true;

    const rest = code.slice(i);
    if (/^export\b/u.test(rest)) {
      const afterExport = rest.slice("export".length).trimStart();
      if (/^type\b/u.test(afterExport) || /^interface\b/u.test(afterExport) || /^declare\b/u.test(afterExport)) {
        const nextIdx = skipTypeStatementTail(code, i);
        if (nextIdx < 0) return false;
        i = nextIdx;
        continue;
      }
      if (afterExport.startsWith("{")) {
        const braceStart = code.indexOf("{", i);
        const braceEnd = skipBalancedBlock(code, braceStart, "{", "}");
        if (braceEnd < 0) return false;
        const inner = code.slice(braceStart + 1, braceEnd - 1).trim();
        const allTypeItems = inner === "" || inner.split(",").every((item) => {
          const trimmed = item.trim();
          return trimmed === "" || /^type\s+[A-Za-z_$]/u.test(trimmed);
        });
        if (!allTypeItems) return false;
        const nextIdx = skipTypeStatementTail(code, braceEnd);
        if (nextIdx < 0) return false;
        i = nextIdx;
        continue;
      }
      return false;
    }

    if (/^import\b/u.test(rest)) {
      const afterImport = rest.slice("import".length).trimStart();
      if (/^type\b/u.test(afterImport)) {
        const nextIdx = skipTypeStatementTail(code, i);
        if (nextIdx < 0) return false;
        i = nextIdx;
        continue;
      }
      if (afterImport.startsWith("{")) {
        const braceStart = code.indexOf("{", i);
        const braceEnd = skipBalancedBlock(code, braceStart, "{", "}");
        if (braceEnd < 0) return false;
        const inner = code.slice(braceStart + 1, braceEnd - 1).trim();
        const allTypeItems = inner !== "" && inner.split(",").every((item) => {
          const trimmed = item.trim();
          return trimmed === "" || /^type\s+[A-Za-z_$]/u.test(trimmed);
        });
        if (!allTypeItems) return false;
        const nextIdx = skipTypeStatementTail(code, braceEnd);
        if (nextIdx < 0) return false;
        i = nextIdx;
        continue;
      }
      return false;
    }

    if (/^(?:interface|type|declare)\b/u.test(rest)) {
      const kw = /^(?:interface|type|declare)/u.exec(rest)![0];
      const afterKw = rest.slice(kw.length).trimStart();
      if (kw === "type" && !/^[A-Za-z_$]/u.test(afterKw)) return false;
      if (kw === "interface" && !/^[A-Za-z_$]/u.test(afterKw)) return false;
      const nextIdx = skipTypeStatementTail(code, i);
      if (nextIdx < 0) return false;
      i = nextIdx;
      continue;
    }

    return false;
  }
  return true;
}

function isChangedProductionSource(file: GitChangedFile): boolean {
  return (
    file.change_kind !== "deleted" &&
    file.line_semantics === "text" &&
    JS_TS_SOURCE.test(file.path) &&
    !TYPESCRIPT_DECLARATION_SOURCE.test(file.path) &&
    !DOCS_SURFACE.test(file.path) &&
    !DEFAULT_JS_TEST_SURFACE.test(file.path) &&
    !isRunnerConfig(file.path)
  );
}

function lineInRanges(line: number, ranges: readonly (readonly [number, number])[]): boolean {
  return ranges.some(([start, end]) => start <= line && line <= end);
}

function unresolvedRecords(
  file: GitChangedFile,
  sourceTaskId: string,
  reason: string = COVERAGE_SOURCE_MAPPING_UNRESOLVED,
  skipLines: ReadonlySet<number> = new Set(),
): ExerciseRecordV1[] {
  const records: ExerciseRecordV1[] = [];
  for (const [start, end] of file.changed_new_line_ranges) {
    for (let line = start; line <= end; line += 1) {
      if (skipLines.has(line)) continue;
      records.push({
        path: file.path,
        line,
        state: "UNRESOLVED",
        execution_count: null,
        source_task_ids: [sourceTaskId],
        reason,
      });
    }
  }
  return records;
}

export interface BranchExerciseRecord {
  readonly path: string;
  readonly line: number;
  readonly block_id: string;
  readonly branch_id: string;
  readonly taken: number | null;
  readonly state: "EXERCISED" | "NOT_EXERCISED" | "UNRESOLVED";
  readonly reason?: string;
}

export interface BranchExercise {
  readonly exercised_branches: number;
  readonly not_exercised_branches: number;
  readonly unresolved_branches: number;
  readonly changed_files_with_zero_exercised_branches: number;
  readonly branch_records: readonly BranchExerciseRecord[];
}

function branchRecordState(state: LcovBranchPoint["state"]): BranchExerciseRecord["state"] {
  switch (state) {
    case "BRANCH_EXERCISED":
      return "EXERCISED";
    case "BRANCH_NOT_EXERCISED":
      return "NOT_EXERCISED";
    case "BRANCH_UNRESOLVED":
      return "UNRESOLVED";
  }
}

function buildChangedRangeMap(
  changedFiles: readonly GitChangedFile[],
): Map<string, readonly (readonly [number, number])[]> {
  const rangesByPath = new Map<string, readonly (readonly [number, number])[]>();
  for (const file of changedFiles) {
    if (
      file.change_kind === "deleted" ||
      file.line_semantics !== "text" ||
      file.changed_new_line_ranges.length === 0
    ) {
      continue;
    }
    const sorted = [...file.changed_new_line_ranges].sort(([aStart], [bStart]) => aStart - bStart);
    rangesByPath.set(file.path, sorted);
  }
  return rangesByPath;
}

function buildBranchExercise(
  changedFiles: readonly GitChangedFile[],
  branchPoints: readonly LcovBranchPoint[],
  sourceTaskId: string,
): BranchExercise {
  void sourceTaskId;

  const pointsByPath = new Map<string, LcovBranchPoint[]>();
  for (const point of branchPoints) {
    const points = pointsByPath.get(point.path) ?? [];
    points.push(point);
    pointsByPath.set(point.path, points);
  }

  const changedRanges = buildChangedRangeMap(changedFiles);
  const records: BranchExerciseRecord[] = [];
  for (const file of changedFiles) {
    const ranges = changedRanges.get(file.path);
    if (ranges === undefined || ranges.length === 0) continue;

    const points = pointsByPath.get(file.path);
    if (points === undefined || points.length === 0) continue;

    for (const point of points) {
      if (!lineInRanges(point.line, ranges)) continue;
      const state = branchRecordState(point.state);
      const reason = state === "UNRESOLVED" ? (point.reason ?? BRANCH_EVIDENCE_UNRESOLVED) : undefined;
      records.push({
        path: point.path,
        line: point.line,
        block_id: point.block_id,
        branch_id: point.branch_id,
        taken: point.taken,
        state,
        ...(reason === undefined ? {} : { reason }),
      });
    }
  }

  records.sort(
    (left, right) =>
      compareStrings(left.path, right.path) ||
      left.line - right.line ||
      compareStrings(left.block_id, right.block_id) ||
      compareStrings(left.branch_id, right.branch_id),
  );

  const exercisedBranches = records.filter(({ state }) => state === "EXERCISED").length;
  const notExercisedBranches = records.filter(({ state }) => state === "NOT_EXERCISED").length;
  const unresolvedBranches = records.filter(({ state }) => state === "UNRESOLVED").length;
  const recordsByPath = new Map<string, BranchExerciseRecord[]>(
    [...changedRanges.keys()].map((path) => [path, []] as const),
  );
  for (const record of records) {
    const pathRecords = recordsByPath.get(record.path) ?? [];
    pathRecords.push(record);
    recordsByPath.set(record.path, pathRecords);
  }
  const changedFilesWithZeroExercisedBranches = [...recordsByPath.values()]
    .filter((pathRecords) => !pathRecords.some(({ state }) => state === "EXERCISED"))
    .length;

  return {
    exercised_branches: exercisedBranches,
    not_exercised_branches: notExercisedBranches,
    unresolved_branches: unresolvedBranches,
    changed_files_with_zero_exercised_branches: changedFilesWithZeroExercisedBranches,
    branch_records: records,
  };
}

/**
 * Intersects normalized current-run LCOV with changed new-line ranges.
 *
 * LCOV DA points remain the exclusive source for line-level exercise records.
 * T102 adds normalized BRDA observations as an independent internal dimension;
 * receipt-facing branch publication remains reserved for T103.
 *
 * A changed line with no DA point leaves no record, because blank lines,
 * comments, and statement continuations have none. A coverage-ignore comment
 * also removes DA points, so with `readSource`, every changed line without one
 * in a changed source file that holds such a comment, or can't be read, is
 * UNRESOLVED instead.
 */
export function buildChangedLineExercise(
  changedFiles: readonly GitChangedFile[],
  coveragePoints: readonly LcovLinePoint[],
  sourceTaskId: string,
  branchPoints?: readonly LcovBranchPoint[],
  readSource?: ChangedSourceReader,
  readUncoveredTypeCheck?: ChangedSourceReader,
): ExerciseV1 & BranchExercise {
  const pointsByPath = new Map<string, LcovLinePoint[]>();
  for (const point of coveragePoints) {
    const points = pointsByPath.get(point.path) ?? [];
    points.push(point);
    pointsByPath.set(point.path, points);
  }

  const records: ExerciseRecordV1[] = [];
  for (const file of changedFiles) {
    if (
      file.change_kind === "deleted" ||
      file.line_semantics !== "text" ||
      file.changed_new_line_ranges.length === 0
    ) {
      continue;
    }

    const points = pointsByPath.get(file.path);
    if (points === undefined || points.length === 0) {
      if (isChangedProductionSource(file)) {
        const text = readUncoveredTypeCheck?.(file.path) ?? null;
        if (text === null || !isTypeOnlyTypeScriptSource(file.path, text)) {
          records.push(...unresolvedRecords(file, sourceTaskId));
        }
      }
      continue;
    }

    for (const point of points) {
      if (!lineInRanges(point.line, file.changed_new_line_ranges)) continue;
      records.push({
        path: file.path,
        line: point.line,
        state: point.count > 0 ? "EXERCISED" : "NOT_EXERCISED",
        execution_count: point.count,
        source_task_ids: [sourceTaskId],
      });
    }

    if (readSource !== undefined && isChangedProductionSource(file)) {
      const text = readSource(file.path);
      if (text === null || hasCoverageIgnoreHint(text)) {
        const reason = text === null ? CHANGED_SOURCE_UNREADABLE : COVERAGE_IGNORE_HINT_IN_FILE;
        const linesWithPoints = new Set(points.map(({ line }) => line));
        records.push(...unresolvedRecords(file, sourceTaskId, reason, linesWithPoints));
      }
    }
  }

  records.sort((left, right) => compareStrings(left.path, right.path) || left.line - right.line);

  const exercisedLines = records.filter(({ state }) => state === "EXERCISED").length;
  const notExercisedLines = records.filter(({ state }) => state === "NOT_EXERCISED").length;
  const unresolvedLines = records.filter(({ state }) => state === "UNRESOLVED").length;
  const recordsByPath = new Map<string, ExerciseRecordV1[]>();
  for (const record of records) {
    const pathRecords = recordsByPath.get(record.path) ?? [];
    pathRecords.push(record);
    recordsByPath.set(record.path, pathRecords);
  }
  const changedFilesWithZeroExercisedLines = [...recordsByPath.values()]
    .filter((pathRecords) => !pathRecords.some(({ state }) => state === "EXERCISED"))
    .length;

  const branchExercise = branchPoints === undefined
    ? {
        exercised_branches: 0,
        not_exercised_branches: 0,
        unresolved_branches: 0,
        changed_files_with_zero_exercised_branches: 0,
        branch_records: [],
      } satisfies BranchExercise
    : buildBranchExercise(changedFiles, branchPoints, sourceTaskId);

  return {
    changed_executable_lines: records.length,
    exercised_lines: exercisedLines,
    not_exercised_lines: notExercisedLines,
    unresolved_lines: unresolvedLines,
    changed_files_with_zero_exercised_lines: changedFilesWithZeroExercisedLines,
    records,
    ...branchExercise,
  };
}
