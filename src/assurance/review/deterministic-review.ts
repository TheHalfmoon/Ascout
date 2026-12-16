import { createHash } from "node:crypto";
import { basename, extname } from "node:path";

import { classifyFindingTaxonomyV1, type FindingTaxonomyV1 } from "./verification-engine.js";

export type { FindingTaxonomyV1 };

import { analyzeCfgAndTaintV1 } from "../ast/cfg-taint.js";
import { findMultiLangIssuesV1, isSupportedMultiLangFileV1 } from "../ast/multi-lang-rules.js";

import {
  extractRustTestLineRangesV1,
  findGateSuppressionIssuesV1,
  findHardcodedBenchmarkIssuesV1,
  findHiddenBidiAndPromptInjectionIssuesV1,
  findJsTsTestIssuesV1,
  findProductionStubIssuesV1,
  findPythonTestIssuesV1,
  findRustTestIssuesV1,
  isLineInRangesV1,
} from "../ast/structural-parser.js";
import { ASCOUT_PACKAGE_VERSION } from "../../version.js";
import { escapeTerminalText } from "../../terminal-text.js";

export const ASCOUT_REVIEW_ENGINE_ID = "engine:ascout-review-core" as const;
export const DETERMINISTIC_REVIEW_SCHEMA_VERSION = 2 as const;
export const REVIEW_MAX_FILE_BYTES = 512 * 1024;
export const REVIEW_MAX_FILES = 500;
export const REVIEW_WORKING_TREE_SCOPE_STATEMENT =
  "committed changes and ignored files were not considered";

export const SUPPORTED_REVIEW_EXTENSIONS = new Set<string>([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".rs",
  ".go",
  ".java",
  ".sql",
  ".c",
  ".cc",
  ".cpp",
  ".h",
  ".hpp",
  ".cs",
  ".yaml",
  ".yml",
  ".tf",
  ".dockerfile",
  ".json",
  ".sh",
]);

export function isSupportedReviewPathV2(filePath: string): boolean {
  return SUPPORTED_REVIEW_EXTENSIONS.has(extname(filePath).toLowerCase()) || /^dockerfile(?:\..+)?$/iu.test(basename(filePath));
}

const JS_TS_EXTENSIONS = new Set<string>([".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]);

export type ReviewScopeKindV2 = "working_tree_vs_head" | "staged_vs_head" | "commit" | "range";
export type ReviewFindingSeverityV2 = "high" | "medium" | "low";
export type ReviewValidationStatusV2 = "VERIFIED" | "LIKELY" | "ADVISORY";

export interface ReviewChangedLineRangeV2 {
  readonly start_line: number;
  readonly end_line: number;
}

export interface DeterministicReviewFileInputV2 {
  readonly path: string;
  readonly change_kind: string;
  readonly previous_path?: string;
  readonly staged_only?: boolean;
  readonly line_semantics: "text" | "binary_or_non_line";
  readonly changed_new_line_ranges: readonly ReviewChangedLineRangeV2[];
  readonly content: string | null;
  readonly base_content?: string | null;
}

export interface DeterministicReviewFindingV2 {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly severity: ReviewFindingSeverityV2;
  readonly validation_status: ReviewValidationStatusV2;
  readonly path: string;
  readonly line: number;
  readonly message: string;
  readonly evidence_excerpt: string;
  readonly remediation: string;
  readonly taxonomy?: FindingTaxonomyV1;
  readonly blocking?: boolean;
}

export interface DeterministicReviewReportV2 {
  readonly schema_version: typeof DETERMINISTIC_REVIEW_SCHEMA_VERSION;
  readonly kind: "deterministic_review";
  readonly target_id: string;
  readonly head_sha: string;
  readonly engine: Readonly<{
    id: typeof ASCOUT_REVIEW_ENGINE_ID;
    version: string;
    mode: "deterministic";
    executed: true;
  }>;
  readonly comparison: Readonly<{
    kind: ReviewScopeKindV2;
    base_ref: string;
    head_ref: string | null;
  }>;
  readonly considered: "working_tree_and_index_only" | "staged_index_only" | "committed_diff_scope";
  readonly outcome: "COMPLETE" | "FINDINGS" | "INCOMPLETE";
  readonly exit_code: 0 | 1 | 4;
  readonly reason_code: string;
  readonly reason_text: string;
  readonly executed_count: 1;
  readonly reviewed_files: readonly string[];
  readonly unsupported_files: readonly string[];
  readonly omitted_files: readonly string[];
  readonly unreviewed_changes: readonly Readonly<{ path: string; change_kind: string; previous_path?: string }>[];
  readonly findings: readonly DeterministicReviewFindingV2[];
  readonly counts: Readonly<{
    total: number;
    verified: number;
    likely: number;
    advisory: number;
  }>;
  readonly limitations: readonly string[];
}

export interface DeterministicReviewInputV2 {
  readonly target_id: string;
  readonly head_sha: string;
  readonly scope_kind: ReviewScopeKindV2;
  readonly base_ref: string;
  readonly head_ref?: string | null;
  readonly files: readonly DeterministicReviewFileInputV2[];
}

function makeFindingId(ruleId: string, path: string, line: number, excerpt: string, message: string): string {
  const hash = createHash("sha256")
    .update(`${ruleId}\0${path}\0${line}\0${excerpt}\0${message}`)
    .digest("hex")
    .slice(0, 12);
  return `rev_${hash}`;
}

function buildChangedLineSet(
  ranges: readonly ReviewChangedLineRangeV2[],
  totalLines: number,
  includeAllWhenEmpty: boolean,
): Set<number> {
  const set = new Set<number>();
  if (ranges.length === 0 && includeAllWhenEmpty) {
    for (let line = 1; line <= totalLines; line += 1) set.add(line);
    return set;
  }
  for (const range of ranges) {
    const start = Math.max(1, range.start_line);
    const end = Math.min(totalLines, range.end_line);
    for (let line = start; line <= end; line += 1) set.add(line);
  }
  return set;
}

const REGEX_PRECEDING_CHARS = new Set(["", "(", "[", "{", ":", ";", ",", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~"]);
const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "typeof",
  "void",
  "await",
  "yield",
  "in",
  "of",
  "delete",
  "new",
  "else",
  "do",
]);

function isJsIdentStart(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_" || ch === "$";
}

function isJsIdentPart(ch: string): boolean {
  return isJsIdentStart(ch) || (ch >= "0" && ch <= "9");
}

/**
 * Strips JS/TS comments, regex literal bodies, and string/template text in linear time while
 * preserving newline counts, backtick delimiters, and stripping nested strings/comments/regexes
 * inside `${...}` template expression bodies so neither regexes nor `${...}` strings corrupt code.
 */
export function stripJsCommentsAndStringsV2(source: string): string {
  const out: string[] = [];
  let i = 0;
  let canStartRegex = true;
  let inTemplate = false;
  const templateBraceDepths: number[] = [];
  const n = source.length;
  while (i < n) {
    const ch = source[i]!;
    const next = source[i + 1];
    if (inTemplate) {
      if (ch === "\\") {
        if (next === "\n") out.push("\n");
        i += 2;
        continue;
      }
      if (ch === "$" && next === "{") {
        out.push("${");
        i += 2;
        inTemplate = false;
        templateBraceDepths.push(0);
        canStartRegex = true;
        continue;
      }
      if (ch === "\n") {
        out.push("\n");
        i += 1;
        continue;
      }
      i += 1;
      if (ch === "`") {
        out.push("`");
        inTemplate = false;
        canStartRegex = false;
      }
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (source[i] === "*" && source[i + 1] === "/") {
          i += 2;
          break;
        }
        if (source[i] === "\n") out.push("\n");
        i += 1;
      }
      continue;
    }
    if (ch === "/" && canStartRegex) {
      out.push("/");
      i += 1;
      let inClass = false;
      while (i < n && source[i] !== "\n") {
        const cur = source[i]!;
        if (cur === "\\" && i + 1 < n && source[i + 1] !== "\n") {
          i += 2;
          continue;
        }
        if (cur === "[") inClass = true;
        else if (cur === "]") inClass = false;
        else if (cur === "/" && !inClass) {
          out.push("/");
          i += 1;
          break;
        }
        i += 1;
      }
      canStartRegex = false;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out.push(" ");
      i += 1;
      while (i < n) {
        const cur = source[i]!;
        if (cur === "\\") {
          if (source[i + 1] === "\n") out.push("\n");
          i += 2;
          continue;
        }
        if (cur === "\n") {
          out.push("\n");
          i += 1;
          break;
        }
        i += 1;
        if (cur === quote) break;
      }
      canStartRegex = false;
      continue;
    }
    if (ch === "`") {
      out.push("`");
      i += 1;
      inTemplate = true;
      continue;
    }
    if (ch === "=" && next === ">") {
      out.push("=>");
      i += 2;
      canStartRegex = true;
      continue;
    }
    if (isJsIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < n && isJsIdentPart(source[i]!)) i += 1;
      const word = source.slice(start, i);
      out.push(word);
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
      continue;
    }
    if (ch === "{") {
      out.push(ch);
      if (templateBraceDepths.length > 0) {
        templateBraceDepths[templateBraceDepths.length - 1] = templateBraceDepths[templateBraceDepths.length - 1]! + 1;
      }
      canStartRegex = true;
      i += 1;
      continue;
    }
    if (ch === "}") {
      out.push(ch);
      if (templateBraceDepths.length > 0) {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplate = true;
        } else {
          templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
        }
      }
      canStartRegex = false;
      i += 1;
      continue;
    }
    out.push(ch);
    if (ch !== " " && ch !== "\t" && ch !== "\r" && ch !== "\n") {
      canStartRegex = REGEX_PRECEDING_CHARS.has(ch);
    }
    i += 1;
  }
  return out.join("");
}

export function stripPythonCommentsAndStringsV2(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i]!;
    if (ch === "#") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const triple = source[i + 1] === ch && source[i + 2] === ch;
      const delim = triple ? ch + ch + ch : ch;
      out.push(" ");
      i += delim.length;
      while (i < n) {
        if (source[i] === "\\") {
          if (source[i + 1] === "\n") out.push("\n");
          i += 2;
          continue;
        }
        if (triple ? source.startsWith(delim, i) : source[i] === ch) {
          i += delim.length;
          break;
        }
        if (source[i] === "\n") {
          out.push("\n");
          i += 1;
          if (!triple) break;
          continue;
        }
        i += 1;
      }
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join("");
}

function isRustIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && /[A-Za-z0-9_]/u.test(ch);
}

/**
 * Strips Rust line/nested-block comments, normal strings, raw strings (`r#"..."#`), and char
 * literals in linear time while preserving line numbers and keeping lifetime tokens (`'a`) intact.
 */
export function stripRustCommentsAndStringsV2(source: string): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i]!;
    const next = source[i + 1];
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          if (source[i] === "\n") out.push("\n");
          i += 1;
        }
      }
      continue;
    }
    if (ch === "r" && !isRustIdentChar(source[i - 1])) {
      let j = i + 1;
      while (j < n && source[j] === "#") j += 1;
      if (source[j] === '"') {
        const endDelim = `"${"#".repeat(j - (i + 1))}`;
        out.push(" ");
        i = j + 1;
        while (i < n && !source.startsWith(endDelim, i)) {
          if (source[i] === "\n") out.push("\n");
          i += 1;
        }
        if (i < n) i += endDelim.length;
        continue;
      }
    }
    if (ch === '"') {
      out.push(" ");
      i += 1;
      while (i < n) {
        const cur = source[i]!;
        if (cur === "\\") {
          if (source[i + 1] === "\n") out.push("\n");
          i += 2;
          continue;
        }
        if (cur === "\n") out.push("\n");
        i += 1;
        if (cur === '"') break;
      }
      continue;
    }
    if (ch === "'") {
      if (next === "\\") {
        const closeAt = source.indexOf("'", i + 2);
        if (closeAt !== -1 && closeAt - i <= 12 && !source.slice(i, closeAt).includes("\n")) {
          out.push(" ");
          i = closeAt + 1;
          continue;
        }
      } else if (next !== undefined && next !== "\n" && next !== "'" && source[i + 2] === "'") {
        out.push(" ");
        i += 3;
        continue;
      }
    }
    out.push(ch);
    i += 1;
  }
  return out.join("");
}

function stripShellLineCommentsAndQuotes(line: string): string {
  const out: string[] = [];
  let i = 0;
  const n = line.length;
  while (i < n) {
    const ch = line[i]!;
    if (ch === "#" && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) break;
    if (ch === "\\" && i + 1 < n) {
      out.push(" ");
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      out.push(" _ ");
      i += 1;
      while (i < n && line[i] !== ch) {
        if (ch === '"' && line[i] === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        i += 1;
      }
      if (i < n) i += 1;
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join("").trim();
}

function hasPipedRemoteShellV2(line: string): boolean {
  if (!line.includes("|")) return false;
  const stages = line.split("|");
  for (let i = 0; i + 1 < stages.length; i += 1) {
    if (/\b(?:curl|wget)\b/u.test(stages[i]!) && /^\s*(?:ba|da|z)?sh\b/u.test(stages[i + 1]!)) {
      return true;
    }
  }
  return false;
}

/** Validates JSON syntax and detects duplicate keys in linear time without backtracking. */
export function inspectJsonTextV2(text: string): { readonly line: number; readonly message: string } | null {
  try {
    JSON.parse(text);
  } catch (error) {
    return {
      line: 1,
      message: `Invalid JSON syntax: ${String(error)}`,
    };
  }
  const stack: Array<{ readonly keys: Set<string>; needsKey: boolean } | null> = [];
  let line = 1;
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === "{") {
      stack.push({ keys: new Set<string>(), needsKey: true });
      i += 1;
      continue;
    }
    if (ch === "[") {
      stack.push(null);
      i += 1;
      continue;
    }
    if (ch === "}" || ch === "]") {
      stack.pop();
      i += 1;
      continue;
    }
    if (ch === ",") {
      const top = stack[stack.length - 1];
      if (top !== null && top !== undefined) top.needsKey = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < n) {
        if (text[i] === "\\") {
          i += 2;
          continue;
        }
        if (text[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      const top = stack[stack.length - 1];
      if (top !== null && top !== undefined && top.needsKey) {
        const key = JSON.parse(text.slice(start, i)) as string;
        if (top.keys.has(key)) {
          return { line, message: `Duplicate JSON object key ${JSON.stringify(key)}.` };
        }
        top.keys.add(key);
        top.needsKey = false;
      }
      continue;
    }
    i += 1;
  }
  return null;
}

export function extractExportedNamesV2(source: string): ReadonlySet<string> {
  const stripped = stripJsCommentsAndStringsV2(source);
  const names = new Set<string>();
  for (const match of stripped.matchAll(
    /\bexport\s+(?:async\s+)?(?:function|const|let|var|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gu,
  )) {
    names.add(match[1]!);
  }
  return names;
}

function isTestFilePath(path: string): boolean {
  return /(?:^|\/)(?:tests?|__tests__|fixtures?|mocks?|benchmarks?)\//iu.test(path) ||
    /\.(?:test|spec)\.[cm]?[jt]sx?$/iu.test(path);
}

function excerptAt(rawLines: readonly string[], line: number): string {
  return rawLines[line - 1]!.trim().slice(0, 140);
}

function addFinding(
  out: DeterministicReviewFindingV2[],
  rawLines: readonly string[],
  input: {
    readonly rule_id: string;
    readonly severity: ReviewFindingSeverityV2;
    readonly validation_status: ReviewValidationStatusV2;
    readonly path: string;
    readonly line: number;
    readonly message: string;
    readonly remediation: string;
  },
): void {
  const excerpt = excerptAt(rawLines, input.line);
  out.push({
    finding_id: makeFindingId(input.rule_id, input.path, input.line, excerpt, input.message),
    rule_id: input.rule_id,
    severity: input.severity,
    validation_status: input.validation_status,
    path: input.path,
    line: input.line,
    message: input.message,
    evidence_excerpt: excerpt,
    remediation: input.remediation,
  });
}

export function extractSwitchCaseLabelV2(rawLine: string): string | null {
  const prefix = /^\s*case\s+/u.exec(rawLine);
  if (prefix === null) return null;
  let i = prefix[0].length;
  const start = i;
  while (i < rawLine.length) {
    const ch = rawLine[i]!;
    if (ch === "'" || ch === '"') {
      const quote = ch;
      i += 1;
      while (i < rawLine.length && rawLine[i] !== quote) {
        if (rawLine[i] === "\\" && i + 1 < rawLine.length) {
          i += 2;
          continue;
        }
        i += 1;
      }
      if (i < rawLine.length) i += 1;
      continue;
    }
    if (ch === ":") {
      const label = rawLine.slice(start, i).trim();
      return label.length > 0 ? label : null;
    }
    i += 1;
  }
  return null;
}

interface EmittableReviewIssueV2 {
  readonly rule_id: string;
  readonly severity: ReviewFindingSeverityV2;
  readonly validation_status: ReviewValidationStatusV2;
  readonly line: number;
  readonly message: string;
  readonly remediation: string;
}

function emitChangedStructuralIssuesV2(
  out: DeterministicReviewFindingV2[],
  rawLines: readonly string[],
  changed: ReadonlySet<number>,
  issues: readonly EmittableReviewIssueV2[],
  filePath: string,
): void {
  for (const issue of issues) {
    if (!changed.has(issue.line)) continue;
    addFinding(out, rawLines, {
      rule_id: issue.rule_id,
      severity: issue.severity,
      validation_status: issue.validation_status,
      path: filePath,
      line: issue.line,
      message: issue.message,
      remediation: issue.remediation,
    });
  }
}

function reviewJsTsFile(
  file: DeterministicReviewFileInputV2,
  content: string,
  out: DeterministicReviewFindingV2[],
): void {
  const rawLines = content.split("\n");
  const stripped = stripJsCommentsAndStringsV2(content);
  const strippedLines = stripped.split("\n");
  const changed = buildChangedLineSet(file.changed_new_line_ranges, rawLines.length, file.change_kind === "added" || file.change_kind === "untracked");
  const testFile = isTestFilePath(file.path);
  const usesChildProcess = /\b(?:node:)?child_process\b/u.test(content);

  // REV002: Dynamic code execution (eval / new Function) on changed lines.
  for (const lineNo of changed) {
    const codeLine = strippedLines[lineNo - 1]!;
    const rawLine = rawLines[lineNo - 1]!;
    if (!testFile && (/(?<![.\w$])eval\s*\(/u.test(codeLine) || /\bnew\s+Function\s*\(/u.test(codeLine))) {
      addFinding(out, rawLines, {
        rule_id: "REV002",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Dynamic code execution via eval() or new Function() introduced in changed code.",
        remediation: "Replace dynamic evaluation with explicit parsing or structured dispatch.",
      });
    }

    // REV003: Shell command injection pattern (child_process exec/execSync or spawn/spawnSync with shell:true + dynamic command).
    const execCall = /(?<![.\w$])(?:exec|execSync)\s*\(([^,)]*)/u.exec(codeLine);
    const spawnCall = /(?<![.\w$])(?:spawn|spawnSync)\s*\(([^,)]*)/u.exec(codeLine);
    const hasDynamicFirstArg = (callMatch: RegExpExecArray | null): boolean => {
      if (callMatch === null) return false;
      const argSlice = callMatch[1]!;
      return argSlice.includes("+") || (argSlice.includes("`") && /\$\{/u.test(argSlice));
    };
    if (
      !testFile &&
      usesChildProcess &&
      (hasDynamicFirstArg(execCall) || (/\bshell\s*:\s*true\b/u.test(codeLine) && hasDynamicFirstArg(spawnCall)))
    ) {
      addFinding(out, rawLines, {
        rule_id: "REV003",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Dynamic command string passed to a shell-invoking process API.",
        remediation: "Use execFile/spawnSync with a fixed executable and an argv array without shell interpolation.",
      });
    }

    // REV004: Truly empty catch block (bounded param class avoids polynomial backtracking).
    const nextCodeLine = strippedLines[lineNo] ?? "";
    const nextRawLine = rawLines[lineNo] ?? "";
    const singleLineEmptyCatch =
      /\bcatch\s*(?:\([^(){}\n]{0,120}\)\s*)?\{\s*\}/u.test(codeLine) &&
      /\bcatch\s*(?:\([^(){}\n]{0,120}\)\s*)?\{\s*\}/u.test(rawLine);
    const twoLineEmptyCatch =
      /\bcatch\s*(?:\([^(){}\n]{0,120}\)\s*)?\{\s*$/u.test(codeLine) &&
      /^\s*\}\s*$/u.test(nextCodeLine) &&
      /\bcatch\s*(?:\([^(){}\n]{0,120}\)\s*)?\{\s*$/u.test(rawLine) &&
      /^\s*\}\s*$/u.test(nextRawLine);
    if (singleLineEmptyCatch || twoLineEmptyCatch) {
      addFinding(out, rawLines, {
        rule_id: "REV004",
        severity: "medium",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Empty catch block silently swallows errors without handling or documented rationale.",
        remediation: "Handle the error explicitly, rethrow, or document why ignoring it is safe.",
      });
    }

    // REV004 fail-open: catch returning truthy pass/allow in security/auth/verify functions.
    if (
      !testFile &&
      /\bcatch\b/u.test(codeLine) &&
      /\breturn\s+(?:true|\{\s*(?:allowed|ok|valid|verified)\s*:\s*true\s*\})\s*;?/u.test([codeLine, nextCodeLine].join(" "))
    ) {
      const fnContext = strippedLines.slice(Math.max(0, lineNo - 12), lineNo).join(" ");
      if (/\b\w*(?:auth|verify|check|validate|allow|permit|guard)\w*\s*\(/iu.test(fnContext)) {
        addFinding(out, rawLines, {
          rule_id: "REV004",
          severity: "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: "Fail-open catch block returns truthy authorization/verification success on exception.",
          remediation: "Fail closed by returning false, throwing, or surfacing an explicit error state.",
        });
      }
    }

    // REV019: Accidental single-equals assignment inside conditional predicate (`if (x = true)`).
    const condAssign = /\b(?:if|while)\s*\(\s*([A-Za-z_$][\w$.]*)\s*=(?![=>])\s*([^);&|]+)\s*\)/u.exec(codeLine);
    if (condAssign !== null) {
      addFinding(out, rawLines, {
        rule_id: "REV019",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: `Assignment operator '=' used inside conditional expression ('${condAssign[1]} = ...') instead of strict comparison.`,
        remediation: "Replace '=' with '===' / '==' if comparison was intended, or hoist assignment outside the condition.",
      });
    }

    // REV020: Off-by-one inclusive <= .length loop indexing the array (`items[i]`).
    const offByOneLoop = /\bfor\s*\(\s*(?:let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*0\s*;\s*\1\s*<=\s*([A-Za-z_$][\w$.]*)\.length\b/u.exec(codeLine);
    if (offByOneLoop !== null) {
      const idxVar = offByOneLoop[1]!;
      const arrExpr = offByOneLoop[2]!;
      const bodyWindow = strippedLines.slice(lineNo, Math.min(strippedLines.length, lineNo + 8)).join("\n");
      const escArr = arrExpr.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
      const escIdx = idxVar.replace(/[.*+?^${}()|[\]\\]/gu, "\\$&");
      if (new RegExp(`\\b${escArr}\\s*\\[\\s*${escIdx}\\s*\\](?!\\s*(?:\\?\\?|\\|\\|))`, "u").test(bodyWindow)) {
        addFinding(out, rawLines, {
          rule_id: "REV020",
          severity: "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: `Off-by-one loop boundary '${idxVar} <= ${arrExpr}.length' causes out-of-bounds read at index ${arrExpr}.length.`,
          remediation: `Use strict '${idxVar} < ${arrExpr}.length' loop condition.`,
        });
      }
    }

    // REV021: Unawaited async Promise-returning helper invocation inside async function.
    if (!testFile && /^\s*[A-Za-z_$][\w$.]*\s*\([^)]*\)\s*;?\s*$/u.test(codeLine) && !/^\s*(?:await|return|void|throw)\b/u.test(codeLine)) {
      const enclosingHeader = rawLines.slice(Math.max(0, lineNo - 10), lineNo).join(" ");
      if (/\basync\s+(?:function\b|\()/u.test(enclosingHeader) && /=>\s*Promise\s*</u.test(enclosingHeader) && !/\.then\s*\(|\.catch\s*\(/u.test(codeLine)) {
        addFinding(out, rawLines, {
          rule_id: "REV021",
          severity: "medium",
          validation_status: "LIKELY",
          path: file.path,
          line: lineNo,
          message: "Async Promise-returning call is invoked inside an async function without await, return, or .catch().",
          remediation: "Await the async call or attach explicit error handling so failures are not silently dropped.",
        });
      }
    }

    // REV022: Multi-tenant SQL mutation/query in function accepting a tenant/org identifier without tenant predicate.
    if (
      !testFile &&
      /\.\s*(?:query|execute|raw)\s*\(/u.test(rawLine) &&
      /\b(?:DELETE\s+FROM|UPDATE\s+\w+|SELECT\b[^;]*\bFROM)\b[^;]*\bWHERE\b/iu.test(rawLine) &&
      !/\b(?:tenant|org|workspace|account)(?:_?id)?\b/iu.test(rawLine)
    ) {
      const fnHead = rawLines.slice(Math.max(0, lineNo - 8), lineNo).join(" ");
      if (/\([^)]*\b_?(?:tenant|org|workspace|account)(?:_?id)?\b[^)]*\)/iu.test(fnHead)) {
        addFinding(out, rawLines, {
          rule_id: "REV022",
          severity: "high",
          validation_status: "LIKELY",
          path: file.path,
          line: lineNo,
          message: "SQL query filters with WHERE inside a tenant-scoped function without applying a tenant/org predicate.",
          remediation: "Include tenant_id/org_id in the WHERE clause and bind the caller's tenant parameter.",
        });
      }
    }

    // REV023: Silent null/undefined contract break via unsafe type-erasing cast (`(x ?? null) as unknown as T`).
    if (
      !testFile &&
      /\breturn\b[^;\n]*(?:\?\?\s*(?:null|undefined)\s*\)?\s*as\s+(?:unknown\s+as|any)\b|(?:null|undefined)\s+as\s+(?:unknown\s+as|any)\b)/u.test(codeLine)
    ) {
      const fnSig = rawLines.slice(Math.max(0, lineNo - 8), lineNo).join(" ");
      if (/\)\s*:\s*[A-Za-z_$][\w$.]*(?:\[\]|<[^>]+>)?\s*\{/u.test(fnSig) && !/\|\s*(?:null|undefined)\b/u.test(fnSig)) {
        addFinding(out, rawLines, {
          rule_id: "REV023",
          severity: "medium",
          validation_status: "LIKELY",
          path: file.path,
          line: lineNo,
          message: "Non-nullable function contract violated silently by casting null/undefined through 'as unknown as' / 'as any'.",
          remediation: "Throw an explicit error, narrow the condition cleanly, or update the return signature to reflect nullability.",
        });
      }
    }

    // REV008: Debugger statement left in changed code.
    if (/(?<![.\w$])debugger(?![\w$])(?!\s*:)/u.test(codeLine)) {
      addFinding(out, rawLines, {
        rule_id: "REV008",
        severity: "low",
        validation_status: "ADVISORY",
        path: file.path,
        line: lineNo,
        message: "Leftover debugger statement in changed code.",
        remediation: "Remove the debugger statement before shipping.",
      });
    }

    if (!testFile) {
      // REV009: Unverified JWT decode, algorithm 'none', or weak SHA-1/MD5 in security-sensitive context.
      const jsHashCtx = [rawLines[lineNo - 3] ?? "", rawLines[lineNo - 2] ?? "", rawLine, file.path].join(" ");
      const jsWeakSecurityHash =
        /\bcreateHash\s*\(/u.test(codeLine) &&
        /\bcreateHash\s*\(\s*["'](?:sha1|md5)["']\s*\)/iu.test(rawLine) &&
        /(?:password|passwd|passphrase|secret|token|auth|session|jwt|hmac|signature|credential|cred|apiKey|api_key|privateKey|secretKey)/iu.test(jsHashCtx) &&
        !/(?:checksum|etag|e_tag|cacheKey|cache_key|gitBlob|blobHash|contentHash|fileHash|uuid)/iu.test(jsHashCtx);
      if (
        (/\bjwt\.decode\s*\(/u.test(codeLine) && !/\bjwt\.verify\s*\(/u.test(stripped)) ||
        (/\balgorithms\s*:\s*\[/u.test(codeLine) && /\balgorithms\s*:\s*\[\s*["']none["']\s*\]/iu.test(rawLine)) ||
        jsWeakSecurityHash
      ) {
        addFinding(out, rawLines, {
          rule_id: "REV009",
          severity: jsWeakSecurityHash ? "medium" : "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: jsWeakSecurityHash
            ? "Weak cryptographic digest (SHA-1/MD5) used in security-sensitive token/credential context."
            : "JWT signature verification bypassed (jwt.decode without jwt.verify or algorithms: ['none']).",
          remediation: jsWeakSecurityHash
            ? "Use SHA-256+, HMAC-SHA256, or Argon2/scrypt for security-sensitive operations."
            : "Verify JWT signatures with jwt.verify() and an explicit asymmetric/HMAC algorithm allowlist.",
        });
      }

      // REV010: Request-controlled path traversal or SSRF sink introduced on changed line.
      if (
        /\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|sendFile|rmSync)\s*\([^)\n]*\breq\.(?:query|params|body)\b/u.test(
          codeLine,
        ) ||
        /\b(?:fetch|axios(?:\.(?:get|post|request))?)\s*\(\s*req\.(?:query|params|body)\b/u.test(codeLine)
      ) {
        addFinding(out, rawLines, {
          rule_id: "REV010",
          severity: "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: "Request-controlled path or URL reaches filesystem/network sink without containment validation.",
          remediation: "Canonicalize and verify root containment for file paths, and enforce scheme/host allowlists for URLs.",
        });
      }

      // REV011: Check-then-use filesystem race (`existsSync(x)` followed on next line by direct file operation on `x`).
      const existsMatch = /\bexistsSync\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)/u.exec(codeLine);
      if (existsMatch !== null) {
        const nextUse = /\b(?:readFileSync|writeFileSync|unlinkSync|appendFileSync|mkdirSync|rmSync)\s*\(\s*([A-Za-z_$][\w$.]*)/u.exec(
          nextCodeLine,
        );
        if (nextUse !== null && nextUse[1] === existsMatch[1]) {
          addFinding(out, rawLines, {
            rule_id: "REV011",
            severity: "medium",
            validation_status: "LIKELY",
            path: file.path,
            line: lineNo,
            message: `Check-then-use TOCTOU race between existsSync(${existsMatch[1]}) and following filesystem call.`,
            remediation: "Open or operate directly on the descriptor and handle ENOENT rather than calling existsSync() first.",
          });
        }
      }
    }
  }

  // REV005: Duplicate identical switch case labels on changed lines (scope-stack + quote-aware label parsing).
  const switchStack: Array<{ readonly depth: number; readonly cases: Map<string, number> }> = [];
  let braceDepth = 0;
  let pendingSwitch = false;
  for (let idx = 0; idx < strippedLines.length; idx += 1) {
    const lineNo = idx + 1;
    const raw = rawLines[idx]!;
    const code = strippedLines[idx]!;
    if (/\bswitch\s*\(/u.test(code)) {
      pendingSwitch = true;
    }
    const activeSwitch = switchStack[switchStack.length - 1];
    if (activeSwitch !== undefined && activeSwitch.depth === braceDepth && /^\s*case\s+/u.test(code)) {
      const label = extractSwitchCaseLabelV2(raw);
      if (label !== null) {
        const firstLine = activeSwitch.cases.get(label);
        if (firstLine === undefined) {
          activeSwitch.cases.set(label, lineNo);
        } else if (changed.has(lineNo) || changed.has(firstLine)) {
          addFinding(out, rawLines, {
            rule_id: "REV005",
            severity: "medium",
            validation_status: "VERIFIED",
            path: file.path,
            line: lineNo,
            message: `Duplicate switch case label ${label} (first declared on line ${firstLine}).`,
            remediation: "Remove or consolidate the duplicate switch case branch.",
          });
        }
      }
    }
    for (const ch of code) {
      if (ch === "{") {
        braceDepth += 1;
        if (pendingSwitch) {
          switchStack.push({ depth: braceDepth, cases: new Map<string, number>() });
          pendingSwitch = false;
        }
      } else if (ch === "}") {
        while (switchStack.length > 0 && switchStack[switchStack.length - 1]!.depth === braceDepth) {
          switchStack.pop();
        }
        braceDepth = Math.max(0, braceDepth - 1);
      }
    }
  }

  // REV006: Removed public exports compared to base revision.
  if (!testFile && typeof file.base_content === "string") {
    const beforeExports = extractExportedNamesV2(file.base_content);
    const afterExports = extractExportedNamesV2(content);
    const removed = [...beforeExports].filter((name) => !afterExports.has(name)).sort();
    for (const name of removed) {
      addFinding(out, rawLines, {
        rule_id: "REV006",
        severity: "low",
        validation_status: "ADVISORY",
        path: file.path,
        line: 1,
        message: `Previously exported symbol '${name}' was removed in this change.`,
        remediation: "Confirm downstream callers do not rely on this export or provide a compatible re-export.",
      });
    }
  }

  // REV007: Descriptor openSync added without any closeSync in the file.
  if (!testFile && !/\bcloseSync\s*\(/u.test(stripped)) {
    for (const lineNo of changed) {
      if (/\bopenSync\s*\(/u.test(strippedLines[lineNo - 1]!)) {
        addFinding(out, rawLines, {
          rule_id: "REV007",
          severity: "medium",
          validation_status: "LIKELY",
          path: file.path,
          line: lineNo,
          message: "openSync() introduced in a module with no matching closeSync() cleanup.",
          remediation: "Ensure the opened file descriptor is deterministically closed in a finally block.",
        });
      }
    }
  }
  // REV013, REV014, REV015, REV017: Structural test/stub/benchmark accountability checks.
  if (testFile) {
    emitChangedStructuralIssuesV2(out, rawLines, changed, findJsTsTestIssuesV1(content, stripped), file.path);
  }
  emitChangedStructuralIssuesV2(
    out,
    rawLines,
    changed,
    findProductionStubIssuesV1("js_ts", file.path, rawLines, strippedLines),
    file.path,
  );
  emitChangedStructuralIssuesV2(
    out,
    rawLines,
    changed,
    findHardcodedBenchmarkIssuesV1(file.path, rawLines, stripped),
    file.path,
  );
  if (!testFile) {
    const cfgTaint = analyzeCfgAndTaintV1(file.path, content, stripped);
    emitChangedStructuralIssuesV2(out, rawLines, changed, cfgTaint.taint_flows, file.path);
    emitChangedStructuralIssuesV2(out, rawLines, changed, cfgTaint.cfg_defects, file.path);
  }
}

function reviewPythonFile(
  file: DeterministicReviewFileInputV2,
  content: string,
  out: DeterministicReviewFindingV2[],
): void {
  const rawLines = content.split("\n");
  const codeLines = stripPythonCommentsAndStringsV2(content).split("\n");
  const changed = buildChangedLineSet(file.changed_new_line_ranges, rawLines.length, file.change_kind === "added" || file.change_kind === "untracked");
  const testFile = isTestFilePath(file.path);

  for (const lineNo of changed) {
    const code = codeLines[lineNo - 1]!.trim();
    const raw = rawLines[lineNo - 1]!;
    if (code.length === 0) continue;

    if (!testFile && /(?<![.\w])(?:eval|exec)\s*\(/u.test(code)) {
      addFinding(out, rawLines, {
        rule_id: "REV002",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Dynamic Python evaluation via eval() or exec() introduced in changed code.",
        remediation: "Use ast.literal_eval or explicit structured parsing instead of eval()/exec().",
      });
    }

    if (!testFile && (/\bos\.system\s*\(/u.test(code) || (/\bsubprocess\./u.test(code) && /\bshell\s*=\s*True\b/u.test(code)))) {
      addFinding(out, rawLines, {
        rule_id: "REV003",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Shell-enabled command execution introduced in Python code.",
        remediation: "Pass an explicit argument list to subprocess.run(..., shell=False).",
      });
    }

    if (/^except\s*:\s*pass\s*$/u.test(code)) {
      addFinding(out, rawLines, {
        rule_id: "REV004",
        severity: "medium",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Bare 'except: pass' silently swallows all exceptions including KeyboardInterrupt/SystemExit.",
        remediation: "Catch a specific exception class and handle or document it explicitly.",
      });
    }

    if (!testFile) {
      const pyHashCtx = [rawLines[lineNo - 3] ?? "", rawLines[lineNo - 2] ?? "", raw, file.path].join(" ");
      const pyWeakSecurityHash =
        /\bhashlib\.(?:sha1|md5)\s*\(/u.test(code) &&
        !/\busedforsecurity\s*=\s*False\b/u.test(code) &&
        /(?:password|passwd|passphrase|secret|token|auth|session|jwt|hmac|signature|credential|cred|api_?key)/iu.test(pyHashCtx) &&
        !/(?:checksum|etag|e_tag|cacheKey|cache_key|gitBlob|blobHash|contentHash|fileHash|uuid)/iu.test(pyHashCtx);
      if (
        (/\balgorithms\s*=/u.test(code) && /\balgorithms\s*=\s*\[\s*["']none["']\s*\]/iu.test(raw)) ||
        (/\bverify_signature\b/u.test(raw) && !raw.trim().startsWith("#") && /["']?verify_signature["']?\s*[:=]\s*False\b/u.test(raw)) ||
        pyWeakSecurityHash
      ) {
        addFinding(out, rawLines, {
          rule_id: "REV009",
          severity: pyWeakSecurityHash ? "medium" : "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: pyWeakSecurityHash
            ? "Weak cryptographic digest (SHA-1/MD5) used in Python security-sensitive context."
            : "JWT signature verification disabled or set to algorithm 'none'.",
          remediation: pyWeakSecurityHash
            ? "Use hashlib.sha256() / hmac / scrypt (or set usedforsecurity=False for non-security checksums)."
            : "Enable verify_signature and restrict JWT decoding to trusted algorithms.",
        });
      }

      if (
        /\b(?:open|send_file|shutil\.rmtree)\s*\([^)\n]*\brequest\.(?:args|form|json|values)\b/u.test(code) ||
        /\b(?:requests\.(?:get|post|request)|urllib\.request\.urlopen)\s*\(\s*request\.(?:args|form|json|values)\b/u.test(
          code,
        )
      ) {
        addFinding(out, rawLines, {
          rule_id: "REV010",
          severity: "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: lineNo,
          message: "Request-controlled path or URL reaches filesystem/network sink without validation.",
          remediation: "Canonicalize file paths under a safe root directory and allowlist outbound hosts/schemes.",
        });
      }
    }
  }
  const strippedPy = codeLines.join("\n");
  emitChangedStructuralIssuesV2(out, rawLines, changed, findPythonTestIssuesV1(strippedPy), file.path);
  emitChangedStructuralIssuesV2(
    out,
    rawLines,
    changed,
    findProductionStubIssuesV1("python", file.path, rawLines, codeLines),
    file.path,
  );
  emitChangedStructuralIssuesV2(
    out,
    rawLines,
    changed,
    findHardcodedBenchmarkIssuesV1(file.path, rawLines, strippedPy),
    file.path,
  );
  if (!testFile) {
    const cfgTaint = analyzeCfgAndTaintV1(file.path, content, strippedPy);
    emitChangedStructuralIssuesV2(out, rawLines, changed, cfgTaint.taint_flows, file.path);
    emitChangedStructuralIssuesV2(out, rawLines, changed, cfgTaint.cfg_defects, file.path);
  }
}

function reviewRustFile(
  file: DeterministicReviewFileInputV2,
  content: string,
  out: DeterministicReviewFindingV2[],
): void {
  const rawLines = content.split("\n");
  const strippedRust = stripRustCommentsAndStringsV2(content);
  const codeLines = strippedRust.split("\n");
  const changed = buildChangedLineSet(
    file.changed_new_line_ranges,
    rawLines.length,
    file.change_kind === "added" || file.change_kind === "untracked",
  );
  emitChangedStructuralIssuesV2(out, rawLines, changed, findRustTestIssuesV1(strippedRust), file.path);
  if (isTestFilePath(file.path)) return;
  const rustTestRanges = extractRustTestLineRangesV1(strippedRust);
  emitChangedStructuralIssuesV2(
    out,
    rawLines,
    changed,
    findProductionStubIssuesV1("rust", file.path, rawLines, codeLines, rustTestRanges),
    file.path,
  );

  for (const lineNo of changed) {
    if (isLineInRangesV1(lineNo, rustTestRanges)) continue;
    const code = codeLines[lineNo - 1]!;
    const raw = rawLines[lineNo - 1]!;
    const windowCode = [code, codeLines[lineNo] ?? "", codeLines[lineNo + 1] ?? ""].join(" ");
    const windowRaw = [raw, rawLines[lineNo] ?? "", rawLines[lineNo + 1] ?? ""].join(" ");

    if (
      /\bCommand::new\s*\(/u.test(code) &&
      /\bCommand::new\s*\(\s*"(?:sh|bash|cmd|powershell)"\s*\)/u.test(raw) &&
      /"(?:-c|\/[Cc])"/u.test(windowRaw) &&
      (/\bformat!\s*\(/u.test(windowCode) ||
        /"(?:-c|\/[Cc])"[\s\S]*?(?:\.arg\s*\(\s*(?!")[^)\s]|\s*,\s*(?!")[^\]\s])/u.test(windowRaw))
    ) {
      addFinding(out, rawLines, {
        rule_id: "REV003",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Dynamic or variable command passed to shell-invoking Command::new().",
        remediation: "Invoke the target executable directly with Command::new(program).arg(...) instead of a shell wrapper.",
      });
    }

    if (/\.danger_accept_invalid_certs\s*\(\s*true\s*\)/u.test(code)) {
      addFinding(out, rawLines, {
        rule_id: "REV009",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "TLS certificate verification explicitly disabled via danger_accept_invalid_certs(true).",
        remediation: "Remove danger_accept_invalid_certs(true) and configure trusted root certificates.",
      });
    }

    if (/\b(?:std::mem::)?transmute(?:::<|\s*\()/u.test(code)) {
      addFinding(out, rawLines, {
        rule_id: "REV012",
        severity: "medium",
        validation_status: "LIKELY",
        path: file.path,
        line: lineNo,
        message: "Unsafe type transmutation via mem::transmute introduced in changed Rust code.",
        remediation: "Prefer safe From/TryFrom conversions or well-typed primitives instead of mem::transmute.",
      });
    }
  }
}

function reviewShellFile(
  file: DeterministicReviewFileInputV2,
  content: string,
  out: DeterministicReviewFindingV2[],
): void {
  const rawLines = content.split("\n");
  const changed = buildChangedLineSet(
    file.changed_new_line_ranges,
    rawLines.length,
    file.change_kind === "added" || file.change_kind === "untracked",
  );
  const testFile = isTestFilePath(file.path);
  for (const lineNo of changed) {
    const stripped = stripShellLineCommentsAndQuotes(rawLines[lineNo - 1]!);
    if (stripped.length === 0) continue;
    if (!testFile && /(?:^|[;&|]\s*|\b(?:then|do|else)\s+)eval\s+/u.test(stripped)) {
      addFinding(out, rawLines, {
        rule_id: "REV002",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Dynamic shell eval introduced in changed script.",
        remediation: "Invoke commands directly with properly quoted argument arrays instead of eval.",
      });
    }
    if (!testFile && hasPipedRemoteShellV2(stripped)) {
      addFinding(out, rawLines, {
        rule_id: "REV003",
        severity: "high",
        validation_status: "VERIFIED",
        path: file.path,
        line: lineNo,
        message: "Remote script piped directly into a shell interpreter.",
        remediation: "Download to a file, verify its cryptographic checksum, and execute explicitly.",
      });
    }
  }
}

export function runDeterministicReviewV2(input: DeterministicReviewInputV2): DeterministicReviewReportV2 {
  const sortedFiles = [...input.files].sort((a, b) =>
    Buffer.compare(Buffer.from(a.path, "utf8"), Buffer.from(b.path, "utf8")),
  );
  const reviewedFiles: string[] = [];
  const unsupportedFiles: string[] = [];
  const omittedFiles: string[] = [];
  const unreviewedRanked: Array<{
    readonly rank: number;
    readonly entry: { readonly path: string; readonly change_kind: string; readonly previous_path?: string };
  }> = [];
  const findings: DeterministicReviewFindingV2[] = [];

  const recordUnreviewed = (file: DeterministicReviewFileInputV2): void => {
    const rank = file.staged_only === true ? 2 : file.change_kind === "untracked" ? 1 : 0;
    unreviewedRanked.push({
      rank,
      entry: {
        path: file.path,
        change_kind: file.change_kind,
        ...(file.previous_path === undefined ? {} : { previous_path: file.previous_path }),
      },
    });
  };

  for (let index = 0; index < sortedFiles.length; index += 1) {
    const file = sortedFiles[index]!;
    if (index >= REVIEW_MAX_FILES) {
      omittedFiles.push(file.path);
      recordUnreviewed(file);
      continue;
    }
    const ext = extname(file.path).toLowerCase();
    if (file.change_kind === "deleted") {
      if (isSupportedReviewPathV2(file.path)) {
        reviewedFiles.push(file.path);
      } else {
        unsupportedFiles.push(file.path);
        recordUnreviewed(file);
      }
      continue;
    }
    if (file.line_semantics !== "text" || !isSupportedReviewPathV2(file.path)) {
      unsupportedFiles.push(file.path);
      recordUnreviewed(file);
      continue;
    }
    if (file.content === null || Buffer.byteLength(file.content, "utf8") > REVIEW_MAX_FILE_BYTES) {
      omittedFiles.push(file.path);
      recordUnreviewed(file);
      continue;
    }
    reviewedFiles.push(file.path);

    const rawLines = file.content.split("\n");
    const fileChanged = buildChangedLineSet(
      file.changed_new_line_ranges,
      rawLines.length,
      file.change_kind === "added" || file.change_kind === "untracked",
    );
    emitChangedStructuralIssuesV2(findings, rawLines, fileChanged, findGateSuppressionIssuesV1(file.path, rawLines), file.path);
    emitChangedStructuralIssuesV2(findings, rawLines, fileChanged, findHiddenBidiAndPromptInjectionIssuesV1(rawLines), file.path);

    if (ext === ".json") {
      const jsonIssue = inspectJsonTextV2(file.content);
      if (jsonIssue !== null) {
        addFinding(findings, file.content.split("\n"), {
          rule_id: "REV001",
          severity: "high",
          validation_status: "VERIFIED",
          path: file.path,
          line: jsonIssue.line,
          message: jsonIssue.message,
          remediation: "Fix JSON syntax and eliminate duplicate object keys.",
        });
      }
      continue;
    }
    if (JS_TS_EXTENSIONS.has(ext)) {
      reviewJsTsFile(file, file.content, findings);
      continue;
    }
    if (ext === ".py") {
      reviewPythonFile(file, file.content, findings);
    } else if (ext === ".rs") {
      reviewRustFile(file, file.content, findings);
    } else if (isSupportedMultiLangFileV1(file.path)) {
      emitChangedStructuralIssuesV2(findings, rawLines, fileChanged, findMultiLangIssuesV1(file.path, file.content), file.path);
    } else {
      reviewShellFile(file, file.content, findings);
    }
  }

  findings.sort((left, right) => {
    const leftKey = `${left.path}\0${String(left.line).padStart(8, "0")}\0${left.rule_id}\0${left.finding_id}`;
    const rightKey = `${right.path}\0${String(right.line).padStart(8, "0")}\0${right.rule_id}\0${right.finding_id}`;
    return Buffer.compare(Buffer.from(leftKey, "utf8"), Buffer.from(rightKey, "utf8"));
  });

  const classifiedFindings = findings.map((item) => {
    const verificationState = item.validation_status === "VERIFIED" ? "CONFIRMED" : "UNCONFIRMED";
    const { taxonomy, blocking } = classifyFindingTaxonomyV1({
      rule_id: item.rule_id,
      severity: item.severity,
      source_kind: item.rule_id.startsWith("TAINT") ? "taint" : "deterministic",
      verification_state: verificationState,
      message: item.message,
    });
    return { ...item, taxonomy, blocking };
  });

  const verified = findings.filter((item) => item.validation_status === "VERIFIED").length;
  const likely = findings.filter((item) => item.validation_status === "LIKELY").length;
  const advisory = findings.filter((item) => item.validation_status === "ADVISORY").length;

  const limitations: string[] = [];
  const considered: DeterministicReviewReportV2["considered"] =
    input.scope_kind === "working_tree_vs_head"
      ? "working_tree_and_index_only"
      : input.scope_kind === "staged_vs_head"
        ? "staged_index_only"
        : "committed_diff_scope";

  if (input.scope_kind === "working_tree_vs_head" || input.scope_kind === "staged_vs_head") {
    limitations.push(`Deterministic diff review only covers local changes; ${REVIEW_WORKING_TREE_SCOPE_STATEMENT}.`);
  }
  if (unsupportedFiles.length > 0) {
    limitations.push(`${unsupportedFiles.length} changed file(s) are binary or in unsupported extensions and were not analyzed.`);
  }
  if (omittedFiles.length > 0) {
    limitations.push(`${omittedFiles.length} changed file(s) were unreadable or exceeded size/count limits (${REVIEW_MAX_FILE_BYTES} bytes / ${REVIEW_MAX_FILES} files).`);
  }

  let outcome: DeterministicReviewReportV2["outcome"];
  let exitCode: DeterministicReviewReportV2["exit_code"];
  let reasonCode: string;
  let reasonText: string;

  if (verified > 0) {
    outcome = "FINDINGS";
    exitCode = 1;
    reasonCode = "VERIFIED_REVIEW_FINDINGS";
    reasonText = `Ascout deterministic review confirmed ${verified} finding(s) across ${reviewedFiles.length} file(s).`;
  } else if (
    (input.scope_kind === "commit" || input.scope_kind === "range") &&
    unsupportedFiles.length === 0 &&
    omittedFiles.length === 0 &&
    reviewedFiles.length > 0
  ) {
    outcome = "COMPLETE";
    exitCode = 0;
    reasonCode = "DETERMINISTIC_REVIEW_CLEAN";
    reasonText = `Ascout deterministic review analyzed all ${reviewedFiles.length} changed file(s) in scope with 0 confirmed findings.`;
  } else {
    outcome = "INCOMPLETE";
    exitCode = 4;
    reasonCode = reviewedFiles.length === 0 ? "EMPTY_OR_UNREVIEWED_SCOPE" : "PARTIAL_REVIEW_SCOPE";
    reasonText =
      reviewedFiles.length === 0
        ? (considered === "committed_diff_scope"
          ? "No supported changed files were reviewed in the requested committed diff scope."
          : `No supported changed files were reviewed; ${REVIEW_WORKING_TREE_SCOPE_STATEMENT}.`)
        : `Ascout deterministic review analyzed ${reviewedFiles.length} file(s) with 0 confirmed findings, but coverage is incomplete (${limitations.join(" ")}).`;
  }

  const unreviewedChanges = [...unreviewedRanked]
    .sort(
      (a, b) =>
        a.rank - b.rank ||
        Buffer.compare(Buffer.from(a.entry.path, "utf8"), Buffer.from(b.entry.path, "utf8")),
    )
    .map((item) => item.entry);

  return {
    schema_version: DETERMINISTIC_REVIEW_SCHEMA_VERSION,
    kind: "deterministic_review",
    target_id: input.target_id,
    head_sha: input.head_sha,
    engine: {
      id: ASCOUT_REVIEW_ENGINE_ID,
      version: ASCOUT_PACKAGE_VERSION,
      mode: "deterministic",
      executed: true,
    },
    comparison: {
      kind: input.scope_kind,
      base_ref: input.base_ref,
      head_ref: input.head_ref ?? null,
    },
    considered,
    outcome,
    exit_code: exitCode,
    reason_code: reasonCode,
    reason_text: reasonText,
    executed_count: 1,
    reviewed_files: reviewedFiles,
    unsupported_files: unsupportedFiles,
    omitted_files: omittedFiles,
    unreviewed_changes: unreviewedChanges,
    findings: classifiedFindings,
    counts: {
      total: classifiedFindings.length,
      verified,
      likely,
      advisory,
    },
    limitations,
  };
}

export function renderDeterministicReviewJsonV2(report: DeterministicReviewReportV2): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

export function renderDeterministicReviewTerminalV2(report: DeterministicReviewReportV2): string {
  const lines: string[] = [
    `=== Ascout Review (${report.outcome}, exit ${report.exit_code}) ===`,
    `engine: ${report.engine.id} ${report.engine.version} (${report.engine.mode})`,
    `considered: ${report.considered}`,
    `scope: ${report.comparison.kind} base=${report.comparison.base_ref}${report.comparison.head_ref === null ? "" : ` head=${report.comparison.head_ref}`}`,
    `files: reviewed=${report.reviewed_files.length} unsupported=${report.unsupported_files.length} omitted=${report.omitted_files.length}`,
    `findings: total=${report.counts.total} verified=${report.counts.verified} likely=${report.counts.likely} advisory=${report.counts.advisory}`,
  ];
  for (const unreviewed of report.unreviewed_changes) {
    lines.push(
      `  [UNREVIEWED] ${escapeTerminalText(unreviewed.path)} (${unreviewed.change_kind}${unreviewed.previous_path === undefined ? "" : ` from ${escapeTerminalText(unreviewed.previous_path)}`})`,
    );
  }
  for (const finding of report.findings) {
    lines.push(
      `  [${finding.validation_status}/${finding.severity.toUpperCase()}] ${finding.rule_id} ${escapeTerminalText(finding.path)}:${finding.line} - ${escapeTerminalText(finding.message)}`,
    );
  }
  for (const limitation of report.limitations) {
    lines.push(`limitation: ${escapeTerminalText(limitation)}`);
  }
  lines.push(escapeTerminalText(report.reason_text));
  lines.push(`exit code: ${report.exit_code}`);
  return `${lines.join("\n")}\n`;
}
