import { escapeTerminalText } from "../../terminal-text.js";
import { runDeterministicReviewV2, type DeterministicReviewInputV2 } from "./deterministic-review.js";

export type FixGateStatusV1 = "PASSED" | "FAILED" | "SKIPPED";

export interface FixGateRecordV1 {
  readonly gate: 1 | 2 | 3 | 4;
  readonly name: "hunk_applicability" | "deterministic_recheck" | "typecheck_or_build" | "impacted_tests";
  readonly status: FixGateStatusV1;
  readonly detail: string;
}

export interface AdvisoryFixProposalInputV1 {
  readonly path: string;
  readonly target_rule_id: string;
  readonly target_line: number;
  readonly head_sha: string;
  readonly source: string;
  readonly original_snippet: string;
  readonly replacement_snippet: string;
  readonly verifyTypecheck?: (patchedSource: string) => Promise<{ readonly ok: boolean; readonly detail?: string }> | { readonly ok: boolean; readonly detail?: string };
  readonly verifyTests?: (patchedSource: string) => Promise<{ readonly ok: boolean; readonly detail?: string }> | { readonly ok: boolean; readonly detail?: string };
}

export interface ValidatedFixProposalV1 {
  readonly schema_version: 1;
  readonly kind: "validated_advisory_fix";
  readonly advisory_only: true;
  readonly path: string;
  readonly target_rule_id: string;
  readonly target_line: number;
  readonly verdict: "VERIFIED_FIX" | "PARTIALLY_VERIFIED" | "REJECTED_FIX";
  readonly gates: readonly FixGateRecordV1[];
  readonly unified_diff: string | null;
  readonly patched_source: string | null;
}

function buildReviewInput(path: string, headSha: string, content: string): DeterministicReviewInputV2 {
  return {
    target_id: "fix-validator",
    head_sha: headSha,
    scope_kind: "commit",
    base_ref: "HEAD",
    files: [
      {
        path,
        change_kind: "added",
        line_semantics: "text",
        changed_new_line_ranges: [],
        content,
      },
    ],
  };
}

function formatUnifiedDiff(path: string, startLine: number, original: string, replacement: string): string {
  const safePath = escapeTerminalText(path);
  const oldLines = original.split("\n").map((l) => `-${escapeTerminalText(l)}`);
  const newLines = replacement === "" ? [] : replacement.split("\n").map((l) => `+${escapeTerminalText(l)}`);
  return [
    `--- a/${safePath}`,
    `+++ b/${safePath}`,
    `@@ -${startLine},${oldLines.length} +${startLine},${newLines.length} @@`,
    ...oldLines,
    ...newLines,
  ].join("\n");
}

function countOccurrences(haystack: string, needle: string): number {
  let count = 0;
  let pos = 0;
  while (true) {
    const idx = haystack.indexOf(needle, pos);
    if (idx < 0) break;
    count += 1;
    pos = idx + needle.length;
  }
  return count;
}

async function evaluateOptionalGateCallback(
  gate: 3 | 4,
  name: "typecheck_or_build" | "impacted_tests",
  label: string,
  verifier: AdvisoryFixProposalInputV1["verifyTypecheck"],
  patchedSource: string,
): Promise<{ readonly record: FixGateRecordV1; readonly passed: boolean; readonly failed: boolean }> {
  if (verifier === undefined) {
    return {
      record: { gate, name, status: "SKIPPED", detail: `No ${label} verifier supplied.` },
      passed: false,
      failed: false,
    };
  }
  try {
    const res = await verifier(patchedSource);
    const isObj = res !== null && typeof res === "object";
    const passed = isObj && res.ok === true;
    const defaultDetail = passed ? `${label} passed.` : `${label} failed.`;
    return {
      record: {
        gate,
        name,
        status: passed ? "PASSED" : "FAILED",
        detail: isObj && typeof res.detail === "string" ? res.detail : defaultDetail,
      },
      passed,
      failed: !passed,
    };
  } catch (error: unknown) {
    const msg = error instanceof Error ? error.message : String(error);
    return {
      record: {
        gate,
        name,
        status: "FAILED",
        detail: `${label} verifier threw: ${escapeTerminalText(msg)}`,
      },
      passed: false,
      failed: true,
    };
  }
}

/**
 * Validates an advisory code fix through 4 mechanical gates without writing to the repository:
 * 1. Exact/unambiguous hunk applicability
 * 2. Deterministic rule re-check (target cleared & zero new findings)
 * 3. Optional typecheck/build verifier
 * 4. Optional impacted-test verifier
 */
export async function validateAdvisoryFixProposalV1(
  input: AdvisoryFixProposalInputV1,
): Promise<ValidatedFixProposalV1> {
  const normPath = input.path.replace(/\\/gu, "/");
  const gates: FixGateRecordV1[] = [];

  // Gate 1: Exact hunk applicability
  if (input.original_snippet.length === 0 || input.original_snippet === input.replacement_snippet) {
    gates.push({
      gate: 1,
      name: "hunk_applicability",
      status: "FAILED",
      detail: "Original snippet is empty or identical to replacement.",
    });
    return {
      schema_version: 1,
      kind: "validated_advisory_fix",
      advisory_only: true,
      path: normPath,
      target_rule_id: input.target_rule_id,
      target_line: input.target_line,
      verdict: "REJECTED_FIX",
      gates,
      unified_diff: null,
      patched_source: null,
    };
  }

  const hits = countOccurrences(input.source, input.original_snippet);
  if (hits !== 1) {
    const reason =
      hits === 0
        ? "Original snippet was not found in target source."
        : `Original snippet matched ${hits} locations ambiguously.`;
    gates.push({
      gate: 1,
      name: "hunk_applicability",
      status: "FAILED",
      detail: reason,
    });
    return {
      schema_version: 1,
      kind: "validated_advisory_fix",
      advisory_only: true,
      path: normPath,
      target_rule_id: input.target_rule_id,
      target_line: input.target_line,
      verdict: "REJECTED_FIX",
      gates,
      unified_diff: null,
      patched_source: null,
    };
  }

  const matchIdx = input.source.indexOf(input.original_snippet);
  const startLine = input.source.slice(0, matchIdx).split("\n").length;
  const patchedSource =
    input.source.slice(0, matchIdx) +
    input.replacement_snippet +
    input.source.slice(matchIdx + input.original_snippet.length);
  const unifiedDiff = formatUnifiedDiff(normPath, startLine, input.original_snippet, input.replacement_snippet);

  gates.push({
    gate: 1,
    name: "hunk_applicability",
    status: "PASSED",
    detail: `Applied unambiguously at line ${startLine}.`,
  });

  // Gate 2: Deterministic re-check (target finding resolved & zero newly introduced findings)
  const beforeReport = runDeterministicReviewV2(buildReviewInput(normPath, input.head_sha, input.source));
  const afterReport = runDeterministicReviewV2(buildReviewInput(normPath, input.head_sha, patchedSource));

  const replacementEndLine = startLine + Math.max(0, input.replacement_snippet.split("\n").length - 1);
  const afterReviewed = afterReport.reviewed_files.includes(normPath);
  const targetStillPresent = afterReport.findings.some(
    (f) =>
      f.rule_id === input.target_rule_id &&
      (Math.abs(f.line - input.target_line) <= 2 || (f.line >= startLine && f.line <= replacementEndLine)),
  );
  const beforeRuleCounts = new Map<string, number>();
  for (const f of beforeReport.findings) {
    beforeRuleCounts.set(f.rule_id, (beforeRuleCounts.get(f.rule_id) ?? 0) + 1);
  }
  const afterRuleCounts = new Map<string, number>();
  for (const f of afterReport.findings) {
    afterRuleCounts.set(f.rule_id, (afterRuleCounts.get(f.rule_id) ?? 0) + 1);
  }
  const newlyIntroducedRules: string[] = [];
  for (const [ruleId, countAfter] of afterRuleCounts.entries()) {
    const countBefore = beforeRuleCounts.get(ruleId) ?? 0;
    if (countAfter > countBefore) {
      newlyIntroducedRules.push(ruleId);
    }
  }

  if (!afterReviewed || targetStillPresent || newlyIntroducedRules.length > 0) {
    const reasons: string[] = [];
    if (!afterReviewed) reasons.push(`patched file '${normPath}' was skipped by deterministic reviewer`);
    if (targetStillPresent) reasons.push(`target ${input.target_rule_id} still present`);
    if (newlyIntroducedRules.length > 0) reasons.push(`introduced ${newlyIntroducedRules.join(",")}`);
    gates.push({
      gate: 2,
      name: "deterministic_recheck",
      status: "FAILED",
      detail: reasons.join("; "),
    });
    return {
      schema_version: 1,
      kind: "validated_advisory_fix",
      advisory_only: true,
      path: normPath,
      target_rule_id: input.target_rule_id,
      target_line: input.target_line,
      verdict: "REJECTED_FIX",
      gates,
      unified_diff: unifiedDiff,
      patched_source: patchedSource,
    };
  }
  gates.push({
    gate: 2,
    name: "deterministic_recheck",
    status: "PASSED",
    detail: `Resolved ${input.target_rule_id} with 0 newly introduced findings.`,
  });

  // Gate 3 & 4: Optional typecheck/build and impacted-test verifiers
  const gate3 = await evaluateOptionalGateCallback(3, "typecheck_or_build", "Typecheck", input.verifyTypecheck, patchedSource);
  const gate4 = await evaluateOptionalGateCallback(4, "impacted_tests", "Impacted test", input.verifyTests, patchedSource);
  gates.push(gate3.record, gate4.record);

  const anyFailed = gate3.failed || gate4.failed;
  const allPassed = gate3.passed && gate4.passed;

  let verdict: ValidatedFixProposalV1["verdict"];
  if (anyFailed) {
    verdict = "REJECTED_FIX";
  } else if (allPassed) {
    verdict = "VERIFIED_FIX";
  } else {
    verdict = "PARTIALLY_VERIFIED";
  }

  return {
    schema_version: 1,
    kind: "validated_advisory_fix",
    advisory_only: true,
    path: normPath,
    target_rule_id: input.target_rule_id,
    target_line: input.target_line,
    verdict,
    gates,
    unified_diff: unifiedDiff,
    patched_source: patchedSource,
  };
}
