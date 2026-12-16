import { describe, expect, it } from "vitest";

import { runCoordinatedReviewPipelineV3 } from "../src/assurance/review/pipeline.js";
import {
  classifyFindingTaxonomyV1,
  FINDING_TAXONOMY_VALUES_V1,
} from "../src/assurance/review/verification-engine.js";

const HEAD = "d".repeat(40);
const SNAP = { head_sha: HEAD, tree_digest: "tree-taxonomy-1" };

describe("8-class finding taxonomy and REV006 applicability", () => {
  it("maps every distinct diagnostic role to one of the 8 taxonomy classes", () => {
    const observed = new Set<string>([
      classifyFindingTaxonomyV1({ rule_id: "TAINT001", severity: "high", source_kind: "taint", verification_state: "CONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "REV005", severity: "medium", source_kind: "deterministic", verification_state: "CONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "EXT-SEC", severity: "high", source_kind: "external_sarif", verification_state: "STRONGLY_SUPPORTED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "AI-LOGIC", severity: "medium", source_kind: "ai_advisory", verification_state: "UNCONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "REV013", severity: "low", source_kind: "deterministic", verification_state: "CONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "AI-STYLE", severity: "low", source_kind: "ai_advisory", verification_state: "UNCONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "REV006", severity: "low", source_kind: "deterministic", verification_state: "UNCONFIRMED" }).taxonomy,
      classifyFindingTaxonomyV1({ rule_id: "AI-INFO", severity: "low", source_kind: "ai_advisory", verification_state: "UNCONFIRMED" }).taxonomy,
    ]);
    for (const cls of FINDING_TAXONOMY_VALUES_V1) {
      expect(observed.has(cls)).toBe(true);
    }
  });

  it("keeps uncalled REV006 export removal non-blocking (policy_violation) while blocking when downstream callers break", () => {
    const cleanRefactor = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "rev006-refactor",
        head_sha: HEAD,
        scope_kind: "range",
        base_ref: "base",
        head_ref: HEAD,
        files: [
          {
            path: "src/api.ts",
            change_kind: "modified",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 1 }],
            base_content: "export function legacyHelper() { return 1; }\nexport function activeFn() { return 2; }\n",
            content: "export function activeFn() { return 2; }\n",
          },
        ],
      },
      snapshotStart: SNAP,
      snapshotEnd: SNAP,
    });
    const rev6Clean = cleanRefactor.findings.find((f) => f.rule_id === "REV006")!;
    expect(rev6Clean).toBeDefined();
    expect(rev6Clean.taxonomy).toBe("policy_violation");
    expect(rev6Clean.blocking).toBe(false);
    expect(cleanRefactor.blocking_finding_ids).toEqual([]);
    expect(cleanRefactor.exit_code).toBe(0);
    expect(cleanRefactor.outcome).toBe("COMPLETE");

    const brokenCaller = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "rev006-broken-caller",
        head_sha: HEAD,
        scope_kind: "range",
        base_ref: "base",
        head_ref: HEAD,
        files: [
          {
            path: "src/api.ts",
            change_kind: "modified",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 1 }],
            base_content: "export function legacyHelper() { return 1; }\nexport function activeFn() { return 2; }\n",
            content: "export function activeFn() { return 2; }\n",
          },
          {
            path: "src/consumer.ts",
            change_kind: "modified",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 2 }],
            content: "import { legacyHelper } from './api.js';\nexport const v = legacyHelper();\n",
          },
        ],
      },
      snapshotStart: SNAP,
      snapshotEnd: SNAP,
    });
    const rev6Broken = brokenCaller.findings.find((f) => f.rule_id === "REV006")!;
    expect(rev6Broken.taxonomy).toBe("confirmed_software_defect");
    expect(rev6Broken.blocking).toBe(true);
    expect(brokenCaller.blocking_finding_ids).toContain(rev6Broken.finding_id);
    expect(brokenCaller.exit_code).toBe(1);
    expect(brokenCaller.outcome).toBe("FINDINGS");
  });

  it("classifies weak test coverage (REV013) as non-blocking observation while keeping skipped tests (REV014) blocking", () => {
    const weakTestOnly = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "rev013-non-blocking",
        head_sha: HEAD,
        scope_kind: "range",
        base_ref: "base",
        head_ref: HEAD,
        files: [
          {
            path: "src/sample.test.ts",
            change_kind: "modified",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 3 }],
            content: "import { it, expect } from 'vitest';\nit('taut', () => { expect(true).toBe(true); });\n",
          },
        ],
      },
      snapshotStart: SNAP,
      snapshotEnd: SNAP,
    });
    const rev13 = weakTestOnly.findings.find((f) => f.rule_id === "REV013")!;
    expect(rev13.taxonomy).toBe("test_coverage_observation");
    expect(rev13.blocking).toBe(false);
    expect(weakTestOnly.exit_code).toBe(0);

    const skippedTest = runCoordinatedReviewPipelineV3({
      reviewInput: {
        target_id: "rev014-blocking",
        head_sha: HEAD,
        scope_kind: "range",
        base_ref: "base",
        head_ref: HEAD,
        files: [
          {
            path: "src/sample.test.ts",
            change_kind: "modified",
            line_semantics: "text",
            changed_new_line_ranges: [{ start_line: 1, end_line: 3 }],
            content: "import { it, expect } from 'vitest';\nit.skip('critical auth', () => { expect(1).toBe(2); });\n",
          },
        ],
      },
      snapshotStart: SNAP,
      snapshotEnd: SNAP,
    });
    const rev14 = skippedTest.findings.find((f) => f.rule_id === "REV014")!;
    expect(rev14.taxonomy).toBe("confirmed_software_defect");
    expect(rev14.blocking).toBe(true);
    expect(skippedTest.exit_code).toBe(1);
  });
});
